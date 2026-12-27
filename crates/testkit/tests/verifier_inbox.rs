//! H1-5 group C, tests of the verifier (SPEC §15.9 `message.inbox`): the whole table of what a
//! listing can meet, whole and in pages, what its cursors tell, and random histories. On
//! both stores and without Paseo.

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use serde_json::{Value, json};
    use swarm_kernel_core::delivery::DeliveryState as S;
    use swarm_kernel_core::ids::DeliveryId;
    use swarm_kernel_core::operator::{Grant, GrantId, GrantKind};
    use swarm_kernel_core::traits::{Clock, DeliveryRecord, WallMs};
    use swarm_kernel_proto::b64;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, NODE, Response, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const MEMBERS: [&str; 4] = ["alice", "bob", "carol", "mute"];

    /// One delivery to bob. `mute` may send nothing, so its messages fail the check.
    #[derive(Clone, Copy, Debug)]
    struct Case {
        state: S,
        unknown: bool,
        exposed: bool,
        stranded: bool,
        /// `expires_at_ms` minus the time of the request.
        left: i64,
        authorized: bool,
    }

    /// Every combination that a kernel can store.
    fn cases() -> Vec<Case> {
        let mut out = Vec::new();
        for state in S::ALL {
            for bits in 0..16_u8 {
                let bit = |n: u8| bits & (1 << n) != 0;
                for left in [-1, 0, 1] {
                    let c = Case {
                        state,
                        unknown: bit(0),
                        exposed: bit(1),
                        stranded: bit(2),
                        left,
                        authorized: bit(3),
                    };
                    let stored = match state {
                        // Only a lease leaves an unknown outcome.
                        S::Queued => (c.exposed || !c.unknown) && !c.stranded,
                        S::Dispatching => c.exposed && !c.stranded,
                        S::Uncertain => c.exposed && c.unknown,
                        S::HandedOff | S::Failed | S::Consumed => c.exposed,
                        S::Expired => true,
                    };
                    if stored {
                        out.push(c);
                    }
                }
            }
        }
        out
    }

    fn dlv(n: usize) -> DeliveryId {
        DeliveryId::from_u128(0x7000_0000_u128.saturating_add(u128::try_from(n).unwrap()))
    }

    fn message(n: usize) -> Value {
        json!({"swarm_id": SWARM, "origin_node": NODE, "origin_seq": n.saturating_add(1)})
    }

    fn session(member: &str) -> String {
        let n = MEMBERS.iter().position(|m| *m == member).unwrap();
        format!("sess_{n}123456789ABCDEFGHJKMNPQRS")
    }

    fn harness<St: FixtureStore>(cases: &[Case]) -> Harness<St> {
        let mut messages = Vec::new();
        let mut deliveries = Vec::new();
        for (n, c) in cases.iter().enumerate() {
            let from = if c.authorized { "alice" } else { "mute" };
            messages.push(json!({"message_id": message(n), "from_member_id": from,
                "to_member_id": "bob", "thread_id": if n.is_multiple_of(3) { "u" } else { "t" }, "summary": "s", "body": format!("body {n}"),
                "admitted_at_utc_ms": NOW - 1_000}));
            let leased = c.exposed;
            let mut d = json!({"message_id": message(n), "delivery_id": dlv(n).to_string(),
                "state": c.state.as_str(), "outcome_unknown": c.unknown,
                "exposed": c.exposed, "stranded": c.stranded,
                "lease_epoch": u64::from(leased), "lease_open": c.state == S::Dispatching,
                "expires_at_utc_ms": NOW.saturating_add_signed(c.left)});
            if leased {
                d["lease_holder"] = json!("driver");
                d["driver_epoch"] = json!(1);
            }
            deliveries.push(d);
        }
        let sessions: Vec<Value> = MEMBERS
            .iter()
            .map(
                |m| json!({"session_id": session(m), "member_id": m, "driver_id": DRV, "epoch": 1}),
            )
            .collect();
        let members: Vec<Value> = MEMBERS
            .iter()
            .map(|m| {
                let role = if *m == "mute" { "mute" } else { "w" };
                json!({"member_id": m, "role_id": role, "pool": "codex"})
            })
            .collect();
        let mut h = authority_harness::<St>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "alice",
                "roles": [{"role_id": "w",
                        "grants": [{"capability": "team.message", "scope": "*"}]},
                    {"role_id": "mute", "grants": []}],
                "members": members,
                "concurrency": {"pools": {"codex": 4}, "expiry_minutes": 30}},
            "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle", "availability"]}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": sessions, "messages": messages, "deliveries": deliveries}))
        .unwrap();
        let p = json!({"swarm_id": SWARM, "worker_generation": 1, "binding_kinds": ["paseo"],
            "operation_id": "attach"});
        ok(&call(&mut h, "driver", "driver.attach", &p));
        h
    }

    fn call<St: FixtureStore>(h: &mut Harness<St>, who: &str, method: &str, p: &Value) -> Response {
        let c = h.caller(who).unwrap().on(ConnectionId(1));
        h.call(&c, method, p)
    }

    #[track_caller]
    fn ok(r: &Response) -> Value {
        let result = r.ok();
        assert!(result.is_some(), "{}", String::from_utf8_lossy(&r.raw));
        Value::Object(result.unwrap().clone())
    }

    /// A connection of `member`'s own session, and its credential.
    fn agent<St: FixtureStore>(h: &mut Harness<St>, member: &str) -> (Caller, String) {
        let p = json!({"swarm_id": SWARM,
            "session": {"session_id": session(member), "epoch": 1}});
        let issued = ok(&call(h, "driver", "session.credential.issue", &p));
        let id = issued["credential_id"].as_str().unwrap().to_owned();
        let mut c =
            Caller::session(id.parse().unwrap(), SWARM.parse().unwrap()).on(ConnectionId(9));
        c.credential_epoch = Some(1);
        (c, id)
    }

    fn stored<St: FixtureStore>(h: &Harness<St>, n: usize) -> DeliveryRecord {
        h.service.store().delivery(&dlv(n)).unwrap().unwrap()
    }

    fn audits<St: FixtureStore>(h: &Harness<St>, kind: &str) -> Vec<String> {
        let all = h.service.store().audit_details();
        let of = all.into_iter().filter(|a| a.0 == kind);
        of.map(|a| a.1).collect()
    }

    /// What a listing makes of a delivery: whether it shows it, and the state after it.
    fn expected(c: &Case) -> (bool, S) {
        let due = c.left <= 0;
        match c.state {
            S::Expired | S::Failed | S::Consumed => (false, c.state),
            // A passed deadline is left to the timer.
            S::Queued if due => (false, S::Queued),
            S::Uncertain if due && c.stranded => (false, S::Uncertain),
            // The check of a lease, also for what was shown before.
            S::Queued if !c.authorized && c.unknown => (false, S::Uncertain),
            S::Queued if !c.authorized => (false, S::Expired),
            s => (true, s),
        }
    }

    fn try_inbox<St: FixtureStore>(h: &mut Harness<St>, who: &Caller, p: &Value) -> Response {
        h.call(who, "message.inbox", p)
    }

    /// The numbers of the messages in `r`, each with exactly what the schema has.
    #[track_caller]
    fn items(h: &Harness<impl FixtureStore>, r: &Value) -> Vec<usize> {
        let all = r["items"].as_array().unwrap();
        all.iter()
            .map(|i| {
                let id = i["message"]["message_id"].clone();
                let n = usize::try_from(id["origin_seq"].as_u64().unwrap()).unwrap();
                let n = n.checked_sub(1).unwrap();
                assert_eq!(id, message(n));
                let fields: Vec<&String> = i.as_object().unwrap().keys().collect();
                assert_eq!(fields, ["delivery_state", "expires_at_ms", "message"]);
                assert_eq!(i["message"]["body"], format!("body {n}"));
                assert_eq!(i["message"]["to_member_id"], "bob");
                // It says what the ledger holds after the call.
                let d = stored(h, n);
                assert_eq!(i["delivery_state"], d.status.state.as_str());
                assert_eq!(i["expires_at_ms"], json!(d.expires_at.0));
                assert!(d.exposed, "{n} was shown without a mark");
                n
            })
            .collect()
    }

    fn audited<St: FixtureStore>(h: &Harness<St>) -> usize {
        h.service.store().audit_details().len()
    }

    /// Everything a listing may change, and that it changes nothing else.
    #[track_caller]
    fn check<St: FixtureStore>(h: &Harness<St>, n: usize, c: &Case, was: &DeliveryRecord) {
        let d = stored(h, n);
        let (shown, after) = expected(c);
        assert_eq!(d.status.state, after, "{n} {c:?}");
        assert_eq!(d.status.outcome_unknown, c.unknown, "{n} {c:?}");
        assert_eq!(d.exposed, c.exposed || shown, "{n} {c:?}");
        assert_eq!(d.in_history, d.exposed, "{n} {c:?}");
        if after == c.state {
            let mut same = was.clone();
            (same.in_history, same.exposed) = (d.in_history, d.exposed);
            assert_eq!(d, same, "{n} {c:?}");
        }
    }

    /// The whole table in one inbox: the items, the order, the marks, the settlements and
    /// their audit events; then the same call again.
    fn table<St: FixtureStore>() {
        let all = cases();
        assert!(all.len() < 200, "{}", all.len());
        let mut h = harness::<St>(&all);
        let (bob, credential) = agent(&mut h, "bob");
        let was: Vec<_> = (0..all.len()).map(|n| stored(&h, n)).collect();
        let before = audited(&h);
        let r = try_inbox(&mut h, &bob, &json!({"limit": 200}));
        let r = ok(&r);
        let want: Vec<usize> = (0..all.len()).filter(|n| expected(&all[*n]).0).collect();
        assert_eq!(items(&h, &r), want);
        assert_eq!(r.get("next_cursor"), None);
        for (n, c) in all.iter().enumerate() {
            check(&h, n, c, &was[n]);
        }
        let news = all.iter().filter(|c| expected(c).0 && !c.exposed).count();
        let lost = all.iter().filter(|c| expected(c).1 != c.state).count();
        assert!(news > 0 && lost > 2, "{news} {lost}");
        let marks = audits(&h, "message.exposed");
        assert_eq!(marks.len(), news);
        assert!(marks.iter().all(|a| a.contains(&credential)), "{marks:?}");
        assert_eq!(audits(&h, "delivery.authorization_lost").len(), lost);
        assert_eq!(audited(&h), before.wrapping_add(news).wrapping_add(lost));

        // What the check left `uncertain` is listed from now on; nothing is written.
        let again = ok(&try_inbox(&mut h, &bob, &json!({"limit": 200})));
        let more: Vec<usize> = (0..all.len())
            .filter(|n| {
                let (shown, after) = expected(&all[*n]);
                shown || (after != all[*n].state && after == S::Uncertain)
            })
            .collect();
        assert_eq!(items(&h, &again), more);
        assert_eq!(audited(&h), before.wrapping_add(news).wrapping_add(lost));
    }

    /// Pages of every size show the same as one page, each message once. A page promises
    /// a next one only when that one shows something: a promise without a message would
    /// tell of one that the member may not see.
    fn paged<St: FixtureStore>() {
        let all = cases();
        for limit in [1, 2, 3, 7, 50] {
            for thread in [None, Some("t"), Some("u")] {
                let mut h = harness::<St>(&all);
                let (bob, _) = agent(&mut h, "bob");
                let was: Vec<_> = (0..all.len()).map(|n| stored(&h, n)).collect();
                let here = |n: usize| match thread {
                    None => true,
                    Some("u") => n.is_multiple_of(3),
                    Some(_) => !n.is_multiple_of(3),
                };
                let mut p = json!({"limit": limit});
                if let Some(t) = thread {
                    p["thread_id"] = json!(t);
                }
                let mut seen = Vec::new();
                loop {
                    let r = ok(&try_inbox(&mut h, &bob, &p));
                    let page = items(&h, &r);
                    assert!(!page.is_empty(), "limit {limit} {thread:?} after {seen:?}");
                    assert!(page.len() <= limit);
                    seen.extend(page);
                    match r.get("next_cursor") {
                        Some(c) => p["cursor"] = c.clone(),
                        None => break,
                    }
                }
                let want: Vec<usize> = (0..all.len())
                    .filter(|n| here(*n) && expected(&all[*n]).0)
                    .collect();
                assert_eq!(seen, want, "limit {limit} {thread:?}");
                for (n, c) in all.iter().enumerate() {
                    if here(n) {
                        // Behind the last item nothing has to be looked at.
                        if n < *want.last().unwrap() {
                            check(&h, n, c, &was[n]);
                        }
                    } else {
                        assert_eq!(stored(&h, n), was[n], "{n} {c:?}");
                    }
                }
            }
        }
    }

    /// Two inboxes that differ only in what their owner may not see look the same: other
    /// members' messages, and messages whose sender lost its grant before the first look.
    fn hidden<St: FixtureStore>() {
        let open = Case {
            state: S::Queued,
            unknown: false,
            exposed: false,
            stranded: false,
            left: 1_000,
            authorized: true,
        };
        let gone = Case {
            state: S::Expired,
            ..open
        };
        let mut answers = BTreeSet::new();
        for secret in [
            gone,
            Case {
                authorized: false,
                ..open
            },
            Case { left: 0, ..open },
        ] {
            for limit in [1, 2, 3, 200] {
                let mut h = harness::<St>(&[open, secret, open, secret, secret]);
                let (bob, _) = agent(&mut h, "bob");
                let mut p = json!({"limit": limit});
                let mut told = Vec::new();
                loop {
                    let r = ok(&try_inbox(&mut h, &bob, &p));
                    let page = items(&h, &r);
                    told.push((page, r.get("next_cursor").is_some()));
                    match r.get("next_cursor") {
                        Some(c) => p["cursor"] = c.clone(),
                        None => break,
                    }
                }
                // Nor does a direct question tell.
                for n in [1, 3, 4] {
                    let p = json!({"message_id": message(n)});
                    let r = h.call(&bob, "message.get", &p);
                    assert_eq!(r.code(), Some("not_found"));
                }
                answers.insert((limit, told));
            }
        }
        assert_eq!(answers.len(), 4, "{answers:#?}");
    }

    /// SPEC §7.1: a cursor is bound to its caller and its params. Its position is not:
    /// whatever it says, the caller gets a part of its own inbox from there to the end.
    fn cursors<St: FixtureStore>() {
        let open = Case {
            state: S::Queued,
            unknown: false,
            exposed: true,
            stranded: false,
            left: 1_000,
            authorized: true,
        };
        let mut h = harness::<St>(&[open; 5]);
        let (bob, _) = agent(&mut h, "bob");
        let (same_member, _) = agent(&mut h, "bob");
        let r = ok(&try_inbox(&mut h, &bob, &json!({"limit": 4})));
        let cursor = r["next_cursor"].as_str().unwrap().to_owned();
        let bytes = b64::decode(&cursor).unwrap();
        assert_eq!(bytes.len(), 32, "binding, node and number");
        let was: Vec<_> = (0..5).map(|n| stored(&h, n)).collect();
        let audited_before = audited(&h);
        let with = |b: &[u8]| json!({"limit": 4, "cursor": b64::encode(b)});
        // The cursor itself works, so that what is refused below is refused for its change.
        let r = ok(&try_inbox(&mut h, &bob, &with(&bytes)));
        assert_eq!(items(&h, &r), [4]);
        for i in 0..8 {
            let mut b = bytes.clone();
            b[i] ^= 1;
            assert_eq!(
                try_inbox(&mut h, &bob, &with(&b)).code(),
                Some("invalid_params")
            );
        }
        for n in 0..32 {
            let r = try_inbox(&mut h, &bob, &with(&bytes[..n]));
            assert_eq!(r.code(), Some("invalid_params"), "{n}");
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(
            try_inbox(&mut h, &bob, &with(&longer)).code(),
            Some("invalid_params")
        );
        let p = json!({"limit": 4, "cursor": cursor});
        assert_eq!(
            try_inbox(&mut h, &same_member, &p).code(),
            Some("invalid_params")
        );
        let p = json!({"limit": 4, "cursor": cursor, "thread_id": "t"});
        assert_eq!(try_inbox(&mut h, &bob, &p).code(), Some("invalid_params"));

        let mut accepted = 0_u32;
        for (node, number) in [
            (0, 1),
            (0, 3),
            (0, 5),
            (0, 6),
            (0, 0),
            (0, 1 << 40),
            (0, (1 << 53) - 1),
            (0, 1 << 53),
            (0, 1 << 63),
            (0, u64::MAX),
            (1, 1),
            (0xff, 3),
            (0xff, u64::MAX),
        ] {
            let mut b = bytes.clone();
            b[8] ^= node;
            b[24..].copy_from_slice(&u64::to_be_bytes(number));
            let r = try_inbox(&mut h, &bob, &with(&b));
            println!("node ^{node} number {number}: {:?}", r.code());
            if r.code() == Some("invalid_params") {
                continue;
            }
            let page = items(&h, &ok(&r));
            println!("  {page:?}");
            // A part without a gap: from a place in the caller's own list, or nothing.
            let whole: Vec<usize> = (0..5).collect();
            assert!(page.is_empty() || whole.windows(page.len()).any(|w| w == page));
            accepted = accepted.wrapping_add(1);
        }
        assert!(accepted > 3, "{accepted}");
        for (n, d) in was.iter().enumerate() {
            assert_eq!(&stored(&h, n), d);
        }
        assert_eq!(audited(&h), audited_before);
        assert!(h.service.is_served(&SWARM.parse().unwrap()));
    }

    /// Numbers that look random and are the same in every run.
    struct Dice(u64);

    impl Dice {
        fn roll(&mut self, sides: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            usize::try_from(self.0.checked_rem(u64::try_from(sides).unwrap()).unwrap()).unwrap()
        }
    }

    fn count(met: &mut BTreeMap<&'static str, usize>, what: &'static str, by: usize) {
        let n = met.entry(what).or_default();
        *n = n.wrapping_add(by);
    }

    fn policy(muted: bool) -> Value {
        let alice = if muted { "mute" } else { "w" };
        let member = |m: &str, r: &str| json!({"member_id": m, "role_id": r, "pool": "codex"});
        json!({"format": 2, "orchestrator_member_id": "alice",
            "roles": [{"role_id": "w", "grants": [{"capability": "team.message", "scope": "*"}]},
                {"role_id": "mute", "grants": []}],
            "members": [member("alice", alice), member("bob", "w"), member("carol", "w"),
                member("mute", "mute")],
            "concurrency": {"pools": {"codex": 4}, "expiry_minutes": 30}})
    }

    /// Random histories. After every step: bob saw a body only while its mark and its one
    /// audit event are stored; what the sender's lost grant ended before he saw it never
    /// shows; what he acknowledged or what ended never comes back.
    fn histories<St: FixtureStore>() {
        let mut met = BTreeMap::new();
        for seed in 1..=20_u64 {
            let mut dice = Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let open = Case {
                state: S::Queued,
                unknown: false,
                exposed: false,
                stranded: false,
                left: 0,
                authorized: true,
            };
            let cases: Vec<Case> = (0..12)
                .map(|_| Case {
                    left: [5_000, 20_000, 900_000][dice.roll(3)],
                    ..open
                })
                .collect();
            let mut h = harness::<St>(&cases);
            let (bob, _) = agent(&mut h, "bob");
            let (carol, _) = agent(&mut h, "carol");
            let mut seen = BTreeSet::new();
            let mut leased: Vec<(String, u64)> = Vec::new();
            let mut cursor: Option<(Value, Value)> = None;
            let mut muted = false;
            let mut revision = 1;
            for step in 0..60 {
                let before: Vec<_> = (0..12).map(|n| stored(&h, n)).collect();
                let kind = [
                    "inbox", "next", "ack", "lease", "report", "policy", "time", "get",
                ][[0, 0, 1, 1, 2, 3, 4, 4, 5, 6, 7][dice.roll(11)]];
                count(&mut met, kind, 1);
                let mut listed = None;
                let mut read = None;
                match kind {
                    "inbox" | "next" => {
                        let mut p = json!({"limit": dice.roll(5).wrapping_add(1)});
                        if kind == "next" {
                            let Some((params, c)) = cursor.take() else {
                                continue;
                            };
                            p = params;
                            p["cursor"] = c;
                        }
                        let r = ok(&try_inbox(&mut h, &bob, &p));
                        cursor = r.get("next_cursor").map(|c| {
                            p.as_object_mut().unwrap().remove("cursor");
                            (p.clone(), c.clone())
                        });
                        listed = Some(items(&h, &r));
                    }
                    "ack" => {
                        let n = dice.roll(12);
                        let p = json!({"message_ids": [message(n)]});
                        let r = h.call(&bob, "message.ack", &p);
                        if ok(&r)["results"][0]["result"] == "consumed" {
                            count(&mut met, "consumed", 1);
                        }
                    }
                    "lease" => {
                        let r = ok(&call(&mut h, "driver", "driver.lease", &json!({"max": 2})));
                        for l in r["leases"].as_array().unwrap() {
                            leased.push((
                                l["delivery_id"].as_str().unwrap().to_owned(),
                                l["lease_epoch"].as_u64().unwrap(),
                            ));
                        }
                    }
                    "report" => {
                        if leased.is_empty() {
                            continue;
                        }
                        let (id, epoch) = leased.remove(dice.roll(leased.len()));
                        let outcome = [
                            json!({"kind": "handed_off"}),
                            json!({"kind": "refused", "retryable": true, "reason": "r"}),
                            json!({"kind": "refused", "retryable": false, "reason": "r"}),
                            json!({"kind": "uncertain", "reason": "r"}),
                        ][dice.roll(4)]
                        .clone();
                        let p =
                            json!({"delivery_id": id, "lease_epoch": epoch, "outcome": outcome});
                        call(&mut h, "driver", "driver.report", &p);
                        let p = json!({"sessions": [{"state": "idle",
                            "session": {"session_id": session("bob"), "epoch": 1}}]});
                        ok(&call(&mut h, "driver", "driver.occupancy", &p));
                    }
                    "policy" => {
                        muted = !muted;
                        let p = json!({"swarm_id": SWARM, "expected_revision": revision,
                            "digest": format!("sha256:{}", "ab".repeat(32)), "plan": [],
                            "policy": policy(muted), "operation_id": format!("p{step}")});
                        let digest = swarm_kernel_proto::canonical::request_digest_bytes(
                            "policy.commit",
                            p.as_object().unwrap(),
                        )
                        .unwrap();
                        let at = h.clock.wall();
                        let mut grant = [0; 32];
                        grant[0] = u8::try_from(step).unwrap();
                        let grant = Grant {
                            grant_id: GrantId::from_bytes(grant),
                            principal: OP.parse().unwrap(),
                            node: h.node,
                            instance: h.service.config().kernel_instance.unwrap(),
                            kind: GrantKind::Operation,
                            method: "policy.commit".into(),
                            swarm: Some(h.swarm),
                            operation_id: Some(format!("p{step}").parse().unwrap()),
                            request_digest: Some(digest),
                            facts_digest: Some(h.facts_digest("policy.commit", &p)),
                            issued_at: at,
                            expires_at: WallMs(at.0.wrapping_add(300_000)),
                            consumed_at: None,
                        };
                        h.service.store_mut().seed_grant(&grant).unwrap();
                        ok(&call(&mut h, "operator", "policy.commit", &p));
                        revision = u64::wrapping_add(revision, 1);
                    }
                    "time" => {
                        h.clock.advance([100, 4_000, 15_000][dice.roll(3)]);
                        if dice.roll(2) == 0 {
                            h.tick().unwrap();
                        }
                    }
                    _ => {
                        let n = dice.roll(12);
                        let p = json!({"message_id": message(n)});
                        let r = h.call(&bob, "message.get", &p);
                        assert_eq!(r.code().is_none(), before[n].in_history, "{seed} {step}");
                        read = r.code().is_none().then_some(n);
                        let r = h.call(&carol, "message.get", &p);
                        assert_eq!(r.code(), Some("not_found"));
                    }
                }
                let marks = audits(&h, "message.exposed").len();
                let now: Vec<_> = (0..12).map(|n| stored(&h, n)).collect();
                for (n, (was, is)) in before.iter().zip(&now).enumerate() {
                    let what =
                        format!("seed {seed} step {step} {kind} message {n}: {was:?} -> {is:?}");
                    assert!(is.exposed || !was.exposed, "a mark went: {what}");
                    assert!(is.in_history || !was.in_history, "a mark went: {what}");
                    // The kernel marks what it gives him, however he asks for it.
                    let given = read == Some(n) || listed.as_ref().is_some_and(|l| l.contains(&n));
                    assert_eq!(is.exposed, was.exposed || given, "{what}");
                    if is.exposed && !was.exposed {
                        seen.insert(n);
                    }
                    let ended = |d: &DeliveryRecord| {
                        matches!(d.status.state, S::Consumed | S::Expired | S::Failed)
                    };
                    let mut same = was.clone();
                    same.exposed = is.exposed;
                    assert!(!ended(was) || same == *is, "an ended one changed: {what}");
                    if let Some(listed) = &listed {
                        let shown = listed.contains(&n);
                        assert!(!shown || !ended(is), "an ended one is listed: {what}");
                        assert!(!shown || is.status.state != S::Queued || !muted, "{what}");
                        let due = h.clock.wall() >= is.expires_at;
                        assert!(!shown || is.status.state != S::Queued || !due, "{what}");
                        // A listing marks what it shows and settles only queued ones.
                        assert!(
                            was.status == is.status || (muted && was.status.state == S::Queued),
                            "{what}"
                        );
                    }
                }
                assert_eq!(marks, seen.len(), "seed {seed} step {step} {kind}");
                if let Some(listed) = listed {
                    count(&mut met, "shown", listed.len());
                }
                assert_eq!(
                    ok(&try_inbox(&mut h, &carol, &json!({})))["items"],
                    json!([])
                );
            }
        }
        println!("{met:?}");
        assert!(met.len() == 10 && met.values().all(|n| *n > 20), "{met:?}");
    }

    macro_rules! both {
        ($($name:ident => $run:ident;)*) => {$(
            mod $name {
                #[test]
                fn sqlite() {
                    super::$run::<super::SqliteStore>();
                }
                #[test]
                fn memory() {
                    super::$run::<super::MemoryStore>();
                }
            }
        )*};
    }

    both! {
        every_case_in_one_listing => table;
        pages_show_the_same => paged;
        what_is_hidden_leaves_no_trace => hidden;
        a_changed_cursor_shows_nothing => cursors;
        random_histories_keep_the_rules => histories;
    }
}
