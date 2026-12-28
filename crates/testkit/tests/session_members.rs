//! `session.members` (SPEC §15.3) against `message.send` itself: for random Swarms every name is
//! really written to, so that no second copy of the rules decides what the list should say.

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)] // small numbers of the test itself
mod tests {
    use std::collections::BTreeSet;
    use std::sync::atomic::Ordering;

    use serde_json::{Map, Value, json};
    use swarm_kernel_core::ids::CredentialId;
    use swarm_kernel_core::traits::PolicyRecord;
    use swarm_kernel_proto::envelope::{Method, parse_params_as};
    use swarm_kernel_proto::handshake::ClientRole;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, Response, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const CONFIGURED: [&str; 4] = ["a", "b", "c", "d"];
    /// A later one can be the child of an earlier one, so chains have up to four links above.
    const GENERATED: [&str; 5] = ["k1", "k2", "k3", "k4", "k5"];
    const NOBODY: [&str; 2] = ["later", "zz"];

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
    }

    fn everybody() -> Vec<&'static str> {
        [&CONFIGURED[..], &GENERATED, &NOBODY].concat()
    }

    fn session(member: &str) -> String {
        let all = everybody();
        let n = all.iter().position(|m| *m == member).unwrap();
        format!("sess_0{n}23456789ABCDEFGHJKMNPQRS")
    }

    fn grants(rng: &mut Rng) -> Value {
        let all = everybody();
        let mut out = vec![];
        for _ in 0..rng.below(4) {
            out.push(match rng.below(6) {
                0 | 1 => json!({"capability": "team.message", "scope": "*"}),
                2 => json!({"capability": "team.message"}),
                3 | 4 => {
                    let names: BTreeSet<&str> = (0..=rng.below(4))
                        .map(|_| all[rng.below(all.len())])
                        .collect();
                    json!({"capability": "team.message", "scope": names})
                }
                _ => json!({"capability": "shell"}),
            });
        }
        json!(out)
    }

    fn fixture(rng: &mut Rng) -> Value {
        let roles: Vec<Value> = (0..3)
            .map(|n| {
                let mut role = json!({"role_id": format!("r{n}")});
                if !rng.one_in(4) {
                    role["grants"] = grants(rng);
                }
                role
            })
            .collect();
        let mut above = CONFIGURED.to_vec();
        let mut depth: Vec<u64> = vec![0; CONFIGURED.len()];
        let mut lineage = vec![];
        let mut sessions = CONFIGURED.to_vec();
        for name in GENERATED {
            let state = match rng.below(10) {
                0 => "admitted",
                1 => "terminated",
                _ => "active",
            };
            let parent = rng.below(above.len());
            let mut m = json!({"member_id": name, "parent_member_id": above[parent],
                "depth": depth[parent] + 1, "state": state,
                "grants": if rng.one_in(4) { Value::Null } else { grants(rng) }});
            match state {
                "active" => {
                    m["activated_epoch"] = json!(1);
                    above.push(name);
                    depth.push(depth[parent] + 1);
                    sessions.push(name);
                }
                "terminated" => m["terminated_reason"] = json!("terminated"),
                _ => {}
            }
            lineage.push(m);
        }
        let contacts: Vec<&str> = CONFIGURED.into_iter().filter(|_| rng.one_in(4)).collect();
        json!({
            "clock": {"now_utc_ms": NOW},
            "config": {"capability_check_burst": 10_000, "capability_check_per_minute": 6_000},
            "policy": {"format": 2, "roles": roles, "contact_members": contacts,
                "members": CONFIGURED.map(|m|
                    json!({"member_id": m, "role_id": format!("r{}", rng.below(3))})),
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": sessions.iter().map(|m| json!({"session_id": session(m), "member_id": m,
                "driver_id": DRV, "epoch": 1})).collect::<Vec<_>>(),
            "lineage": lineage
        })
    }

    fn drive<S: FixtureStore>(h: &mut Harness<S>, method: &str, p: &Value) -> Response {
        let c = h.caller("driver").unwrap().on(ConnectionId(1));
        h.call(&c, method, p)
    }

    fn attached<S: FixtureStore>(f: &Value) -> Harness<S> {
        let mut h = authority_harness::<S>(f).unwrap();
        let attach = json!({"swarm_id": SWARM, "worker_generation": 1,
            "binding_kinds": ["paseo"], "operation_id": "attach"});
        assert!(drive(&mut h, "driver.attach", &attach).ok().is_some());
        h
    }

    fn credential<S: FixtureStore>(
        h: &mut Harness<S>,
        member: &str,
        ceiling: Option<&Value>,
    ) -> Option<Caller> {
        let mut p =
            json!({"swarm_id": SWARM, "session": {"session_id": session(member), "epoch": 1}});
        if let Some(c) = ceiling {
            p["ceiling"] = c.clone();
        }
        let r = drive(h, "session.credential.issue", &p);
        let id: CredentialId = r.ok()?["credential_id"].as_str().unwrap().parse().unwrap();
        let mut c = Caller::session(id, SWARM.parse().unwrap());
        c.credential_epoch = Some(1);
        Some(c)
    }

    fn end<S: FixtureStore>(h: &mut Harness<S>, member: &str) {
        let p = json!({"swarm_id": SWARM, "session": {"session_id": session(member), "epoch": 1},
            "reason": "exited", "operation_id": format!("end-{member}")});
        let r = drive(h, "session.end", &p);
        assert!(r.ok().is_some(), "{r:?}");
    }

    fn page<S: FixtureStore>(h: &mut Harness<S>, c: &Caller, p: &Value) -> Value {
        let r = h.call(c, "session.members", p);
        Value::Object(r.ok().unwrap_or_else(|| panic!("{r:?}")).clone())
    }

    fn names(page: &Value) -> Vec<String> {
        serde_json::from_value(page["members"].clone()).unwrap()
    }

    /// All pages of `limit` names, and why there is none.
    fn listed<S: FixtureStore>(
        h: &mut Harness<S>,
        c: &Caller,
        limit: usize,
    ) -> (Vec<String>, Option<String>) {
        let mut out = vec![];
        let mut p = json!({"limit": limit});
        loop {
            let got = page(h, c, &p);
            let some = names(&got);
            assert!(some.len() <= limit, "{got}");
            out.extend(some);
            let why = got
                .get("none_because")
                .map(|v| v.as_str().unwrap().to_owned());
            assert_eq!(why.is_some(), out.is_empty(), "{got}");
            match got.get("next_cursor") {
                Some(next) => {
                    assert_eq!(next.as_str(), out.last().map(String::as_str), "{got}");
                    p["cursor"] = next.clone();
                }
                None => return (out, why),
            }
        }
    }

    /// Writes to every name there is. Only the rights decide here: no queue is full.
    fn reached<S: FixtureStore>(h: &mut Harness<S>, c: &Caller, me: &str, at: &str) -> Vec<String> {
        let mut out = vec![];
        for to in everybody() {
            let p = json!({"to": to, "thread_id": "t", "summary": "s", "body": "b",
                "idempotency_key": format!("{at}-{to}")});
            let r = h.call(c, "message.send", &p);
            match r.code() {
                None => out.push(to.to_owned()),
                Some("invalid_params") => assert_eq!(to, me),
                Some("forbidden" | "not_found") => {}
                Some(other) => panic!("{at} to {to}: {other}"),
            }
        }
        out.sort();
        out
    }

    fn may<S: FixtureStore>(h: &mut Harness<S>, c: &Caller, scope: Option<&str>) -> bool {
        let mut q = json!({"capability": "team.message", "purpose": "p"});
        if let Some(s) = scope {
            q["scope"] = json!(s);
        }
        let r = h.call(c, "capability.check", &q);
        r.ok().unwrap_or_else(|| panic!("{r:?}"))["allowed"] == json!(true)
    }

    /// Whether what `session.info` shows covers `to`.
    fn shown(info: &Value, to: &str) -> bool {
        let Some(effective) = info.get("effective").and_then(Value::as_array) else {
            return true;
        };
        effective.iter().any(|g| {
            g["capability"] == "team.message"
                && match g.get("scope") {
                    None => true,
                    Some(Value::Array(names)) => names.contains(&json!(to)),
                    Some(any) => any == "*",
                }
        })
    }

    /// What the walk has seen, so that it proves something.
    #[derive(Debug, Default)]
    struct Seen {
        some: usize,
        under_a_ceiling: usize,
        beyond_the_grants: usize,
        reasons: std::collections::BTreeMap<String, usize>,
    }

    fn agrees<S: FixtureStore>(rounds: usize) -> Seen {
        let mut rng = Rng(27);
        let mut seen = Seen::default();
        for round in 0..rounds {
            let f = fixture(&mut rng);
            let mut h = attached::<S>(&f);
            let mut callers = vec![];
            for member in CONFIGURED.into_iter().chain(GENERATED) {
                let ceiling = grants(&mut rng);
                for ceiling in [None, Some(&ceiling)] {
                    if let Some(c) = credential(&mut h, member, ceiling) {
                        callers.push((member, ceiling.cloned(), c));
                    }
                }
            }
            // The chain below somebody whose session ends is not live.
            let gone = rng.one_in(2).then(|| CONFIGURED[rng.below(4)]);
            if let Some(m) = gone {
                end(&mut h, m);
            }
            for (n, (me, ceiling, c)) in callers.iter().enumerate() {
                if gone == Some(*me) {
                    let r = h.call(c, "session.members", &json!({}));
                    assert_eq!(r.code(), Some("unauthenticated"));
                    continue;
                }
                let at = format!("{round}-{n}");
                let (list, why) = listed(&mut h, c, rng.below(5) + 1);
                assert_eq!(list, reached(&mut h, c, me, &at), "{me} {ceiling:?} {f}");
                // The two other answers about the same rights.
                for to in everybody() {
                    let listed = list.iter().any(|m| m == to);
                    assert_eq!(may(&mut h, c, Some(to)), listed, "{me} to {to} {f}");
                }
                let r = h.call(c, "session.info", &json!({}));
                let info = Value::Object(r.ok().unwrap().clone());
                let entry = f["lineage"].as_array().unwrap().iter();
                let parent = entry
                    .filter(|m| m["member_id"] == *me)
                    .map(|m| m["parent_member_id"].clone())
                    .next();
                for to in &list {
                    if !shown(&info, to) {
                        // Only the exception of §15.6 goes beyond what is shown.
                        let contact = f["policy"]["contact_members"]
                            .as_array()
                            .unwrap()
                            .contains(&json!(to));
                        assert!(contact || parent == Some(json!(to)), "{me} to {to} {info}");
                        seen.beyond_the_grants += 1;
                    }
                }
                let held = may(&mut h, c, None);
                match why.as_deref() {
                    None => {}
                    Some("no_recipient") => assert!(held, "{me} {f}"),
                    Some("not_granted") => assert!(!held, "{me} {f}"),
                    Some("above_not_live") => {
                        assert!(!held && parent.is_some() && gone.is_some(), "{me} {f}");
                        assert_eq!(info["effective"], json!([]));
                    }
                    Some(other) => panic!("{other}"),
                }
                seen.some += usize::from(!list.is_empty());
                seen.under_a_ceiling += usize::from(ceiling.is_some() && !list.is_empty());
                if let Some(why) = why {
                    *seen.reasons.entry(why).or_default() += 1;
                }
            }
        }
        println!("{seen:?}");
        seen
    }

    fn proves(seen: &Seen) {
        assert!(seen.some > 50 && seen.under_a_ceiling > 10, "{seen:?}");
        assert!(seen.beyond_the_grants > 5, "{seen:?}");
        for why in ["above_not_live", "not_granted", "no_recipient"] {
            assert!(seen.reasons.get(why).is_some_and(|n| *n > 2), "{seen:?}");
        }
    }

    #[test]
    fn the_list_is_whom_a_message_reaches_memory() {
        proves(&agrees::<MemoryStore>(60));
    }

    #[test]
    fn the_list_is_whom_a_message_reaches_sqlite() {
        proves(&agrees::<SqliteStore>(20));
    }

    fn open_swarm(members: &[&str], lineage: Value) -> Value {
        let mut f = fixture(&mut Rng(1));
        let any = json!([{"capability": "team.message", "scope": "*"}]);
        f["policy"]["roles"] = json!([{"role_id": "r", "grants": any}]);
        f["policy"]["contact_members"] = json!([]);
        f["policy"]["members"] = members
            .iter()
            .map(|m| json!({"member_id": m, "role_id": "r"}))
            .collect();
        f["sessions"] = members
            .iter()
            .map(|m| m.to_string())
            .chain(
                lineage
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|m| m["member_id"].as_str().unwrap().to_owned()),
            )
            .filter(|m| everybody().contains(&m.as_str()))
            .map(|m| {
                json!({"session_id": session(&m), "member_id": m, "driver_id": DRV,
                "epoch": 1})
            })
            .collect();
        f["lineage"] = lineage;
        f
    }

    fn child(name: &str, parent: &str, depth: u64) -> Value {
        json!({"member_id": name, "parent_member_id": parent, "depth": depth, "state": "active",
            "activated_epoch": 1, "grants": [{"capability": "team.message", "scope": "*"}]})
    }

    /// Commits the policy with other members.
    fn now_with<S: FixtureStore>(h: &mut Harness<S>, change: impl FnOnce(&mut Value)) {
        let old = h.service.store().policy(&h.swarm).unwrap().unwrap();
        let mut wire: Value = serde_json::from_slice(&old.policy).unwrap();
        change(&mut wire);
        let next = PolicyRecord {
            revision: old.revision + 1,
            policy: serde_json::to_vec(&wire).unwrap(),
            ..old
        };
        h.service.store_mut().seed_policy(next).unwrap();
    }

    fn members(names: &[&str]) -> impl FnOnce(&mut Value) {
        let all: Value = names
            .iter()
            .map(|m| json!({"member_id": m, "role_id": "r"}))
            .collect();
        move |wire| wire["members"] = all
    }

    /// Whoever comes and goes between two pages: nobody who stays is missed or comes twice.
    #[test]
    fn a_change_between_two_pages_moves_nobody_else() {
        let mut h = attached::<SqliteStore>(&open_swarm(&["a", "c", "e", "g", "i"], json!([])));
        let c = credential(&mut h, "a", None).unwrap();
        let first = page(&mut h, &c, &json!({"limit": 2}));
        assert_eq!(first, json!({"members": ["c", "e"], "next_cursor": "e"}));
        // One before the cursor and the one at it leave; one joins before it and one after.
        now_with(&mut h, members(&["a", "b", "f", "g", "i"]));
        let next = page(&mut h, &c, &json!({"limit": 2, "cursor": "e"}));
        assert_eq!(next, json!({"members": ["f", "g"], "next_cursor": "g"}));
        // Everybody after the cursor leaves: an empty page, and no reason, because `b` is there.
        now_with(&mut h, members(&["a", "b"]));
        let last = page(&mut h, &c, &json!({"limit": 2, "cursor": "g"}));
        assert_eq!(last, json!({"members": []}));
        now_with(&mut h, members(&["a"]));
        let last = page(&mut h, &c, &json!({"limit": 2, "cursor": "g"}));
        assert_eq!(last, json!({"members": [], "none_because": "no_recipient"}));
    }

    /// The smallest `max_frame` that a kernel may have (SPEC §5) holds fewer names than a page
    /// may have. Each page is as full as it can be.
    #[test]
    fn a_page_ends_where_the_frame_does() {
        let all: Vec<String> = (0..256).map(|n| format!("{n:03}{:061}", 0)).collect();
        let all: Vec<&str> = all.iter().map(String::as_str).collect();
        let mut f = open_swarm(&all, json!([]));
        f["config"]["max_frame"] = json!(16_384);
        f["sessions"] = json!([{"session_id": "sess_0123456789ABCDEFGHJKMNPQRS",
            "member_id": all[0], "driver_id": DRV, "epoch": 1}]);
        let mut h = attached::<SqliteStore>(&f);
        let p = json!({"swarm_id": SWARM,
            "session": {"session_id": "sess_0123456789ABCDEFGHJKMNPQRS", "epoch": 1}});
        let issued = drive(&mut h, "session.credential.issue", &p);
        let id = issued.ok().expect("a credential")["credential_id"].clone();
        let id: CredentialId = id.as_str().unwrap().parse().unwrap();
        let mut c = Caller::session(id, SWARM.parse().unwrap());
        c.credential_epoch = Some(1);
        let first = h.call(&c, "session.members", &json!({}));
        assert!(
            (15_800..=16_384).contains(&first.raw.len()),
            "{}",
            first.raw.len()
        );
        assert_eq!(
            listed(&mut h, &c, 512),
            (all[1..].iter().map(|n| (*n).to_owned()).collect(), None)
        );
    }

    /// Each request reads the rights again.
    #[test]
    fn a_right_that_ends_is_gone_from_the_next_answer() {
        let f = open_swarm(&["a", "b", "c"], json!([child("k1", "a", 1)]));
        let mut h = attached::<SqliteStore>(&f);
        let a = credential(&mut h, "a", None).unwrap();
        let kid = credential(&mut h, "k1", None).unwrap();
        assert_eq!(names(&page(&mut h, &a, &json!({}))), ["b", "c", "k1"]);
        assert_eq!(names(&page(&mut h, &kid, &json!({}))), ["a", "b", "c"]);
        let only_c = json!([{"capability": "team.message", "scope": ["c"]}]);
        now_with(&mut h, |wire| wire["roles"][0]["grants"] = only_c);
        assert_eq!(names(&page(&mut h, &a, &json!({}))), ["c"]);
        // What the parent may not do its child may not either, but for the parent itself.
        assert_eq!(names(&page(&mut h, &kid, &json!({}))), ["a", "c"]);
        now_with(&mut h, |wire| wire["roles"][0]["grants"] = json!([]));
        let none = json!({"members": [], "none_because": "not_granted"});
        assert_eq!(page(&mut h, &a, &json!({})), none);
        now_with(&mut h, members(&["b", "c"]));
        let r = h.call(&a, "session.members", &json!({}));
        assert_eq!(r.code(), Some("unauthenticated"));
    }

    fn silently(h: &mut Harness<SqliteStore>, sql: &str) {
        assert!(
            h.service.store_mut().change_silently(sql).unwrap() > 0,
            "{sql}"
        );
    }

    /// A suspended session is no live one (SPEC §15.4), however far above it is.
    #[test]
    fn a_suspended_session_above_is_not_live() {
        let f = open_swarm(
            &["a", "b"],
            json!([child("k1", "a", 1), child("k2", "k1", 2)]),
        );
        let mut h = attached::<SqliteStore>(&f);
        let kid = credential(&mut h, "k2", None).unwrap();
        assert_eq!(names(&page(&mut h, &kid, &json!({}))), ["a", "b", "k1"]);
        silently(
            &mut h,
            "UPDATE sessions SET suspended = 1 WHERE member = 'a'",
        );
        let none = json!({"members": [], "none_because": "above_not_live"});
        assert_eq!(page(&mut h, &kid, &json!({})), none);
    }

    /// A row that a decision needs and that does not read: whatever `message.send` answers, the
    /// list answers too, and it never says that there is nobody.
    #[test]
    fn a_damaged_row_gives_no_list() {
        let f = open_swarm(
            &["a", "b"],
            json!([child("k1", "a", 1), child("k2", "k1", 2)]),
        );
        for sql in [
            "UPDATE policies SET revision = revision + 1, policy = CAST('{' AS BLOB)",
            "UPDATE policies SET revision = -1",
            "UPDATE lineage SET grants = CAST('{' AS BLOB) WHERE member_id = 'k1'",
            "UPDATE lineage SET parent_member_id = 'not a name' WHERE member_id = 'k1'",
            "UPDATE lineage SET state = 'x' WHERE member_id = 'k1'",
            "UPDATE sessions SET epoch = -1 WHERE member = 'a'",
            "UPDATE sessions SET driver = 'x' WHERE member = 'k1'",
            "UPDATE swarm_authority SET authority = 'x'",
            "UPDATE credentials SET ceiling = CAST('{' AS BLOB)",
            "UPDATE sessions SET member = 'k1' WHERE member = 'k2'",
        ] {
            let ask = |list: bool| {
                let mut h = attached::<SqliteStore>(&f);
                let c = credential(&mut h, "k2", None).unwrap();
                silently(&mut h, sql);
                let r = if list {
                    h.call(&c, "session.members", &json!({}))
                } else {
                    let p = json!({"to": "b", "thread_id": "t", "summary": "s", "body": "b",
                        "idempotency_key": "k"});
                    h.call(&c, "message.send", &p)
                };
                assert!(r.ok().is_none(), "{sql}: {r:?}");
                r.code().map(str::to_owned)
            };
            let list = ask(true);
            println!("{sql}: {list:?}");
            assert_eq!(list, ask(false), "{sql}");
            let refused = ["corrupt_store", "unauthenticated"];
            assert!(
                refused.contains(&list.as_deref().unwrap()),
                "{sql}: {list:?}"
            );
        }
    }

    /// The steps of SQLite for one list in a Swarm with `half` configured members and as many
    /// below the first of them. It goes to the service itself, because the harness reads much
    /// around each call.
    fn steps(half: usize) -> u64 {
        let digits = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        let id = |n: usize| {
            let digit = |n: usize| char::from(digits[n % 32]);
            format!("sess_0{}{}3456789ABCDEFGHJKMNPQRS", digit(n / 32), digit(n))
        };
        let name = |n: usize| format!("m{n:03}");
        let any = json!([{"capability": "team.message", "scope": "*"}]);
        let mut f = fixture(&mut Rng(1));
        f["policy"]["roles"] = json!([{"role_id": "r", "grants": any}]);
        f["policy"]["contact_members"] = json!([]);
        f["policy"]["members"] = (0..half)
            .map(|n| json!({"member_id": name(n), "role_id": "r"}))
            .collect();
        f["lineage"] = (half..2 * half)
            .map(|n| {
                json!({"member_id": name(n), "parent_member_id": name(0), "depth": 1,
                    "state": "active", "activated_epoch": 1, "grants": any})
            })
            .collect();
        f["sessions"] = (0..2 * half)
            .map(|n| {
                json!({"session_id": id(n), "member_id": name(n), "driver_id": DRV, "epoch": 1})
            })
            .collect();
        let mut h = attached::<SqliteStore>(&f);
        let issue = json!({"swarm_id": SWARM, "session": {"session_id": id(half), "epoch": 1}});
        let issued = drive(&mut h, "session.credential.issue", &issue);
        let issued = issued.ok().expect("a credential")["credential_id"].clone();
        let issued: CredentialId = issued.as_str().unwrap().parse().unwrap();
        let mut caller = Caller::session(issued, SWARM.parse().unwrap());
        caller.credential_epoch = Some(1);
        let count = h.service.store_mut().count_steps().expect("steps");
        let mut last = 0;
        // The first call may read what later ones know.
        for _ in 0..2 {
            let before = count.load(Ordering::Relaxed);
            let params = parse_params_as(ClientRole::Session, Method::SessionMembers, Map::new());
            let reply = h
                .service
                .handle(&caller, Method::SessionMembers, params.unwrap());
            let list = reply.result.unwrap()["members"].as_array().unwrap().len();
            assert_eq!(list, 2 * half - 1);
            last = count.load(Ordering::Relaxed) - before;
        }
        last
    }

    /// An agent may ask often. So a list costs no more for each member of a large Swarm than of a
    /// small one.
    #[test]
    fn a_list_reads_no_more_for_each_member_of_a_large_swarm() {
        let [few, many] = [32, 128].map(steps);
        println!("64 members: {few} steps, 256 members: {many}");
        assert!(few > 64, "every session is read");
        assert!(many <= 4 * few + few / 10, "{few} and {many}");
    }
}
