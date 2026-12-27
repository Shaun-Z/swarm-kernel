//! SPEC-TABLES (kernel-dev): the numbers in the tables of the limits (SPEC §14.4, §14.5, §15.11)
//! are the ones that the kernel keeps. Each test reads its numbers from the cell and calls the
//! kernel at the limit and one above it.
//!
//! `the_limits_without_a_call` names the limits that are only compared with the constant of the
//! kernel, and says for each why.

#[cfg(test)]
mod spec;

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_core::{credential, lineage, operator};
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_testkit::harness::{Response, SWARM};

    use super::spec::{ALICE, DRV, OP, World, codes, table};

    const MINUTE: u64 = 60_000;
    const HOUR: u64 = 60 * MINUTE;

    /// The numbers of a cell in their order, without the numbers of sections.
    fn numbers(cell: &str) -> Vec<u64> {
        let mut out = Vec::new();
        let mut now: Option<u64> = None;
        let mut section = false;
        let mut chars = cell.chars().peekable();
        while let Some(c) = chars.next() {
            let digit_next = chars.peek().is_some_and(char::is_ascii_digit);
            match c.to_digit(10) {
                Some(_) if section => {}
                Some(d) => {
                    let n = now.unwrap_or(0).saturating_mul(10);
                    now = Some(n.saturating_add(u64::from(d)));
                }
                // `8,192` is one number, and `§14.7` one section.
                None if c == ',' && now.is_some() && digit_next => {}
                None if c == '.' && section && digit_next => {}
                None => {
                    out.extend(now.take());
                    section = c == '§';
                }
            }
        }
        out.extend(now);
        out
    }

    #[track_caller]
    fn exactly<const N: usize>(cell: &str) -> [u64; N] {
        let found = numbers(cell);
        found
            .try_into()
            .unwrap_or_else(|f| panic!("{N} numbers in {cell:?}, found {f:?}"))
    }

    /// The numbers of the row `name` of §14.4, and the answer over the limit.
    #[track_caller]
    fn cap<const N: usize>(name: &str) -> ([u64; N], String) {
        let rows = table("| Limit | Value | Over the limit |", 8);
        let mut rows = rows.iter().filter(|r| r[0].starts_with(name));
        let row = rows.next().expect("the row is there");
        assert!(rows.next().is_none(), "one row {name}");
        (exactly(row[1]), codes(row[2]).join("/"))
    }

    /// The numbers of the row `name` of §15.11.
    #[track_caller]
    fn limit<const N: usize>(name: &str) -> [u64; N] {
        let rows = table("| What | Limit |", 10);
        let mut rows = rows.iter().filter(|r| r[0] == name);
        let row = rows.next().expect("the row is there");
        assert!(rows.next().is_none(), "one row {name}");
        exactly(row[1])
    }

    /// `ok`, or the error code with its reason.
    fn said(r: &Response) -> String {
        match &r.result {
            Ok(_) => "ok".to_owned(),
            Err(e) => {
                let reason = e.data.as_ref().and_then(|d| d.get("reason"));
                let reason = reason.and_then(Value::as_str);
                reason.map_or_else(
                    || e.code.0.as_str().to_owned(),
                    |r| format!("{}/{r}", e.code.0.as_str()),
                )
            }
        }
    }

    fn said_in_full(r: &Response) -> String {
        String::from_utf8_lossy(&r.raw).into_owned()
    }

    fn id(prefix: &str, n: u64) -> String {
        format!("{prefix}_{:0>26}", n.saturating_add(1_000))
    }

    fn digest() -> String {
        format!("sha256:{}", "aa".repeat(32))
    }

    fn session(member: &str, n: u64) -> Value {
        json!({"session_id": id("sess", n), "member_id": member, "driver_id": DRV, "epoch": 1,
            "binding": {"kind": "paseo", "handle": format!("object-{member}")}})
    }

    fn pin(session_id: &str) -> Value {
        json!({"session_id": session_id, "epoch": 1})
    }

    /// A policy with `alice` and `more` other members, all with every right to spawn.
    fn policy(more: u64, spawn: Value) -> Value {
        let names = (1..=more).map(|n| format!("m{n}"));
        let members: Vec<Value> = std::iter::once("alice".to_owned())
            .chain(names)
            .map(|m| json!({"member_id": m, "role_id": "boss", "pool": "p"}))
            .collect();
        let mut p = json!({"format": 2,
            "roles": [{"role_id": "boss", "grants": [
                {"capability": "team.message", "scope": "*"},
                {"capability": "files.read"},
                {"capability": "swarm.spawn"}]}],
            "members": members,
            "concurrency": {"pools": {"p": 32}, "expiry_minutes": 30}});
        if !spawn.is_null() {
            p["spawn_policy"] = spawn;
        }
        p
    }

    /// Everything that a spawn policy can allow.
    fn open() -> Value {
        json!({"auto_approve": true, "max_generated_members": 256, "max_depth": 16,
            "allowed_pools": ["p"], "out_of_policy": "propose"})
    }

    fn world(more: u64, spawn: Value, fixture: &Value) -> World {
        let mut f = json!({"policy": policy(more, spawn),
            "sessions": [{"session_id": ALICE, "member_id": "alice", "driver_id": DRV, "epoch": 1,
                "binding": {"kind": "paseo", "handle": "object-alice"}}]});
        for (k, v) in fixture.as_object().into_iter().flatten() {
            match f[k].as_array_mut() {
                Some(list) => list.extend(v.as_array().expect("a list").iter().cloned()),
                None => f[k] = v.clone(),
            }
        }
        World::new(&["ack", "availability", "lifecycle"], &f)
    }

    fn generated(name: &str, parent: &str, depth: u64) -> Value {
        json!({"member_id": name, "parent_member_id": parent, "pool": "p", "depth": depth,
            "state": "active", "activated_epoch": 1,
            "grants": [{"capability": "swarm.spawn"}]})
    }

    /// The session `parent` asks for the member `name`; `more` replaces members of the request.
    fn spawn(w: &mut World, parent: &str, name: &str, more: &Value) -> Response {
        let mut p = json!({"swarm_id": SWARM, "parent": pin(parent), "member_id": name,
            "binding_kind": "paseo", "pool": "p", "grants": [], "request_digest": digest(),
            "launch_digest": digest(), "prompt_digest": digest(),
            "replay_key": format!("rk-{name}"), "operation_id": w.op()});
        for (k, v) in more.as_object().into_iter().flatten() {
            p[k] = v.clone();
        }
        if p["pool"].is_null() {
            p.as_object_mut().expect("an object").remove("pool");
        }
        w.ask("driver", 1, "member.spawn", &p)
    }

    /// What became of a spawn: the outcome, or the error.
    fn outcome(r: &Response) -> String {
        let ok = r.ok().and_then(|ok| ok["outcome"].as_str());
        ok.map_or_else(|| said(r), str::to_owned)
    }

    fn intent(n: u64, member: &str, exempt: bool) -> Value {
        json!({"intent_id": id("int", n), "kind": "create", "origin": "apply",
            "member_id": member, "replay_key": format!("k-{n}"), "exempt": exempt,
            "launch_digest": digest(), "prompt_digest": digest()})
    }

    /// The operator commits `policy` over the revision `over`.
    fn commit(w: &mut World, over: u64, policy: &Value, plan: &Value) -> Response {
        let p = json!({"swarm_id": SWARM, "expected_revision": over, "digest": digest(),
            "policy": policy, "plan": plan, "operation_id": w.op()});
        w.h.approve("operator", "policy.commit", &p)
            .expect("approve");
        w.ask("operator", 3, "policy.commit", &p)
    }

    // ---------------------------------------------------------------- §14.4

    #[test]
    fn depth() {
        let ([most], over) = cap("Lineage depth");
        let name = |d: u64| {
            if d == 0 {
                "alice".to_owned()
            } else {
                format!("k{d}")
            }
        };
        let chain: Vec<Value> = (1..=most)
            .map(|d| generated(&name(d), &name(d.saturating_sub(1)), d))
            .collect();
        let sessions: Vec<Value> = (1..=most).map(|d| session(&name(d), d)).collect();
        let mut w = world(0, open(), &json!({"lineage": chain, "sessions": sessions}));
        let r = spawn(
            &mut w,
            &id("sess", most.saturating_sub(1)),
            "last",
            &json!({}),
        );
        assert_eq!(outcome(&r), "admitted");
        let r = spawn(&mut w, &id("sess", most), "beyond", &json!({}));
        assert_eq!(said(&r), over);
    }

    #[test]
    fn grants_of_one_member() {
        let ([entries, bytes], over) = cap("Grants of one lineage member");
        let over = over.split('/').next().expect("a code");
        let paths = |n: u64| {
            let one = |i| json!({"capability": "files.read", "scope": [format!("d{i}")]});
            Value::Array((0..n).map(one).collect())
        };
        // Four grants of nearly a quarter each, filled up to `size` bytes.
        let sized = |size: u64| {
            let of = |pads: [usize; 4]| {
                let one = |n: usize| {
                    json!({"capability": "files.read", "scope":
                    (0..8).map(|i| format!("{i}{}", "x".repeat(if i == 0 { n } else { 200 })))
                        .collect::<Vec<_>>()})
                };
                Value::Array(pads.map(one).to_vec())
            };
            let size = usize::try_from(size).expect("small");
            let empty = of([0; 4]).to_string().len();
            let left = size.checked_sub(empty).expect("room");
            let each = left.checked_div(4).expect("four");
            let rest = left.saturating_sub(each.saturating_mul(3));
            let grants = of([each, each, each, rest]);
            assert_eq!(grants.to_string().len(), size);
            grants
        };
        let mut w = world(0, open(), &json!({}));
        for (name, grants, want) in [
            ("a", paths(entries), "ok"),
            ("b", paths(entries.saturating_add(1)), over),
            ("c", sized(bytes), "ok"),
            ("d", sized(bytes.saturating_add(1)), over),
        ] {
            let r = spawn(&mut w, ALICE, name, &json!({"grants": grants}));
            assert_eq!(said(&r), want, "{name}: {:?}", r.result);
        }
    }

    #[test]
    fn members_of_a_swarm() {
        let ([generated_most], over_generated) = cap("Non-terminated lineage members");
        let ([most], over_all) = cap("Policy members + non-terminated");
        // A policy takes at most 256 members, so a Swarm with the most of both kinds is at both
        // limits. No Swarm is over the second one alone.
        let configured = most.saturating_sub(generated_most);
        let too_many = policy(configured, open());
        let r = commit(&mut world(0, open(), &json!({})), 1, &too_many, &json!([]));
        assert_eq!(said(&r), "invalid_params");
        for (configured, there, over) in [
            (1, generated_most, over_generated),
            (configured, generated_most, over_all),
        ] {
            let lineage: Vec<Value> = (1..there)
                .map(|n| generated(&format!("k{n}"), "alice", 1))
                .collect();
            let more = configured.saturating_sub(1);
            let mut w = world(more, open(), &json!({"lineage": lineage}));
            let r = spawn(&mut w, ALICE, "last", &json!({}));
            assert_eq!(outcome(&r), "admitted", "{there}");
            let r = spawn(&mut w, ALICE, "beyond", &json!({}));
            assert_eq!(said(&r), over, "{there}");
        }
    }

    #[test]
    fn proposals_and_how_long_they_stay() {
        let ([swarm, parent], over) = cap("Pending proposals");
        let parents = swarm.checked_div(parent).expect("not zero");
        let sessions: Vec<Value> = (1..=parents)
            .map(|n| session(&format!("m{n}"), n))
            .collect();
        let mut w = world(parents, open(), &json!({"sessions": sessions}));
        // A member without a pool is out of the policy.
        let out = json!({"pool": null});
        for p in 1..=parents {
            for n in 1..=parent {
                let r = spawn(&mut w, &id("sess", p), &format!("k{p}-{n}"), &out);
                assert_eq!(outcome(&r), "pending", "{p} {n}");
            }
            if p == 1 {
                let r = spawn(&mut w, &id("sess", p), "one-more", &out);
                assert_eq!(said(&r), over, "of one parent");
            }
        }
        let r = spawn(&mut w, ALICE, "one-more", &out);
        assert_eq!(said(&r), over, "of the Swarm");

        let ([hours], end) = cap("Proposal lifetime");
        let pending = |w: &mut World| {
            let p = json!({"swarm_id": SWARM, "state": "pending", "limit": 200});
            let all = w.done("operator", 3, "member.proposals", &p);
            u64::try_from(all["proposals"].as_array().expect("a list").len()).expect("small")
        };
        w.after(hours.saturating_mul(HOUR).saturating_sub(1));
        assert_eq!(pending(&mut w), swarm);
        w.after(1);
        assert_eq!(pending(&mut w), 0);
        let audit = w.h.service.store().audit();
        let ended = audit.iter().filter(|a| format!("{a:?}").contains(&end));
        assert_eq!(u64::try_from(ended.count()).expect("small"), swarm);
    }

    #[test]
    fn a_member_that_never_comes() {
        let ([minutes], end) = cap("Admission deadline");
        let mut w = world(0, open(), &json!({}));
        assert_eq!(
            outcome(&spawn(&mut w, ALICE, "kid", &json!({}))),
            "admitted"
        );
        let there = |w: &mut World| {
            let p = json!({"swarm_id": SWARM});
            let all = w.done("operator", 3, "lineage.get", &p);
            all["members"].as_array().expect("a list").len()
        };
        w.after(minutes.saturating_mul(MINUTE).saturating_sub(1));
        assert_eq!(there(&mut w), 1);
        w.after(1);
        assert_eq!(there(&mut w), 0);
        let audit = w.h.service.store().audit();
        assert!(
            audit.iter().any(|a| format!("{a:?}").contains(&end)),
            "{end}"
        );
    }

    // ---------------------------------------------------------------- §14.5

    fn spawn_row(name: &str) -> (Vec<u64>, String) {
        let rows = table("| Member | Type | Meaning |", 6);
        let row = rows.iter().find(|r| codes(r[0]) == [name]);
        let row = row.expect("the row is there");
        // The word after "reason", if the row has one.
        let reason = row[2].split("reason").nth(1).unwrap_or_default();
        let reason = codes(reason).first().map_or("", |r| r);
        (numbers(row[1]), reason.to_owned())
    }

    #[test]
    fn the_values_that_a_spawn_policy_takes() {
        let (count, _) = spawn_row("max_generated_members");
        let (depth, _) = spawn_row("max_depth");
        let (pools, _) = spawn_row("allowed_pools");
        let (rate, _) = spawn_row("rate");
        let [w_least, w_most, s_least, s_most] = rate[..] else {
            panic!("{rate:?}")
        };
        let some = |n: u64| (0..n).map(|i| format!("p{i}")).collect::<Vec<_>>();
        let rate =
            |minutes: u64, spawns: u64| json!({"window_minutes": minutes, "max_spawns": spawns});
        let mut good = Vec::new();
        let mut bad = Vec::new();
        for (name, range) in [("max_generated_members", count), ("max_depth", depth)] {
            let [least, most] = range[..] else {
                panic!("{range:?}")
            };
            assert_eq!(least, 0, "nothing is below it");
            good.extend([(name, json!(least)), (name, json!(most))]);
            bad.push((name, json!(most.saturating_add(1))));
        }
        let [least, most] = pools[..] else {
            panic!("{pools:?}")
        };
        good.extend([
            ("allowed_pools", json!(some(least))),
            ("allowed_pools", json!(some(most))),
            ("rate", rate(w_least, s_least)),
            ("rate", rate(w_most, s_most)),
        ]);
        bad.extend([
            ("allowed_pools", json!(some(most.saturating_add(1)))),
            ("allowed_pools", json!(["p", "p"])),
            ("rate", rate(w_least.saturating_sub(1), 1)),
            ("rate", rate(w_most.saturating_add(1), 1)),
            ("rate", rate(1, s_most.saturating_add(1))),
            ("out_of_policy", json!("other")),
        ]);
        let (words, _) = {
            let rows = table("| Member | Type | Meaning |", 6);
            (codes(rows[5][1]), ())
        };
        assert_eq!(words, ["refuse", "propose"]);
        good.extend(words.into_iter().map(|v| ("out_of_policy", json!(v))));

        let mut w = world(0, open(), &json!({}));
        let mut over = 1_u64;
        for (all, want) in [(good, "ok"), (bad, "invalid_params")] {
            for (name, value) in all {
                let mut spawn = open();
                spawn[name] = value.clone();
                let r = commit(&mut w, over, &policy(0, spawn), &json!([]));
                assert_eq!(said(&r), want, "{name} {value}");
                over = over.saturating_add(u64::from(r.ok().is_some()));
            }
        }
    }

    #[test]
    fn the_reasons_of_a_spawn_policy() {
        /// The reasons, or the outcome.
        fn why(r: &Response) -> Vec<String> {
            let Err(e) = &r.result else {
                return vec![outcome(r)];
            };
            assert_eq!(said(r), "forbidden/spawn_refused");
            let all = &e.data.as_ref().expect("data")["reasons"];
            let all = all.as_array().expect("a list").iter();
            all.map(|x| x.as_str().expect("text").to_owned()).collect()
        }
        let limits = |name: &str, value: Value| {
            let mut p = open();
            p.as_object_mut()
                .expect("an object")
                .remove("out_of_policy");
            p[name] = value;
            p
        };
        let kid = json!({"lineage": [generated("k", "alice", 1)], "sessions": [session("k", 1)]});

        let mut w = world(0, limits("auto_approve", json!(false)), &json!({}));
        let r = spawn(&mut w, ALICE, "a", &json!({}));
        assert_eq!(why(&r), [spawn_row("auto_approve").1]);

        let mut w = world(0, limits("max_generated_members", json!(2)), &kid);
        assert_eq!(why(&spawn(&mut w, ALICE, "a", &json!({}))), ["admitted"]);
        let r = spawn(&mut w, ALICE, "b", &json!({}));
        assert_eq!(why(&r), [spawn_row("max_generated_members").1]);

        let mut w = world(0, limits("max_depth", json!(1)), &kid);
        assert_eq!(why(&spawn(&mut w, ALICE, "a", &json!({}))), ["admitted"]);
        let r = spawn(&mut w, &id("sess", 1), "b", &json!({}));
        assert_eq!(why(&r), [spawn_row("max_depth").1]);

        let mut w = world(0, limits("allowed_pools", json!(["p"])), &json!({}));
        let pool = spawn_row("allowed_pools").1;
        for (name, other) in [("a", json!("q")), ("b", Value::Null)] {
            let r = spawn(&mut w, ALICE, name, &json!({"pool": other}));
            assert_eq!(why(&r), [pool.clone()], "{other}");
        }

        let rate = json!({"window_minutes": 3, "max_spawns": 2});
        let mut w = world(0, limits("rate", rate), &json!({}));
        let over = spawn_row("rate").1;
        assert_eq!(why(&spawn(&mut w, ALICE, "a", &json!({}))), ["admitted"]);
        w.after(1);
        assert_eq!(why(&spawn(&mut w, ALICE, "b", &json!({}))), ["admitted"]);
        // The first leaves the window when it is exactly three minutes old.
        w.after(3 * MINUTE - 2);
        assert_eq!(why(&spawn(&mut w, ALICE, "c", &json!({}))), [over.clone()]);
        w.after(1);
        assert_eq!(why(&spawn(&mut w, ALICE, "c", &json!({}))), ["admitted"]);
        assert_eq!(why(&spawn(&mut w, ALICE, "d", &json!({}))), [over]);

        // A proposal instead of the refusal, and what holds without a policy for spawns.
        let mut p = limits("auto_approve", json!(false));
        p["out_of_policy"] = json!("propose");
        let mut w = world(0, p, &json!({}));
        assert_eq!(why(&spawn(&mut w, ALICE, "a", &json!({}))), ["pending"]);
        let mut w = world(0, Value::Null, &json!({}));
        let r = spawn(&mut w, ALICE, "a", &json!({}));
        assert_eq!(why(&r), ["disabled", "pool"]);
    }

    // --------------------------------------------------------------- §15.11

    #[test]
    fn intents() {
        let [member, swarm, exempt, depends, batch] = limit("Intents");

        // Of one member: a reset is one more.
        for (there, want) in [(member.saturating_sub(1), "ok"), (member, "busy")] {
            let all: Vec<Value> = (0..there).map(|n| intent(n, "alice", false)).collect();
            let launch = json!([{"member_id": "alice", "binding_kind": "paseo",
                "launch_digest": digest(), "prompt_digest": digest()}]);
            let mut w = world(0, open(), &json!({"intents": all, "launches": launch}));
            let p = json!({"swarm_id": SWARM, "member_id": "alice",
                "expected_session": pin(ALICE), "replay_key": "again", "operation_id": w.op()});
            let r = w.ask("operator", 3, "member.reset", &p);
            assert_eq!(said(&r), want, "{there} of one member");
        }

        // Of the Swarm, and with too many exempt ones: a spawn is one more.
        let each = member.saturating_sub(1);
        let of = |n: u64| {
            format!(
                "m{}",
                n.checked_div(each).expect("not zero").saturating_add(1)
            )
        };
        for (there, exempt) in [(swarm, false), (exempt, true)] {
            let all: Vec<Value> = (1..there).map(|n| intent(n, &of(n), exempt)).collect();
            let mut w = world(200, open(), &json!({"intents": all}));
            if exempt {
                let r = spawn(&mut w, ALICE, "a", &json!({}));
                assert_eq!(outcome(&r), "admitted", "one below {there}");
                let last = json!({"intents": [intent(there, "m200", true)]});
                w.h.seed_intents(&last).expect("the last one");
            } else {
                let r = spawn(&mut w, ALICE, "a", &json!({}));
                assert_eq!(outcome(&r), "admitted", "number {there}");
            }
            let r = spawn(&mut w, ALICE, "b", &json!({}));
            assert_eq!(said(&r), "busy", "over {there}");
        }

        // No request names what an intent depends on, so this is the number of the schema.
        let schema = include_str!("../../../protocol/schema/lifecycle.json");
        let schema: Value = serde_json::from_str(schema).expect("json");
        let field = &schema["$defs"]["intent"]["properties"]["depends_on"]["maxItems"];
        assert_eq!(field, &json!(depends));

        let mut w = world(0, open(), &json!({}));
        for (max, want) in [(batch, "ok"), (batch.saturating_add(1), "invalid_params")] {
            let p = json!({"swarm_id": SWARM, "max": max});
            assert_eq!(
                said(&w.ask("driver", 1, "driver.intents", &p)),
                want,
                "{max}"
            );
        }
    }

    #[test]
    fn the_plan_of_a_commit() {
        let [most] = limit("`plan` of a `policy.commit`");
        // The most that a plan can need: every member leaves, and as many others come.
        let half = most.checked_div(2).expect("two");
        let old = half.saturating_sub(1);
        let sessions: Vec<Value> = (1..=old).map(|n| session(&format!("m{n}"), n)).collect();
        let mut w = world(old, open(), &json!({"sessions": sessions}));
        let mut next = policy(0, open());
        let new = (1..=half)
            .map(|n| json!({"member_id": format!("n{n}"), "role_id": "boss", "pool": "p"}));
        next["members"] = new.collect();
        let archive = |member: &str, session: &str| {
            json!({"action": "archive", "member_id": member, "replay_key": format!("k{member}"),
                "expected_session": pin(session)})
        };
        let mut plan: Vec<Value> = (1..=half)
            .map(|n| {
                json!({"action": "create", "member_id": format!("n{n}"),
                    "replay_key": format!("k{n}"), "binding_kind": "paseo",
                    "launch_digest": digest(), "prompt_digest": digest()})
            })
            .collect();
        plan.push(archive("alice", ALICE));
        plan.extend((1..=old).map(|n| archive(&format!("m{n}"), &id("sess", n))));
        assert_eq!(u64::try_from(plan.len()), Ok(most));

        // No valid plan is longer: here one member too many leaves. The answer is another one
        // when the same plan is not too long.
        let mut long = plan.clone();
        long.push(archive("other", ALICE));
        let long = said_in_full(&commit(&mut w, 1, &next, &json!(long)));
        assert!(long.contains("exceed a size"), "{long}");
        let mut other = plan.clone();
        other[0] = archive("other", ALICE);
        let other = said_in_full(&commit(&mut w, 1, &next, &json!(other)));
        assert!(
            !other.contains("exceed a size") && !other.contains("result"),
            "{other}"
        );
        let r = commit(&mut w, 1, &next, &json!(plan));
        assert_eq!(said(&r), "ok", "{}", said_in_full(&r));
    }

    #[test]
    fn attachments() {
        let [records, kinds] = limit("Attachments");
        let mut drivers = json!({});
        for n in 1..=records {
            drivers[format!("d{n}")] = json!({"kind": "driver", "id": id("drv", n),
                "scopes": [SWARM], "operator": OP, "capabilities": ["ack"]});
        }
        let mut w = world(0, open(), &json!({"principals": drivers}));
        // The first record is the driver's of the fixture.
        for n in 1..=records {
            let p = json!({"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": w.op()});
            let r = w.ask(&format!("d{n}"), n.saturating_add(100), "driver.attach", &p);
            let want = if n < records { "ok" } else { "busy" };
            assert_eq!(said(&r), want, "one more than {n}");
        }
        for (count, want) in [(kinds, "ok"), (kinds.saturating_add(1), "invalid_params")] {
            let names: Vec<String> = (0..count).map(|k| format!("example.k{k}")).collect();
            let p = json!({"swarm_id": SWARM, "worker_generation": 2, "binding_kinds": names,
                "operation_id": w.op()});
            assert_eq!(
                said(&w.ask("driver", 1, "driver.attach", &p)),
                want,
                "{count}"
            );
        }
    }

    #[test]
    fn credentials() {
        let [of_session, of_swarm, least, most, _, _] = limit("Credentials");
        // As many members as fill the Swarm, `alice` among them, and a generated one.
        let members = of_swarm.checked_div(of_session).expect("not zero");
        let more = members.saturating_sub(1);
        let mut sessions: Vec<Value> = (1..=more).map(|n| session(&format!("m{n}"), n)).collect();
        sessions.push(session("kid", members));
        let fixture = json!({"sessions": sessions, "lineage": [generated("kid", "alice", 1)]});
        let mut w = world(more, open(), &fixture);
        let all = std::iter::once(ALICE.to_owned()).chain((1..=more).map(|n| id("sess", n)));
        let issue = |w: &mut World, session: &str, ttl: u64| {
            let p = json!({"swarm_id": SWARM, "session": pin(session), "ttl_ms": ttl});
            said(&w.ask("driver", 1, "session.credential.issue", &p))
        };
        for (ttl, want) in [
            (least.saturating_sub(1), "invalid_params"),
            (most.saturating_add(1), "invalid_params"),
        ] {
            assert_eq!(issue(&mut w, ALICE, ttl), want, "{ttl}");
        }
        for session in all {
            for n in 1..=of_session {
                let ttl = if n == 1 { least } else { most };
                assert_eq!(issue(&mut w, &session, ttl), "ok", "{session} {n}");
            }
            if session == ALICE {
                let over = issue(&mut w, &session, most);
                assert_eq!(over, "busy/credential_limit", "of one session");
            }
        }
        let kid = id("sess", members);
        assert_eq!(
            issue(&mut w, &kid, most),
            "busy/credential_limit",
            "of the Swarm"
        );
    }

    #[test]
    fn availability() {
        let [retry, hours, burst, per_minute] = limit("Availability");
        let report = |w: &mut World, ms: u64| {
            let p = json!({"swarm_id": SWARM, "session": pin(ALICE), "state": "unavailable",
                "reason": "network", "retry_after_ms": ms, "report_id": w.op()});
            said(&w.ask("driver", 1, "driver.availability", &p))
        };
        let mut w = world(1, open(), &json!({}));
        assert_eq!(report(&mut w, retry.saturating_add(1)), "invalid_params");
        for n in 0..burst {
            assert_eq!(report(&mut w, retry), "ok", "{n}");
        }
        assert_eq!(report(&mut w, retry), "busy");
        w.after(MINUTE - 1);
        assert_eq!(report(&mut w, retry), "busy");
        w.after(1);
        for n in 0..per_minute {
            assert_eq!(report(&mut w, retry), "ok", "after a minute: {n}");
        }
        assert_eq!(report(&mut w, retry), "busy");

        // A message to the member waits 24 hours, or until its own later deadline.
        let day = hours.saturating_mul(60);
        for (own, minutes) in [(30, day), (day.saturating_mul(2), day.saturating_mul(2))] {
            let mut p = policy(1, open());
            p["concurrency"]["expiry_minutes"] = json!(own);
            let mut w = world(
                1,
                open(),
                &json!({"policy": p, "sessions": [session("m1", 1)]}),
            );
            assert_eq!(report(&mut w, retry), "ok");
            let p = json!({"swarm_id": SWARM, "from": pin(&id("sess", 1)), "to": "alice",
                "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": "k"});
            w.done("driver", 1, "message.send", &p);
            let held = |w: &mut World| {
                let all = w.done("driver", 1, "swarm.status", &json!({"swarm_id": SWARM}));
                let members = all["members"].as_array().expect("a list").iter();
                let mut alice = members.filter(|m| m["member_id"] == "alice");
                alice.next().expect("alice")["availability"]["held"].clone()
            };
            w.after(minutes.saturating_mul(MINUTE).saturating_sub(1));
            assert_eq!(held(&mut w), json!(1), "{own}");
            w.after(1);
            assert_eq!(held(&mut w), json!(0), "{own}");
        }
    }

    #[test]
    fn messages_in_one_acknowledgement() {
        let [most] = limit("`message.ack`");
        let mut w = world(0, open(), &json!({}));
        let p = json!({"swarm_id": SWARM, "session": pin(ALICE)});
        let issued = w.done("driver", 1, "session.credential.issue", &p);
        let id = issued["credential_id"].as_str().expect("an ID");
        let id = id.parse().expect("a credential");
        let mut alice = Caller::session(id, SWARM.parse().expect("a Swarm")).on(ConnectionId(9));
        alice.credential_epoch = Some(1);
        for (count, want) in [(most, "ok"), (most.saturating_add(1), "invalid_params")] {
            let node = w.h.node.to_string();
            let one = |n| json!({"swarm_id": SWARM, "origin_node": node, "origin_seq": n});
            let ids: Vec<Value> = (1..=count).map(one).collect();
            let r =
                w.h.call(&alice, "message.ack", &json!({"message_ids": ids}));
            assert_eq!(said(&r), want, "{count}");
        }
    }

    #[test]
    fn contacts_and_the_purpose_of_a_check() {
        let [contacts, bytes] = limit("Policy");
        let mut w = world(0, open(), &json!({}));
        for (count, want) in [
            (contacts, "ok"),
            (contacts.saturating_add(1), "invalid_params"),
        ] {
            let mut p = policy(contacts.saturating_add(1), open());
            let names = (1..=count).map(|n| format!("m{n}"));
            p["contact_members"] = json!(names.collect::<Vec<_>>());
            assert_eq!(said(&commit(&mut w, 1, &p, &json!([]))), want, "{count}");
        }
        for (count, want) in [(bytes, "ok"), (bytes.saturating_add(1), "invalid_params")] {
            let purpose = "p".repeat(usize::try_from(count).expect("small"));
            let p = json!({"swarm_id": SWARM, "actor": pin(ALICE), "capability": "web.search",
                "purpose": purpose});
            assert_eq!(
                said(&w.ask("driver", 1, "capability.check", &p)),
                want,
                "{count}"
            );
        }
    }

    /// These numbers are compared with the constants of the kernel, and no call stands at the
    /// limit here:
    ///
    /// - The spawn history (§14.4): what is pruned is older than the longest window that a rate
    ///   can have, so no answer shows whether it is still there.
    /// - The connections of a credential, and those that sessions leave free (§15.3): the
    ///   transport counts them, not the service that this kernel calls.
    /// - The ended credentials (§15.3): only the ledger shows them. `verifier_leaked.rs` of the
    ///   store fills one up to the limit.
    /// - The time of an approval (§12.4): `operator approve` gives it out, a program of its own.
    #[test]
    fn the_limits_without_a_call() {
        let ([history], _) = cap("Spawn history");
        assert_eq!(history.saturating_mul(MINUTE), lineage::SPAWN_HISTORY_MS);
        let [_, _, _, _, connections, ended] = limit("Credentials");
        let same = |n: u64, c: usize| assert_eq!(usize::try_from(n), Ok(c));
        same(connections, credential::CONNECTIONS_PER_CREDENTIAL);
        assert_eq!(ended, credential::DEAD_PER_SWARM);
        let [free] = limit("Session connections");
        same(free, credential::RESERVED_CONNECTIONS);
        let [seconds] = limit("Approvals");
        assert_eq!(seconds.saturating_mul(1_000), operator::MAX_GRANT_TTL_MS);
        // The numbers of this row are those of §14.4.
        let [] = limit("Members, lineage and proposals");
    }
}
