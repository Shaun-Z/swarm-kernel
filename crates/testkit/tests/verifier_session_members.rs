//! `session.members` (SPEC §15.3), by verifier: a read that stops at any step, a change that
//! comes at any step, what a cursor tells, the budget, and that nothing is stored.

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)] // small numbers of the test itself
mod tests {
    use std::collections::BTreeSet;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::ids::CredentialId;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::{DB_FILE, SqliteStore};
    use swarm_kernel_testkit::harness::{Harness, Prepared, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;
    const NOW: u64 = 1_700_000_000_000;
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const MEMBERS: [&str; 8] = ["a", "b", "c", "d", "e", "k1", "k2", "k3"];

    fn session(member: &str) -> String {
        let n = MEMBERS.iter().position(|m| *m == member).unwrap();
        format!("sess_0{n}23456789ABCDEFGHJKMNPQRS")
    }

    fn to(names: &[&str]) -> Value {
        json!([{"capability": "team.message", "scope": names}])
    }

    /// `a` may write to everybody, `e` to nobody. `k1` is below `a`, and `k2` below `k1`; `k3`
    /// has ended.
    fn start(burst: u64) -> H {
        let any = json!([{"capability": "team.message", "scope": "*"}]);
        let child = |name: &str, parent: &str, depth: u64, grants: &Value| {
            json!({"member_id": name, "parent_member_id": parent, "depth": depth,
                "state": "active", "activated_epoch": 1, "grants": grants})
        };
        let mut ended = child("k3", "a", 1, &any);
        ended["state"] = json!("terminated");
        ended["terminated_reason"] = json!("terminated");
        ended.as_object_mut().unwrap().remove("activated_epoch");
        let configured = ["a", "b", "c", "d", "e"]
            .map(|m| json!({"member_id": m, "role_id": if m == "e" { "none" } else { "all" }}));
        let f = json!({
            "clock": {"now_utc_ms": NOW},
            "config": {"capability_check_burst": burst, "capability_check_per_minute": 60},
            "policy": {"format": 2, "contact_members": [],
                "roles": [{"role_id": "all", "grants": any}, {"role_id": "none", "grants": []}],
                "members": configured,
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": "op_0123456789ABCDEFGHJKMNPQRS",
                    "scopes": [SWARM]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM],
                    "operator": "op_0123456789ABCDEFGHJKMNPQRS",
                    "capabilities": ["ack", "lifecycle"]}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": MEMBERS[..7].iter().map(|m| json!({"session_id": session(m),
                "member_id": m, "driver_id": DRV, "epoch": 1})).collect::<Vec<_>>(),
            "lineage": [child("k1", "a", 1, &any), child("k2", "k1", 2, &to(&["a", "b", "c"])),
                ended]
        });
        let mut h = authority_harness::<SqliteStore>(&f).unwrap();
        let attach = json!({"swarm_id": SWARM, "worker_generation": 1,
            "binding_kinds": ["paseo"], "operation_id": "attach"});
        drive(&mut h, "driver.attach", &attach);
        h
    }

    fn drive(h: &mut H, method: &str, p: &Value) -> Value {
        let c = h.caller("driver").unwrap().on(ConnectionId(1));
        let r = h.call(&c, method, p);
        Value::Object(r.ok().unwrap_or_else(|| panic!("{method}: {r:?}")).clone())
    }

    fn credential(h: &mut H, member: &str, ceiling: Option<Value>) -> Caller {
        let mut p =
            json!({"swarm_id": SWARM, "session": {"session_id": session(member), "epoch": 1}});
        if let Some(c) = ceiling {
            p["ceiling"] = c;
        }
        let id = drive(h, "session.credential.issue", &p)["credential_id"].clone();
        let id: CredentialId = id.as_str().unwrap().parse().unwrap();
        let mut c = Caller::session(id, SWARM.parse().unwrap());
        c.credential_epoch = Some(1);
        c
    }

    /// The answer, or the code of the error.
    fn ask(h: &mut H, c: &Caller, p: &Value) -> Result<Value, String> {
        let r = h.call(c, "session.members", p);
        match r.ok() {
            Some(page) => Ok(Value::Object(page.clone())),
            None => Err(r.code().unwrap().to_owned()),
        }
    }

    fn list(names: &[&str]) -> Result<Value, String> {
        Ok(json!({"members": names}))
    }

    /// `k2` with a ceiling: what it may do comes from the lineage and from its credential.
    fn below() -> (Prepared, Caller) {
        let mut h = start(10_000);
        let c = credential(&mut h, "k2", Some(to(&["a", "b", "k1"])));
        assert_eq!(ask(&mut h, &c, &json!({})), list(&["a", "b", "k1"]));
        (h.prepared().unwrap(), c)
    }

    /// Runs `one` with 1, 2, 3 and so on, on some threads, until it says that there is no more.
    fn each(one: impl Fn(u64) -> bool + Sync) -> u64 {
        let (next, most) = (AtomicU64::new(1), AtomicU64::new(0));
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    loop {
                        let n = next.fetch_add(1, Relaxed);
                        if !one(n) {
                            break;
                        }
                        most.fetch_max(n, Relaxed);
                    }
                });
            }
        });
        most.into_inner()
    }

    /// One read that fails, or each from there on: an error, and never a shorter list or a
    /// reason. The next call has the whole answer.
    #[test]
    fn a_read_that_stops_at_any_step_gives_no_shorter_list() {
        let (ready, c) = below();
        let whole = list(&["a", "b", "k1"]);
        let refused = AtomicU64::new(0);
        for on in [false, true] {
            let last = each(|at| {
                let mut h = ready.copy().unwrap();
                let step = Arc::new(AtomicU64::new(0));
                let here = Arc::clone(&step);
                let stop = move || {
                    let n = here.load(Relaxed);
                    if n > 0 {
                        here.store(n + 1, Relaxed);
                    }
                    n == at || (on && n > at)
                };
                h.service.store_mut().at_each_step(stop).unwrap();
                step.store(1, Relaxed);
                let got = ask(&mut h, &c, &json!({}));
                let reached = step.swap(0, Relaxed) > at;
                assert!(got.is_err() || got == whole, "step {at}, {on}: {got:?}");
                refused.fetch_add(u64::from(got.is_err()), Relaxed);
                assert_eq!(ask(&mut h, &c, &json!({})), whole, "after step {at}, {on}");
                reached
            });
            assert!(last > 50, "{last}");
            println!("{last} steps, stopped from there on: {on}");
        }
        println!("{refused:?} errors");
        assert!(refused.into_inner() > 100);
    }

    /// Another process takes away and gives in one commit, at any step of the call. Half of that
    /// commit would be `["c"]` or `["k1"]`.
    #[test]
    fn a_change_at_any_step_is_seen_whole_or_not_at_all() {
        let (ready, c) = below();
        let change = |dir: &Path| {
            let sql = |table: &str, key: &str, column: &str, v: &Value| {
                format!("UPDATE {table} SET {column} = CAST('{v}' AS BLOB) WHERE {key} = 'k2';")
            };
            let all = [
                "BEGIN IMMEDIATE;".to_owned(),
                sql("lineage", "member_id", "grants", &to(&["d"])),
                sql("credentials", "member", "ceiling", &to(&["c", "d"])),
                "COMMIT;".to_owned(),
            ];
            let db = Connection::open(dir.join(DB_FILE)).unwrap();
            db.execute_batch(&all.concat()).unwrap();
        };
        let (old, new) = (list(&["a", "b", "k1"]), list(&["d"]));
        let (first, then) = (AtomicU64::new(0), AtomicU64::new(0));
        each(|at| {
            let mut h = ready.copy().unwrap();
            let dir = h.service.store().dir().unwrap().to_owned();
            let step = Arc::new(AtomicU64::new(0));
            let here = Arc::clone(&step);
            let comes = move || {
                let n = here.load(Relaxed);
                if n > 0 {
                    here.store(n + 1, Relaxed);
                }
                if n == at {
                    change(&dir);
                }
                false
            };
            h.service.store_mut().at_each_step(comes).unwrap();
            step.store(1, Relaxed);
            let got = ask(&mut h, &c, &json!({}));
            let reached = step.swap(0, Relaxed) > at;
            if reached {
                assert!(got == old || got == new, "step {at}: {got:?}");
                (if got == old { &first } else { &then }).fetch_add(1, Relaxed);
                assert_eq!(ask(&mut h, &c, &json!({})), new, "after step {at}");
            }
            reached
        });
        println!("{first:?} times before the change, {then:?} after it");
        assert!(first.into_inner() > 10);
    }

    /// The page after a name says nothing of the name: not whether it is a member, whether it
    /// may be written to, whether it has ended, or whether it is the caller.
    #[test]
    fn a_cursor_tells_nothing_of_its_name() {
        let mut h = start(10_000);
        let c = credential(&mut h, "k2", Some(to(&["a", "b", "k1"])));
        for (after, names) in [
            (["b", "c", "d", "e", "ba", "k0"], json!({"members": ["k1"]})),
            // Nobody follows, though members do that are out of reach.
            (["k1", "k2", "k3", "k9", "l", "zz"], json!({"members": []})),
        ] {
            for name in after {
                for limit in [1, 2, 512] {
                    let p = json!({"cursor": name, "limit": limit});
                    assert_eq!(ask(&mut h, &c, &p), Ok(names.clone()), "{p}");
                }
            }
        }
        // The last page has no cursor, although a member follows that is out of reach.
        let p = json!({"limit": 3});
        assert_eq!(ask(&mut h, &c, &p), list(&["a", "b", "k1"]));
        let p = json!({"limit": 2});
        let two = json!({"members": ["a", "b"], "next_cursor": "b"});
        assert_eq!(ask(&mut h, &c, &p), Ok(two));
        let long = "a".repeat(65);
        for p in [
            json!({"cursor": ""}),
            json!({"cursor": long}),
            json!({"cursor": "a b"}),
            json!({"cursor": "../a"}),
            json!({"cursor": null}),
            json!({"cursor": 1}),
            json!({"limit": 0}),
            json!({"limit": 513}),
            json!({"limit": -1}),
            json!({"limit": "1"}),
            json!({"limit": null}),
            json!({"member_id": "a"}),
        ] {
            assert_eq!(ask(&mut h, &c, &p), Err("invalid_params".to_owned()), "{p}");
        }
    }

    /// Everybody who may write to nobody hears it on each page, and each hears the first reason.
    #[test]
    fn the_reason_is_the_first_that_applies() {
        let mut h = start(10_000);
        let none = |why: &str| Ok(json!({"members": [], "none_because": why}));
        let e = credential(&mut h, "e", None);
        let own = credential(&mut h, "a", Some(to(&["a"])));
        let gone = credential(&mut h, "a", Some(to(&["k3", "nobody"])));
        let shut = credential(&mut h, "a", Some(json!([])));
        // The grants change after the ceiling was given. Both hold the capability, and together
        // they reach nobody.
        let apart = credential(&mut h, "k2", Some(to(&["c"])));
        let sql = format!(
            "UPDATE lineage SET grants = CAST('{}' AS BLOB) WHERE member_id = 'k2'",
            to(&["b"])
        );
        assert_eq!(h.service.store_mut().change_silently(&sql), Ok(1));
        for p in [
            json!({}),
            json!({"cursor": "zz"}),
            json!({"cursor": "a", "limit": 1}),
        ] {
            assert_eq!(ask(&mut h, &e, &p), none("not_granted"), "{p}");
            assert_eq!(ask(&mut h, &shut, &p), none("not_granted"), "{p}");
            assert_eq!(ask(&mut h, &own, &p), none("no_recipient"), "{p}");
            assert_eq!(ask(&mut h, &gone, &p), none("no_recipient"), "{p}");
            assert_eq!(ask(&mut h, &apart, &p), none("no_recipient"), "{p}");
        }
        // Somebody above is only suspended: the first reason, also where another applies too.
        let shut = credential(&mut h, "k2", Some(json!([])));
        let sql = "UPDATE sessions SET suspended = 1 WHERE member = 'a'";
        assert_eq!(h.service.store_mut().change_silently(sql), Ok(1));
        for c in [&apart, &shut] {
            assert_eq!(ask(&mut h, c, &json!({})), none("above_not_live"));
        }
    }

    fn rows(dir: &Path) -> BTreeSet<String> {
        let db = Connection::open(dir.join(DB_FILE)).unwrap();
        let mut all = BTreeSet::new();
        let mut names = db
            .prepare("SELECT name FROM sqlite_schema WHERE type = 'table'")
            .unwrap();
        let names = names.query_map([], |r| r.get::<_, String>(0)).unwrap();
        for name in names.map(Result::unwrap) {
            let mut of = db.prepare(&format!("SELECT * FROM \"{name}\"")).unwrap();
            let width = of.column_count();
            let mut found = of.query([]).unwrap();
            while let Some(r) = found.next().unwrap() {
                let cells: Vec<rusqlite::types::Value> =
                    (0..width).map(|i| r.get(i).unwrap()).collect();
                all.insert(format!("{name} {cells:?}"));
            }
        }
        all
    }

    /// The bucket belongs to the member, not to its credential, and it is not the one of
    /// `capability.check`. No call stores anything, whatever its answer is.
    #[test]
    fn the_budget_is_the_members_and_nothing_is_stored() {
        let mut h = start(3);
        let one = credential(&mut h, "a", None);
        let two = credential(&mut h, "a", Some(to(&["b"])));
        let other = credential(&mut h, "b", None);
        let e = credential(&mut h, "e", None);
        let dir = h.service.store().dir().unwrap().to_owned();
        let before = rows(&dir);
        assert!(before.len() > 20);
        assert!(ask(&mut h, &one, &json!({})).is_ok());
        // What the kernel cannot read as a request takes nothing.
        for _ in 0..5 {
            assert!(ask(&mut h, &one, &json!({"limit": 0})).is_err());
        }
        assert_eq!(ask(&mut h, &two, &json!({})), list(&["b"]));
        assert!(ask(&mut h, &one, &json!({"cursor": "zz"})).is_ok());
        for c in [&one, &two] {
            let r = h.call(c, "session.members", &json!({}));
            assert_eq!(r.code(), Some("busy"), "{r:?}");
            let raw: Value = serde_json::from_slice(&r.raw).unwrap();
            let wait = raw["error"]["data"]["retry_after_ms"].as_u64().unwrap();
            assert!((1..=1_000).contains(&wait), "{raw}");
        }
        assert!(ask(&mut h, &other, &json!({})).is_ok());
        assert!(ask(&mut h, &e, &json!({})).is_ok());
        assert_eq!(rows(&dir), before);
        // The other budget is still whole, and this one does not refill from it.
        for left in [true, true, true, false] {
            let p = json!({"capability": "team.message", "purpose": "p"});
            assert_eq!(h.call(&one, "capability.check", &p).ok().is_some(), left);
        }
        assert!(rows(&dir) != before, "`rows` sees a line of the audit");
        assert_eq!(ask(&mut h, &one, &json!({})), Err("busy".to_owned()));
    }
}
