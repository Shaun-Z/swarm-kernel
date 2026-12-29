//! DAMAGE-CONTAIN-2c (Lead #420, #438, #587): what only takes power away goes on past a
//! damaged row of its own target. Stop All, `remove`, `session.end` and `driver.detach` end
//! a session whose row cannot be read, a revocation by session ends a credential whose row
//! cannot be read, and a connection whose principal cannot be read closes. A repair brings
//! nothing of it back. SQLite only, and without Paseo.

#[cfg(test)]
mod index_loss;

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use serde_json::{Map, Value, json};
    use swarm_kernel_core::credential::{
        Credential, CredentialState, CredentialStore, NewCredential,
    };
    use swarm_kernel_core::ids::{CredentialId, Epoch};
    use swarm_kernel_core::traits::{AuditEvent, PrincipalRef, WallMs};
    use swarm_kernel_server::auth::token_hash;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::fakes::Failpoints;
    use swarm_kernel_testkit::harness::{Harness, Response, SWARM};
    use swarm_kernel_testkit::session_rows::{
        COUNT_EPOCHS, EVERY_SESSION, ended, replaced as over,
    };
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const KID: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const PAL: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    /// Damage of one column of a session row that says readably whose it is. The columns of an
    /// end are only in `past_sessions`: there the open session has a second row with the value.
    const DAMAGE: [&str; 9] = [
        "binding = CAST('{}' AS BLOB)",
        "binding = x'00'",
        "ended_at = -1",
        "ended_at = 5",
        "end_reason = 'garbage'",
        "end_reason = 'terminated'",
        "replaced_at = 5",
        "driver = 'garbage'",
        "driver = CAST(x'ff' AS TEXT)",
    ];

    /// `driver_a` owns the sessions of `lead` and `kid`, `driver_b` that of `pal`. `kid` and
    /// `pal` are generated. Credentials: 1 and 2 of `kid`, 3 of `pal`, 4 of `lead`.
    fn harness() -> H {
        harness_with(&json!({"auto_approve": true, "max_generated_members": 6,
            "max_depth": 2, "allowed_pools": ["codex"]}))
    }

    /// The same, where each spawn waits for the operator.
    fn harness_that_asks() -> H {
        harness_with(&json!({"auto_approve": false, "max_generated_members": 6,
            "max_depth": 2, "allowed_pools": ["codex"], "out_of_policy": "propose"}))
    }

    fn harness_with(spawn_policy: &Value) -> H {
        let driver = |id: &str| {
            json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                "capabilities": ["ack", "lifecycle", "ext.paseo"]})
        };
        let generated = |id: &str| {
            json!({"member_id": id, "parent_member_id": "lead", "pool": "codex",
                "depth": 1, "state": "active", "activated_epoch": 1,
                "grants": [{"capability": "team.message", "scope": "*"}]})
        };
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "boss", "grants": [{"capability": "swarm.spawn"},
                    {"capability": "team.message", "scope": "*"}]}],
                "members": [{"member_id": "lead", "role_id": "boss", "pool": "claude"}],
                "concurrency": {"pools": {"codex": 4}, "expiry_minutes": 30},
                "spawn_policy": spawn_policy},
            "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM], "capabilities": ["ext.paseo"]},
                "driver_a": driver(DRV_A), "driver_b": driver(DRV_B)},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "lineage": [generated("kid"), generated("pal")],
            "sessions": [
                {"session_id": LEAD, "member_id": "lead", "driver_id": DRV_A, "epoch": 1},
                {"session_id": KID, "member_id": "kid", "driver_id": DRV_A, "epoch": 1},
                {"session_id": PAL, "member_id": "pal", "driver_id": DRV_B, "epoch": 1}]
        }))
        .unwrap();
        for who in ["driver_a", "driver_b"] {
            let attach = json!({"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": "att"});
            ok(&call(&mut h, who, "driver.attach", &attach));
        }
        for (n, member, session) in [
            (1, "kid", KID),
            (2, "kid", KID),
            (3, "pal", PAL),
            (4, "lead", LEAD),
        ] {
            let new = NewCredential {
                credential: Credential {
                    credential_id: id(n),
                    swarm: h.swarm,
                    member: member.parse().unwrap(),
                    session: session.parse().unwrap(),
                    epoch: Epoch::new(1).unwrap(),
                    ceiling: None,
                    issued_by: PrincipalRef::Operator(OP.parse().unwrap()),
                    issued_at: WallMs(NOW),
                    expires_at: WallMs(NOW + 86_400_000),
                    state: CredentialState::Live,
                },
                token_hash: token_hash(&[n; 32]),
                audit: AuditEvent {
                    kind: "credential.issued",
                    detail: String::new(),
                },
                operation: None,
            };
            let store = h.service.store_mut();
            store.issue_credential(new, WallMs(NOW)).unwrap();
        }
        h
    }

    fn id(n: u8) -> CredentialId {
        CredentialId::from_u128(u128::from(n))
    }

    fn caller(h: &H, label: &str) -> Caller {
        let mut c = h.caller(label).unwrap().on(ConnectionId(1));
        c.credential_epoch = Some(1);
        c
    }

    fn call(h: &mut H, who: &str, method: &str, p: &Value) -> Response {
        let c = caller(h, who);
        h.call(&c, method, p)
    }

    #[track_caller]
    fn ok(r: &Response) -> Map<String, Value> {
        assert_eq!(r.code(), None, "{r:?}");
        r.ok().unwrap().clone()
    }

    fn raw(h: &H) -> Connection {
        let c = Connection::open(h.service.store().dir().unwrap().join("ledger.sqlite3")).unwrap();
        c.execute_batch("PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON")
            .unwrap();
        c
    }

    /// Whether `set` damages only what `past_sessions` says of the open session. Its own row reads,
    /// so whatever ends it does so as it ends a sound one.
    fn reads(set: &str) -> bool {
        ["ended_at", "end_reason", "replaced_at"]
            .iter()
            .any(|c| set.starts_with(c))
    }

    /// Damages the session row of `session`, and returns the statement that repairs it.
    fn damage(h: &H, session: &str, set: &str) -> String {
        const OF: &str = "session_id, swarm_id, member, epoch, driver, binding, suspended";
        let (column, broken) = set.split_once(" = ").unwrap();
        let db = raw(h);
        if reads(set) {
            let sql = format!(
                "INSERT INTO past_sessions ({OF}, {column})
                     SELECT {OF}, {broken} FROM sessions WHERE session_id = '{session}'"
            );
            assert_eq!(db.execute(&sql, []).unwrap(), 1, "{set}");
            // The first row of the session there. What the kernel wrote itself stays.
            return format!(
                "DELETE FROM past_sessions WHERE rowid = {}",
                db.last_insert_rowid()
            );
        }
        let old: String = db
            .query_row(
                &format!("SELECT quote({column}) FROM sessions WHERE session_id = ?1"),
                [session],
                |r| r.get(0),
            )
            .unwrap();
        let sql = |table: &str, set: &str| {
            format!("UPDATE {table} SET {set} WHERE session_id = '{session}'")
        };
        assert_eq!(db.execute(&sql("sessions", set), []).unwrap(), 1, "{set}");
        // Nobody repairs what the kernel wrote over the damage. The session may have ended.
        let back =
            format!("{column} = CASE WHEN {column} IS {broken} THEN {old} ELSE {column} END");
        format!(
            "{}; {}",
            sql("sessions", &back),
            sql("past_sessions", &back)
        )
    }

    fn one(h: &H, sql: &str) -> Option<String> {
        raw(h).query_row(sql, [], |r| r.get(0)).unwrap()
    }

    /// Why `session` ended; `None` while its row does not say so.
    fn end_of(h: &H, session: &str) -> Option<String> {
        one(
            h,
            &format!(
                "SELECT max(CASE WHEN ended_at >= {NOW} THEN end_reason END)
                 FROM {EVERY_SESSION} AS s WHERE session_id = '{session}'"
            ),
        )
    }

    /// The state of the four credentials.
    fn credentials(h: &H) -> Vec<String> {
        let state = |n| {
            let sql = format!(
                "SELECT state FROM credentials WHERE credential_id = '{}'",
                id(n)
            );
            one(h, &sql).unwrap()
        };
        (1..=4).map(state).collect()
    }

    /// The details of the audit events of `kind`.
    fn audited(h: &H, kind: &str) -> Vec<String> {
        let rows = FixtureStore::audit_details(h.service.store());
        rows.into_iter()
            .filter(|(k, _)| k == kind)
            .map(|(_, d)| d)
            .collect()
    }

    /// Whether the credential `n` works.
    fn works(h: &mut H, n: u8) -> bool {
        let mut c = Caller::session(id(n), h.swarm).on(ConnectionId(9));
        c.credential_epoch = Some(1);
        let r = h.call(&c, "session.info", &json!({}));
        r.code().is_none()
    }

    /// The row is repaired while the kernel is stopped.
    fn repaired(h: H, repair: &str) -> H {
        let db = raw(&h);
        let was = db.total_changes();
        db.execute_batch(repair).unwrap();
        assert_eq!(db.total_changes().checked_sub(was), Some(1));
        drop(db);
        h.restart().unwrap()
    }

    /// The members of an answer to `member.terminate`.
    fn listed(r: &Map<String, Value>, field: &str) -> Vec<String> {
        let name = |v: &Value| v.get("member_id").unwrap_or(v).as_str().unwrap().to_owned();
        let mut ids: Vec<String> = r
            .get(field)
            .map(|v| v.as_array().unwrap().iter().map(name).collect())
            .unwrap_or_default();
        ids.sort();
        ids
    }

    fn stop_all() -> Value {
        json!({"swarm_id": SWARM, "scope": "stop_all", "operation_id": "stop"})
    }

    fn remove_kid() -> Value {
        json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": "kid",
            "operation_id": "stop"})
    }

    /// Stop All ends every generated member, also one whose session row cannot be read, and
    /// says for which it could issue no `archive` intent.
    #[test]
    fn stop_all_ends_a_member_with_a_damaged_session() {
        for set in DAMAGE {
            for marked in [false, true] {
                let mut h = harness();
                let repair = damage(&h, KID, set);
                if marked {
                    let read = json!({"swarm_id": SWARM});
                    let r = call(&mut h, "operator", "swarm.status", &read);
                    assert_eq!(r.code(), Some("corrupt_store"), "{set}");
                }
                let first = ok(&call(&mut h, "operator", "member.terminate", &stop_all()));
                assert_eq!(listed(&first, "terminated"), ["kid", "pal"], "{set}");
                let unread: &[&str] = if reads(set) { &[] } else { &["kid"] };
                assert_eq!(listed(&first, "unarchived_members"), unread, "{set}");
                // The other member's native session is archived as ever.
                let archives = first["intents"].as_array().unwrap().len();
                assert_eq!(archives.checked_add(unread.len()), Some(2), "{set}");
                for s in [KID, PAL] {
                    assert_eq!(end_of(&h, s).as_deref(), Some("terminated"), "{set}");
                }
                assert_eq!(end_of(&h, LEAD), None);
                assert_eq!(
                    credentials(&h),
                    ["revoked", "revoked", "revoked", "live"],
                    "{set}"
                );
                assert_eq!(audited(&h, "session.ended").len(), 2, "{set}");
                let (unsettled, unarchived) = (
                    audited(&h, "session.lifecycle_unsettled"),
                    audited(&h, "member.unarchived"),
                );
                if reads(set) {
                    assert!(unsettled.is_empty() && unarchived.is_empty(), "{set}");
                } else {
                    assert_eq!(unsettled, ["sessions 1"]);
                    assert_eq!(unarchived, ["members kid"]);
                }
                // A repeat says the same.
                let again = ok(&call(&mut h, "operator", "member.terminate", &stop_all()));
                assert_eq!(again, first, "{set}");
                // The Swarm is marked, whichever request met the row first.
                let read = json!({"swarm_id": SWARM});
                let r = call(&mut h, "operator", "swarm.status", &read);
                assert_eq!(r.code(), Some("corrupt_store"), "{set}");
                let mut h = repaired(h, &repair);
                ok(&call(&mut h, "operator", "swarm.status", &read));
                assert_eq!(credentials(&h).first().unwrap(), "revoked");
                assert!(!works(&mut h, 1) && !works(&mut h, 2), "{set}");
                assert!(works(&mut h, 4), "{set}");
            }
        }
    }

    /// `remove` does the same for its one target; damage of another member's session is no
    /// concern of it.
    #[test]
    fn remove_ends_a_member_with_a_damaged_session() {
        for (row, unarchived) in [(KID, vec!["kid"]), (PAL, vec![])] {
            let mut h = harness();
            damage(&h, row, "binding = CAST('{}' AS BLOB)");
            let r = ok(&call(&mut h, "operator", "member.terminate", &remove_kid()));
            assert_eq!(listed(&r, "terminated"), ["kid"]);
            assert_eq!(listed(&r, "unarchived_members"), unarchived);
            assert_eq!(end_of(&h, KID).as_deref(), Some("terminated"));
            assert_eq!(end_of(&h, PAL), None);
            assert_eq!(credentials(&h), ["revoked", "revoked", "live", "live"]);
        }
    }

    /// A member ends also when its record as a used ID, or that of its parent, is lost. The
    /// record does not come back with it: the next start marks the Swarm.
    #[test]
    fn a_member_without_its_record_ends() {
        for lost in ["'kid'", "'lead'", "'kid', 'lead', 'pal'"] {
            for (p, ended) in [
                (remove_kid(), vec!["kid"]),
                (stop_all(), vec!["kid", "pal"]),
            ] {
                let mut h = harness();
                let sql = format!("DELETE FROM used_members WHERE member_id IN ({lost})");
                assert!(raw(&h).execute(&sql, []).unwrap() > 0);
                let r = ok(&call(&mut h, "operator", "member.terminate", &p));
                assert_eq!(listed(&r, "terminated"), ended, "{lost}");
                assert!(!works(&mut h, 1) && !works(&mut h, 2), "{lost}");
                assert_eq!(end_of(&h, KID).as_deref(), Some("terminated"), "{lost}");
                let mut h = h.restart().unwrap();
                let r = call(
                    &mut h,
                    "operator",
                    "swarm.status",
                    &json!({"swarm_id": SWARM}),
                );
                assert_eq!(r.code(), Some("corrupt_store"), "{lost}");
            }
        }
    }

    /// The repairs of a lost record that SPEC §15.11 gives, word for word.
    #[test]
    fn the_written_repair_of_a_lost_record_works() {
        let spec = include_str!("../../../protocol/SPEC.md");
        let sql: Vec<String> = spec
            .split("```sql")
            .skip(1)
            .map(|b| b.split_once("```").unwrap().0.replace("<swarm_id>", SWARM))
            .filter(|b| b.contains("used_members"))
            .collect();
        let [record, below] = &sql[..] else {
            panic!("{sql:?}");
        };
        let served = |h: &H| h.service.is_served(&SWARM.parse().unwrap());
        // `kid` was asked for by one of the two drivers, `lead` by none.
        for (lost, again) in [("kid", false), ("lead", true)] {
            let h = harness();
            let one_driver = format!(
                "UPDATE used_members SET asked_by = '[\"{DRV_A}\"]' WHERE member_id = 'kid'"
            );
            assert_eq!(raw(&h).execute(&one_driver, []).unwrap(), 1);
            let h = h.restart().unwrap();
            assert!(served(&h), "{lost}");
            let sql = "DELETE FROM used_members WHERE member_id = ?1";
            assert_eq!(raw(&h).execute(sql, [lost]).unwrap(), 1);
            let h = h.restart().unwrap();
            assert!(!served(&h), "{lost}");
            let sql = record.replace("<member_id>", lost);
            raw(&h).execute_batch(&sql).unwrap();
            let mut h = h.restart().unwrap();
            assert_eq!(served(&h), !again, "{lost}");
            if again {
                raw(&h).execute_batch(below).unwrap();
                h = h.restart().unwrap();
                assert!(served(&h), "{lost}");
            }
            let every = format!("[\"{DRV_A}\",\"{DRV_B}\"]");
            let list = format!("SELECT asked_by FROM used_members WHERE member_id = '{lost}'");
            assert_eq!(one(&h, &list), Some(every), "{lost}");
        }
    }

    /// The record of a member of the policy that is lost while the kernel runs is not written
    /// again: the new one would say that no driver asked for the member. Nobody comes in below
    /// such a member.
    #[test]
    fn a_lost_record_is_not_written_again() {
        let commit = |h: &mut H, more: &[&str]| {
            let mut policy: Value =
                serde_json::from_str(&one(h, "SELECT CAST(policy AS TEXT) FROM policies").unwrap())
                    .unwrap();
            for m in more {
                let member = json!({"member_id": m, "role_id": "boss", "pool": "claude"});
                policy["members"].as_array_mut().unwrap().push(member);
            }
            let p = json!({"swarm_id": SWARM, "expected_revision": 1, "policy": policy,
                "digest": format!("sha256:{}", "dd".repeat(32)), "plan": [], "operation_id": "c"});
            // An approval that the damage already refuses cannot be given either.
            let _ = h.approve("operator", "policy.commit", &p);
            call(h, "operator", "policy.commit", &p)
        };
        let spawn = |h: &mut H, name: &str| {
            let digest = |b: &str| format!("sha256:{}", b.repeat(32));
            let p = json!({"swarm_id": SWARM, "parent": {"session_id": LEAD, "epoch": 1},
                "member_id": name, "grants": [], "request_digest": digest("aa"),
                "launch_digest": digest("bb"), "prompt_digest": digest("cc"),
                "replay_key": name, "binding_kind": "paseo", "pool": "codex", "operation_id": "s"});
            call(h, "driver_a", "member.spawn", &p)
        };
        let lost = || {
            let h = harness();
            let sql = "DELETE FROM used_members WHERE member_id = 'lead'";
            assert_eq!(raw(&h).execute(sql, []).unwrap(), 1);
            h
        };
        let records = "SELECT group_concat(member_id) FROM used_members";
        for more in [&[][..], &["new"]] {
            let mut h = lost();
            let r = commit(&mut h, more);
            assert_eq!(r.code(), Some("corrupt_store"), "{more:?}");
            assert_eq!(one(&h, records).as_deref(), Some("kid,pal"));
        }
        let mut h = lost();
        assert_eq!(spawn(&mut h, "new").code(), Some("corrupt_store"));
        assert_eq!(one(&h, records).as_deref(), Some("kid,pal"));
        let mut h = harness();
        ok(&spawn(&mut h, "new"));
        ok(&commit(&mut h, &["other"]));
    }

    /// Nobody has to end a native session where there is none, or where it can be archived.
    /// The row of its session no longer says whose it is, or is not there. The member ends,
    /// the row stays, and the operator learns that a native session may still run.
    #[test]
    fn a_member_whose_session_is_not_found_is_unarchived() {
        for sql in [
            "UPDATE sessions SET member = '' WHERE member = 'kid'",
            "UPDATE sessions SET member = 'other' WHERE member = 'kid'",
            "UPDATE sessions SET swarm_id = 'x' WHERE member = 'kid'",
            "UPDATE sessions SET epoch = -1 WHERE member = 'kid'",
            "DELETE FROM sessions WHERE member = 'kid'",
        ] {
            for p in [stop_all(), remove_kid()] {
                let case = format!("{sql} {}", p["scope"]);
                let mut h = harness();
                let db = raw(&h);
                db.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
                assert_eq!(db.execute(sql, []).unwrap(), 1, "{case}");
                drop(db);
                let open = "SELECT count(*) || '' FROM sessions
                            WHERE member IN ('', 'other')";
                let left = one(&h, open);
                let r = ok(&call(&mut h, "operator", "member.terminate", &p));
                assert_eq!(r["unarchived_members"], json!(["kid"]), "{case}: {r:?}");
                assert_eq!(audited(&h, "member.unarchived"), ["members kid"], "{case}");
                assert_eq!(one(&h, open), left, "{case}: the row stays");
                assert!(!h.service.is_served(&SWARM.parse().unwrap()), "{case}");
                // The same answer again.
                let again = ok(&call(&mut h, "operator", "member.terminate", &p));
                assert_eq!(again, r, "{case}");
            }
        }
    }

    /// The log says what happened to a member after it happened: once when the request had to be
    /// run again, and not at all when nothing was stored.
    #[test]
    fn a_note_about_an_end_waits_for_the_commit() {
        let next = "UPDATE swarm_authority SET lineage_revision = lineage_revision + 1";
        for (sql, says) in [
            (
                "DELETE FROM sessions WHERE member = 'kid'",
                "kid terminated with a damaged or missing session row",
            ),
            (
                "UPDATE policies SET policy_digest = 'x'",
                "every generated member ended, but the policy does not match its digest",
            ),
        ] {
            for (races, answer, times) in [(0, None, 1), (1, None, 1), (2, Some("busy"), 0)] {
                let mut h = harness();
                let db = raw(&h);
                assert_eq!(db.execute(sql, []).unwrap(), 1);
                let faults = h.faults.clone();
                if races > 0 {
                    h.faults.hook(points::LIFECYCLE, move || {
                        assert_eq!(db.execute(next, []).unwrap(), 1);
                        if races > 1 {
                            faults.hook(points::LIFECYCLE, move || {
                                assert_eq!(db.execute(next, []).unwrap(), 1);
                            });
                        }
                    });
                }
                h.take_notes();
                let r = call(&mut h, "operator", "member.terminate", &stop_all());
                assert_eq!(r.code(), answer, "{sql} {races}: {r:?}");
                let notes = h.take_notes();
                let said = notes.iter().filter(|n| n.contains(says)).count();
                assert_eq!(said, times, "{sql} {races}: {notes:?}");
            }
        }
    }

    /// An older session of the member ended, and the row of the newer one no longer says
    /// whose it is (#730). Only an open row of nobody can be the member's.
    #[test]
    fn an_open_session_of_nobody_may_be_that_of_the_member() {
        let new = "sess_7123456789ABCDEFGHJKMNPQRS";
        for (sql, named) in [
            ("member = ''", true),
            ("member = CAST(x'ff' AS TEXT)", true),
            // Sound: its own session, which gets its archive.
            ("member = member", false),
            // A name that the Swarm never had.
            ("member = 'nobody'", true),
            // Of somebody who was a member: a hand-back can leave it.
            ("member = 'earlier'", false),
            // Damaged, but of somebody else.
            ("member = 'earlier', epoch = -1", false),
            ("member = '' and ended", false),
            ("member = '' and replaced", false),
            // Pull-only: nothing native is behind it.
            (
                "member = '', driver = 'op_0123456789ABCDEFGHJKMNPQRS'",
                false,
            ),
        ] {
            for p in [stop_all(), remove_kid()] {
                let case = format!("{sql} {}", p["scope"]);
                let mut h = harness();
                let db = raw(&h);
                let (it, first) = (
                    format!("session_id = '{new}'"),
                    format!("session_id = '{KID}'"),
                );
                let (set, how) = sql.split_once(" and ").unwrap_or((sql, ""));
                let end = match how {
                    "ended" => ended(&it, 6, "exited"),
                    "replaced" => over(&it, 6),
                    _ => String::new(),
                };
                db.execute_batch(&format!(
                    "PRAGMA foreign_keys = OFF;
                     INSERT INTO used_members VALUES ('{SWARM}', 'earlier', '[]', NULL, 0);
                     {}
                     INSERT INTO sessions (session_id, swarm_id, member, epoch, driver, suspended, binding)
                     SELECT '{new}', swarm_id, member, 2, driver, 0, binding FROM past_sessions
                     WHERE {first};
                     {COUNT_EPOCHS}
                     UPDATE sessions SET {set} WHERE {it};
                     {end}",
                    ended(&first, 5, "exited")
                ))
                .unwrap();
                drop(db);
                let r = ok(&call(&mut h, "operator", "member.terminate", &p));
                let who = r.get("unarchived_members").cloned();
                assert_eq!(who, named.then(|| json!(["kid"])), "{case}: {r:?}");
                let audit = audited(&h, "member.unarchived");
                assert_eq!(audit.len(), usize::from(named), "{case}");
                if sql == "member = member" {
                    assert_eq!(end_of(&h, new).as_deref(), Some("terminated"));
                }
                if named {
                    assert!(!h.service.is_served(&SWARM.parse().unwrap()), "{case}");
                }
            }
        }
    }

    /// A session from before the generation of the member is not the one it was bound to.
    #[test]
    fn a_session_of_an_earlier_generation_proves_nothing() {
        for (since, named) in [(1, false), (2, true)] {
            let mut h = harness();
            raw(&h)
                .execute_batch(&format!(
                    "{} UPDATE lineage SET activated_epoch = {since} WHERE member_id = 'kid'",
                    ended(&format!("session_id = '{KID}'"), 5, "exited")
                ))
                .unwrap();
            let r = ok(&call(&mut h, "operator", "member.terminate", &stop_all()));
            assert_eq!(
                r.contains_key("unarchived_members"),
                named,
                "{since}: {r:?}"
            );
        }
    }

    /// Whoever names a damaged session with another epoch does not mean this one.
    #[test]
    fn a_damaged_session_ends_only_by_its_own_epoch() {
        for epoch in [2, 1] {
            let mut h = harness();
            damage(&h, KID, "binding = x'00'");
            let p = json!({"swarm_id": SWARM, "session": {"session_id": KID, "epoch": epoch},
                "reason": "exited", "operation_id": "end"});
            let r = call(&mut h, "driver_a", "session.end", &p);
            if epoch == 1 {
                assert_eq!(ok(&r)["ended"], json!(true));
                assert_eq!(end_of(&h, KID).as_deref(), Some("exited"));
            } else {
                assert_eq!(r.code(), Some("not_found"));
                assert_eq!(end_of(&h, KID), None);
                assert_eq!(credentials(&h), ["live"; 4]);
            }
        }
    }

    /// The native session of a damaged row is no concern of the operator while an `archive`
    /// intent for it is open: the driver ends it.
    #[test]
    fn a_damaged_session_with_an_open_archive_is_not_named() {
        for (state, set, named) in [
            ("pending", "binding = x'00'", false),
            ("done", "binding = x'00'", true),
            // The row itself reads, so it gets its own archive.
            ("pending", "end_reason = 'garbage'", false),
            ("done", "end_reason = 'garbage'", false),
        ] {
            for p in [stop_all(), remove_kid()] {
                let mut h = harness();
                raw(&h)
                    .execute_batch(&format!(
                        "INSERT INTO intents (intent_id, swarm_id, seq, kind, member_id, generation,
                             origin, expected_session, expected_epoch, binding, depends_on,
                             replay_key, state, lease_epoch, outcome_unknown, issued_at,
                             expires_at, settled_at, exempt, binding_kind, placement, has_part)
                         SELECT 'int_0123456789ABCDEFGHJKMNPQRS', swarm_id, 1, 'archive', member, 1,
                             'apply', session_id, epoch, binding, '', 'k', '{state}', 0, 0,
                             {NOW}, {NOW} + 1000, iif('{state}' = 'done', {NOW}, NULL), 0, 'paseo',
                             '', 0
                         FROM sessions WHERE session_id = '{KID}'"
                    ))
                    .unwrap();
                damage(&h, KID, set);
                let r = ok(&call(&mut h, "operator", "member.terminate", &p));
                assert_eq!(end_of(&h, KID).as_deref(), Some("terminated"), "{state}");
                assert_eq!(
                    r.contains_key("unarchived_members"),
                    named,
                    "{state} {set}: {r:?}"
                );
            }
        }
    }

    #[test]
    fn only_a_native_session_is_unarchived() {
        // Sound rows.
        let mut h = harness();
        let r = ok(&call(&mut h, "operator", "member.terminate", &stop_all()));
        assert!(!r.contains_key("unarchived_members"));
        assert!(audited(&h, "member.unarchived").is_empty());
        // A session that ended before, and a member that never had one.
        let mut h = harness();
        let p = json!({"swarm_id": SWARM, "session": {"session_id": KID, "epoch": 1},
            "reason": "exited", "operation_id": "end"});
        ok(&call(&mut h, "driver_a", "session.end", &p));
        let r = ok(&call(&mut h, "operator", "member.terminate", &remove_kid()));
        assert_eq!(listed(&r, "terminated").len(), 1);
        assert!(!r.contains_key("unarchived_members"));
        let mut h = harness();
        raw(&h)
            .execute_batch(&format!(
                "DELETE FROM credentials WHERE member = 'kid';
                 DELETE FROM sessions WHERE member = 'kid'; {COUNT_EPOCHS}
                 UPDATE lineage SET state = 'admitted', activated_at = NULL,
                     activated_epoch = NULL WHERE member_id = 'kid'"
            ))
            .unwrap();
        let r = ok(&call(&mut h, "operator", "member.terminate", &stop_all()));
        assert_eq!(listed(&r, "terminated").len(), 2);
        assert!(!r.contains_key("unarchived_members"));
        assert!(h.service.is_served(&SWARM.parse().unwrap()));
        // A pull-only session: its owner is an operator. The binding stays that of a driver,
        // which is the damage.
        let mut h = harness();
        damage(&h, KID, &format!("driver = '{OP}'"));
        let r = ok(&call(&mut h, "operator", "member.terminate", &stop_all()));
        assert!(!r.contains_key("unarchived_members"));
        assert_eq!(end_of(&h, KID).as_deref(), Some("terminated"));
        assert_eq!(audited(&h, "session.lifecycle_unsettled"), ["sessions 1"]);
    }

    /// `session.end` of the driver's own damaged session, by its stored owner.
    #[test]
    fn a_driver_ends_its_own_damaged_session() {
        let end = json!({"swarm_id": SWARM, "session": {"session_id": KID, "epoch": 1},
            "reason": "exited", "operation_id": "end"});
        for set in DAMAGE {
            let mut h = harness();
            let repair = damage(&h, KID, set);
            // Another driver learns nothing.
            let other = call(&mut h, "driver_b", "session.end", &end);
            let r = call(&mut h, "driver_a", "session.end", &end);
            if set.starts_with("driver") {
                // Nobody can tell whose it is.
                assert_eq!(r.code(), Some("corrupt_store"), "{set}");
                assert_eq!(end_of(&h, KID), None);
                continue;
            }
            assert_eq!(other.code(), Some("not_found"), "{set}");
            assert_eq!(ok(&r)["ended"], json!(true), "{set}");
            assert_eq!(end_of(&h, KID).as_deref(), Some("exited"), "{set}");
            assert_eq!(credentials(&h), ["revoked", "revoked", "live", "live"]);
            let unsettled = audited(&h, "session.lifecycle_unsettled");
            let expected: &[&str] = if reads(set) { &[] } else { &["sessions 1"] };
            assert_eq!(unsettled, expected, "{set}");
            // A new call finds it ended. A repeat gets the first answer.
            assert_eq!(
                ok(&call(&mut h, "driver_a", "session.end", &end))["ended"],
                json!(true)
            );
            let mut h = repaired(h, &repair);
            assert!(!works(&mut h, 1), "{set}");
        }
    }

    /// Another row of the member, whose epoch is no epoch any more, counts as the latest and
    /// cannot be read. The session of the request ends all the same, unless it was replaced.
    #[test]
    fn a_driver_ends_a_session_beside_a_damaged_one_of_the_member() {
        const OTHER: &str = "sess_3123456789ABCDEFGHJKMNPQRS";
        let end = json!({"swarm_id": SWARM, "session": {"session_id": KID, "epoch": 1},
            "reason": "exited", "operation_id": "end"});
        for replaced in [false, true] {
            for restart in [false, true] {
                let case = format!("replaced {replaced}, restart {restart}");
                let mut h = harness();
                let old = if replaced { KID } else { OTHER };
                raw(&h)
                    .execute_batch(&format!(
                        "CREATE TEMP TABLE t AS SELECT * FROM sessions WHERE session_id = '{KID}';
                         UPDATE t SET session_id = '{OTHER}', epoch = 9223372036854775807;
                         INSERT INTO sessions SELECT * FROM t; {}",
                        over(&format!("session_id = '{old}'"), 5)
                    ))
                    .unwrap();
                if restart {
                    h = h.restart().unwrap();
                }
                let r = ok(&call(&mut h, "driver_a", "session.end", &end));
                assert_eq!(r["ended"], json!(!replaced), "{case}");
                let expected = (!replaced).then_some("exited");
                assert_eq!(end_of(&h, KID).as_deref(), expected, "{case}");
                assert_eq!(end_of(&h, OTHER), None, "{case}");
                if !replaced {
                    assert_eq!(credentials(&h)[..2], ["revoked", "revoked"], "{case}");
                }
            }
        }
    }

    /// Stop All ends the members beside a policy that is not the one of its digest. It leaves
    /// the policy as it is, says so, and turns `auto_approve` off when it is repeated after
    /// the repair.
    #[test]
    fn stop_all_leaves_a_damaged_policy_alone() {
        let policy = |h: &H| {
            let sql = "SELECT revision || policy_digest || CAST(policy AS TEXT) FROM policies";
            one(h, sql).unwrap()
        };
        for (marked, tokens) in [(false, true), (false, false), (true, true)] {
            let mut h = harness();
            let sound = policy(&h);
            if !tokens {
                // No credential whose end would meet the policy as well.
                raw(&h).execute("DELETE FROM credentials", []).unwrap();
            }
            let set = |from: &str, to: &str| {
                format!(
                    "UPDATE policies SET policy =
                         CAST(replace(CAST(policy AS TEXT), '{from}', '{to}') AS BLOB)"
                )
            };
            assert_eq!(raw(&h).execute(&set(":6", ":9"), []).unwrap(), 1);
            let damaged = policy(&h);
            assert_ne!(damaged, sound);
            if marked {
                h = h.restart().unwrap();
                assert!(!h.service.is_served(&h.swarm));
            }
            let r = ok(&call(&mut h, "operator", "member.terminate", &stop_all()));
            assert_eq!(listed(&r, "terminated"), ["kid", "pal"]);
            assert_eq!(r["policy_revision"], json!(1));
            if tokens {
                assert_eq!(credentials(&h), ["revoked", "revoked", "revoked", "live"]);
            }
            assert_eq!(policy(&h), damaged);
            assert!(end_of(&h, KID).is_some() && end_of(&h, PAL).is_some());
            assert_eq!(audited(&h, "policy.kept").len(), 1);
            let read = json!({"swarm_id": SWARM});
            let status = call(&mut h, "operator", "swarm.status", &read);
            assert_eq!(status.code(), Some("corrupt_store"));
            // There is no new revision, but a commit from before the stop does nothing either.
            let commit = json!({"swarm_id": SWARM, "expected_revision": 1, "plan": [],
                "digest": digest("dd"), "operation_id": "on",
                "policy": {"format": 2, "orchestrator_member_id": "lead",
                    "roles": [{"role_id": "boss", "grants": []}],
                    "members": [{"member_id": "lead", "role_id": "boss", "pool": "claude"}],
                    "concurrency": {"pools": {}, "expiry_minutes": 30}}});
            h.approve("operator", "policy.commit", &commit).unwrap();
            let late = call(&mut h, "operator", "policy.commit", &commit);
            assert_eq!(late.code(), Some("corrupt_store"));
            assert_eq!(policy(&h), damaged);
            let mut h = repaired(h, &set(":9", ":6"));
            assert_eq!(policy(&h), sound);
            let mut again = stop_all();
            again["operation_id"] = json!("again");
            let r = ok(&call(&mut h, "operator", "member.terminate", &again));
            assert_eq!(r["policy_revision"], json!(2));
            assert!(policy(&h).contains("\"auto_approve\":false"));
        }
    }

    fn digest(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    /// `lead` asks for a member, and the operator is ready to approve it.
    fn proposed(h: &mut H, name: &str) -> Value {
        let p = json!({"swarm_id": SWARM, "parent": {"session_id": LEAD, "epoch": 1},
            "member_id": name, "binding_kind": "paseo", "pool": "codex", "grants": [],
            "request_digest": digest("aa"), "launch_digest": digest("bb"),
            "prompt_digest": digest("cc"), "replay_key": name, "operation_id": name});
        let made = ok(&call(h, "driver_a", "member.spawn", &p));
        let made = &made["proposal"];
        let p = json!({"swarm_id": SWARM, "proposal_id": made["proposal_id"],
            "proposal_digest": made["proposal_digest"], "operation_id": format!("approve-{name}")});
        h.approve("operator", "member.approve", &p).unwrap();
        p
    }

    /// `change` may delete rows of the audit trail.
    fn deleting(h: &H, change: impl Fn(&dyn Fn() -> Connection)) {
        let trigger = "SELECT sql FROM sqlite_schema WHERE name = 'audit_no_delete'";
        let trigger = one(h, trigger).unwrap();
        raw(h).execute("DROP TRIGGER audit_no_delete", []).unwrap();
        change(&|| raw(h));
        raw(h).execute(&trigger, []).unwrap();
    }

    /// The index of the audit trail loses the last Stop All.
    fn forget_last_stop(h: &H) {
        let row = "SELECT CAST(max(id) AS TEXT) FROM audit NOT INDEXED
            WHERE detail LIKE 'scope stop_all %'";
        let row = one(h, row).unwrap().parse().unwrap();
        deleting(h, |db| {
            super::index_loss::lose(db, "audit_by_swarm", "audit", row);
        });
        let seen = "SELECT CAST(count(*) AS TEXT) FROM audit INDEXED BY audit_by_swarm
            WHERE swarm IS NOT NULL AND detail LIKE 'scope stop_all %'";
        assert_eq!(one(h, seen).unwrap(), "1");
    }

    /// A proposal that cannot be read does not hold up a Stop All. Nobody can approve it while it
    /// is damaged, and after the repair the start ends it, but not one that was made after the
    /// stop (SPEC §14.6, §15.11). Beside a damaged policy the readable ones end with the stop.
    #[test]
    fn no_proposal_outlasts_stop_all() {
        let state = |h: &H, name: &str| {
            one(
                h,
                &format!("SELECT state FROM proposals WHERE member_id = '{name}'"),
            )
            .unwrap()
        };
        let live = "SELECT CAST(count(*) AS TEXT) FROM lineage WHERE state != 'terminated'";
        for (column, value, stale) in [
            ("reasons", "'x'", false),
            ("parent_member_id", "''", false),
            ("state", "'x'", false),
            ("state", "'x'", true),
        ] {
            let mut h = harness_that_asks();
            // The last stop counts and not an earlier one.
            let mut early = stop_all();
            early["operation_id"] = json!("early");
            ok(&call(&mut h, "operator", "member.terminate", &early));
            h.clock.advance(1);
            let (hurt, sound) = (proposed(&mut h, "hurt"), proposed(&mut h, "sound"));
            let was = one(
                &h,
                &format!("SELECT quote({column}) FROM proposals WHERE member_id = 'hurt'"),
            )
            .unwrap();
            let set =
                |v: &str| format!("UPDATE proposals SET {column} = {v} WHERE member_id = 'hurt'");
            assert_eq!(raw(&h).execute(&set(value), []), Ok(1));
            ok(&call(&mut h, "operator", "member.terminate", &stop_all()));
            assert_eq!(state(&h, "sound"), "superseded", "{column}");
            for p in [&hurt, &sound] {
                let r = call(&mut h, "operator", "member.approve", p);
                assert!(r.code().is_some(), "{column}: {r:?}");
            }
            if stale {
                forget_last_stop(&h);
            }
            let mut h = repaired(h, &set(&was));
            assert!(h.service.is_served(&h.swarm), "{column}");
            assert_eq!(state(&h, "hurt"), "superseded", "{column}");
            let r = call(&mut h, "operator", "member.approve", &hurt);
            assert_ne!(r.code(), None, "{column}");
            assert_eq!(one(&h, live).unwrap(), "0", "{column}");
            assert_eq!(audited(&h, "member.proposal_superseded").len(), 2);

            // A later one stays, and a start that finds nothing writes nothing.
            h.clock.advance(1);
            let attach = json!({"swarm_id": SWARM, "worker_generation": 2,
                "binding_kinds": ["paseo"], "operation_id": "att2"});
            ok(&call(&mut h, "driver_a", "driver.attach", &attach));
            proposed(&mut h, "later");
            // The end of one member is no Stop All.
            let other = proposed(&mut h, "other");
            ok(&call(&mut h, "operator", "member.approve", &other));
            h.clock.advance(1);
            let remove = json!({"swarm_id": SWARM, "scope": "remove",
                "target_member_id": "other", "operation_id": "remove"});
            ok(&call(&mut h, "operator", "member.terminate", &remove));
            let h = h.restart().unwrap();
            assert_eq!(state(&h, "later"), "pending", "{column}");
            assert_eq!(audited(&h, "swarm.left_over_settled").len(), 1);
        }
        let mut h = harness_that_asks();
        let p = proposed(&mut h, "sound");
        let set = "UPDATE policies SET policy =
            CAST(replace(CAST(policy AS TEXT), ':6', ':9') AS BLOB)";
        assert_eq!(raw(&h).execute(set, []), Ok(1));
        ok(&call(&mut h, "operator", "member.terminate", &stop_all()));
        assert_eq!(state(&h, "sound"), "superseded");
        let r = call(&mut h, "operator", "member.approve", &p);
        assert_eq!(r.code(), Some("corrupt_store"));
        assert_eq!(one(&h, live).unwrap(), "0");
    }

    /// A proposal whose event is lost counts as made before the stop: what is missing gives no
    /// power (SPEC §15.11). In a Swarm without a Stop All it stays.
    #[test]
    fn a_proposal_without_its_event_ends_with_a_stop() {
        for stopped in [true, false] {
            let mut h = harness_that_asks();
            if stopped {
                ok(&call(&mut h, "operator", "member.terminate", &stop_all()));
            }
            proposed(&mut h, "lost");
            proposed(&mut h, "whole");
            deleting(&h, |db| {
                let sql = "DELETE FROM audit
                    WHERE kind = 'member.spawn' AND detail LIKE '% member lost %'";
                assert_eq!(db().execute(sql, []), Ok(1));
            });
            let h = h.restart().unwrap();
            let states = "SELECT group_concat(member_id || ' ' || state, ', ') FROM
                (SELECT * FROM proposals ORDER BY member_id)";
            let lost = if stopped { "superseded" } else { "pending" };
            let want = format!("lost {lost}, whole pending");
            assert_eq!(one(&h, states).unwrap(), want);
        }
    }

    /// A damaged event of the audit trail stops no start and marks no Swarm (Lead, #3056). It can
    /// only take away: a damaged `member.terminate` counts as a Stop All, a damaged
    /// `member.spawn` names no proposal, and one of an unreadable Swarm counts for nobody.
    #[test]
    fn a_damaged_event_beside_a_proposal_stops_no_start() {
        let own = format!("'{SWARM}'");
        let states = "SELECT group_concat(member_id || ' ' || state, ', ') FROM
            (SELECT * FROM proposals ORDER BY member_id)";
        for stopped in [false, true] {
            for detail in ["CAST(x'ff' AS TEXT)", "'scope'", "'scope stop_al'"] {
                for (kind, swarm, ends) in [
                    ("member.terminate", own.as_str(), true),
                    ("member.terminate", "CAST(x'ff' AS TEXT)", false),
                    ("member.spawn", own.as_str(), false),
                    ("member.spawn", "CAST(x'ff' AS TEXT)", false),
                ] {
                    let case = format!("{stopped} {detail} {kind} {swarm}");
                    let mut h = harness_that_asks();
                    if stopped {
                        ok(&call(&mut h, "operator", "member.terminate", &stop_all()));
                    }
                    proposed(&mut h, "before");
                    let sql = format!(
                        "INSERT INTO audit (at, swarm, kind, detail, actor)
                         VALUES (1, {swarm}, '{kind}', {detail}, 'kernel')"
                    );
                    raw(&h).execute(&sql, []).unwrap();
                    proposed(&mut h, "later");
                    if detail.starts_with("CAST") {
                        let dir = h.service.store().dir().unwrap();
                        let faults = std::sync::Arc::new(Failpoints::new());
                        let mut store = SqliteStore::open_to_serve(dir, faults).unwrap();
                        let mut notes = store.take_start_notes();
                        notes.retain(|n| n.ends_with(" was not compared with the rows"));
                        assert_eq!(notes.len(), 1, "{case}: {notes:?}");
                    }
                    let h = h.restart().unwrap();
                    assert!(h.service.is_served(&h.swarm), "{case}");
                    let before = if ends { "superseded" } else { "pending" };
                    let want = format!("before {before}, later pending");
                    assert_eq!(one(&h, states).unwrap(), want, "{case}");
                }
            }
        }
        // The own event of a proposal, after a Stop All.
        let mut h = harness_that_asks();
        ok(&call(&mut h, "operator", "member.terminate", &stop_all()));
        proposed(&mut h, "hurt");
        proposed(&mut h, "later");
        let guard = "SELECT sql FROM sqlite_schema WHERE name = 'audit_no_update'";
        let guard = one(&h, guard).unwrap();
        raw(&h).execute("DROP TRIGGER audit_no_update", []).unwrap();
        let hurt = "UPDATE audit SET detail = CAST(x'ff' AS TEXT)
            WHERE kind = 'member.spawn' AND detail LIKE '% member hurt %'";
        assert_eq!(raw(&h).execute(hurt, []), Ok(1));
        raw(&h).execute(&guard, []).unwrap();
        let h = h.restart().unwrap();
        assert_eq!(one(&h, states).unwrap(), "hurt superseded, later pending");
    }

    /// By the verifier. The time of the host can go back while the kernel is stopped, and the kernel
    /// starts with that. What was asked for before a Stop All is a matter of order and not of
    /// time: a proposal made after the stop can be approved (SPEC §14.6), and one from before it
    /// ends with the start after its repair (SPEC §15.11).
    #[test]
    fn a_stop_all_counts_by_order_also_when_the_time_went_back() {
        const HOUR: u64 = 3_600_000;
        let state = |h: &H, name: &str| {
            let sql = format!("SELECT state FROM proposals WHERE member_id = '{name}'");
            one(h, &sql).unwrap()
        };
        let back = |h: H| {
            let now = swarm_kernel_core::traits::Clock::wall(h.clock.as_ref());
            let earlier = now.0.checked_sub(HOUR).unwrap();
            h.clock.set_wall(swarm_kernel_core::traits::WallMs(earlier));
            h.restart().unwrap()
        };
        let attach = |h: &mut H| {
            let p = json!({"swarm_id": SWARM, "worker_generation": 2,
                "binding_kinds": ["paseo"], "operation_id": "att2"});
            ok(&call(h, "driver_a", "driver.attach", &p));
        };

        // Nothing is damaged here.
        let mut h = harness_that_asks();
        ok(&call(&mut h, "operator", "member.terminate", &stop_all()));
        let mut h = back(h);
        attach(&mut h);
        let later = proposed(&mut h, "later");
        let mut h = h.restart().unwrap();
        let after_start = state(&h, "later");
        h.approve("operator", "member.approve", &later).unwrap();
        let approved = call(&mut h, "operator", "member.approve", &later);

        // Damaged during the stop, and repaired afterwards.
        let mut h = harness_that_asks();
        let hurt = proposed(&mut h, "hurt");
        let set = |v: &str| format!("UPDATE proposals SET state = {v} WHERE member_id = 'hurt'");
        assert_eq!(raw(&h).execute(&set("'x'"), []), Ok(1));
        let mut h = back(h);
        ok(&call(&mut h, "operator", "member.terminate", &stop_all()));
        let mut h = repaired(h, &set("'pending'"));
        let repaired = state(&h, "hurt");
        h.approve("operator", "member.approve", &hurt).unwrap();
        let late = call(&mut h, "operator", "member.approve", &hurt);

        assert_eq!(
            [
                (after_start.as_str(), approved.code()),
                (repaired.as_str(), late.code())
            ],
            [("pending", None), ("superseded", Some("conflict"))]
        );
    }

    /// By the verifier. One event of the audit trail that is no text any more is damage of that
    /// event. It stops neither the start nor any Swarm, and beside a Stop All it gives nothing.
    #[test]
    fn an_unreadable_event_stops_no_start() {
        // Without its event, a proposal counts as made before the stop.
        for (row, column, left) in [
            ("kind = 'member.spawn'", "detail", "superseded"),
            ("detail LIKE 'scope stop_all %'", "detail", "pending"),
            ("kind = 'member.spawn'", "swarm", "superseded"),
        ] {
            let mut h = harness_that_asks();
            ok(&call(&mut h, "operator", "member.terminate", &stop_all()));
            proposed(&mut h, "later");
            let trigger = "SELECT sql FROM sqlite_schema WHERE name = 'audit_no_update'";
            let trigger = one(&h, trigger).unwrap();
            raw(&h).execute("DROP TRIGGER audit_no_update", []).unwrap();
            let hurt = format!("UPDATE audit SET {column} = CAST(x'ff' AS TEXT) WHERE {row}");
            assert_eq!(raw(&h).execute(&hurt, []), Ok(1), "{row}");
            raw(&h).execute(&trigger, []).unwrap();
            let h = h
                .restart()
                .unwrap_or_else(|e| panic!("{row}, {column}: {e}"));
            assert!(h.service.is_served(&h.swarm), "{row}, {column}");
            let state = one(&h, "SELECT state FROM proposals").unwrap();
            assert_eq!(state, left, "{row}, {column}");
        }
    }

    /// By the verifier. What the start reads of the audit trail, for two Swarms whose events are
    /// mixed and damaged at random, against a model: damage in one of them changes nothing for the
    /// other, takes only away, and stops no read.
    #[test]
    #[allow(clippy::arithmetic_side_effects)] // small numbers of the test itself
    fn a_damaged_trail_of_one_swarm_leaves_the_other_alone() {
        use std::collections::{BTreeMap, BTreeSet};
        use swarm_kernel_core::ids::{ProposalId, SwarmId};
        use swarm_kernel_core::lineage::LifecycleStore as _;
        const ODD: &str = "CAST(x'ff' AS TEXT)";
        let swarms = [SWARM, "swarm_1123456789ABCDEFGHJKMNPQRS"].map(|s| s.to_owned());
        // Damaged events that counted as a stop, or that lost a proposal.
        let mut met = [0; 2];
        for seed in 1..=30_u64 {
            let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
            let mut r = |n: u64| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 11) % n
            };
            let h = harness();
            let before = h.service.store().proposed_since_stop().unwrap();
            assert_eq!(before, BTreeMap::new());
            let mut want: BTreeMap<SwarmId, BTreeSet<ProposalId>> = BTreeMap::new();
            let db = raw(&h);
            for n in 0..60_u128 {
                let swarm = &swarms[usize::try_from(r(2)).unwrap()];
                let id = ProposalId::from_u128(n + 1);
                let (kind, detail) = match r(8) {
                    0 => ("member.terminate", "scope stop_all target - x".to_owned()),
                    1 => ("member.terminate", "scope one target kid x".to_owned()),
                    2 => ("member.terminate", "scope remove target kid x".to_owned()),
                    // A name of a member is no word of the kernel.
                    3 => (
                        "member.spawn",
                        "parent lead member stop_all outcome refused reasons x".to_owned(),
                    ),
                    4 => (
                        "member.approve",
                        format!("x outcome pending proposal {id} x"),
                    ),
                    _ => (
                        "member.spawn",
                        format!("parent lead member m outcome pending proposal {id} reasons x"),
                    ),
                };
                let (no_swarm, no_detail) = (r(12) == 0, r(8) == 0);
                let quoted = |v: &str| format!("'{v}'");
                let swarm_sql = if no_swarm {
                    ODD.to_owned()
                } else {
                    quoted(swarm)
                };
                let detail_sql = if no_detail {
                    ODD.to_owned()
                } else {
                    quoted(&detail)
                };
                let sql = format!(
                    "INSERT INTO audit (at, swarm, kind, detail, actor)
                     VALUES ({}, {swarm_sql}, '{kind}', {detail_sql}, 'kernel')",
                    1 + r(100)
                );
                db.execute(&sql, []).unwrap();
                if no_swarm {
                    continue;
                }
                let swarm: SwarmId = swarm.parse().unwrap();
                if kind == "member.terminate" && (no_detail || detail.starts_with("scope stop_all"))
                {
                    want.insert(swarm, BTreeSet::new());
                    met[0] += u64::from(no_detail);
                } else if kind == "member.spawn" && detail.contains(" pending proposal ") {
                    met[1] += u64::from(no_detail);
                    if let Some(since) = want.get_mut(&swarm).filter(|_| !no_detail) {
                        since.insert(id);
                    }
                }
            }
            let found = h.service.store().proposed_since_stop().unwrap();
            assert_eq!(found, want, "seed {seed}");
        }
        assert!(met.iter().all(|n| *n > 20), "{met:?}");
    }

    /// By the verifier. The stop met a damaged proposal, and later its own event is damaged too.
    /// After the repair of the proposal the start still ends it. The end of one member is no stop.
    #[test]
    fn a_lost_stop_event_gives_no_proposal_back() {
        for scope in ["stop_all", "one"] {
            let mut h = harness_that_asks();
            let hurt = proposed(&mut h, "hurt");
            let set =
                |v: &str| format!("UPDATE proposals SET state = {v} WHERE member_id = 'hurt'");
            assert_eq!(raw(&h).execute(&set("'x'"), []), Ok(1));
            // An agent asks for the end of one member through its driver.
            let (who, stop) = if scope == "one" {
                let actor = json!({"session_id": LEAD, "epoch": 1});
                let p = json!({"swarm_id": SWARM, "scope": "one", "target_member_id": "kid",
                    "actor": actor, "operation_id": "stop"});
                ("driver_a", p)
            } else {
                ("operator", stop_all())
            };
            ok(&call(&mut h, who, "member.terminate", &stop));
            if scope == "stop_all" {
                let guard = "SELECT sql FROM sqlite_schema WHERE name = 'audit_no_update'";
                let guard = one(&h, guard).unwrap();
                raw(&h).execute("DROP TRIGGER audit_no_update", []).unwrap();
                let lose =
                    "UPDATE audit SET detail = CAST(x'ff' AS TEXT) WHERE kind = 'member.terminate'";
                assert_eq!(raw(&h).execute(lose, []), Ok(1));
                raw(&h).execute(&guard, []).unwrap();
            }
            let mut h = repaired(h, &set("'pending'"));
            assert!(h.service.is_served(&h.swarm));
            h.approve("operator", "member.approve", &hurt).unwrap();
            let late = call(&mut h, "operator", "member.approve", &hurt);
            let want = (scope == "stop_all").then_some("conflict");
            assert_eq!(late.code(), want, "{scope}");
        }
    }

    /// Stop All again and again: only the operations and the audit trail grow.
    #[test]
    fn repeated_stops_let_nothing_else_grow() {
        let mut h = harness();
        ok(&call(&mut h, "operator", "member.terminate", &stop_all()));
        let sizes = |h: &H| -> Vec<(String, i64)> {
            let db = raw(h);
            let sql = "SELECT name FROM sqlite_schema WHERE type = 'table'
                AND name NOT LIKE 'sqlite_%' ORDER BY name";
            let mut names = db.prepare(sql).unwrap();
            let names = names.query_map([], |r| r.get::<_, String>(0)).unwrap();
            names
                .map(|n| {
                    let n = n.unwrap();
                    let sql = format!("SELECT count(*) FROM \"{n}\"");
                    let count = db.query_row(&sql, [], |r| r.get(0)).unwrap();
                    (n, count)
                })
                .collect()
        };
        let before = sizes(&h);
        for n in 0..10 {
            let mut again = stop_all();
            again["operation_id"] = json!(format!("again-{n}"));
            ok(&call(&mut h, "operator", "member.terminate", &again));
        }
        let after = sizes(&h);
        let grown = before.iter().zip(&after).filter(|(b, a)| a != b);
        let grown: Vec<&str> = grown.map(|(b, _)| b.0.as_str()).collect();
        assert_eq!(grown, ["audit", "operations"]);
    }

    /// The activation of a member writes its time and its epoch with its state, so a row with
    /// one of them alone does not read: at the start, and in a request of a running kernel.
    #[test]
    fn a_member_has_the_activation_of_its_state() {
        let all = json!({"swarm_id": SWARM});
        for (set, sound) in [
            ("activated_epoch = 1", true),
            ("activated_epoch = NULL", false),
            ("activated_at = NULL", false),
            ("state = 'admitted'", false),
            ("state = 'admitted', activated_at = NULL", false),
            ("state = 'admitted', activated_epoch = NULL", false),
            (
                "state = 'admitted', activated_at = NULL, activated_epoch = NULL",
                true,
            ),
        ] {
            let sql = format!("UPDATE lineage SET {set} WHERE member_id = 'kid'");
            for restart in [false, true] {
                let mut h = harness();
                assert_eq!(raw(&h).execute(&sql, []).unwrap(), 1);
                if restart {
                    h = h.restart().unwrap();
                    assert_eq!(h.service.is_served(&h.swarm), sound, "{set}");
                }
                let r = call(&mut h, "operator", "lineage.get", &all);
                assert_eq!(r.code().is_none(), sound, "{set}: {r:?}");
                assert_eq!(credentials(&h), ["live"; 4], "{set}");
            }
        }
    }

    /// The driver keeps the sessions that it owns in another Swarm.
    #[test]
    fn a_driver_detaches_from_one_swarm_only() {
        const FAR: &str = "sess_3123456789ABCDEFGHJKMNPQRS";
        let mut h = harness();
        raw(&h)
            .execute_batch(&format!(
                "INSERT INTO sessions (session_id, swarm_id, member, epoch, driver, suspended, binding)
                 SELECT '{FAR}', 'swarm_1123456789ABCDEFGHJKMNPQRS', member, epoch, driver, 0,
                     CAST('{{\"kind\":\"paseo\",\"handle\":\"far\"}}' AS BLOB)
                 FROM sessions WHERE session_id = '{KID}'"
            ))
            .unwrap();
        let p = json!({"swarm_id": SWARM, "end_sessions": true, "operation_id": "d"});
        let r = ok(&call(&mut h, "driver_a", "driver.detach", &p));
        assert_eq!(listed(&r, "ended_sessions"), ["kid", "lead"]);
        assert_eq!(end_of(&h, FAR), None);
        assert_eq!(end_of(&h, KID).as_deref(), Some("detached"));
    }

    /// The policy and the lineage do not decide whether a session ends: one whose member
    /// they no longer name, or name as ended, is ended all the same.
    #[test]
    fn a_session_ends_whatever_the_damage_says_of_its_member() {
        let policy = "UPDATE policies SET policy =
            CAST(replace(CAST(policy AS TEXT), '\"lead\"', '\"other\"') AS BLOB)";
        let lineage = "UPDATE lineage SET state = 'terminated', terminated_at = 5,
            terminated_reason = 'removed' WHERE member_id = 'kid'";
        for (sql, session, own) in [(policy, LEAD, 3), (lineage, KID, 0)] {
            for detach in [false, true] {
                let mut h = harness();
                assert_eq!(raw(&h).execute(sql, []).unwrap(), 1, "{sql}");
                if detach {
                    let p = json!({"swarm_id": SWARM, "end_sessions": true, "operation_id": "d"});
                    let r = ok(&call(&mut h, "driver_a", "driver.detach", &p));
                    let ended = r["ended_sessions"].as_array().unwrap();
                    let ended: Vec<_> = ended.iter().map(|s| &s["member_id"]).collect();
                    assert_eq!(ended, ["kid", "lead"], "{sql}");
                } else {
                    let p = json!({"swarm_id": SWARM, "reason": "lost", "operation_id": "e",
                        "session": {"session_id": session, "epoch": 1}});
                    let r = ok(&call(&mut h, "driver_a", "session.end", &p));
                    assert_eq!(r["ended"], json!(true), "{sql}");
                }
                assert!(end_of(&h, session).is_some(), "{sql} {detach}");
                assert_eq!(credentials(&h)[own], "revoked", "{sql} {detach}");
                assert_eq!(credentials(&h)[2], "live", "{sql} {detach}");
            }
        }
    }

    /// `driver.detach` with `end_sessions` ends all sessions of the driver, damaged or not,
    /// and passes over a damaged one of another driver.
    #[test]
    fn a_driver_detaches_with_a_damaged_session() {
        let detach = json!({"swarm_id": SWARM, "end_sessions": true, "operation_id": "off"});
        for set in DAMAGE {
            for row in [KID, PAL] {
                let mut h = harness();
                damage(&h, row, set);
                let r = ok(&call(&mut h, "driver_a", "driver.detach", &detach));
                let own = row == PAL || !set.starts_with("driver");
                let mut expected = vec!["lead"];
                if own {
                    expected.insert(0, "kid");
                }
                assert_eq!(listed(&r, "ended_sessions"), expected, "{set}");
                assert_eq!(end_of(&h, LEAD).as_deref(), Some("detached"), "{set}");
                let kid = own.then_some("detached");
                assert_eq!(end_of(&h, KID).as_deref(), kid, "{set}");
                assert_eq!(end_of(&h, PAL), None, "{set}");
            }
        }
    }

    /// A marked Swarm lets a driver go, with and without ending its sessions.
    #[test]
    fn a_driver_leaves_a_marked_swarm() {
        for end in [false, true] {
            let mut h = harness();
            damage(&h, PAL, "binding = CAST('{}' AS BLOB)");
            let read = json!({"swarm_id": SWARM});
            let r = call(&mut h, "operator", "swarm.status", &read);
            assert_eq!(r.code(), Some("corrupt_store"));
            let p = json!({"swarm_id": SWARM, "end_sessions": end, "operation_id": "off"});
            ok(&call(&mut h, "driver_a", "driver.detach", &p));
            assert_eq!(end_of(&h, KID).is_some(), end);
            // It is detached, and the Swarm is still marked.
            let p = json!({"swarm_id": SWARM, "end_sessions": end, "operation_id": "off2"});
            let r = call(&mut h, "driver_a", "driver.detach", &p);
            assert!(String::from_utf8_lossy(&r.raw).contains("not_attached"));
        }
    }

    /// Revoking by session ends the credentials whose rows cannot be read with the others.
    #[test]
    fn a_revocation_by_session_ends_damaged_credentials() {
        let revoke = json!({"swarm_id": SWARM, "session": {"session_id": KID, "epoch": 1}});
        for set in [
            "ceiling = x'00'",
            "issued_by = 'garbage'",
            "expires_at = -1",
            "issued_at = -1",
            "state = 'garbage'",
            "state_at = 5",
            "end_cause = 'revoked'",
            "swarm_id = 'garbage'",
            "member = ''",
            "epoch = 0",
            "member = CAST(x'ff' AS TEXT)",
        ] {
            for who in ["operator", "driver_a"] {
                let mut h = harness();
                let column = set.split(' ').next().unwrap();
                let old = one(
                    &h,
                    &format!(
                        "SELECT quote({column}) FROM credentials WHERE credential_id = '{}'",
                        id(1)
                    ),
                )
                .unwrap();
                let sql = |set: &str| {
                    format!(
                        "UPDATE credentials SET {set} WHERE credential_id = '{}'",
                        id(1)
                    )
                };
                assert_eq!(raw(&h).execute(&sql(set), []).unwrap(), 1);
                let r = ok(&call(&mut h, who, "session.credential.revoke", &revoke));
                let ids = [id(1).to_string(), id(2).to_string()];
                assert_eq!(r["revoked"], json!(ids), "{set}");
                assert_eq!(audited(&h, "credential.revoked").len(), 2, "{set}");
                assert_eq!(credentials(&h), ["revoked", "revoked", "live", "live"]);
                // The Swarm is marked, also when no other request meets the row. A ceiling is
                // read only when it is used.
                let read = json!({"swarm_id": SWARM});
                let status = call(&mut h, "operator", "swarm.status", &read);
                let met = (column != "ceiling").then_some("corrupt_store");
                assert_eq!(status.code(), met, "{set}");
                // The revocation replaced what was damaged in these.
                let repair = if ["state", "state_at", "end_cause"].contains(&column) {
                    sql("ceiling = CAST('null' AS BLOB)")
                } else {
                    sql(&format!("{column} = {old}"))
                };
                let mut h = repaired(h, &repair);
                assert!(!works(&mut h, 1) && !works(&mut h, 2), "{set}");
                assert!(works(&mut h, 3), "{set}");
            }
        }
    }

    /// The connection of a principal whose own record cannot be read closes, whatever it
    /// asks. After a repair the principal works again.
    #[test]
    fn a_connection_with_an_unreadable_principal_closes() {
        for (label, principal) in [("operator", OP), ("driver_a", DRV_A)] {
            for set in ["epoch = -1", "token_hash = x'00'", "operator = 'garbage'"] {
                let mut h = harness();
                let column = set.split(' ').next().unwrap();
                let sql = |set: &str| {
                    format!("UPDATE principals SET {set} WHERE principal_id = '{principal}'")
                };
                let old = one(
                    &h,
                    &format!(
                        "SELECT quote({column}) FROM principals WHERE principal_id = '{principal}'"
                    ),
                )
                .unwrap();
                assert_eq!(raw(&h).execute(&sql(set), []).unwrap(), 1);
                let read = json!({"swarm_id": SWARM});
                let r = call(&mut h, label, "paseo.swarm.mode.get", &read);
                assert_eq!(r.code(), Some("unauthenticated"), "{label} {set}");
                // Nothing goes to it, and the pass over idle connections closes it.
                let c = caller(&h, label);
                assert!(matches!(h.service.credential_current(&c), Ok(false)));
                // The damage belongs to no Swarm.
                let other = if label == "operator" {
                    None
                } else {
                    Some("operator")
                };
                if let Some(other) = other {
                    ok(&call(&mut h, other, "paseo.swarm.mode.get", &read));
                }
                let mut h = repaired(h, &sql(&format!("{column} = {old}")));
                ok(&call(&mut h, label, "paseo.swarm.mode.get", &read));
            }
        }
    }

    /// Two messages to generated members, one leased and one waiting, and a member whose
    /// `create` intent is open: rows beside those that an end needs.
    fn with_work(h: &mut H) {
        for to in ["kid", "pal"] {
            let send = json!({"swarm_id": SWARM, "from": {"session_id": LEAD, "epoch": 1},
                "to": to, "thread_id": "t", "summary": "s", "body": "b",
                "idempotency_key": to});
            ok(&call(h, "driver_a", "message.send", &send));
        }
        let lease = ok(&call(h, "driver_a", "driver.lease", &json!({"max": 8})));
        assert_eq!(lease["leases"].as_array().unwrap().len(), 1);
    }

    /// A delivery under way to a member whose session cannot be read, whether that member ends
    /// or its sender does, stops no end. Nothing shows the delivery to be in its domain, so it
    /// is stranded for good: after a repair it waits for nothing and ends at its deadline.
    #[test]
    fn a_delivery_to_a_damaged_session_is_stranded() {
        for (from, to, to_session) in [(LEAD, "kid", KID), (KID, "lead", LEAD)] {
            for end in [remove_kid(), stop_all()] {
                for restart in [false, true] {
                    let case = format!("to {to}, {}, restart {restart}", end["scope"]);
                    let mut h = harness();
                    let send = json!({"swarm_id": SWARM,
                        "from": {"session_id": from, "epoch": 1}, "to": to, "thread_id": "t",
                        "summary": "s", "body": "b", "idempotency_key": to});
                    ok(&call(&mut h, "driver_a", "message.send", &send));
                    let lease = ok(&call(
                        &mut h,
                        "driver_a",
                        "driver.lease",
                        &json!({"max": 8}),
                    ));
                    assert_eq!(lease["leases"].as_array().unwrap().len(), 1, "{case}");
                    let repair = damage(&h, to_session, "binding = x'00'");
                    if restart {
                        h = h.restart().unwrap();
                    }
                    ok(&call(&mut h, "operator", "member.terminate", &end));
                    let sql = "SELECT state || ' ' || outcome_unknown || ' ' || stranded
                               FROM deliveries";
                    assert_eq!(one(&h, sql).as_deref(), Some("uncertain 1 1"), "{case}");
                    let settled = audited(&h, "delivery.member_terminated");
                    assert!(settled[0].contains("session unreadable"), "{settled:?}");
                    let mut h = repaired(h, &repair);
                    h.clock.advance(1_800_000);
                    let _ = h.tick();
                    assert_eq!(one(&h, sql).as_deref(), Some("expired 1 1"), "{case}");
                }
            }
        }
    }

    /// The end of a damaged session looks for the deliveries of its member. One among them that
    /// cannot be read either stays as it is and stops no end.
    #[test]
    fn a_damaged_session_ends_beside_a_damaged_delivery() {
        let end = json!({"swarm_id": SWARM, "session": {"session_id": KID, "epoch": 1},
            "reason": "exited", "operation_id": "end"});
        let detach = json!({"swarm_id": SWARM, "end_sessions": true, "operation_id": "end"});
        for (who, method, p) in [
            ("driver_a", "session.end", &end),
            ("driver_a", "driver.detach", &detach),
            ("operator", "member.terminate", &remove_kid()),
            ("operator", "member.terminate", &stop_all()),
        ] {
            for of in [
                "state = 'x'",
                "recipient = ''",
                "domain_kind = 'x'",
                "swarm = 'x'",
            ] {
                for restart in [false, true] {
                    let case = format!("{method} {p} {of} {restart}");
                    let mut h = harness();
                    with_work(&mut h);
                    damage(&h, KID, "binding = x'00'");
                    let db = raw(&h);
                    db.execute_batch(
                        "PRAGMA ignore_check_constraints = ON; PRAGMA foreign_keys = OFF",
                    )
                    .unwrap();
                    let sql = format!("UPDATE deliveries SET {of} WHERE recipient = 'kid'");
                    assert_eq!(db.execute(&sql, []).unwrap(), 1, "{case}");
                    // Who is attached to nothing cannot detach.
                    if restart && method == "driver.detach" {
                        continue;
                    }
                    if restart {
                        let Ok(again) = h.restart() else { continue };
                        h = again;
                    }
                    let r = call(&mut h, who, method, p);
                    assert!(r.code().is_none(), "{case}: {:?}", r.code());
                    let left = format!(
                        "SELECT CAST(count(*) AS TEXT) FROM sessions WHERE session_id = '{KID}'"
                    );
                    assert_eq!(one(&h, &left).as_deref(), Some("0"), "{case}");
                }
            }
        }
    }

    /// An `active` member whose session is not found leaves no delivery that a later session
    /// of the name could get again. A member that never bound changes nothing for them.
    #[test]
    fn a_member_without_a_found_session_strands_its_deliveries() {
        let sql = "SELECT state || ' ' || outcome_unknown || ' ' || stranded FROM deliveries
                   WHERE recipient = 'kid'";
        let lost = format!("UPDATE sessions SET member = 'nobody' WHERE session_id = '{KID}'");
        let gone = format!(
            "DELETE FROM credentials WHERE session_id = '{KID}';
             DELETE FROM sessions WHERE session_id = '{KID}'"
        );
        let never = "UPDATE lineage SET state = 'admitted', activated_at = NULL,
                         activated_epoch = NULL WHERE member_id = 'kid'";
        for (what, stranded) in [(lost.as_str(), true), (&gone, true), (never, false)] {
            for state in ["uncertain", "queued", "dispatching"] {
                for end in [remove_kid(), stop_all()] {
                    let case = format!("{what}: {state}, {}", end["scope"]);
                    if !stranded && state != "uncertain" {
                        continue;
                    }
                    let mut h = harness();
                    with_work(&mut h);
                    if state != "dispatching" {
                        // As a lapse of the lease leaves it.
                        let lapsed = format!(
                            "UPDATE deliveries SET state = '{state}', outcome_unknown = 1,
                                 lease_open = 0 WHERE recipient = 'kid'"
                        );
                        assert_eq!(raw(&h).execute(&lapsed, []).unwrap(), 1);
                    }
                    raw(&h).execute_batch(what).unwrap();
                    ok(&call(&mut h, "operator", "member.terminate", &end));
                    let left = format!("uncertain 1 {}", u8::from(stranded));
                    assert_eq!(one(&h, sql), Some(left), "{case}");
                }
            }
        }
    }

    /// The end of a damaged session strands the deliveries that may have been handed off, as
    /// the end of a readable one does: a later session of the member never gets them again.
    /// The end of an old one changes nothing for the session that is current.
    #[test]
    fn the_end_of_a_damaged_session_strands_its_deliveries() {
        let end = json!({"swarm_id": SWARM, "session": {"session_id": KID, "epoch": 1},
            "reason": "exited", "operation_id": "end"});
        let detach = json!({"swarm_id": SWARM, "end_sessions": true, "operation_id": "end"});
        let sql = "SELECT state || ' ' || outcome_unknown || ' ' || stranded FROM deliveries
                   WHERE recipient = 'kid'";
        for state in ["uncertain", "queued"] {
            for (method, p) in [("session.end", &end), ("driver.detach", &detach)] {
                for set in ["ended_at = 5", "ended_at = -1", "binding = x'00'"] {
                    for newer in ["", "replaced", "beside"] {
                        let case = format!("{state} {method} {set} {newer}");
                        if !newer.is_empty() && method == "driver.detach" {
                            continue;
                        }
                        let mut h = harness();
                        with_work(&mut h);
                        let db = raw(&h);
                        // As a lapse of the lease leaves it.
                        let lapsed = format!(
                            "UPDATE deliveries SET state = '{state}', outcome_unknown = 1,
                                 lease_open = 0 WHERE recipient = 'kid'"
                        );
                        assert_eq!(db.execute(&lapsed, []).unwrap(), 1);
                        damage(&h, KID, set);
                        if !newer.is_empty() {
                            db.execute_batch(&format!(
                                "CREATE TEMP TABLE t AS SELECT * FROM sessions
                                     WHERE session_id = '{KID}';
                                 UPDATE t SET epoch = 2, binding = (SELECT binding FROM sessions
                                         WHERE session_id = '{PAL}'),
                                     session_id = 'sess_3123456789ABCDEFGHJKMNPQRS';
                                 INSERT INTO sessions SELECT * FROM t;
                                 {COUNT_EPOCHS}"
                            ))
                            .unwrap();
                        }
                        if newer == "replaced" {
                            // The old row does not say readably that it was replaced.
                            let it = format!("session_id = '{KID}'");
                            let gone = if reads(set) {
                                format!("DELETE FROM sessions WHERE {it}")
                            } else {
                                format!(
                                    "{} UPDATE past_sessions SET replaced_at = NULL WHERE {it}",
                                    over(&it, 5)
                                )
                            };
                            db.execute_batch(&gone).unwrap();
                        }
                        let r = call(&mut h, "driver_a", method, p);
                        assert_eq!(r.code(), None, "{case}: {r:?}");
                        // With two current rows nobody can tell which one a delivery is for, and
                        // none of them may get it twice.
                        let left = if newer == "replaced" {
                            format!("{state} 1 0")
                        } else {
                            "uncertain 1 1".to_owned()
                        };
                        assert_eq!(one(&h, sql), Some(left), "{case}");
                    }
                }
            }
        }
    }

    /// The damage was there before the kernel started, so the Swarm is marked and nobody is
    /// attached. What only takes power away still works, as long as the rows that it needs
    /// can be read: a delivery, an intent, a proposal or a credential of somebody is none of
    /// them.
    #[test]
    fn a_swarm_marked_at_start_can_be_ended() {
        let drive = |who: &'static str, session: &str| {
            let p = json!({"swarm_id": SWARM, "session": {"session_id": session, "epoch": 1},
                "reason": "exited", "operation_id": "end"});
            (who, "session.end", p)
        };
        let kid = |member: &str| format!("recipient = '{member}'");
        for (table, set, at) in [
            ("deliveries", "state = 'garbage'", kid("kid")),
            ("deliveries", "expires_at = -1", kid("kid")),
            ("deliveries", "state = 'garbage'", kid("pal")),
            ("deliveries", "sender = CAST(x'ff' AS TEXT)", kid("pal")),
            ("intents", "state = 'garbage'", "1".to_owned()),
            ("intents", "binding_kind = '!'", "1".to_owned()),
            ("intents", "seq = -1", "1".to_owned()),
            ("intents", "seq = 9223372036854775807", "1".to_owned()),
            ("messages", "admitted_at = -1", "1".to_owned()),
            (
                "credentials",
                "expires_at = -1",
                format!("session_id = '{PAL}'"),
            ),
            ("sessions", "ended_at = -1", format!("session_id = '{PAL}'")),
        ] {
            for (who, method, p) in [
                ("operator", "member.terminate", stop_all()),
                ("operator", "member.terminate", remove_kid()),
                drive("driver_a", KID),
            ] {
                let case = format!("{table} {set} {at}: {method} {}", p["scope"]);
                let mut h = harness();
                with_work(&mut h);
                raw(&h)
                    .execute_batch(&format!(
                        "INSERT INTO intents (intent_id, swarm_id, seq, kind, member_id, generation,
                             origin, replay_key, state, lease_epoch, outcome_unknown, issued_at,
                             expires_at, exempt, binding_kind, depends_on, placement, has_part,
                             expected_session, expected_epoch, binding)
                         VALUES ('int_0123456789ABCDEFGHJKMNPQRS', '{SWARM}', 1, 'archive', 'pal',
                             1, 'remove', 'k', 'pending', 0, 0, {NOW}, {}, 1, 'paseo', '', '', 0,
                             '{PAL}', 1, (SELECT binding FROM sessions WHERE session_id = '{PAL}'))",
                        NOW + 86_400_000
                    ))
                    .unwrap();
                // Sound so far.
                let read = json!({"swarm_id": SWARM});
                let mut h = h.restart().unwrap();
                ok(&call(&mut h, "operator", "swarm.status", &read));
                if table == "sessions" {
                    damage(&h, PAL, set);
                } else {
                    let sql = format!("UPDATE {table} SET {set} WHERE {at}");
                    assert!(raw(&h).execute(&sql, []).unwrap() > 0, "{case}");
                }
                let mut h = h.restart().unwrap();
                let r = call(&mut h, "operator", "swarm.status", &read);
                assert_eq!(r.code(), Some("corrupt_store"), "{case}");
                // Another driver than the owner still learns nothing.
                if method == "session.end" {
                    let r = call(&mut h, "driver_b", method, &p);
                    assert_eq!(r.code(), Some("not_found"), "{case}");
                }
                let r = call(&mut h, who, method, &p);
                assert_eq!(r.code(), None, "{case}: {r:?}");
                assert!(end_of(&h, KID).is_some(), "{case}");
                assert_eq!(credentials(&h)[..2], ["revoked", "revoked"], "{case}");
                if p["scope"] == "stop_all" {
                    assert!(end_of(&h, PAL).is_some(), "{case}");
                    let live = "SELECT CAST(count(*) AS TEXT) FROM lineage
                                WHERE state <> 'terminated'";
                    assert_eq!(one(&h, live).as_deref(), Some("0"), "{case}");
                }
                // The Swarm stays marked.
                let r = call(&mut h, "operator", "swarm.status", &read);
                assert_eq!(r.code(), Some("corrupt_store"), "{case}");
            }
        }
    }

    /// A damaged lineage row says neither who is alive nor who is below whom, so no answer
    /// says that a member has ended.
    #[test]
    fn an_unreadable_member_stops_the_end_of_all() {
        let h = harness();
        let sql = "UPDATE lineage SET depth = -1 WHERE member_id = 'pal'";
        assert_eq!(raw(&h).execute(sql, []).unwrap(), 1);
        let mut h = h.restart().unwrap();
        for p in [stop_all(), remove_kid()] {
            let r = call(&mut h, "operator", "member.terminate", &p);
            assert_eq!(r.code(), Some("corrupt_store"));
        }
        assert_eq!(end_of(&h, KID), None);
    }
}
