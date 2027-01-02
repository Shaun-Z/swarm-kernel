//! H1-GROWTH-2: a session that ends or is replaced moves from one table to another (SPEC
//! §15.4), together with everything else that belongs to its end. Wherever that is stopped, the
//! ledger is as before, and the same request does it whole the next time. And what the tables of
//! current and past sessions and of used IDs say of each other must agree: each rule has its
//! own damage here.

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::operator::{Grant, GrantId, GrantKind};
    use swarm_kernel_core::traits::{Clock as _, WallMs};
    use swarm_kernel_proto::canonical::request_digest_bytes;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";

    fn call(h: &mut H, who: &str, method: &str, p: &Value) -> Result<Value, Value> {
        let c = h.caller(who).unwrap().on(ConnectionId(1));
        let r = h.call(&c, method, p);
        let raw: Value = serde_json::from_slice(&r.raw).unwrap();
        match r.ok() {
            Some(result) => Ok(Value::Object(result.clone())),
            None => Err(raw["error"].clone()),
        }
    }

    fn digest(c: &str) -> String {
        format!("sha256:{}", c.repeat(64))
    }

    /// `lead` has a session.
    fn only_lead(authority: &str) -> H {
        // Only with the extension does the kernel take a policy of a `native` Swarm.
        let echo: &[&str] = if authority == "native" {
            &["ext.paseo"]
        } else {
            &[]
        };
        authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": 1_700_000_000_000_u64},
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "boss", "grants": [{"capability": "swarm.spawn"},
                    {"capability": "team.message", "scope": "*"}]}],
                "members": [{"member_id": "lead", "role_id": "boss", "pool": "p"}],
                "concurrency": {"pools": {"p": 8}, "expiry_minutes": 30},
                "spawn_policy": {"auto_approve": true, "max_generated_members": 6,
                    "max_depth": 2, "allowed_pools": ["p"]}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM],
                    "capabilities": echo},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}},
            "authority": {SWARM: {"authority": authority, "native_mode": "off", "mode_revision": 1}},
            "sessions": [{"session_id": LEAD, "member_id": "lead", "driver_id": DRV, "epoch": 1}]
        }))
        .unwrap()
    }

    /// `lead` and the generated member `gen` have a session each.
    fn world() -> (H, Value) {
        let mut h = only_lead("kernel");
        let p = json!({"swarm_id": SWARM, "worker_generation": 1, "binding_kinds": ["paseo"],
            "operation_id": "att"});
        call(&mut h, "driver", "driver.attach", &p).unwrap();
        let lead = json!({"session_id": LEAD, "epoch": 1});
        let spawn = json!({"swarm_id": SWARM, "parent": lead, "member_id": "gen",
            "binding_kind": "paseo", "pool": "p", "grants": [], "replay_key": "gen",
            "request_digest": digest("a"), "launch_digest": digest("b"),
            "prompt_digest": digest("c"), "operation_id": "spawn"});
        call(&mut h, "driver", "member.spawn", &spawn).unwrap();
        let session = bind(&mut h, "first").1["session"].clone();
        let send = json!({"swarm_id": SWARM, "from": lead, "to": "gen", "thread_id": "t",
            "summary": "s", "body": "b", "idempotency_key": "m"});
        call(&mut h, "driver", "message.send", &send).unwrap();
        let issue = json!({"swarm_id": SWARM, "ceiling": [], "session": session});
        call(&mut h, "driver", "session.credential.issue", &issue).unwrap();
        (h, session)
    }

    fn to_bind(h: &mut H, name: &str) -> Value {
        let work = call(h, "driver", "driver.intents", &json!({"swarm_id": SWARM})).unwrap();
        json!({"swarm_id": SWARM, "member_id": "gen", "operation_id": name,
            "intent_id": work["intents"][0]["intent_id"],
            "binding": {"kind": "paseo", "handle": name}})
    }

    fn bind(h: &mut H, name: &str) -> (Value, Value) {
        let p = to_bind(h, name);
        let done = call(h, "driver", "session.bind", &p).unwrap();
        (p, done)
    }

    fn raw(h: &H) -> Connection {
        Connection::open(h.service.store().dir().unwrap().join("ledger.sqlite3")).unwrap()
    }

    /// Every row of every table.
    fn whole(h: &H) -> Vec<String> {
        let db = raw(h);
        let mut stmt = db
            .prepare("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name")
            .unwrap();
        let names: Vec<String> = stmt
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        let mut out = Vec::new();
        for name in names {
            let mut stmt = db.prepare(&format!("SELECT * FROM {name}")).unwrap();
            let n = stmt.column_count();
            let mut rows = stmt.query([]).unwrap();
            while let Some(r) = rows.next().unwrap() {
                let row: Vec<_> = (0..n).map(|i| r.get_ref(i).unwrap()).collect();
                out.push(format!("{name} {row:?}"));
            }
        }
        out
    }

    fn rows(h: &H, sql: &str) -> Vec<String> {
        let db = raw(h);
        let mut stmt = db.prepare(sql).unwrap();
        let rows = stmt.query_map([], |r| r.get(0)).unwrap();
        rows.map(Result::unwrap).collect()
    }

    /// Stops `method` at every step of SQLite in turn, each time in a new copy of the ledger.
    fn stopped_everywhere(who: &str, method: &str, past: &str, p: impl Fn(&mut H, Value) -> Value) {
        let (mut h, session) = world();
        let p = p(&mut h, session);
        let before = whole(&h);
        let ready = h.prepared().unwrap();
        // The change is there as a whole, and the same request says so.
        let moved = |mut h: H, at: u64| {
            let r = call(&mut h, who, method, &p);
            assert!(r.is_ok(), "{method}, step {at}: {r:?}");
            let sql = "SELECT epoch || ' ' || coalesce(end_reason, 'replaced') FROM past_sessions";
            assert_eq!(rows(&h, sql), [past], "{method}, step {at}");
            let live = rows(&h, "SELECT epoch || '' FROM sessions WHERE member = 'gen'");
            let now: &[&str] = if past == "1 replaced" { &["2"] } else { &[] };
            assert_eq!(live, now, "{method}, step {at}");
            let h = h.restart().unwrap();
            assert!(
                h.service.is_served(&SWARM.parse().unwrap()),
                "{method}, step {at}"
            );
        };
        let mut unchanged = 0_u64;
        for at in 1.. {
            let mut h = ready.copy().unwrap();
            let stop = h.service.store_mut().stop_at_step().unwrap();
            stop.store(at, Ordering::Relaxed);
            let r = call(&mut h, who, method, &p);
            let reached = stop.swap(0, Ordering::Relaxed) == 0;
            if whole(&h) == before {
                let e = r.expect_err("an answer without its change");
                assert_eq!(e["code"], "internal", "{method}, step {at}: {e}");
                unchanged = unchanged.wrapping_add(1);
            } else {
                // The step can also be the last one of the commit: then the answer is an error,
                // and the driver has to ask again.
                moved(h, at);
            }
            if !reached {
                break;
            }
        }
        println!("{method}: unchanged after {unchanged} of the stops");
        assert!(unchanged > 500, "{method}: {unchanged}");
    }

    #[test]
    fn a_stopped_end_moves_no_half_session() {
        stopped_everywhere("driver", "session.end", "1 exited", |_, session| {
            json!({"swarm_id": SWARM, "session": session, "reason": "exited",
                "operation_id": "end"})
        });
    }

    #[test]
    fn a_stopped_bind_moves_no_half_session() {
        stopped_everywhere("driver", "session.bind", "1 replaced", |h, session| {
            let ask = json!({"swarm_id": SWARM, "member_id": "gen", "expected_session": session,
                "replay_key": "again", "operation_id": "reset"});
            call(h, "operator", "member.reset", &ask).unwrap();
            to_bind(h, "second")
        });
    }

    #[test]
    fn a_stopped_termination_moves_no_half_session() {
        stopped_everywhere("operator", "member.terminate", "1 terminated", |_, _| {
            json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": "gen",
                "operation_id": "remove"})
        });
    }

    // ------------------------------------------------------------ rows that do not agree

    fn exec(h: &H, sql: &str) {
        let db = raw(h);
        db.execute_batch("PRAGMA ignore_check_constraints = ON; PRAGMA foreign_keys = OFF")
            .unwrap();
        db.execute_batch(sql)
            .unwrap_or_else(|e| panic!("{sql}: {e}"));
    }

    fn served(h: &H) -> bool {
        h.service.is_served(&SWARM.parse().unwrap())
    }

    /// Damage refuses the request, which changes nothing, and marks the Swarm.
    #[track_caller]
    fn refused(h: &mut H, who: &str, method: &str, p: &Value, case: &str) {
        let before = whole(h);
        let r = call(h, who, method, p);
        let e = r.expect_err(case);
        assert_eq!(e["code"], "corrupt_store", "{case}: {e}");
        assert!(whole(h) == before, "{case}: changed something");
        assert!(!served(h), "{case}: no mark");
    }

    fn reset(h: &mut H, session: &Value, name: &str) {
        let ask = json!({"swarm_id": SWARM, "member_id": "gen", "expected_session": session,
            "replay_key": name, "operation_id": format!("reset-{name}")});
        call(h, "operator", "member.reset", &ask).unwrap();
    }

    /// `gen` has a session that was replaced and the current one, the second value.
    fn renewed() -> (H, Value) {
        let (mut h, session) = world();
        reset(&mut h, &session, "again");
        let now = bind(&mut h, "second").1["session"].clone();
        assert_eq!(now["epoch"], 2);
        (h, now)
    }

    fn from(session: &Value) -> Value {
        json!({"swarm_id": SWARM, "from": session, "to": "lead", "thread_id": "t",
            "summary": "s", "body": "b", "idempotency_key": "from-gen"})
    }

    fn terminate(scope: &str) -> Value {
        json!({"swarm_id": SWARM, "scope": scope, "target_member_id": "gen",
            "operation_id": "remove"})
    }

    /// Another row for `$table` like the one that `filter` selects, with other values.
    fn copied(
        table: &str,
        from: &str,
        filter: &str,
        id: &str,
        member: &str,
        epoch: &str,
    ) -> String {
        let (columns, end) = match table {
            "sessions" => ("", ""),
            _ => (", ended_at, end_reason", ", 5, 'exited'"),
        };
        format!(
            "INSERT INTO {table} (session_id, swarm_id, member, epoch, driver, binding,
                 suspended{columns})
             SELECT {id}, swarm_id, {member}, {epoch}, driver, binding, suspended{end}
             FROM {from} WHERE {filter}"
        )
    }

    const OTHER_ID: &str = "'sess_7123456789ABCDEFGHJKMNPQRS'";

    /// The next epoch follows from the current session, the last one that is over and
    /// `last_epoch`. When one of them differs, no session is bound, and the log says which.
    #[test]
    fn no_session_is_bound_where_the_epochs_differ() {
        for sql in [
            "UPDATE used_members SET last_epoch = 1 WHERE member_id = 'gen'",
            "UPDATE used_members SET last_epoch = 3 WHERE member_id = 'gen'",
            "UPDATE past_sessions SET epoch = 2",
            "UPDATE past_sessions SET epoch = 3",
        ] {
            let (mut h, session) = renewed();
            reset(&mut h, &session, "third");
            let p = to_bind(&mut h, "third");
            exec(&h, sql);
            h.take_notes();
            refused(&mut h, "driver", "session.bind", &p, sql);
            let said = h.take_notes().join("\n");
            let line = "the stored session epochs of member gen do not agree";
            // One that is current and over at once is found before.
            assert_eq!(
                said.contains(line),
                !sql.ends_with("epoch = 2"),
                "{sql}: {said}"
            );
            let mut h = h.restart().unwrap();
            assert!(!served(&h), "{sql}");
            let said = h.service.store_mut().take_start_notes().join("\n");
            assert!(said.contains(line), "{sql}: {said}");
        }
    }

    /// Only the start sees that a session in the middle is lost, or that two members have one
    /// session ID.
    #[test]
    fn the_start_compares_all_sessions_of_a_member() {
        for (sql, line) in [
            (
                "DELETE FROM past_sessions".to_owned(),
                "(stored sessions: 1)",
            ),
            (
                format!("UPDATE past_sessions SET session_id = '{LEAD}'"),
                "a session ID is stored twice",
            ),
        ] {
            let (h, _) = renewed();
            exec(&h, &sql);
            let mut h = h.restart().unwrap();
            assert!(!served(&h), "{sql}");
            let said = h.service.store_mut().take_start_notes().join("\n");
            assert!(said.contains(line), "{sql}: {said}");
        }
    }

    /// The current session is lost: the last one that is left was replaced. That says enough,
    /// also when `last_epoch` is as old as the rows.
    #[test]
    fn a_replaced_session_is_never_the_latest() {
        for last in [2, 1] {
            let (mut h, _) = renewed();
            exec(&h, "DELETE FROM sessions WHERE member = 'gen'");
            let sql = "UPDATE used_members SET last_epoch";
            exec(&h, &format!("{sql} = {last} WHERE member_id = 'gen'"));
            let mut p = terminate("one");
            p["actor"] = json!({"session_id": LEAD, "epoch": 1});
            refused(
                &mut h,
                "driver",
                "member.terminate",
                &p,
                &format!("last {last}"),
            );
        }
    }

    /// Two rows for one past session, or for one epoch: none is taken for the right one.
    #[test]
    fn no_past_row_of_two_is_taken() {
        let (mut h, _) = renewed();
        let old = rows(&h, "SELECT session_id FROM past_sessions").remove(0);
        exec(
            &h,
            &copied(
                "past_sessions",
                "past_sessions",
                "TRUE",
                "session_id",
                "'lead'",
                "7",
            ),
        );
        let p = json!({"swarm_id": SWARM, "session": {"session_id": old, "epoch": 1},
            "reason": "exited", "operation_id": "end"});
        refused(&mut h, "driver", "session.end", &p, "one ID");

        let (mut h, _) = renewed();
        let now = now_of(&h);
        reset(&mut h, &now, "third");
        let p = to_bind(&mut h, "third");
        exec(
            &h,
            &copied(
                "past_sessions",
                "past_sessions",
                "TRUE",
                OTHER_ID,
                "member",
                "epoch",
            ),
        );
        refused(&mut h, "driver", "session.bind", &p, "one epoch");
    }

    /// The current session of `gen`.
    fn now_of(h: &H) -> Value {
        let id = rows(h, "SELECT session_id FROM sessions WHERE member = 'gen'").remove(0);
        let epoch = rows(h, "SELECT epoch || '' FROM sessions WHERE member = 'gen'").remove(0);
        json!({"session_id": id, "epoch": epoch.parse::<u64>().unwrap()})
    }

    /// A session that is current and over at once, by its ID or by its member and epoch, gives
    /// no power. What only takes power away ends it, and marks the Swarm.
    #[test]
    fn a_session_that_is_also_over_only_ends() {
        let gen_row = "member = 'gen'";
        for (case, sql) in [
            (
                "ID",
                copied(
                    "past_sessions",
                    "sessions",
                    gen_row,
                    "session_id",
                    "'x'",
                    "9",
                ),
            ),
            (
                "epoch",
                copied(
                    "past_sessions",
                    "sessions",
                    gen_row,
                    OTHER_ID,
                    "member",
                    "epoch",
                ),
            ),
        ] {
            let (mut h, session) = world();
            exec(&h, &sql);
            refused(&mut h, "driver", "message.send", &from(&session), case);
            let (mut h, _) = world();
            exec(&h, &sql);
            let mut p = terminate("one");
            p["actor"] = json!({"session_id": LEAD, "epoch": 1});
            refused(&mut h, "driver", "member.terminate", &p, case);
            let (mut h, _) = world();
            exec(&h, &sql);
            call(&mut h, "operator", "member.terminate", &terminate("remove")).unwrap();
            let live = "SELECT session_id FROM sessions WHERE member = 'gen'";
            assert_eq!(rows(&h, live), [""; 0], "{case}");
            assert!(!served(&h), "{case}: no mark");
        }
    }

    /// Nothing says which of two current sessions of a member counts.
    #[test]
    fn no_current_row_of_two_gives_power() {
        let (mut h, session) = world();
        exec(
            &h,
            &copied(
                "sessions",
                "sessions",
                "member = 'gen'",
                OTHER_ID,
                "member",
                "3",
            ),
        );
        refused(&mut h, "driver", "message.send", &from(&session), "two");
    }

    /// The whole row moves.
    #[test]
    fn a_session_keeps_its_suspension_when_it_ends() {
        let (mut h, session) = world();
        exec(&h, "UPDATE sessions SET suspended = 5 WHERE member = 'gen'");
        let p = json!({"swarm_id": SWARM, "session": session, "reason": "exited",
            "operation_id": "end"});
        call(&mut h, "driver", "session.end", &p).unwrap();
        assert_eq!(rows(&h, "SELECT suspended || '' FROM past_sessions"), ["5"]);
    }

    /// The entry of the only past session in `index` says `value` for `column`, while the row
    /// has another value.
    fn entry_differs(h: &H, index: &str, column: &str, value: &str) {
        let db = raw(h);
        let columns = format!("SELECT group_concat(name) FROM pragma_index_info('{index}')");
        let columns: String = db.query_row(&columns, [], |r| r.get(0)).unwrap();
        let root = |name: &str| -> i64 {
            let sql = "SELECT rootpage FROM sqlite_schema WHERE name = ?1";
            db.query_row(sql, [name], |r| r.get(0)).unwrap()
        };
        // The row is written back while a helper table stands for the index.
        db.execute_batch(&format!(
            "CREATE TABLE kept AS SELECT {column} AS v FROM past_sessions;
             UPDATE past_sessions SET {column} = {value};
             CREATE TABLE helper ({columns}, UNIQUE ({columns}));
             INSERT INTO helper (rowid, {columns}) SELECT rowid, {columns} FROM past_sessions"
        ))
        .unwrap();
        let (own, other) = (root(index), root("sqlite_autoindex_helper_1"));
        drop(db);
        let point = |to: i64| {
            let db = raw(h);
            let version = "PRAGMA schema_version";
            let version: i64 = db.query_row(version, [], |r| r.get(0)).unwrap();
            db.execute_batch(&format!(
                "PRAGMA writable_schema = ON;
                 UPDATE sqlite_schema SET rootpage = {to} WHERE name = '{index}';
                 PRAGMA schema_version = {}",
                version.wrapping_add(1)
            ))
            .unwrap();
        };
        point(other);
        exec(
            h,
            &format!("UPDATE past_sessions SET {column} = (SELECT v FROM kept)"),
        );
        point(own);
        exec(h, "DROP TABLE helper; DROP TABLE kept");
    }

    /// An index only names a row. What the row says itself decides.
    #[test]
    fn a_past_row_that_an_index_names_is_compared() {
        let (mut h, _) = renewed();
        entry_differs(&h, "past_sessions_by_id", "session_id", OTHER_ID);
        let id = OTHER_ID.trim_matches('\'');
        let p = json!({"swarm_id": SWARM, "session": {"session_id": id, "epoch": 1},
            "reason": "exited", "operation_id": "end"});
        let before = whole(&h);
        // Nobody has a session with this ID, whatever the entry says.
        let e = call(&mut h, "driver", "session.end", &p).unwrap_err();
        assert_eq!(e["code"], "not_found", "{e}");
        assert!(whole(&h) == before);
        let mut h = h.restart().unwrap();
        assert!(!served(&h));
        let said = h.service.store_mut().take_start_notes().join("\n");
        assert!(
            said.contains("the index past_sessions_by_id does not have the rows"),
            "{said}"
        );

        // A row of somebody else at the place of `gen`'s first session.
        let (mut h, _) = renewed();
        let now = now_of(&h);
        reset(&mut h, &now, "third");
        let p = to_bind(&mut h, "third");
        exec(&h, "UPDATE past_sessions SET member = 'lead'");
        entry_differs(&h, "past_sessions_by_member", "member", "'gen'");
        refused(&mut h, "driver", "session.bind", &p, "member");
    }

    // ------------------------------------------------------------ used IDs

    /// The operator's approval of one request (SPEC §12.4).
    fn approve(h: &mut H, method: &str, p: &Value) {
        let at = h.clock.wall();
        let grant = Grant {
            grant_id: GrantId::from_bytes([7; 32]),
            principal: OP.parse().unwrap(),
            node: h.node,
            instance: h.service.config().kernel_instance.unwrap(),
            kind: GrantKind::Operation,
            method: method.to_owned(),
            swarm: Some(SWARM.parse().unwrap()),
            operation_id: Some(p["operation_id"].as_str().unwrap().parse().unwrap()),
            request_digest: Some(request_digest_bytes(method, p.as_object().unwrap()).unwrap()),
            facts_digest: Some(h.facts_digest(method, p)),
            issued_at: at,
            expires_at: WallMs(at.0.wrapping_add(300_000)),
            consumed_at: None,
        };
        h.service.store_mut().seed_grant(&grant).unwrap();
    }

    /// A policy that gives the ID of an ended member again goes by the start (SPEC §15.11):
    /// also by the records of other members and by the sessions that are over.
    #[test]
    fn a_used_id_is_not_given_again_beside_damage() {
        for sql in [
            "",
            "UPDATE used_members SET restored = -1 WHERE member_id = 'lead'",
            "UPDATE used_members SET last_epoch = 2 WHERE member_id = 'lead'",
            "UPDATE past_sessions SET end_reason = 'x'",
        ] {
            let (mut h, _) = world();
            call(&mut h, "operator", "member.terminate", &terminate("remove")).unwrap();
            let get = json!({"swarm_id": SWARM});
            let mut now = call(&mut h, "operator", "policy.get", &get).unwrap();
            let again = json!({"member_id": "gen", "role_id": "boss", "pool": "p"});
            now["policy"]["members"].as_array_mut().unwrap().push(again);
            let p = json!({"swarm_id": SWARM, "expected_revision": now["revision"],
                "digest": digest("d"), "policy": now["policy"], "operation_id": "again",
                "plan": []});
            approve(&mut h, "policy.commit", &p);
            exec(&h, sql);
            if sql.is_empty() {
                call(&mut h, "operator", "policy.commit", &p).unwrap();
            } else {
                refused(&mut h, "operator", "policy.commit", &p, sql);
            }
        }
    }

    /// Changes the key of one used ID on the disk, so that a search misses a sound one: its name.
    fn hidden_name(h: &H) -> String {
        exec(
            h,
            &format!(
                "WITH RECURSIVE n (i) AS (SELECT 10 UNION ALL SELECT i + 1 FROM n WHERE i < 40)
                 INSERT INTO used_members SELECT '{SWARM}', 'n' || i, '[]', NULL, 0 FROM n"
            ),
        );
        let busy = "PRAGMA wal_checkpoint(TRUNCATE)";
        assert_eq!(raw(h).query_row(busy, [], |r| r.get(0)), Ok(0));
        let file = h.service.store().dir().unwrap().join("ledger.sqlite3");
        let mut hidden = Vec::new();
        for i in 10..=40 {
            let mut bytes = std::fs::read(&file).unwrap();
            let sound = bytes.clone();
            let key = format!("n{i}{SWARM}").into_bytes();
            let at = bytes.windows(key.len()).position(|w| w == key).unwrap();
            bytes[at] = b'z';
            std::fs::write(&file, &bytes).unwrap();
            let sql = "SELECT u.member_id FROM used_members AS u WHERE NOT EXISTS
                (SELECT 1 FROM used_members AS f
                 WHERE f.member_id = u.member_id AND f.swarm_id = u.swarm_id)";
            hidden = rows(h, sql);
            hidden.retain(|n| n.starts_with('n'));
            if !hidden.is_empty() {
                break;
            }
            std::fs::write(&file, &sound).unwrap();
        }
        // So that no connection goes on with pages that it has read.
        exec(h, "UPDATE swarms SET swarm_id = swarm_id");
        hidden.remove(0)
    }

    /// One key that is changed on the disk hides sound rows from a search. Their names are not
    /// free all the same: neither for a spawn nor, while the Swarm is `native` and its policy is
    /// not compared with anything else, for a policy.
    #[test]
    fn a_name_that_the_key_does_not_find_is_not_free() {
        let (mut h, _) = world();
        let name = hidden_name(&h);
        let spawn = json!({"swarm_id": SWARM, "parent": {"session_id": LEAD, "epoch": 1},
            "member_id": name, "binding_kind": "paseo", "pool": "p", "grants": [],
            "replay_key": "h", "request_digest": digest("a"), "launch_digest": digest("b"),
            "prompt_digest": digest("c"), "operation_id": "spawn-h"});
        refused(&mut h, "driver", "member.spawn", &spawn, &name);

        let mut h = only_lead("native");
        let name = hidden_name(&h);
        let mut now = call(
            &mut h,
            "operator",
            "policy.get",
            &json!({"swarm_id": SWARM}),
        )
        .unwrap();
        let new = json!({"member_id": name, "role_id": "boss", "pool": "p"});
        now["policy"]["members"].as_array_mut().unwrap().push(new);
        let p = json!({"swarm_id": SWARM, "expected_revision": now["revision"],
            "digest": digest("d"), "policy": now["policy"], "operation_id": "new"});
        approve(&mut h, "policy.commit", &p);
        refused(&mut h, "operator", "policy.commit", &p, &name);
    }
}
