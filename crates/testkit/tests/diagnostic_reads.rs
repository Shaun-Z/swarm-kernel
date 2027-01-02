//! `audit.list` and `credential.list` (SPEC §7.1, §15.11): no damaged value is shown or hides a
//! row, nothing that they meet changes anything, their pages hold while others write, and a page
//! costs the same in a large ledger. Without Paseo.

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)] // small numbers of the test itself
mod tests {
    use std::collections::BTreeSet;
    use std::sync::atomic::Ordering;
    use std::time::Instant;

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::credential::CredentialStore as _;
    use swarm_kernel_core::traits::{Clock as _, Damage, DamageStore as _, WallMs, Whose};
    use swarm_kernel_proto::b64;
    use swarm_kernel_proto::preauth::TokenVerifier as _;
    use swarm_kernel_server::auth::PrincipalVerifier;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::{Shown, SqliteStore};
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, Response};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
    const OTHER: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const HOUR: u64 = 3_600_000;
    /// What somebody could have pasted into a wrong column.
    const PASTED: &str = "S3cretS3cretS3cretS3cretS3cretS3cretS3cret0";

    type H = Harness<SqliteStore>;

    fn fixture(frame: usize) -> Value {
        let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
        json!({
            "clock": {"now_utc_ms": NOW},
            "config": {"max_frame": frame},
            "policy": {"format": 2, "roles": [{"role_id": "plain"}],
                "members": [{"member_id": "alice", "role_id": "plain"},
                    {"member_id": "bob", "role_id": "plain"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "outsider": {"kind": "operator", "id": "op_1123456789ABCDEFGHJKMNPQRS",
                    "scopes": [OTHER]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}},
            "authority": {SWARM: kernel, OTHER: kernel},
            "sessions": [
                {"session_id": ALICE, "member_id": "alice", "driver_id": DRV, "epoch": 1},
                {"session_id": BOB, "member_id": "bob", "driver_id": DRV, "epoch": 1}]
        })
    }

    fn harness<S: FixtureStore>(frame: usize) -> Harness<S> {
        harness_of(&fixture(frame))
    }

    fn harness_of<S: FixtureStore>(fixture: &Value) -> Harness<S> {
        let mut h = authority_harness::<S>(fixture).unwrap();
        // One driver for the whole test, so that its attachment stays.
        let p = json!({"swarm_id": SWARM, "worker_generation": 1, "binding_kinds": ["paseo"],
            "operation_id": "attach"});
        assert!(driver(&mut h, "driver.attach", &p).ok().is_some());
        h
    }

    fn driver<S: FixtureStore>(h: &mut Harness<S>, method: &str, p: &Value) -> Response {
        let c = h.caller("driver").unwrap();
        let c = c.on(ConnectionId(1));
        h.call(&c, method, p)
    }

    /// A credential for `session`: its ID and its token.
    fn issue<S: FixtureStore>(h: &mut Harness<S>, session: &str, ttl: u64) -> (String, [u8; 32]) {
        let p = json!({"swarm_id": SWARM, "session": {"session_id": session, "epoch": 1},
            "ttl_ms": ttl});
        let r = driver(h, "session.credential.issue", &p);
        let r = r.ok().unwrap_or_else(|| panic!("{r:?}"));
        let text = |k: &str| r[k].as_str().unwrap().to_owned();
        (
            text("credential_id"),
            b64::decode_32(&text("token")).unwrap(),
        )
    }

    /// The answer to a read of the operator, which has to leave everything as it is and to fill
    /// no more than a frame.
    fn read<S: FixtureStore>(h: &mut Harness<S>, method: &str, p: &Value) -> Value {
        let op = h.caller("operator").unwrap();
        let before = h.service.store().snapshot_text();
        drop(h.take_notes());
        let r = h.call(&op, method, p);
        let raw = String::from_utf8(r.raw.clone()).unwrap();
        assert!(r.events.is_empty(), "{method} {:?}", r.events);
        let notes = h.take_notes();
        assert!(notes.is_empty(), "{method} {notes:?}");
        assert!(
            before == h.service.store().snapshot_text(),
            "{method} wrote"
        );
        assert!(raw.len() <= h.service.config().max_frame, "{}", raw.len());
        assert!(!raw.contains("S3cret"), "{method}: {raw}");
        Value::Object(
            r.ok()
                .unwrap_or_else(|| panic!("{method} {p}: {r:?}"))
                .clone(),
        )
    }

    /// Every entry, page by page.
    fn pages<S: FixtureStore>(
        h: &mut Harness<S>,
        method: &str,
        p: &Value,
        mut between: impl FnMut(&mut Harness<S>),
    ) -> Vec<Value> {
        let mut p = p.clone();
        let mut out = Vec::new();
        loop {
            let page = read(h, method, &p);
            let key = if method == "audit.list" {
                "entries"
            } else {
                "credentials"
            };
            let entries = page[key].as_array().unwrap();
            assert!(!entries.is_empty() || page.get("next_cursor").is_none());
            out.extend(entries.iter().cloned());
            match page.get("next_cursor") {
                Some(c) => p["cursor"] = c.clone(),
                None => return out,
            }
            between(h);
        }
    }

    fn raw(h: &H) -> Connection {
        let c = Connection::open(h.service.store().dir().unwrap().join("ledger.sqlite3")).unwrap();
        c.execute_batch(
            "PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON;
             PRAGMA synchronous = OFF",
        )
        .unwrap();
        c
    }

    /// `table` takes any value in every column from now on, as after damage of the file.
    fn loosen(h: &H, table: &str) {
        let db = raw(h);
        let version: i64 = db
            .query_row("PRAGMA schema_version", [], |r| r.get(0))
            .unwrap();
        db.execute_batch(&format!(
            "DROP TRIGGER audit_no_update;
             PRAGMA writable_schema = ON;
             UPDATE sqlite_schema SET sql = replace(replace(replace(replace(sql,
                 'TEXT NOT NULL', 'TEXT'), 'INTEGER NOT NULL', 'INTEGER'),
                 'BLOB NOT NULL', 'BLOB'), ') STRICT', ')')
             WHERE name = '{table}';
             PRAGMA schema_version = {}",
            version.wrapping_add(2)
        ))
        .unwrap();
    }

    fn is_marked(h: &mut H) -> bool {
        let op = h.caller("operator").unwrap();
        let r = h.call(&op, "swarm.status", &json!({"swarm_id": SWARM}));
        r.code() == Some("corrupt_store")
    }

    /// Marks the Swarm by damage that no list of this file reads.
    fn mark(h: &mut H) {
        raw(h)
            .execute(
                "UPDATE swarm_authority SET authority = 'x' WHERE swarm_id = ?1",
                [SWARM],
            )
            .unwrap();
        assert!(is_marked(h));
    }

    /// A text of every kind that is wrong in most columns.
    fn bad_values() -> Vec<String> {
        vec![
            "NULL".into(),
            "-1".into(),
            "1.5".into(),
            "''".into(),
            "9223372036854775807".into(),
            format!("'{PASTED}'"),
            format!("x'{}'", "ff".repeat(40)),
            format!("CAST('{PASTED}' AS BLOB)"),
            "CAST(x'ff53336372657400' AS TEXT)".into(),
            format!(
                "'{PASTED}' || char(27, 10, 0, 8238) || replace(hex(zeroblob(51200)), '0', 'S3cret')"
            ),
        ]
    }

    #[test]
    fn no_damaged_event_is_shown_as_it_is_or_hides_another() {
        for marked in [false, true] {
            let mut h = harness::<SqliteStore>(16_384);
            loosen(&h, "audit");
            let insert = "INSERT INTO audit (at, swarm, delivery_id, kind, actor, detail) VALUES ";
            for (n, swarm) in [(1, SWARM), (2, SWARM), (3, OTHER), (4, SWARM)] {
                let row = format!(
                    "({}, '{swarm}', 'dlv_0123456789ABCDEFGHJKMNPQRS', 'message.admitted',
                     '{DRV}', 'row {n}')",
                    NOW + n
                );
                raw(&h).execute(&format!("{insert}{row}"), []).unwrap();
            }
            if marked {
                mark(&mut h);
            }
            let ask = json!({"swarm_id": SWARM, "limit": 3});
            let sound = read(&mut h, "audit.list", &ask)["entries"].clone();
            assert_eq!(sound[1]["detail"], "row 2");
            let id: i64 = raw(&h)
                .query_row("SELECT id FROM audit WHERE detail = 'row 2'", [], |r| {
                    r.get(0)
                })
                .unwrap();
            let set = |h: &H, column: &str, to: &str| {
                let sql = format!("UPDATE audit SET {column} = {to} WHERE id = {id}");
                assert_eq!(raw(h).execute(&sql, []).unwrap(), 1);
            };
            let fields = [
                ("at", "at_ms"),
                ("kind", "kind"),
                ("actor", "actor"),
                ("detail", "detail"),
                ("delivery_id", "delivery_id"),
                ("swarm", "swarm_id"),
            ];
            for (column, field) in fields {
                for bad in bad_values() {
                    let was = match column {
                        "at" => (NOW + 2).to_string(),
                        "swarm" => format!("'{SWARM}'"),
                        "detail" => "'row 2'".into(),
                        _ => format!("'{}'", sound[1][field].as_str().unwrap()),
                    };
                    // Any text is a detail, and an event can have no delivery.
                    let fits = match column {
                        "detail" => bad != "NULL" && !bad.contains("x'") && !bad.ends_with("BLOB)"),
                        "delivery_id" => bad == "NULL",
                        _ => false,
                    };
                    if fits && bad.contains(PASTED) {
                        continue;
                    }
                    set(&h, column, &bad);
                    let now = read(&mut h, "audit.list", &ask)["entries"].clone();
                    assert_eq!(now[0], sound[0], "{column} {bad}");
                    if column == "swarm" {
                        // It is in no list, and the one behind it takes its place.
                        assert_eq!(now[1], sound[2], "{bad}");
                    } else {
                        let mut want = sound[1].clone();
                        let want = want.as_object_mut().unwrap();
                        want.remove(field);
                        if column == "detail" && fits {
                            let text = format!("SELECT CAST({bad} AS TEXT)");
                            let text: String = raw(&h).query_row(&text, [], |r| r.get(0)).unwrap();
                            want.insert("detail".into(), json!(text));
                        } else if !fits {
                            want.insert("damaged".into(), json!([field]));
                        }
                        assert_eq!(now[1], json!(want), "{column} {bad}");
                        assert_eq!(now[2], sound[2], "{column} {bad}");
                    }
                    set(&h, column, &was);
                }
            }
            assert_eq!(read(&mut h, "audit.list", &ask)["entries"], sound);
            assert_eq!(is_marked(&mut h), marked);
        }
    }

    #[test]
    fn a_long_detail_ends_at_a_character_and_every_page_fits() {
        let mut h = harness::<SqliteStore>(16_384);
        for (n, c) in ["a", "ä", "\u{1f600}", "\u{1}", "\"", "x\u{1f600}"]
            .iter()
            .enumerate()
        {
            for times in [1, 2047, 2048, 2049, 60_000] {
                raw(&h)
                    .execute(
                        "INSERT INTO audit (at, swarm, kind, actor, detail)
                         VALUES (?1, ?2, 'policy.committed', 'kernel', ?3)",
                        (i64::try_from(NOW).unwrap(), SWARM, c.repeat(times)),
                    )
                    .unwrap();
            }
            let all = pages(
                &mut h,
                "audit.list",
                &json!({"swarm_id": SWARM, "limit": 200}),
                |_| {},
            );
            assert_eq!(all.len(), 1 + (n + 1) * 5);
            for (e, times) in all.iter().zip([60_000usize, 2049, 2048, 2047, 1]) {
                let shown = e["detail"].as_str().unwrap();
                let whole = c.repeat(times);
                assert!(whole.starts_with(shown));
                let cut = whole.len() > 2048;
                assert_eq!(e.get("detail_truncated"), cut.then_some(&json!(true)));
                if cut {
                    assert!(shown.len() <= 2048 && shown.len() > 2044, "{}", shown.len());
                } else {
                    assert_eq!(shown, whole);
                }
            }
        }
    }

    /// Whether somebody with the token gets in now.
    fn gets_in<S: FixtureStore>(h: &Harness<S>, token: &[u8; 32]) -> bool {
        let now = h.clock.wall();
        let login = PrincipalVerifier::new(h.service.store())
            .at(now)
            .verify(token);
        login.is_some()
    }

    #[test]
    fn no_damaged_credential_is_shown_as_it_is_or_hides_another() {
        for marked in [false, true] {
            let mut h = harness::<SqliteStore>(16_384);
            let made = [ALICE, BOB, ALICE].map(|s| issue(&mut h, s, HOUR));
            loosen(&h, "credentials");
            if marked {
                mark(&mut h);
            }
            let ask = json!({"swarm_id": SWARM, "all": true});
            let sound = read(&mut h, "credential.list", &ask)["credentials"].clone();
            assert_eq!(sound.as_array().unwrap().len(), 3);
            for (e, (id, token)) in sound.as_array().unwrap().iter().zip(&made) {
                assert_eq!(e["credential_id"], id.as_str());
                assert_eq!(e["usable"], !marked);
                assert!(gets_in(&h, token) || marked);
            }
            let keep = "CREATE TABLE IF NOT EXISTS kept AS SELECT rowid AS n, * FROM credentials";
            raw(&h).execute_batch(keep).unwrap();
            let fields = [
                ("credential_id", "credential_id"),
                ("swarm_id", ""),
                ("member", "member_id"),
                ("session_id", "session_id"),
                ("epoch", "epoch"),
                ("ceiling", "ceiling"),
                ("issued_by", "issued_by"),
                ("issued_at", "issued_at_ms"),
                ("expires_at", "expires_at_ms"),
                ("token_hash", "token_hash"),
                ("state", "state"),
                ("state_at", "state"),
                ("end_cause", "state"),
            ];
            for (column, field) in fields {
                for bad in bad_values() {
                    // What a sound row has there too.
                    if matches!(column, "state_at" | "end_cause") && bad == "NULL" {
                        continue;
                    }
                    let set = format!("UPDATE credentials SET {column} = {bad} WHERE rowid = 2");
                    assert_eq!(raw(&h).execute(&set, []).unwrap(), 1);
                    // Without `all` it is what is stored as live. A time that cannot be read
                    // does not hide it.
                    let live = read(&mut h, "credential.list", &json!({"swarm_id": SWARM}));
                    let live = live["credentials"].as_array().unwrap();
                    let gone = matches!(column, "swarm_id" | "state");
                    assert_eq!(live.len(), if gone { 2 } else { 3 }, "{column} {bad}");
                    let now = read(&mut h, "credential.list", &ask)["credentials"].clone();
                    let now = now.as_array().unwrap();
                    assert!(gone || live == now, "{column} {bad}");
                    let at = format!("{column} {bad} {now:?}");
                    assert_eq!(now[0], sound[0], "{at}");
                    assert_eq!(now.last().unwrap(), &sound[2], "{at}");
                    // A state that is none at all is in no index (SPEC §7.1).
                    let hidden = column == "swarm_id" || (column == "state" && bad == "NULL");
                    assert_eq!(now.len(), if hidden { 2 } else { 3 }, "{at}");
                    if !hidden {
                        let e = &now[1];
                        let named: Vec<&str> = (e["damaged"].as_array().into_iter().flatten())
                            .map(|f| f.as_str().unwrap())
                            .collect();
                        assert!(named.contains(&field), "{at}");
                        assert_eq!(e["usable"], false, "{at}");
                        for f in named
                            .iter()
                            .filter(|f| !matches!(**f, "session_id" | "epoch"))
                        {
                            assert!(e.get(*f).is_none(), "{at}");
                        }
                        for (f, was) in sound[1].as_object().unwrap() {
                            if !named.contains(&f.as_str())
                                && !matches!(f.as_str(), "session" | "usable")
                            {
                                assert_eq!(&e[f], was, "{f} {at}");
                            }
                        }
                    }
                    let back = format!(
                        "UPDATE credentials SET {column} = (SELECT {column} FROM kept WHERE n = 2)
                         WHERE rowid = 2"
                    );
                    raw(&h).execute(&back, []).unwrap();
                }
            }
            assert_eq!(read(&mut h, "credential.list", &ask)["credentials"], sound);
            assert_eq!(is_marked(&mut h), marked);
        }
    }

    /// The rows that a credential rests on: with each of them damaged `usable` says what a login
    /// meets, and the read marks nothing.
    #[test]
    fn usable_is_what_a_login_meets() {
        let changes = [
            "SELECT 1",
            "UPDATE credentials SET state = 'revoked', state_at = 5, end_cause = 'revoked'",
            "UPDATE credentials SET state = 'expired', state_at = 5",
            "UPDATE credentials SET ceiling = CAST('x' AS BLOB)",
            "UPDATE credentials SET ceiling = CAST('[]' AS BLOB)",
            "UPDATE sessions SET epoch = 2",
            "UPDATE sessions SET driver = 'x'",
            "DELETE FROM sessions",
            "UPDATE principals SET revoked = 1 WHERE principal_id LIKE 'drv%'",
            "DELETE FROM principals WHERE principal_id LIKE 'drv%'",
            "DELETE FROM grants WHERE principal LIKE 'drv%'",
            "UPDATE swarm_authority SET authority = 'native'",
            "UPDATE swarm_authority SET authority = 'x'",
            "DELETE FROM swarm_authority",
            "UPDATE policies SET policy = CAST('x' AS BLOB)",
            "DELETE FROM policies",
        ];
        let (mut in_, mut out) = (0, 0);
        for change in changes {
            let mut h = harness::<SqliteStore>(65_536);
            let (_, token) = issue(&mut h, ALICE, HOUR);
            raw(&h)
                .execute_batch(change)
                .unwrap_or_else(|e| panic!("{change}: {e}"));
            let list = read(
                &mut h,
                "credential.list",
                &json!({"swarm_id": SWARM, "all": true}),
            );
            let usable = list["credentials"][0]["usable"].as_bool().unwrap();
            // A login, and what the service then asks before the connection begins.
            let verified = PrincipalVerifier::new(h.service.store())
                .at(h.clock.wall())
                .verify(&token);
            let admitted = verified.is_some_and(|login| {
                let id = login.principal.id.parse().unwrap();
                let mut c = Caller::session(id, SWARM.parse().unwrap()).on(ConnectionId(7));
                c.credential_epoch = Some(1);
                h.call(&c, "session.info", &json!({})).ok().is_some()
            });
            assert_eq!(usable, admitted, "{change}: {list}");
            *(if usable { &mut in_ } else { &mut out }) += 1;
        }
        assert!(in_ >= 1 && out >= 10, "{in_} {out}");
    }

    /// Any text has the form of the name of a member, also a token. So the name of a credential is
    /// shown only when its session says it, or, without a readable one, when the Swarm used it.
    #[test]
    fn a_member_that_nothing_confirms_is_not_shown() {
        let lost = "sess_7ZZZZZZZZZZZZZZZZZZZZZZZZZ";
        for (session, member, shown) in [
            (ALICE, "alice", true),
            (ALICE, "bob", false),
            (ALICE, PASTED, false),
            (lost, "alice", true),
            (lost, "nobody", false),
            (lost, PASTED, false),
            ("no session", "alice", true),
            ("no session", PASTED, false),
        ] {
            let mut h = harness::<SqliteStore>(16_384);
            issue(&mut h, ALICE, HOUR);
            raw(&h)
                .execute(
                    "UPDATE credentials SET session_id = ?1, member = ?2",
                    [session, member],
                )
                .unwrap();
            let p = json!({"swarm_id": SWARM, "all": true});
            let list = read(&mut h, "credential.list", &p);
            let e = &list["credentials"][0];
            let store = h.service.store();
            let all = Shown {
                swarm: None,
                issuer: None,
                all: true,
                now: WallMs(NOW),
            };
            let offline = store.show_credentials(&all).unwrap().remove(0);
            let named = (e["damaged"].as_array().into_iter().flatten()).any(|f| f == "member_id");
            assert_eq!(
                e.get("member_id").is_some(),
                shown,
                "{session} {member} {e}"
            );
            assert_eq!(named, !shown, "{session} {member} {e}");
            assert_eq!(offline.member.is_some(), shown, "{session} {member}");
        }
    }

    /// The character that the end of a long detail divides is checked too.
    #[test]
    fn a_detail_that_ends_in_no_character_is_damaged() {
        for (before, tail, good) in [
            (2_047, "C3A9", true),
            (2_047, "F041", false),
            (2_047, "F0", false),
            (2_046, "F09F41", false),
            (2_045, "F09F9841", false),
            (2_045, "F09F9880", true),
            (2_048, "FF", true),
        ] {
            let mut h = harness::<SqliteStore>(16_384);
            let sql = format!(
                "INSERT INTO audit (at, swarm, kind, detail, actor) VALUES (5, '{SWARM}', 'a.test',
                 CAST(x'{}{tail}' AS TEXT), 'kernel')",
                "61".repeat(before)
            );
            raw(&h).execute(&sql, []).unwrap();
            let list = read(
                &mut h,
                "audit.list",
                &json!({"swarm_id": SWARM, "limit": 1}),
            );
            let e = &list["entries"][0];
            let at = format!("{before} {tail}");
            if good {
                assert_eq!(e["detail"], "a".repeat(before), "{at}");
                assert_eq!(e["detail_truncated"], true, "{at}");
                assert!(e.get("damaged").is_none(), "{at}");
            } else {
                assert!(e.get("detail").is_none(), "{at}");
                assert_eq!(e["damaged"], json!(["detail"]), "{at}");
            }
        }
    }

    /// The rows that a list leaves out because of their state stop the Swarm at the next start, and
    /// the log says so. So nobody is without a sign of them (SPEC §15.11).
    #[test]
    fn a_start_marks_the_swarm_of_a_state_that_no_list_shows() {
        for (bad, in_all) in [("NULL", false), ("'S3cret'", true)] {
            let mut h = harness::<SqliteStore>(16_384);
            issue(&mut h, ALICE, HOUR);
            // The column takes anything for a moment; then the schema is the one before, because
            // no kernel starts with another.
            let schema = |change: &str| {
                let db = raw(&h);
                let sql = "SELECT schema_version FROM pragma_schema_version";
                let version: i64 = db.query_row(sql, [], |r| r.get(0)).unwrap();
                db.execute_batch(&format!(
                    "PRAGMA writable_schema = ON;
                     UPDATE sqlite_schema SET sql = {change} WHERE name = 'credentials';
                     PRAGMA schema_version = {}",
                    version + 1
                ))
                .unwrap();
            };
            let sql = "SELECT quote(sql) FROM sqlite_schema WHERE name = 'credentials'";
            let before: String = raw(&h).query_row(sql, [], |r| r.get(0)).unwrap();
            schema("replace(sql, ' state TEXT NOT NULL', ' state TEXT')");
            let set = format!("UPDATE credentials SET state = {bad}");
            assert_eq!(raw(&h).execute(&set, []).unwrap(), 1);
            schema(&before);
            let mut count = |all: bool| {
                let p = json!({"swarm_id": SWARM, "all": all});
                let list = read(&mut h, "credential.list", &p);
                list["credentials"].as_array().unwrap().len()
            };
            assert_eq!(
                (count(false), count(true)),
                (0, usize::from(in_all)),
                "{bad}"
            );
            let store = h.service.store();
            let dir = store.dir().unwrap();
            let mut next = SqliteStore::open_beside_damage(dir, store.faults(), false).unwrap();
            let met = next.take_damage();
            let whose = Whose::Swarm(SWARM.parse().unwrap());
            let kind = "credential";
            assert!(met.contains(&Damage { whose, kind }), "{bad}: {met:?}");
            let notes = next.take_start_notes().concat();
            assert!(!notes.contains("S3cret"), "{notes}");
        }
    }

    /// A ceiling is damaged when no call could have stored it. A valid one that is long is left
    /// out, and no one makes a page fail at the smallest frame.
    #[test]
    fn a_ceiling_is_shown_left_out_or_damaged() {
        let entry = |names: usize| {
            let names: Vec<String> = (0..names).map(|n| format!("m{n:063}")).collect();
            json!({"capability": "team.message", "scope": names})
        };
        let long = |len: usize| {
            // One entry with names of 67 bytes each, and the rest in the last name.
            let mut c = json!([entry(1)]);
            while c.to_string().len() < len {
                let n = c[0]["scope"].as_array().unwrap().len() + 1;
                c[0] = entry(n);
            }
            let over = c.to_string().len() - len;
            let last = c[0]["scope"].as_array_mut().unwrap().last_mut().unwrap();
            *last = json!(last.as_str().unwrap()[..64 - over]);
            assert_eq!(c.to_string().len(), len);
            c
        };
        let plain = json!({"capability": "team.message", "scope": "*"});
        let many = |n| Value::Array(vec![plain.clone(); n]);
        for (ceiling, want) in [
            (json!([]), "shown"),
            (many(32), "shown"),
            (many(33), "damaged"),
            (json!([{"capability": "no.such.thing"}]), "damaged"),
            (
                json!([{"capability": "swarm.spawn", "scope": ["a"]}]),
                "damaged",
            ),
            (json!({}), "damaged"),
            (long(8_192), "shown"),
            (long(8_193), "omitted"),
            (Value::Array(vec![entry(28); 32]), "omitted"),
        ] {
            let mut h = harness::<SqliteStore>(16_384);
            issue(&mut h, ALICE, HOUR);
            issue(&mut h, BOB, HOUR);
            let set = "UPDATE credentials SET ceiling = ?1 WHERE rowid = 1";
            let stored = ceiling.to_string().into_bytes();
            assert_eq!(raw(&h).execute(set, [stored]).unwrap(), 1);
            let ask = json!({"swarm_id": SWARM, "limit": 200});
            let seen = pages(&mut h, "credential.list", &ask, |_| {});
            assert_eq!(seen.len(), 2);
            let e = &seen[0];
            let at = format!("{want} {} {e}", ceiling.to_string().len());
            match want {
                "shown" => assert_eq!(e["ceiling"], ceiling, "{at}"),
                _ => assert!(e.get("ceiling").is_none(), "{at}"),
            }
            assert_eq!(
                e.get("ceiling_omitted").is_some(),
                want == "omitted",
                "{at}"
            );
            assert_eq!(e.get("damaged").is_some(), want == "damaged", "{at}");
            assert_eq!(seen[1]["usable"], true);
        }
    }

    /// Whose a Swarm is has to be certain; what else is damaged of its record does not matter.
    #[test]
    fn only_the_one_operator_of_a_swarm_sees_it() {
        fn codes(h: &mut H, who: &str) -> Vec<Option<String>> {
            let op = h.caller(who).unwrap();
            let mut out = Vec::new();
            for method in ["audit.list", "credential.list"] {
                let before = h.service.store().snapshot_text();
                drop(h.take_notes());
                let r = h.call(&op, method, &json!({"swarm_id": SWARM}));
                assert!(r.events.is_empty() && h.take_notes().is_empty());
                assert!(before == h.service.store().snapshot_text());
                out.push(r.code().map(str::to_owned));
            }
            out
        }
        let all = |code: Option<&str>| vec![code.map(str::to_owned); 2];
        let second = "op_1123456789ABCDEFGHJKMNPQRS";
        let mut h = harness::<SqliteStore>(16_384);
        issue(&mut h, ALICE, HOUR);
        assert_eq!(codes(&mut h, "operator"), all(None));
        assert_eq!(codes(&mut h, "outsider"), all(Some("not_found")));
        let give = "UPDATE grants SET swarm_id = ?2 WHERE principal = ?1";
        assert_eq!(raw(&h).execute(give, [second, SWARM]).unwrap(), 1);
        for who in ["operator", "outsider"] {
            assert_eq!(codes(&mut h, who), all(Some("corrupt_store")), "{who}");
        }
        // One that is gone is nobody.
        raw(&h)
            .execute(
                "UPDATE principals SET revoked = 1, token_hash = NULL WHERE principal_id = ?1",
                [second],
            )
            .unwrap();
        assert_eq!(codes(&mut h, "operator"), all(None));
        assert!(!is_marked(&mut h), "nothing of it was a mark");

        loosen(&h, "swarms");
        let columns: Vec<String> = {
            let db = raw(&h);
            let mut s = db
                .prepare("SELECT name FROM pragma_table_info('swarms') WHERE name <> 'swarm_id'")
                .unwrap();
            let names = s.query_map([], |r| r.get(0)).unwrap();
            names.collect::<Result<_, _>>().unwrap()
        };
        assert!(columns.len() > 1);
        for column in columns {
            let set = format!("UPDATE swarms SET {column} = x'ff00'");
            // One of them has to be unique.
            let _ = raw(&h).execute(&format!("{set} WHERE swarm_id = ?1"), [SWARM]);
            assert_eq!(codes(&mut h, "operator"), all(None), "{column}");
        }
        raw(&h)
            .execute("DELETE FROM swarms WHERE swarm_id = ?1", [SWARM])
            .unwrap();
        assert_eq!(codes(&mut h, "operator"), all(Some("not_found")));
    }

    /// A credential for whoever has room for one more.
    fn one_more<S: FixtureStore>(h: &mut Harness<S>, live: &mut Vec<String>) {
        for who in [ALICE, BOB] {
            let p = json!({"swarm_id": SWARM, "session": {"session_id": who, "epoch": 1}});
            if let Some(r) = driver(h, "session.credential.issue", &p).ok() {
                live.push(r["credential_id"].as_str().unwrap().to_owned());
                return;
            }
        }
        panic!("no room");
    }

    fn end_one<S: FixtureStore>(h: &mut Harness<S>, id: &str) {
        let p = json!({"swarm_id": SWARM, "credential_id": id});
        let r = driver(h, "session.credential.revoke", &p);
        assert!(r.ok().is_some(), "{r:?}");
    }

    /// Others write between the pages: no entry comes twice, and each one that stays is there.
    fn pages_hold<S: FixtureStore>() {
        let mut h = harness::<S>(16_384);
        let mut live: Vec<String> = Vec::new();
        for all in [false, true] {
            for limit in 1..=4 {
                while live.len() < 7 {
                    one_more(&mut h, &mut live);
                }
                let begin: BTreeSet<String> = live.iter().cloned().collect();
                let events = pages(&mut h, "audit.list", &json!({"swarm_id": SWARM}), |_| {});
                let ask = json!({"swarm_id": SWARM, "limit": limit, "all": all});
                let mut gone = BTreeSet::new();
                let mut turn = 0usize;
                let seen = pages(&mut h, "credential.list", &ask, |h| {
                    // One that was shown ends, or one that is still to come, and a new one is
                    // there.
                    if turn < 3 {
                        let n = if turn.is_multiple_of(2) {
                            0
                        } else {
                            live.len() - 1
                        };
                        let id = live.remove(n);
                        end_one(h, &id);
                        gone.insert(id);
                        one_more(h, &mut live);
                    }
                    turn += 1;
                });
                let ids: Vec<String> = (seen.iter())
                    .map(|e| e["credential_id"].as_str().unwrap().to_owned())
                    .collect();
                let unique: BTreeSet<String> = ids.iter().cloned().collect();
                assert_eq!(unique.len(), ids.len(), "{all} {limit}");
                let stayed: BTreeSet<String> = begin.difference(&gone).cloned().collect();
                assert!(unique.is_superset(&stayed), "{all} {limit}");
                // What was written between the pages is not there, and all from before is.
                let first = json!({"swarm_id": SWARM, "limit": 200});
                let now = pages(&mut h, "audit.list", &first, |_| {});
                let ask = json!({"swarm_id": SWARM, "limit": limit + 1});
                let seen = pages(&mut h, "audit.list", &ask, |h| {
                    one_more(h, &mut live);
                    let id = live.pop().unwrap();
                    end_one(h, &id);
                });
                assert_eq!(seen, now, "{all} {limit}");
                assert!(now.ends_with(&events) && now.len() > events.len());
            }
        }
    }

    #[test]
    fn pages_hold_while_others_write() {
        pages_hold::<MemoryStore>();
        pages_hold::<SqliteStore>();
    }

    /// The last credential of a page is deleted: its cursor goes on behind it.
    #[test]
    fn a_cursor_outlives_its_row() {
        let mut h = harness::<SqliteStore>(65_536);
        let made: Vec<String> = [ALICE, BOB, ALICE, BOB]
            .map(|s| issue(&mut h, s, 60_000).0)
            .to_vec();
        let all = json!({"swarm_id": SWARM, "all": true, "limit": 2});
        let one = read(&mut h, "credential.list", &all);
        let later = WallMs(NOW + 60_000);
        for id in &made[..2] {
            h.clock.advance(60_000);
            h.service.record_expiry(&id.parse().unwrap(), later);
        }
        let store = h.service.store_mut();
        assert_eq!(
            store
                .prune_credentials(WallMs(u64::from(u32::MAX) * 1_000), 10)
                .unwrap(),
            2
        );
        let mut next = all.clone();
        next["cursor"] = one["next_cursor"].clone();
        let two = read(&mut h, "credential.list", &next);
        let ids: Vec<&str> = (two["credentials"].as_array().unwrap().iter())
            .map(|e| e["credential_id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, made[2..]);
        assert!(two.get("next_cursor").is_none());
    }

    /// A cursor is its operator's, also when the Swarm has another one by now.
    #[test]
    fn a_cursor_does_not_go_with_the_swarm() {
        for method in ["audit.list", "credential.list"] {
            let mut h = harness::<SqliteStore>(65_536);
            for who in [ALICE, BOB, ALICE] {
                issue(&mut h, who, HOUR);
            }
            let mut p = json!({"swarm_id": SWARM, "limit": 1});
            p["cursor"] = read(&mut h, method, &p)["next_cursor"].clone();
            read(&mut h, method, &p);
            let db = raw(&h);
            let give = "DELETE FROM grants WHERE principal LIKE 'op_1%';
                UPDATE grants SET principal = 'op_1123456789ABCDEFGHJKMNPQRS'
                WHERE principal LIKE 'op_0%'";
            db.execute_batch(give).unwrap();
            let next = h.caller("outsider").unwrap();
            let r = h.call(&next, method, &p);
            assert_eq!(r.code(), Some("invalid_params"), "{method}");
            p.as_object_mut().unwrap().remove("cursor");
            assert!(h.call(&next, method, &p).ok().is_some(), "{method}");
        }
    }

    /// Two cursors of one caller, with one or with a thousand rows of others between them: they
    /// have the same length and no byte that stands for the number.
    #[test]
    fn a_cursor_does_not_tell_how_much_others_wrote() {
        let mut firsts = BTreeSet::new();
        for others in [0, 1, 255, 1_000] {
            let mut h = harness::<SqliteStore>(65_536);
            let add = |swarm: &str, n: usize| {
                let mut db = raw(&h);
                let tx = db.transaction().unwrap();
                for _ in 0..n {
                    tx.execute(
                        "INSERT INTO audit (at, swarm, kind, actor, detail)
                         VALUES (1, ?1, 'message.admitted', 'kernel', '')",
                        [swarm],
                    )
                    .unwrap();
                }
                tx.commit().unwrap();
            };
            add(SWARM, 2);
            add(OTHER, others);
            add(SWARM, 2);
            let mut p = json!({"swarm_id": SWARM, "limit": 1});
            let mut cursors = Vec::new();
            for _ in 0..3 {
                let page = read(&mut h, "audit.list", &p);
                assert_eq!(page.as_object().unwrap().len(), 3);
                let entry: Vec<&String> = page["entries"][0].as_object().unwrap().keys().collect();
                assert_eq!(entry, ["actor", "at_ms", "detail", "kind"]);
                p["cursor"] = page["next_cursor"].clone();
                cursors.push(b64::decode(p["cursor"].as_str().unwrap()).unwrap());
            }
            for (n, a) in cursors.iter().enumerate() {
                assert_eq!(a.len(), 24);
                for b in &cursors[n + 1..] {
                    // In a plain number the high bytes are alike.
                    let same = a.iter().zip(b).filter(|(a, b)| a == b).count();
                    assert!(same < 8, "{a:?} {b:?}");
                }
                assert!(firsts.insert(a.clone()));
            }
        }
    }

    fn ms(from: Instant) -> f64 {
        from.elapsed().as_secs_f64() * 1_000.0
    }

    /// SPEC §7.1: a page costs what it shows, not what the ledger holds.
    #[test]
    fn a_page_of_a_large_ledger_reads_only_its_rows() {
        let mut h = harness::<SqliteStore>(1_048_576);
        raw(&h)
            .execute_batch(&format!(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1000000)
                 INSERT INTO audit (at, swarm, kind, actor, detail)
                 SELECT {NOW} + i, CASE i % 5 WHEN 0 THEN '{SWARM}' WHEN 1 THEN NULL
                     ELSE '{OTHER}' END, 'message.admitted', '{DRV}', printf('%0200d', i) FROM n"
            ))
            .unwrap();
        let ask = json!({"swarm_id": SWARM, "limit": 200});
        let op = h.caller("operator").unwrap();
        let steps = h.service.store_mut().count_steps().unwrap();
        let mut worst = 0.0f64;
        let mut p = ask.clone();
        for page in 0..20 {
            let (rows, before) = (h.service.store().rows_read(), steps.load(Ordering::Relaxed));
            let start = Instant::now();
            let r = h.call(&op, "audit.list", &p);
            worst = worst.max(ms(start));
            let r = r.ok().unwrap_or_else(|| panic!("{r:?}"));
            assert_eq!(r["entries"].as_array().unwrap().len(), 200);
            assert!(
                h.service.store().rows_read() - rows <= 201 + 5,
                "page {page}"
            );
            let steps = steps.load(Ordering::Relaxed) - before;
            assert!(steps < 20_000, "page {page}: {steps} steps");
            p["cursor"] = r["next_cursor"].clone();
        }
        eprintln!("audit.list, 200 of 1,000,000 events: at most {worst:.1} ms");
    }

    #[test]
    fn a_page_of_every_credential_that_a_swarm_can_have() {
        every_credential(2);
        every_credential(256);
    }

    /// The Swarm has `members` members.
    fn every_credential(members: usize) {
        let mut f = fixture(1_048_576);
        let more = (2..members).map(|n| json!({"member_id": format!("m{n}"), "role_id": "plain"}));
        f["policy"]["members"].as_array_mut().unwrap().extend(more);
        let mut h = harness_of::<SqliteStore>(&f);
        let (id, _) = issue(&mut h, ALICE, HOUR);
        let row = |n: u32, state: &str, swarm: &str, from: u32| {
            format!(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {n})
                 INSERT INTO credentials (credential_id, swarm_id, member, session_id, epoch,
                    ceiling, issued_by, issued_at, expires_at, token_hash, state, state_at,
                    end_cause)
                 SELECT printf('cred_%026d', i + {from}), '{swarm}', member, session_id, epoch,
                    ceiling, issued_by, issued_at, expires_at, randomblob(32), {state}
                 FROM n, credentials WHERE credential_id = '{id}';"
            )
        };
        let dead = "'revoked', issued_at, 'revoked'";
        let all = [
            row(4_096, dead, SWARM, 10_000),
            row(1_023, "'live', NULL, NULL", SWARM, 20_000),
            row(8_192, dead, OTHER, 30_000),
            row(4_096, dead, SWARM, 40_000),
        ];
        raw(&h).execute_batch(&all.concat()).unwrap();
        // Nothing of the Swarm is in memory yet, also not its policy.
        let mut h = h.restart().unwrap();
        for (all, count) in [(false, 1_024), (true, 1_024 + 8_192)] {
            let mut p = json!({"swarm_id": SWARM, "limit": 200, "all": all});
            let op = h.caller("operator").unwrap();
            let (mut worst, mut seen) = (0.0f64, 0);
            loop {
                let start = Instant::now();
                let r = h.call(&op, "credential.list", &p);
                worst = worst.max(ms(start));
                let r = r.ok().unwrap_or_else(|| panic!("{r:?}"));
                seen += r["credentials"].as_array().unwrap().len();
                match r.get("next_cursor") {
                    Some(c) => p["cursor"] = c.clone(),
                    None => break,
                }
            }
            assert_eq!(seen, count);
            eprintln!(
                "credential.list, 200 of {count}, all {all}, {members} members: at most {worst:.1} ms"
            );
        }
    }

    /// A Swarm whose ledger cannot be read on gets an error and no half page.
    #[test]
    fn a_failed_read_is_no_page() {
        let mut h = harness::<SqliteStore>(65_536);
        issue(&mut h, ALICE, HOUR);
        let op = h.caller("operator").unwrap();
        let stop = h.service.store_mut().stop_at_step().unwrap();
        for method in ["audit.list", "credential.list"] {
            let p = json!({"swarm_id": SWARM});
            let whole = h.call(&op, method, &p).ok().cloned().unwrap();
            let mut failed = 0;
            for step in 1..100_000 {
                stop.store(step, Ordering::Relaxed);
                let r = h.call(&op, method, &p);
                let left = stop.swap(0, Ordering::Relaxed);
                match r.ok() {
                    Some(r) => assert_eq!(*r, whole, "{method} at {step}"),
                    None => {
                        failed += 1;
                        assert!(
                            matches!(r.code(), Some("internal" | "busy")),
                            "{method} at {step}: {r:?}"
                        );
                    }
                }
                if left > 0 {
                    break;
                }
            }
            assert!(failed > 20, "{method}: {failed}");
            assert!(!is_marked(&mut h));
            assert_eq!(h.call(&op, method, &p).ok(), Some(&whole));
        }
    }
}
