//! DAMAGE-CONTAIN step 3, part A (Lead #1966, #1969): what an operator reads beside damage.
//! A damaged Swarm hides no other one in `swarm.list`, a damaged principal none in `principal
//! list`, neither stops the adoption of a sound Swarm, and a damaged hand-back record hides
//! no authority. SQLite only, and without Paseo.

#![cfg(unix)]

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicU32, Ordering};

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::ids::{OperatorId, SwarmId};
    use swarm_kernel_core::operator::{Grant, GrantId, GrantKind};
    use swarm_kernel_core::traits::{Clock, PrincipalRef, WallMs};
    use swarm_kernel_proto::canonical::request_digest_bytes;
    use swarm_kernel_proto::ext_paseo::switch::manifest_digest;
    use swarm_kernel_proto::handshake::PrincipalKind;
    use swarm_kernel_proto::wire::PolicyWire;
    use swarm_kernel_server::auth::create_principal;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_server::{AdoptCheck, Caller, OfflineRequest};
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::fakes::SeededRandom;
    use swarm_kernel_testkit::harness::Harness;
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const BIN: &str = env!("CARGO_BIN_EXE_swarm-kernel");
    /// The Swarm that is damaged. It is the oldest one, and its ID is the lowest.
    const BAD: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
    const B: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const C: &str = "swarm_2123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const NEW: &str = "op_1123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const NEW_DRV: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const OTHER_DRV: &str = "drv_2123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    fn to_native() -> Value {
        json!({"swarm_id": BAD, "operation_id": "op-out", "to": "native",
            "native_mode": "off", "expected_mode_revision": 3, "expected_policy_revision": 4,
            "drain_timeout_ms": 60_000,
            "host": {"control_revision": 7, "worker_ref": "worker-1",
                "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}}})
    }

    fn policy() -> Value {
        json!({"format": 2, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "orchestrator"}],
            "members": [{"member_id": "lead", "role_id": "orchestrator", "pool": "claude"}],
            "concurrency": {"pools": {"claude": 2}, "expiry_minutes": 30}})
    }

    /// `BAD` alone, with the given authority.
    fn one(authority: Value) -> H {
        let scoped = |kind: &str, id: &str| json!({"kind": kind, "id": id, "scopes": [BAD], "capabilities": ["ext.paseo"]});
        let mut driver = scoped("driver", DRV);
        driver["operator"] = json!(OP);
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": policy(),
            "policy_revision": 4,
            "authority": {BAD: authority},
            "principals": {"operator": scoped("operator", OP), "driver": driver},
            "passphrases": ["operator"],
            "grants": [{"operator": "operator", "kind": "operation",
                "method": "paseo.swarm.mode.begin", "operation_id": "op-out", "swarm_id": BAD,
                "request": {"method": "paseo.swarm.mode.begin", "params": to_native()}}]
        }))
        .unwrap();
        // Before any test changes the authority, so that no switch is made up for that.
        h.service.store_mut().seed_switches().unwrap();
        // The fixture keeps the scopes in memory; a kernel stores them.
        for who in [OP, DRV] {
            run(
                &h,
                &format!("INSERT OR IGNORE INTO grants VALUES ('{who}', '{BAD}', 0, 0, '')"),
            );
        }
        h
    }

    /// `BAD` and two sound copies of it, which were registered later.
    fn three() -> H {
        let h = one(json!({}));
        for (n, swarm) in [(1, B), (2, C)] {
            for table in [
                "swarms",
                "swarm_authority",
                "paseo_swarms",
                "policies",
                "grants",
            ] {
                let own = match table {
                    "swarms" => format!(", locator = 'l{n}'"),
                    "swarm_authority" => format!(", registered_at = registered_at + {n}"),
                    _ => String::new(),
                };
                run(
                    &h,
                    &format!(
                        "CREATE TEMP TABLE one AS SELECT * FROM {table} WHERE swarm_id = '{BAD}';
                         UPDATE one SET swarm_id = '{swarm}'{own};
                         INSERT INTO {table} SELECT * FROM one; DROP TABLE one;"
                    ),
                );
            }
        }
        h
    }

    fn ledger(h: &H) -> Connection {
        Connection::open(h.service.store().dir().unwrap().join("ledger.sqlite3")).unwrap()
    }

    const LOOSE: &str = "PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON;";

    fn run(h: &H, sql: &str) {
        ledger(h).execute_batch(&format!("{LOOSE} {sql}")).unwrap();
    }

    /// Whether `sql` changed a row. A `STRICT` table refuses a value of another type.
    fn changes(h: &H, sql: &str) -> bool {
        let c = ledger(h);
        c.execute_batch(LOOSE).unwrap();
        c.execute(sql, []).is_ok_and(|n| n > 0)
    }

    fn columns(h: &H, table: &str) -> Vec<String> {
        let c = ledger(h);
        let mut all = c
            .prepare(&format!("SELECT name FROM pragma_table_info('{table}')"))
            .unwrap();
        let all = all.query_map([], |r| r.get(0)).unwrap();
        all.map(Result::unwrap).collect()
    }

    /// The answer to a caller whose scopes are only the stored ones, or the error code.
    fn ask(h: &mut H, who: &str, method: &str, params: &Value) -> Result<Value, String> {
        let mut c = h.caller(who).unwrap().on(ConnectionId(1));
        c.credential_epoch = Some(1);
        c.scopes.clear();
        let r = h.call(&c, method, params);
        match r.ok() {
            Some(result) => Ok(Value::Object(result.clone())),
            None => Err(r.code().unwrap().to_owned()),
        }
    }

    fn list(h: &mut H, params: &Value) -> Value {
        ask(h, "operator", "swarm.list", params).unwrap()
    }

    fn ids(list: &Value) -> Vec<&str> {
        let all = list["swarms"].as_array().unwrap().iter();
        all.map(|s| s["swarm_id"].as_str().unwrap()).collect()
    }

    fn broken(swarm: &str) -> Value {
        json!({"swarm_id": swarm, "damaged": true})
    }

    // ------------------------------------------------------------ swarm.list

    /// Every value that the list reads of a Swarm, damaged one at a time. The sound Swarms
    /// stay as they were, and the damaged one is named with nothing of its own.
    #[test]
    fn a_damaged_swarm_hides_no_other_one() {
        let sound = list(&mut three(), &json!({}));
        assert_eq!(ids(&sound), [BAD, B, C]);
        assert_eq!(sound.as_object().unwrap().len(), 1, "{sound}");
        let whole = |list: &Value| list["swarms"].as_array().unwrap()[1..].to_vec();
        let mut named = 0;
        for table in ["swarms", "swarm_authority", "paseo_swarms", "policies"] {
            for column in columns(&three(), table) {
                for value in ["''", "'x'", "NULL", "-1", "x'00'"] {
                    let mut h = three();
                    let sql =
                        format!("UPDATE {table} SET {column} = {value} WHERE swarm_id = '{BAD}'");
                    if !changes(&h, &sql) {
                        continue;
                    }
                    for again in [false, true] {
                        let now = list(&mut h, &json!({}));
                        assert!(now.get("incomplete").is_none(), "{sql}: {now}");
                        let all = now["swarms"].as_array().unwrap();
                        if all.last() == Some(&broken(BAD)) {
                            assert_eq!(all[..2], whole(&sound), "{sql}");
                            assert_eq!(all.len(), 3, "{sql}");
                            named += 1;
                        } else {
                            // Another allowed value, or damage that this read does not meet.
                            assert_eq!(all[1..], whole(&sound), "{sql} {again}");
                            assert_eq!(all[0]["swarm_id"], json!(BAD), "{sql}");
                        }
                        let mut rest = now.clone();
                        rest["swarms"] = json!([]);
                        assert!(rest.get("next_cursor").is_none(), "{sql}");
                    }
                    let ids_only = ask(&mut h, "driver", "swarm.list", &json!({})).unwrap();
                    let plain = [BAD, B, C].map(|s| json!({"swarm_id": s}));
                    assert_eq!(ids_only, json!({"swarms": plain}), "{sql}");
                    // A start finds more, and names no more than that.
                    let Ok(mut h) = h.restart() else { continue };
                    let now = list(&mut h, &json!({}));
                    let mut all = ids(&now);
                    all.sort_unstable();
                    assert_eq!(all, [BAD, B, C], "{sql}");
                }
            }
        }
        assert!(named >= 40, "{named}");
    }

    /// A row that is lost, and one whose Swarm cannot be read.
    #[test]
    fn a_swarm_without_its_row_is_named() {
        for sql in [
            format!("UPDATE swarms SET swarm_id = 'x' WHERE swarm_id = '{BAD}'"),
            format!("DELETE FROM swarm_authority WHERE swarm_id = '{BAD}'"),
            format!("DELETE FROM paseo_swarms WHERE swarm_id = '{BAD}'"),
        ] {
            let mut h = three();
            assert!(changes(&h, &sql));
            let now = list(&mut h, &json!({}));
            assert_eq!(ids(&now), [B, C, BAD], "{sql}");
            assert_eq!(now["swarms"][2], broken(BAD), "{sql}");
        }
    }

    /// The whole row of a Swarm is lost in a running kernel. The grants of its operator name the
    /// Swarm, so the list does too, on every page and with any `team_id`. An operator that had
    /// the Swarm when it connected, and has no grant of it now, learns nothing.
    #[test]
    fn a_swarm_whose_row_is_lost_is_named_to_its_operator_only() {
        for lost in [BAD, B, C] {
            let sql = format!("DELETE FROM swarms WHERE swarm_id = '{lost}'");
            let left: Vec<&str> = [BAD, B, C].into_iter().filter(|s| *s != lost).collect();
            for team in [None, Some("nobody")] {
                let mut h = three();
                run(&h, &sql);
                let sound = if team.is_none() { left.clone() } else { vec![] };
                let mut seen = Vec::new();
                let mut params = json!({"limit": 1});
                if let Some(team) = team {
                    params["team_id"] = json!(team);
                }
                loop {
                    let page = list(&mut h, &params);
                    seen.extend(page["swarms"].as_array().unwrap().clone());
                    let Some(next) = page.get("next_cursor") else {
                        break;
                    };
                    params["cursor"] = next.clone();
                }
                let names: Vec<&str> = seen
                    .iter()
                    .map(|s| s["swarm_id"].as_str().unwrap())
                    .collect();
                assert_eq!(names, [sound.clone(), vec![lost]].concat(), "{sql}");
                assert_eq!(seen.last(), Some(&broken(lost)), "{sql}");
            }
            let mut h = three();
            run(&h, &sql);
            run(
                &h,
                &format!("DELETE FROM grants WHERE principal = '{OP}' AND swarm_id = '{lost}'"),
            );
            let mut c = h.caller("operator").unwrap().on(ConnectionId(1));
            c.credential_epoch = Some(1);
            c.scopes = [BAD, B, C].map(|s| s.parse().unwrap()).into();
            let now = h.call(&c, "swarm.list", &json!({}));
            let now = Value::Object(now.ok().unwrap().clone());
            assert_eq!(ids(&now), left, "{sql}");
        }
    }

    /// The damaged Swarms are on the pages like the others: each once, at the end, and also
    /// with a `team_id` that nobody can compare.
    #[test]
    fn the_pages_go_on_past_damage() {
        let team = list(&mut three(), &json!({}))["swarms"][0]["team_id"].clone();
        for filter in [
            json!({}),
            json!({"team_id": team}),
            json!({"team_id": "nobody"}),
        ] {
            let mut h = three();
            for swarm in [BAD, B] {
                run(
                    &h,
                    &format!("UPDATE swarms SET team_id = '' WHERE swarm_id = '{swarm}'"),
                );
            }
            let sound = filter["team_id"] != json!("nobody");
            let expected = if sound { vec![C, BAD, B] } else { vec![BAD, B] };
            let all = list(&mut h, &filter);
            assert_eq!(ids(&all), expected, "{filter}");
            let mut seen = Vec::new();
            let mut params = filter.clone();
            params["limit"] = json!(1);
            loop {
                let page = list(&mut h, &params);
                seen.extend(ids(&page).into_iter().map(str::to_owned));
                let Some(next) = page.get("next_cursor") else {
                    break;
                };
                params["cursor"] = next.clone();
            }
            assert_eq!(seen, expected, "{filter}");
        }
    }

    /// A Swarm that becomes damaged between two pages can come twice. It is never left out.
    #[test]
    fn damage_between_two_pages_loses_no_swarm() {
        for swarm in [BAD, B, C] {
            let mut h = three();
            let first = list(&mut h, &json!({"limit": 1}));
            assert_eq!(ids(&first), [BAD]);
            run(
                &h,
                &format!("UPDATE swarms SET team_id = '' WHERE swarm_id = '{swarm}'"),
            );
            // Met by another read, so that it is known before the page is.
            let _ = ask(
                &mut h,
                "operator",
                "swarm.status",
                &json!({"swarm_id": swarm}),
            );
            let mut next = first["next_cursor"].clone();
            let mut seen = Vec::new();
            while !next.is_null() {
                let page = list(&mut h, &json!({"limit": 1, "cursor": next}));
                seen.extend(ids(&page).into_iter().map(str::to_owned));
                next = page["next_cursor"].clone();
            }
            seen.sort_unstable();
            // The first page had it as a sound one.
            let expected: &[&str] = if swarm == BAD { &[BAD, B, C] } else { &[B, C] };
            assert_eq!(seen, expected, "{swarm}");
        }
    }

    /// A scope that names no Swarm: the operator learns that one may be missing, and a driver
    /// gets the error that it got before.
    #[test]
    fn an_unreadable_scope_makes_the_list_incomplete() {
        for (who, id) in [("operator", OP), ("driver", DRV)] {
            let mut h = three();
            run(
                &h,
                &format!(
                    "UPDATE grants SET swarm_id = 'x' WHERE swarm_id = '{BAD}' AND principal = '{id}'"
                ),
            );
            for _ in 0..2 {
                let of_operator = list(&mut h, &json!({}));
                let of_driver = ask(&mut h, "driver", "swarm.list", &json!({}));
                if who == "operator" {
                    assert_eq!(of_operator["incomplete"], json!(true));
                    assert_eq!(ids(&of_operator), [B, C]);
                    let page = list(&mut h, &json!({"limit": 1}));
                    assert_eq!(page["incomplete"], json!(true), "on every page");
                    assert_eq!(ids(&of_driver.unwrap()), [BAD, B, C]);
                } else {
                    assert!(of_operator.get("incomplete").is_none());
                    assert_eq!(of_driver, Err("corrupt_store".to_owned()));
                }
            }
        }
    }

    /// The whole row of a Swarm is lost while the kernel runs. Everybody who has the Swarm by
    /// a stored grant learns that it is damaged, on whatever page the list is then.
    #[test]
    fn a_swarm_whose_whole_row_is_gone_is_named() {
        for lost in [BAD, B, C] {
            let sql = format!("DELETE FROM swarms WHERE swarm_id = '{lost}'");
            for (who, filter) in [
                ("operator", json!({})),
                ("operator", json!({"team_id": "nobody"})),
                ("driver", json!({})),
            ] {
                let mut h = three();
                assert!(changes(&h, &sql));
                let now = ask(&mut h, who, "swarm.list", &filter).unwrap();
                // A driver gets the IDs only.
                let expected = match who {
                    "driver" => json!({"swarm_id": lost}),
                    _ => broken(lost),
                };
                let entry = now["swarms"].as_array().unwrap().iter();
                let named: Vec<_> = entry.filter(|s| s["swarm_id"] == json!(lost)).collect();
                assert_eq!(named, [&expected], "{who}, {filter}: {now}");
            }
            // It goes between two pages, wherever the list is.
            for pages in 1..=2 {
                let mut h = three();
                let mut params = json!({"limit": 1});
                let (mut seen, mut incomplete) = (Vec::new(), false);
                for page in 1.. {
                    let now = list(&mut h, &params);
                    seen.extend(ids(&now).into_iter().map(str::to_owned));
                    incomplete |= now["incomplete"] == json!(true);
                    let Some(next) = now.get("next_cursor") else {
                        break;
                    };
                    params["cursor"] = next.clone();
                    if page == pages {
                        assert!(changes(&h, &sql));
                    }
                }
                for swarm in [BAD, B, C] {
                    assert!(
                        incomplete || seen.iter().any(|s| s == swarm),
                        "{lost} was lost after page {pages}, and nothing says so of {swarm}: {seen:?}"
                    );
                }
            }
            // A caller whose grant is gone too may no longer see it.
            let mut h = three();
            assert!(changes(&h, &sql));
            let gone =
                format!("DELETE FROM grants WHERE swarm_id = '{lost}' AND principal = '{OP}'");
            assert!(changes(&h, &gone));
            let now = list(&mut h, &json!({}));
            assert!(!now.to_string().contains(lost), "{now}");
            assert!(now.get("incomplete").is_none(), "{now}");
        }
    }

    /// An operator without the damaged Swarm learns nothing of it.
    #[test]
    fn a_stranger_learns_of_no_damage() {
        let mut h = three();
        run(&h, &format!("DELETE FROM grants WHERE swarm_id = '{BAD}'"));
        for sql in [
            format!("UPDATE swarms SET team_id = '' WHERE swarm_id = '{BAD}'"),
            format!("UPDATE swarms SET swarm_id = 'x' WHERE swarm_id = '{BAD}'"),
        ] {
            assert!(changes(&h, &sql));
            let now = list(&mut h, &json!({}));
            assert_eq!(ids(&now), [B, C], "{sql}");
            assert_eq!(now.as_object().unwrap().len(), 1, "{sql}: {now}");
        }
    }

    // ------------------------------------------------------------ the commands

    /// A kernel home with a copy of a harness's ledger, removed on drop.
    struct Home(PathBuf);

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    impl Home {
        fn of(h: &H) -> Self {
            static N: AtomicU32 = AtomicU32::new(0);
            let n = N.fetch_add(1, Ordering::Relaxed);
            let root = std::env::var_os("SWARM_KERNEL_TEST_ROOT").unwrap_or("/tmp".into());
            let dir = PathBuf::from(root).join(format!("skd{}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
            let home = Self(dir);
            let to = home.0.join("ledger.sqlite3");
            ledger(h)
                .execute("VACUUM INTO ?1", [to.to_str().unwrap()])
                .unwrap();
            std::fs::set_permissions(&to, std::fs::Permissions::from_mode(0o600)).unwrap();
            home
        }

        /// stdout of a command that succeeds, or its stderr.
        fn run(&self, args: &[&str]) -> Result<Value, String> {
            let out = Command::new(BIN)
                .arg("--home")
                .arg(&self.0)
                .args(args)
                .env("XDG_RUNTIME_DIR", &self.0)
                .stdin(std::process::Stdio::null())
                .output()
                .unwrap();
            let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
            if out.status.success() {
                Ok(serde_json::from_slice(&out.stdout).unwrap())
            } else {
                assert_eq!(text(&out.stdout), "");
                Err(text(&out.stderr))
            }
        }
    }

    /// Three Swarms whose operator is revoked, and `NEW` with a driver, who has none of them.
    fn orphaned() -> H {
        let h = three();
        run(
            &h,
            &format!(
                "UPDATE principals SET token_hash = randomblob(32) WHERE token_hash IS NULL;
                 INSERT INTO principals (principal_id, kind, operator, epoch, token_hash, revoked,
                         has_passphrase)
                     VALUES ('{NEW}', 'operator', NULL, 1, randomblob(32), 0, 0),
                         ('{NEW_DRV}', 'driver', '{NEW}', 1, randomblob(32), 0, 0),
                         ('{OTHER_DRV}', 'driver', '{OP}', 1, randomblob(32), 0, 0);
                 UPDATE principals SET revoked = 1, token_hash = NULL
                     WHERE principal_id IN ('{OP}', '{DRV}', '{OTHER_DRV}');
                 DELETE FROM operator_passphrase;
                 INSERT OR REPLACE INTO counters VALUES ('admission_order', 1);
                 INSERT OR IGNORE INTO meta VALUES ('node_id', 'node_0123456789ABCDEFGHJKMNPQRS');"
            ),
        );
        h
    }

    #[test]
    fn a_damaged_principal_hides_no_other_one() {
        let sound = Home::of(&orphaned()).run(&["principal", "list"]).unwrap();
        let all = sound["principals"].as_array().unwrap().clone();
        assert_eq!(all.len(), 5);
        assert_eq!(sound.as_object().unwrap().len(), 1);
        let at = |id: &str| {
            all.iter()
                .position(|p| p["principal_id"] == json!(id))
                .unwrap()
        };
        let named = json!({"principal_id": NEW_DRV, "damaged": true});
        let mut fewer = all[at(OP)].clone();
        fewer["scopes"] = json!([B, C]);
        fewer["damaged"] = json!(true);
        for (sql, which, entry) in [
            (
                "UPDATE principals SET operator = 'x' WHERE principal_id = 'ID'",
                NEW_DRV,
                &named,
            ),
            (
                "UPDATE principals SET operator = NULL WHERE principal_id = 'ID'",
                NEW_DRV,
                &named,
            ),
            (
                "UPDATE principals SET kind = 'operator' WHERE principal_id = 'ID'",
                NEW_DRV,
                &named,
            ),
            (
                "UPDATE principals SET token_hash = x'00' WHERE principal_id = 'ID'",
                NEW_DRV,
                &named,
            ),
            (
                "UPDATE principals SET token_hash = NULL WHERE principal_id = 'ID'",
                NEW_DRV,
                &named,
            ),
            (
                "UPDATE principals SET epoch = -1 WHERE principal_id = 'ID'",
                NEW_DRV,
                &named,
            ),
            (
                "UPDATE principals SET revoked = 7 WHERE principal_id = 'ID'",
                NEW_DRV,
                &named,
            ),
            (
                "UPDATE grants SET swarm_id = 'x' WHERE principal = 'ID' AND swarm_id = 'SW'",
                OP,
                &fewer,
            ),
        ] {
            let h = orphaned();
            let sql = sql.replace("ID", which).replace("SW'", &format!("{BAD}'"));
            assert!(changes(&h, &sql), "{sql}");
            let now = Home::of(&h).run(&["principal", "list"]);
            let mut expected = all.clone();
            expected[at(which)] = entry.clone();
            assert_eq!(now, Ok(json!({"principals": expected})), "{sql}");
        }
        let h = orphaned();
        for (n, id) in [NEW_DRV, OTHER_DRV].iter().enumerate() {
            run(
                &h,
                &format!("UPDATE principals SET principal_id = 'x{n}' WHERE principal_id = '{id}'"),
            );
        }
        let now = Home::of(&h).run(&["principal", "list"]).unwrap();
        assert_eq!(now["unreadable"], json!(2));
        assert_eq!(now["principals"], json!([all[0], all[1], all[2]]));
    }

    /// As [`orphaned`], with what a registration writes and a revocation takes away.
    fn adoptable() -> H {
        let h = orphaned();
        run(
            &h,
            &format!(
                "INSERT INTO audit (at, swarm, kind, detail, actor)
                     SELECT 0, swarm_id, 'swarm.registered', swarm_id, '{OP}' FROM swarms;
                 DELETE FROM grants WHERE principal = '{OP}';"
            ),
        );
        h
    }

    /// What the check of an adoption by `NEW` says after `sql`: the principals that get the
    /// Swarm, or the error code.
    fn adoption(h: &mut H, swarm: &str) -> Result<Vec<String>, String> {
        let swarm: SwarmId = swarm.parse().unwrap();
        match h.service.adopt_check(NEW.parse().unwrap(), &swarm) {
            Ok(AdoptCheck::Proceed(view)) => {
                Ok(view.granted.iter().map(ToString::to_string).collect())
            }
            Ok(AdoptCheck::Already(_)) => Err("already".to_owned()),
            Err(e) => Err(e.code().as_str().to_owned()),
        }
    }

    /// The log says that the adopter was revoked, and its row is an older one.
    #[test]
    fn an_operator_that_was_revoked_adopts_nothing() {
        let h = adoptable();
        run(
            &h,
            &format!(
                "INSERT INTO audit (at, swarm, kind, detail, actor)
                 VALUES (1, NULL, 'principal.revoked', '{NEW}', '{NEW}')"
            ),
        );
        let mut h = h.restart().unwrap();
        assert_eq!(adoption(&mut h, BAD), Err("corrupt_store".to_owned()));
    }

    /// Which damage of a principal or a grant stops an adoption, and which does not.
    #[test]
    fn an_adoption_goes_on_beside_damage_that_is_not_its_own() {
        let gets = Ok(vec![NEW_DRV.to_owned()]);
        let corrupt = Err("corrupt_store".to_owned());
        assert_eq!(adoption(&mut adoptable(), BAD), gets);
        let principal = |set: &str, id: &str| {
            format!("UPDATE principals SET {set} WHERE principal_id = '{id}'")
        };
        let ungrant = |id: &str| format!("DELETE FROM grants WHERE principal = '{id}'");
        for (damage, expected) in [
            // Under somebody else, and without a grant of the Swarm.
            (vec![principal("epoch = -1", OTHER_DRV)], &gets),
            (vec![principal("token_hash = x'00'", OTHER_DRV)], &gets),
            // The same, but it has the Swarm.
            (vec![principal("epoch = -1", DRV)], &corrupt),
            (vec![principal("epoch = -1", DRV), ungrant(DRV)], &gets),
            // The one that had the Swarm: is it revoked?
            (vec![principal("revoked = 0", OP)], &corrupt),
            (vec![principal("epoch = -1", OP)], &corrupt),
            (vec![principal("principal_id = 'x'", OP)], &corrupt),
            (
                vec![format!(
                    "DELETE FROM principals WHERE principal_id = '{OP}'"
                )],
                &corrupt,
            ),
            // The adopter, and who is or may be under it.
            (vec![principal("epoch = -1", NEW)], &corrupt),
            (vec![principal("epoch = -1", NEW_DRV)], &corrupt),
            (vec![principal("operator = 'x'", OTHER_DRV)], &corrupt),
            (vec![principal("operator = NULL", OTHER_DRV)], &corrupt),
            (vec![principal("principal_id = 'x'", OTHER_DRV)], &gets),
            // A grant that may be of this Swarm.
            (
                vec![format!(
                    "UPDATE grants SET swarm_id = 'x' WHERE principal = '{DRV}' AND swarm_id = '{C}'"
                )],
                &corrupt,
            ),
            (
                vec![format!(
                    "UPDATE grants SET principal = 'x' WHERE principal = '{DRV}' AND swarm_id = '{BAD}'"
                )],
                &corrupt,
            ),
            (
                vec![format!(
                    "UPDATE grants SET principal = 'x' WHERE principal = '{DRV}' AND swarm_id = '{C}'"
                )],
                &gets,
            ),
        ] {
            let mut h = adoptable();
            for sql in &damage {
                assert!(changes(&h, sql), "{sql}");
            }
            assert_eq!(adoption(&mut h, BAD), *expected, "{damage:?}");
        }
        // A live operator has it, whatever else is damaged.
        let mut h = adoptable();
        run(
            &h,
            &format!(
                "{}; UPDATE principals SET revoked = 0, token_hash = randomblob(32)
                     WHERE principal_id = '{OP}';
                 INSERT INTO grants (principal, swarm_id, attach_epoch, worker_generation, kinds)
                     VALUES ('{OP}', '{BAD}', 0, 0, '')",
                principal("epoch = -1", OTHER_DRV)
            ),
        );
        assert_eq!(adoption(&mut h, BAD), Err("conflict".to_owned()));
    }

    /// A Swarm that `swarm.create` made for a new operator, as a kernel does it: with its
    /// audit. The operator has a driver, or none.
    fn created(driver: bool) -> (H, OperatorId, String) {
        let mut h = one(json!({"authority": "native", "native_mode": "off", "mode_revision": 0}));
        let random = SeededRandom::new(11);
        let mut create = |under, kind| {
            create_principal(h.service.store_mut(), &random, under, kind, WallMs(NOW))
                .unwrap()
                .principal
        };
        let PrincipalRef::Operator(maker) = create(None, PrincipalKind::Operator) else {
            panic!("not an operator");
        };
        if driver {
            create(Some(maker), PrincipalKind::Driver);
        }
        // The one that adopts.
        run(
            &h,
            &format!(
                "INSERT INTO principals (principal_id, kind, operator, epoch, token_hash, revoked,
                         has_passphrase)
                     VALUES ('{NEW}', 'operator', NULL, 1, randomblob(32), 0, 0)"
            ),
        );
        let caller = Caller::operator(maker, []);
        h.principals.insert("maker".to_owned(), caller.clone());
        let params = json!({"operation_id": "c1",
            "registration": {"locator": "loc-c", "team_id": "team-c", "title": "A team",
                "placement": "proj-1"},
            "policy": policy(), "plan": []});
        h.approve("maker", "swarm.create", &params).unwrap();
        let r = h.call(&caller, "swarm.create", &params);
        let made = r.ok().unwrap_or_else(|| panic!("{r:?}"));
        let swarm = made["swarm_id"].as_str().unwrap().to_owned();
        (h, maker, swarm)
    }

    /// The check of an adoption by `NEW` after a start, and what the human reads.
    fn adoption_text(h: H, swarm: &str) -> Result<String, String> {
        let h = h.restart().map_err(|_| "not started".to_owned())?;
        let check = h
            .service
            .adopt_check(NEW.parse().unwrap(), &swarm.parse().unwrap());
        match check {
            Ok(AdoptCheck::Proceed(view)) => Ok(swarm_kernel::adopt::summary(&view)),
            Ok(AdoptCheck::Already(_)) => Err("already".to_owned()),
            Err(e) => Err(e.code().as_str().to_owned()),
        }
    }

    /// The operator is live, and one stored row that says that it has the Swarm is lost or
    /// names another one. Nobody else gets the Swarm for that.
    #[test]
    fn a_lost_grant_gives_no_swarm_of_a_live_operator_away() {
        const OTHER: &str = "7123456789ABCDEFGHJKMNPQRS";
        let mut wrong = Vec::new();
        for driver in [false, true] {
            let (h, _, swarm) = created(driver);
            let sql = "SELECT count(*) FROM grants WHERE swarm_id = ?1";
            let grants: u8 = ledger(&h).query_row(sql, [&swarm], |r| r.get(0)).unwrap();
            assert_eq!(grants, 1 + u8::from(driver));
            assert_eq!(adoption_text(h, &swarm), Err("conflict".to_owned()));
            let of = |maker: &OperatorId, swarm: &str| {
                format!("principal = '{maker}' AND swarm_id = '{swarm}'")
            };
            type Damage = fn(&str, &str, &str) -> String;
            let all: [(&str, Damage); 8] = [
                ("the grant", |of, _, _| {
                    format!("DELETE FROM grants WHERE {of}")
                }),
                ("every grant of the Swarm", |_, _, swarm| {
                    format!("DELETE FROM grants WHERE swarm_id = '{swarm}'")
                }),
                ("the grant has another Swarm", |of, _, _| {
                    format!("UPDATE grants SET swarm_id = 'swarm_{OTHER}' WHERE {of}")
                }),
                ("the grant has a Swarm that is there", |of, _, _| {
                    format!("UPDATE grants SET swarm_id = '{BAD}' WHERE {of}")
                }),
                ("the grant has another operator", |of, _, _| {
                    format!("UPDATE grants SET principal = 'op_{OTHER}' WHERE {of}")
                }),
                ("the grant and the operator", |of, maker, _| {
                    format!(
                        "DELETE FROM grants WHERE {of};
                         DELETE FROM principals WHERE principal_id = '{maker}'"
                    )
                }),
                ("the grant and the audit", |of, _, swarm| {
                    format!(
                        "DELETE FROM grants WHERE {of}; DROP TRIGGER audit_no_delete;
                         DELETE FROM audit WHERE swarm = '{swarm}'"
                    )
                }),
                ("the grant and who is in the audit", |of, _, swarm| {
                    format!(
                        "DELETE FROM grants WHERE {of}; DROP TRIGGER audit_no_update;
                         UPDATE audit SET actor = 'x' WHERE swarm = '{swarm}'"
                    )
                }),
            ];
            for (lost, sql) in all {
                let (h, maker, swarm) = created(driver);
                let guards: Vec<String> = {
                    let db = ledger(&h);
                    let sql = "SELECT sql FROM sqlite_schema WHERE type = 'trigger'
                               AND name IN ('audit_no_delete', 'audit_no_update')";
                    let mut all = db.prepare(sql).unwrap();
                    let rows = all.query_map([], |r| r.get(0)).unwrap();
                    rows.map(Result::unwrap).collect()
                };
                assert_eq!(guards.len(), 2);
                run(&h, &sql(&of(&maker, &swarm), &maker.to_string(), &swarm));
                // The schema is whole again.
                for guard in guards {
                    let guard = guard.replacen("CREATE TRIGGER", "CREATE TRIGGER IF NOT EXISTS", 1);
                    run(&h, &guard);
                }
                let got = adoption_text(h, &swarm);
                if got != Err("corrupt_store".to_owned()) {
                    wrong.push(format!("driver: {driver}, lost: {lost}: {got:?}"));
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// After a real revocation the Swarm goes to another operator, and the human reads that
    /// the earlier one is revoked. One who adopts a Swarm of its own again reads no such thing.
    #[test]
    fn the_terminal_calls_revoked_only_who_is() {
        for driver in [false, true] {
            let (mut h, maker, swarm) = created(driver);
            h.service
                .revoke_principal(&PrincipalRef::Operator(maker))
                .unwrap();
            let text = adoption_text(h, &swarm).unwrap();
            let earlier = text
                .lines()
                .find(|l| l.contains("earlier operator"))
                .unwrap();
            assert!(earlier.contains(&maker.to_string()), "{earlier}");
            assert!(earlier.contains("(revoked)"), "{earlier}");
        }
        // `NEW` made it and is live, and its grant is lost.
        let (h, _, swarm) = created(false);
        run(
            &h,
            &format!(
                "DELETE FROM grants WHERE swarm_id = '{swarm}';
                 INSERT INTO audit (at, swarm, kind, detail, actor)
                     SELECT at, swarm, kind, detail, '{NEW}' FROM audit
                     WHERE swarm = '{swarm}' AND kind = 'swarm.created'"
            ),
        );
        match adoption_text(h, &swarm) {
            Ok(text) => assert!(!text.contains("(revoked)"), "{text}"),
            Err(e) => assert_eq!(e, "corrupt_store"),
        }
    }

    /// The Swarm was adopted since: its first operator is revoked, and the second one is live.
    /// Its grant is lost, and so is what the audit says of the adoption. The first operator
    /// does not stand in for the second.
    #[test]
    fn an_earlier_operator_does_not_stand_in_for_the_last() {
        let sql = "UPDATE audit SET {} WHERE kind = 'swarm.adopted'";
        let mut wrong = Vec::new();
        for damage in [
            // Nothing but the grant is lost.
            "at = at",
            "kind = 'x'",
            "kind = ''",
            "kind = CAST(x'ff' AS TEXT)",
            "actor = 'x'",
            "actor = CAST(x'ff' AS TEXT)",
            "detail = ''",
            "detail = CAST(x'ff' AS TEXT)",
            "swarm = 'x'",
            "swarm = NULL",
        ] {
            let (mut h, maker, swarm) = created(false);
            h.service
                .revoke_principal(&PrincipalRef::Operator(maker))
                .unwrap();
            let PrincipalRef::Operator(second) = create_principal(
                h.service.store_mut(),
                &SeededRandom::new(12),
                None,
                PrincipalKind::Operator,
                WallMs(NOW),
            )
            .unwrap()
            .principal
            else {
                panic!("not an operator");
            };
            let id = swarm.parse().unwrap();
            let AdoptCheck::Proceed(view) = h.service.adopt_check(second, &id).unwrap() else {
                panic!("already adopted");
            };
            swarm_kernel_testkit::harness::adopt(&mut h.service, &view).unwrap();
            run(
                &h,
                &format!("DELETE FROM grants WHERE swarm_id = '{swarm}'"),
            );
            let guard = "SELECT sql FROM sqlite_schema WHERE name = 'audit_no_update'";
            let guard: String = ledger(&h).query_row(guard, [], |r| r.get(0)).unwrap();
            run(&h, "DROP TRIGGER audit_no_update");
            assert!(changes(&h, &sql.replace("{}", damage)), "{damage}");
            run(&h, &guard);
            let got = adoption_text(h, &swarm);
            if got != Err("corrupt_store".to_owned()) {
                wrong.push(format!("{damage}: {got:?}"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// Two rows that contradict each other: a revocation takes every grant away.
    #[test]
    fn a_revoked_operator_with_a_grant_is_damage() {
        for driver in [false, true] {
            let (h, maker, swarm) = created(driver);
            run(
                &h,
                &format!(
                    "UPDATE principals SET revoked = 1, token_hash = NULL
                     WHERE principal_id = '{maker}'"
                ),
            );
            let got = adoption_text(h, &swarm);
            assert!(got.is_err(), "driver: {driver}, {got:?}");
        }
    }

    /// The real command: damage of another Swarm lets it come to the terminal, which is not
    /// there. Damage of the Swarm itself stops it before.
    #[test]
    fn the_command_adopts_beside_another_damaged_swarm() {
        for (damaged, stops) in [(C, false), (BAD, true)] {
            for sql in [
                format!("UPDATE swarms SET team_id = '' WHERE swarm_id = '{damaged}'"),
                format!("UPDATE policies SET policy = x'00' WHERE swarm_id = '{damaged}'"),
                format!("UPDATE swarm_authority SET authority = 'x' WHERE swarm_id = '{damaged}'"),
            ] {
                let h = adoptable();
                assert!(changes(&h, &sql));
                let home = Home::of(&h);
                let said = home.run(&["swarm", "adopt", "--operator", NEW, "--swarm", BAD]);
                let said = said.unwrap_err();
                assert_eq!(said.contains("corrupt_store"), stops, "{sql}: {said}");
                assert_eq!(said.contains("terminal"), !stops, "{sql}: {said}");
            }
        }
    }

    // ------------------------------------------------------------ the hand-back record

    /// `BAD` after an offline downgrade, or after a switch to `native`, and its record.
    fn handed_back(offline: bool) -> (H, String) {
        let mut h = under_kernel();
        hand_back(&mut h, offline);
        let id = mode(&mut h)["last_handback"]["handback_id"].clone();
        (h, id.as_str().unwrap().to_owned())
    }

    fn under_kernel() -> H {
        one(json!({"authority": "kernel", "native_mode": "off", "mode_revision": 3}))
    }

    fn hand_back(h: &mut H, offline: bool) {
        if offline {
            downgrade(h, 3);
        } else {
            let begun = ask(h, "operator", "paseo.swarm.mode.begin", &to_native()).unwrap();
            let commit = json!({"operation_id": "op-commit",
                "transition_id": begun["transition_id"]});
            ask(h, "operator", "paseo.swarm.mode.commit", &commit).unwrap();
        }
    }

    fn downgrade(h: &mut H, revision: u64) {
        try_downgrade(h, revision).unwrap();
    }

    fn try_downgrade(h: &mut H, revision: u64) -> Result<(), String> {
        let request = OfflineRequest {
            operator: OP.parse().unwrap(),
            params: serde_json::from_value(json!({"swarm_id": BAD, "operation_id": "op-d",
                "native_mode": "off", "expected_mode_revision": revision,
                "expected_policy_revision": 4, "expected_lineage_revision": 0,
                "expected_placement_revision": 0, "expected_driver_epoch": 0}))
            .unwrap(),
            request_digest: [7; 32],
        };
        let by = &mut h.service;
        let done = swarm_kernel_testkit::harness::offline_downgrade(by, &request, 1);
        done.map(drop).map_err(|e| e.code().as_str().to_owned())
    }

    fn mode(h: &mut H) -> Value {
        ask(
            h,
            "operator",
            "paseo.swarm.mode.get",
            &json!({"swarm_id": BAD}),
        )
        .unwrap()
    }

    /// Every value of the record, damaged one at a time. The Swarm stays served, the answer
    /// says the authority, and it names the record exactly when the record can be read.
    #[test]
    fn a_damaged_hand_back_record_hides_no_authority() {
        for offline in [false, true] {
            let (mut h, id) = handed_back(offline);
            let sound = mode(&mut h);
            assert!(sound.get("handback_damaged").is_none(), "{sound}");
            let mut lost = sound.clone();
            lost.as_object_mut().unwrap().remove("last_handback");
            lost["handback_damaged"] = json!(true);
            lost["last_origin_seq"] = json!(0);
            let mut all: Vec<String> = Vec::new();
            for column in columns(&h, "paseo_handbacks") {
                for value in ["'x'", "NULL", "-1", "7", "x'00'"] {
                    all.push(format!("UPDATE paseo_handbacks SET {column} = {value}"));
                }
            }
            for column in columns(&h, "paseo_handback_items") {
                for (value, part) in [
                    ("'x'", "header"),
                    ("7", "header"),
                    ("x'00'", "header"),
                    ("'x'", "policy"),
                    ("7", "policy"),
                    ("x'7B7D'", "policy"),
                ] {
                    all.push(format!(
                        "UPDATE paseo_handback_items SET {column} = {value} WHERE part = '{part}'"
                    ));
                }
            }
            all.push("DELETE FROM paseo_handback_items".to_owned());
            all.push("DELETE FROM paseo_handback_items WHERE part = 'header'".to_owned());
            all.push(format!("UPDATE paseo_handback_items SET canonical =
                CAST(replace(CAST(canonical AS TEXT), '{BAD}', '{C}') AS BLOB) WHERE part = 'header'"));
            let mut damaged = 0;
            for sql in all {
                let (mut h, id) = handed_back(offline);
                let own = mode(&mut h);
                if !changes(&h, &sql) {
                    continue;
                }
                let mut h = h;
                // A kernel that runs meets it with the read. It compares no digest, so it
                // finds less than a start.
                let met = mode(&mut h);
                assert_eq!(met["record"], sound["record"], "{offline} {sql}");
                let said = met["handback_damaged"] == json!(true);
                assert_ne!(said, met.get("last_handback").is_some(), "{sql}: {met}");
                assert!(
                    h.service.is_served(&BAD.parse().unwrap()),
                    "{offline} {sql}"
                );
                let mut h = match h.restart() {
                    Ok(h) => h,
                    // No kernel starts with a row that names no Swarm, of whatever kind.
                    Err(e) => {
                        let names = ["SET swarm_id", "SET handback_id"];
                        assert!(
                            names.iter().any(|n| sql.contains(n)),
                            "{offline} {sql}: {e}"
                        );
                        continue;
                    }
                };
                assert!(
                    h.service.is_served(&BAD.parse().unwrap()),
                    "{offline} {sql}"
                );
                let now = mode(&mut h);
                let get = json!({"swarm_id": BAD, "handback_id": id, "part": "policy"});
                let got = ask(&mut h, "operator", "paseo.swarm.handback.get", &get);
                let mut names = now.clone();
                names["last_handback"] = Value::Null;
                let mut before = own.clone();
                before["last_handback"] = Value::Null;
                if got.is_ok() {
                    // An allowed value of a column that no digest covers.
                    assert_eq!(names, before, "{offline} {sql}");
                } else {
                    let expected = lost.as_object().unwrap().keys().collect::<Vec<_>>();
                    let keys = now.as_object().unwrap().keys().collect::<Vec<_>>();
                    assert_eq!(keys, expected, "{offline} {sql}: {now}");
                    assert_eq!(now["record"], before["record"], "{offline} {sql}");
                    damaged += 1;
                }
                let shown = Home::of(&h)
                    .run(&["swarm", "show", "--swarm", BAD])
                    .unwrap();
                assert_eq!(shown["mode"], now, "{offline} {sql}");
            }
            assert!(damaged >= 18, "{offline} {damaged}");
            assert!(!id.is_empty());
        }
    }

    /// Without its record the number of the last message is given only when the counter and
    /// what the hand-back left beside its record say the same, and no message is above it.
    #[test]
    fn the_number_is_given_without_the_record_only_when_it_is_certain() {
        const LOST: &str = "DELETE FROM paseo_handback_items WHERE part = 'header'";
        for offline in [false, true] {
            for used in [None, Some(5)] {
                let start = || {
                    let mut h = under_kernel();
                    let node = h.node;
                    if let Some(n) = used {
                        run(
                            &h,
                            &format!("INSERT INTO seqs VALUES ('{BAD}', '{node}', {n})"),
                        );
                    }
                    hand_back(&mut h, offline);
                    let sound = mode(&mut h);
                    assert!(sound.get("last_origin_seq").is_none(), "{sound}");
                    run(&h, LOST);
                    (h, node)
                };
                let last = used.unwrap_or(0);
                let (_, node) = start();
                let counter = |n: i64| {
                    format!(
                        "INSERT INTO seqs VALUES ('{BAD}', '{node}', {n})
                             ON CONFLICT DO UPDATE SET last = excluded.last"
                    )
                };
                let left = |set: &str| format!("UPDATE paseo_handed_back SET {set}");
                let message = |node: &str, n: i64| {
                    format!("INSERT INTO messages VALUES ('{BAD}', '{node}', {n}, 'd', 1, x'00')")
                };
                let other = "node_7123456789ABCDEFGHJKMNPQRS";
                let mut cases = vec![
                    (String::new(), true),
                    (counter(last), true),
                    (counter(last.saturating_add(1)), false),
                    (counter(-1), false),
                    (message(&node.to_string(), last.saturating_add(1)), false),
                    (message(other, last.saturating_add(9)), true),
                    (left(&format!("node = '{other}'")), false),
                    (left("node = 'x'"), false),
                    (left("mode_revision = 3"), false),
                    (left("last_origin_seq = last_origin_seq + 1"), false),
                    (left("handback_id = 'x'"), false),
                    ("DELETE FROM paseo_handed_back".to_owned(), false),
                ];
                if used.is_some() {
                    cases.push((counter(last.saturating_sub(1)), false));
                    cases.push(("DELETE FROM seqs".to_owned(), false));
                    cases.push((message(&node.to_string(), last), true));
                }
                for (sql, certain) in cases {
                    let (mut h, _) = start();
                    run(&h, &sql);
                    let got = mode(&mut h);
                    assert_eq!(got["handback_damaged"], json!(true), "{sql}");
                    assert_eq!(got["record"]["authority"], json!("native"), "{sql}");
                    let want = certain.then(|| json!(last));
                    assert_eq!(got.get("last_origin_seq"), want.as_ref(), "{offline} {sql}");
                    let shown = Home::of(&h).run(&["swarm", "show", "--swarm", BAD]);
                    if let Ok(shown) = shown {
                        assert_eq!(shown["mode"], got, "{offline} {sql}");
                    } else {
                        // The check of the start found it.
                        assert!(
                            !h.restart()
                                .unwrap()
                                .service
                                .is_served(&BAD.parse().unwrap())
                        );
                    }
                }
            }
        }
    }

    /// A record whose items are not the written ones can still say which one it is. Then the
    /// number has to be the one of this record.
    #[test]
    fn the_number_belongs_to_the_damaged_record() {
        for offline in [false, true] {
            for (other, want) in [(false, Some(json!(0))), (true, None)] {
                let (h, _) = handed_back(offline);
                run(
                    &h,
                    "UPDATE paseo_handback_items SET canonical = x'7B7D' WHERE part = 'policy'",
                );
                if other {
                    run(
                        &h,
                        "UPDATE paseo_handed_back SET handback_id =
                             'hbk_7123456789ABCDEFGHJKMNPQRS'",
                    );
                }
                let mut h = h.restart().unwrap();
                let got = mode(&mut h);
                assert_eq!(got["handback_damaged"], json!(true), "{offline} {other}");
                assert_eq!(
                    got.get("last_origin_seq"),
                    want.as_ref(),
                    "{offline} {other}"
                );
            }
        }
    }

    /// A read that fails says nothing about a record. So the answer is the one of a kernel that
    /// can read, or an error, and never a number that the unread record would refute.
    #[test]
    fn a_failed_read_makes_no_number_certain() {
        use std::sync::atomic::Ordering::Relaxed;
        for other in [false, true] {
            let (h, _) = handed_back(false);
            run(
                &h,
                "UPDATE paseo_handback_items SET canonical = x'7B7D' WHERE part = 'policy'",
            );
            if other {
                run(
                    &h,
                    "UPDATE paseo_handed_back SET handback_id = 'hbk_7123456789ABCDEFGHJKMNPQRS'",
                );
            }
            let mut h = h.restart().unwrap();
            let whole = mode(&mut h);
            assert_eq!(whole.get("last_origin_seq").is_none(), other, "{whole}");
            let left = h.service.store_mut().stop_at_step().unwrap();
            let p = json!({"swarm_id": BAD});
            let mut failed = 0;
            for at in 1.. {
                left.store(at, Relaxed);
                let got = ask(&mut h, "operator", "paseo.swarm.mode.get", &p);
                let done = left.swap(0, Relaxed) > 0;
                match got {
                    Ok(got) => assert_eq!(got, whole, "{other}, step {at}"),
                    Err(_) => failed += 1,
                }
                if done {
                    break;
                }
            }
            assert!(failed > 20, "{failed}");
        }
    }

    /// The number and the record are written together or not at all.
    #[test]
    fn a_failed_hand_back_leaves_neither_number_nor_record() {
        for offline in [false, true] {
            let mut failed = 0_u32;
            for point in points::SWITCH_WRITE_POINTS {
                let mut h = under_kernel();
                let done = if offline {
                    h.faults.arm(point, 1);
                    try_downgrade(&mut h, 3).is_ok()
                } else {
                    let begun = ask(&mut h, "operator", "paseo.swarm.mode.begin", &to_native());
                    h.faults.arm(point, 1);
                    let commit = json!({"operation_id": "op-commit",
                        "transition_id": begun.unwrap()["transition_id"]});
                    ask(&mut h, "operator", "paseo.swarm.mode.commit", &commit).is_ok()
                };
                let count = |table: &str| -> i64 {
                    let sql = format!("SELECT count(*) FROM {table}");
                    ledger(&h).query_row(&sql, [], |r| r.get(0)).unwrap()
                };
                let rows = [count("paseo_handbacks"), count("paseo_handed_back")];
                assert_eq!(rows, [i64::from(done); 2], "{offline} {point}");
                failed = failed.saturating_add(u32::from(!done));
            }
            assert!(failed >= 3, "{offline} {failed}");
        }
    }

    /// A damaged number is named in the log, and its Swarm is served.
    #[test]
    fn the_log_names_a_damaged_number() {
        for set in [
            "node = 7",
            "handback_id = 'x'",
            "mode_revision = 0",
            "last_origin_seq = -1",
        ] {
            let (h, _) = handed_back(false);
            let sql =
                format!("PRAGMA ignore_check_constraints = 1; UPDATE paseo_handed_back SET {set}");
            run(&h, &sql);
            let mut h = h.restart().unwrap();
            assert!(h.service.is_served(&BAD.parse().unwrap()), "{set}");
            let notes = h.service.take_notes();
            let named = notes
                .iter()
                .any(|n| n.contains(BAD) && n.contains("handback number"));
            assert!(named, "{set}: {notes:?}");
            assert!(mode(&mut h).get("last_handback").is_some(), "{set}");
        }
    }

    /// Nothing but a committed switch changes the counter of a `native` Swarm.
    #[test]
    fn the_counter_stays_while_the_swarm_is_native() {
        for offline in [false, true] {
            let mut h = under_kernel();
            run(
                &h,
                &format!("INSERT INTO seqs VALUES ('{BAD}', '{}', 5)", h.node),
            );
            hand_back(&mut h, offline);
            let last = |h: &H| -> Vec<i64> {
                let c = ledger(h);
                let mut all = c.prepare("SELECT last FROM seqs").unwrap();
                let rows = all.query_map([], |r| r.get(0)).unwrap();
                rows.map(Result::unwrap).collect()
            };
            let begun = begin_to_kernel(&mut h);
            assert_eq!(last(&h), [5], "{offline}");
            let abort = json!({"operation_id": "op-abort", "reason": "r",
                "transition_id": begun["transition_id"]});
            ask(&mut h, "operator", "paseo.swarm.mode.abort", &abort).unwrap();
            assert_eq!(last(&h), [5], "{offline}");
            // Retention, long after the end of everything.
            h.clock.advance(400 * 24 * 3_600_000);
            h.service.tick().unwrap();
            assert_eq!(last(&h), [5], "{offline}");
            run(
                &h,
                "DELETE FROM paseo_handback_items; DELETE FROM paseo_handbacks",
            );
            assert_eq!(mode(&mut h)["last_origin_seq"], json!(5), "{offline}");
        }
    }

    /// The whole row of the record is lost. A switch says that the Swarm went to `native`;
    /// after an offline downgrade nothing does, so the authority contradicts the ledger.
    #[test]
    fn a_lost_record_is_said_or_marks_its_swarm() {
        for offline in [false, true] {
            let (h, _) = handed_back(offline);
            run(
                &h,
                "DELETE FROM paseo_handback_items; DELETE FROM paseo_handbacks",
            );
            let mut h = h.restart().unwrap();
            assert_eq!(h.service.is_served(&BAD.parse().unwrap()), !offline);
            if !offline {
                assert_eq!(mode(&mut h)["handback_damaged"], json!(true));
            }
        }
    }

    /// A damaged record explains no other authority than `native`.
    #[test]
    fn damage_of_a_record_never_explains_the_kernel() {
        for sql in [
            "UPDATE swarm_authority SET authority = 'kernel'",
            "UPDATE paseo_swarms SET mode_revision = 1",
            "UPDATE paseo_swarms SET mode_revision = 0",
        ] {
            for offline in [false, true] {
                let (h, _) = handed_back(offline);
                run(
                    &h,
                    "UPDATE paseo_handback_items SET canonical = x'00' WHERE part = 'header'",
                );
                run(&h, sql);
                let h = h.restart().unwrap();
                let served = h.service.is_served(&BAD.parse().unwrap());
                // `one` starts at revision 3 without a switch that says so, so a lower one
                // than the ledger knows of is found only where a switch is stored.
                if sql.contains("kernel") || !offline || sql.ends_with('0') {
                    assert!(!served, "{offline} {sql}");
                }
            }
        }
    }

    /// Neither field is there where no record has to be: on a Swarm that was never switched, on
    /// one whose only switch was aborted, and under the kernel, also beside a damaged record.
    #[test]
    fn a_record_is_missed_only_where_one_has_to_be() {
        let silent = |h: &mut H, what: &str| {
            let now = mode(h);
            assert!(now.get("handback_damaged").is_none(), "{what}: {now}");
            assert!(now.get("last_handback").is_none(), "{what}: {now}");
        };
        silent(&mut one(json!({})), "never switched");
        let open = json!({"transition": {"transition_id": "trn_0123456789ABCDEFGHJKMNPQRS",
            "operation_id": "op-open", "from": "native", "to": "kernel", "phase": "fencing_in",
            "started_at_ms": NOW, "drain_deadline_ms": NOW + 1}});
        let mut h = one(open);
        silent(&mut h, "an open switch");
        run(
            &h,
            &format!("UPDATE paseo_swarm_transitions SET principal = '{OP}'"),
        );
        let abort = json!({"operation_id": "op-abort", "reason": "no",
            "transition_id": "trn_0123456789ABCDEFGHJKMNPQRS"});
        ask(&mut h, "operator", "paseo.swarm.mode.abort", &abort).unwrap();
        silent(&mut h, "an aborted switch");
        assert_eq!(mode(&mut h)["record"]["mode_revision"], json!(0));
        // Back under the kernel, with the record of an earlier period.
        let (h, _) = handed_back(false);
        run(
            &h,
            "UPDATE swarm_authority SET authority = 'kernel';
             UPDATE paseo_swarms SET mode_revision = mode_revision + 1;
             UPDATE paseo_handback_items SET canonical = x'00' WHERE part = 'header'",
        );
        let mut h = h;
        silent(&mut h, "under the kernel");
    }

    /// The way out: a human can approve a new switch to the kernel beside the damaged record.
    #[test]
    fn a_new_switch_begins_beside_a_damaged_record() {
        for offline in [false, true] {
            let (mut h, _) = handed_back(offline);
            run(&h, "UPDATE paseo_handback_items SET canonical = x'00'");
            let mut h = {
                assert_eq!(mode(&mut h)["handback_damaged"], json!(true));
                h.restart().unwrap()
            };
            let begun = begin_to_kernel(&mut h);
            assert_eq!(begun["phase"], json!("fencing_in"), "{offline} {begun}");
        }
    }

    fn begin_to_kernel(h: &mut H) -> Value {
        let now = mode(h);
        let none = manifest_digest(std::iter::empty()).unwrap();
        let wire: PolicyWire = serde_json::from_value(policy()).unwrap();
        let params = json!({"swarm_id": BAD, "operation_id": "op-in", "to": "kernel",
            "drain_timeout_ms": 60_000,
            "host": {"control_revision": 7, "worker_ref": "w",
                "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}},
            "manifest_digest": none.as_str(), "manifest_count": 0,
            "placement": {"project_ref": "p", "workspace_ref": "w"},
            "import": [], "parentless_generated": [],
            "resulting_policy_digest": wire.digest().unwrap().as_str(),
            "confirmed_differences": [], "drivers": [DRV], "last_native_seq": 41,
            "expected_mode_revision": now["record"]["mode_revision"],
            "expected_policy_revision": now["policy_revision"],
            "expected_lineage_revision": now["lineage_revision"],
            "expected_placement_revision": now["record"]["placement_revision"],
            "expected_driver_epoch": now["record"]["driver_epoch"]});
        approve(h, "paseo.swarm.mode.begin", &params);
        ask(h, "operator", "paseo.swarm.mode.begin", &params).unwrap()
    }

    fn approve(h: &mut H, method: &str, params: &Value) {
        let object = params.as_object().unwrap();
        let grant = Grant {
            grant_id: GrantId::from_bytes([7; 32]),
            principal: OP.parse().unwrap(),
            node: h.node,
            instance: h.service.config().kernel_instance.unwrap(),
            kind: GrantKind::Operation,
            method: method.to_owned(),
            swarm: Some(h.swarm),
            operation_id: Some(params["operation_id"].as_str().unwrap().parse().unwrap()),
            request_digest: Some(request_digest_bytes(method, object).unwrap()),
            facts_digest: Some(h.facts_digest(method, params)),
            issued_at: h.clock.wall(),
            expires_at: WallMs(h.clock.wall().0.saturating_add(300_000)),
            consumed_at: None,
        };
        h.service.store_mut().seed_grant(&grant).unwrap();
    }

    /// Another damaged record beside the one that counts changes nothing.
    #[test]
    fn an_earlier_damaged_record_changes_nothing() {
        let (h, id) = handed_back(false);
        run(
            &h,
            &format!(
                "INSERT INTO paseo_handbacks SELECT 'hbk_0123456789ABCDEFGHJKMNPQRS', swarm_id, 'x',
                     digest, created_at, 7, 7, 7, NULL, NULL, NULL, 'open' FROM paseo_handbacks;
                 INSERT INTO paseo_handbacks SELECT 'x', '{BAD}', transition_id, digest, created_at,
                     7, 7, 7, NULL, NULL, NULL, 'open' FROM paseo_handbacks LIMIT 1"
            ),
        );
        let mut h = h.restart().unwrap();
        assert!(h.service.is_served(&BAD.parse().unwrap()));
        let now = mode(&mut h);
        assert_eq!(now["last_handback"]["handback_id"], json!(id));
        assert!(now.get("handback_damaged").is_none());
        let get = json!({"swarm_id": BAD, "handback_id": id, "part": "header"});
        ask(&mut h, "operator", "paseo.swarm.handback.get", &get).unwrap();
        let home = Home::of(&h);
        assert!(
            home.run(&["swarm", "receipt", "show", "--receipt-id", &id])
                .is_ok()
        );
    }

    /// `swarm show` and `swarm receipt show` beside damage of another Swarm (N54).
    #[test]
    fn the_offline_reads_go_on_beside_another_damaged_swarm() {
        for damage in [
            "UPDATE swarms SET team_id = ''",
            "UPDATE swarm_authority SET authority = 'x'",
        ] {
            let h = three();
            assert!(changes(&h, &format!("{damage} WHERE swarm_id = '{B}'")));
            let home = Home::of(&h);
            assert!(
                home.run(&["swarm", "show", "--swarm", BAD]).is_ok(),
                "{damage}"
            );
            let said = home.run(&["swarm", "show", "--swarm", B]).unwrap_err();
            assert!(
                said.starts_with("swarm-kernel: corrupt_store: "),
                "{damage}: {said}"
            );
        }
    }
}
