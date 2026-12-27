//! DAMAGE-CONTAIN step 1 (Lead #420): a damaged stored row stops its own Swarm and no
//! other. Two Swarms have the same work; each kind of row the timer pass or a lease reads
//! is damaged in one of them, before a tick and before a lease. The healthy Swarm ends
//! exactly as it does without the damage. SQLite only, and without Paseo.

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::credential::{
        Credential, CredentialState, CredentialStore, NewCredential,
    };
    use swarm_kernel_core::ext_paseo::switch::SettlementKind;
    use swarm_kernel_core::ids::{Epoch, SwarmId};
    use swarm_kernel_core::lineage::LifecycleStore as _;
    use swarm_kernel_core::operator::{Grant, GrantId, GrantKind};
    use swarm_kernel_core::traits::{AuditEvent, PrincipalRef, WallMs};
    use swarm_kernel_proto::canonical::request_digest_bytes;
    use swarm_kernel_proto::ext_paseo::switch::manifest_digest;
    use swarm_kernel_proto::lifecycle::proposal_digest;
    use swarm_kernel_proto::wire::PolicyWire;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_server::event::Event;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{Harness, Prepared, Response, SWARM as BAD};
    use swarm_kernel_testkit::in_parts;
    use swarm_kernel_testkit::parts::Part;
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    /// The rows of `BAD` have IDs that begin with `_0A`, their copies with `_1A`.
    const GOOD: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_2123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_2123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    /// Everything timed is due within this, and a lease has run out.
    const LATER: u64 = 300_000;
    const MEMBERS: [&str; 4] = ["lead", "alice", "bob", "carol"];

    fn id(prefix: &str, swarm: &str, n: usize) -> String {
        let first = if swarm == BAD { '0' } else { '1' };
        let last = char::from(b'0'.saturating_add(u8::try_from(n).unwrap()));
        format!("{prefix}_{first}A23456789ABCDEFGHJKMNPQR{last}")
    }

    fn session(swarm: &str, member: &str) -> String {
        id(
            "sess",
            swarm,
            MEMBERS.iter().position(|m| *m == member).unwrap(),
        )
    }

    fn digest(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    /// The deliveries of each Swarm, in admission order: one that is leased before the
    /// damage, one whose deadline passes, two that wait (one of them for a member that
    /// cannot work yet), and one that retention removes.
    fn fixture() -> Value {
        let node = swarm_kernel_testkit::harness::NODE;
        let message = |n: usize, from: &str, to: &str, at: u64| {
            json!({"message_id": {"swarm_id": BAD, "origin_node": node, "origin_seq": n},
                "from_member_id": from, "to_member_id": to, "thread_id": "t",
                "summary": "s", "body": "b", "admitted_at_utc_ms": at})
        };
        let delivery = |n: usize, state: &str, expires: u64| {
            json!({"message_id": {"swarm_id": BAD, "origin_node": node, "origin_seq": n},
                "delivery_id": id("dlv", BAD, n), "state": state, "expires_at_utc_ms": expires})
        };
        let old = NOW - 40 * 86_400_000;
        let sessions: Vec<Value> = MEMBERS
            .iter()
            .map(|m| {
                json!({"session_id": session(BAD, m), "member_id": m, "driver_id": DRV,
                    "epoch": 1})
            })
            .collect();
        let members: Vec<Value> = MEMBERS
            .iter()
            .map(|m| json!({"member_id": m, "role_id": "worker", "pool": "codex"}))
            .collect();
        json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "worker",
                    "grants": [{"capability": "team.message", "scope": "*"}]}],
                "members": members,
                "concurrency": {"pools": {"codex": 9}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [BAD, GOOD], "capabilities": ["ext.paseo"]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [BAD, GOOD], "operator": OP,
                    "capabilities": ["ack", "lifecycle", "availability", "ext.paseo"]},
                "observer": {"kind": "observer", "id": WATCHER, "scopes": [BAD, GOOD],
                    "operator": OP, "capabilities": ["ext.paseo"]}},
            "authority": {
                BAD: {"authority": "kernel", "native_mode": "off", "mode_revision": 1},
                GOOD: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
            "sessions": sessions,
            "messages": [message(1, "lead", "alice", NOW), message(2, "lead", "bob", NOW),
                message(3, "alice", "lead", NOW), message(4, "lead", "carol", NOW),
                message(5, "lead", "bob", old)],
            "deliveries": [delivery(1, "queued", NOW + 9_000_000),
                delivery(2, "queued", NOW + 60_000), delivery(3, "queued", NOW + 9_000_000),
                delivery(4, "queued", NOW + 9_000_000), delivery(5, "handed_off", old)],
            "availability": {"carol": {"state": "unavailable", "retry_after_ms": 60_000,
                "wait_end_ms": NOW + 60_000}},
            "lineage": [
                {"member_id": "gone", "parent_member_id": "alice", "pool": "codex",
                    "state": "terminated", "activated_epoch": 1},
                {"member_id": "kid", "parent_member_id": "alice", "pool": "codex",
                    "state": "admitted", "admitted_at_ms": old}],
            "proposals": [{"proposal_id": id("prop", BAD, 1), "parent_member_id": "alice",
                "member_id": "asked", "binding_kind": "paseo", "pool": "codex", "request_digest": digest("aa"),
                "launch_digest": digest("bb"), "prompt_digest": digest("cc"),
                "replay_key": "rp", "reasons": ["disabled"], "expires_at_ms": NOW + 60_000}],
            "intents": [{"intent_id": id("int", BAD, 1), "kind": "reset", "member_id": "alice",
                "origin": "apply", "replay_key": "rk", "launch_digest": digest("bb"),
                "prompt_digest": digest("cc"), "expires_at_ms": NOW + 60_000,
                "expected_session": {"session_id": session(BAD, "alice"), "epoch": 1}}]
        })
    }

    /// Both Swarms with the same work, and the first delivery of each leased.
    fn harness() -> H {
        harness_of(&fixture())
    }

    fn harness_of(fixture: &Value) -> H {
        once(&fixture.to_string(), || filled_with(fixture))
    }

    /// The kernel that `make` prepares. That is done once in a process; every call then gets a
    /// copy, which knows nothing of the others. `name` stands for everything `make` depends on.
    fn once(name: &str, make: impl FnOnce() -> H) -> H {
        type Made = Arc<OnceLock<Prepared>>;
        static MADE: Mutex<BTreeMap<String, Made>> = Mutex::new(BTreeMap::new());
        let made = {
            let mut all = MADE.lock().unwrap();
            all.entry(name.to_owned()).or_default().clone()
        };
        let made = made.get_or_init(|| make().prepared().unwrap());
        made.copy().unwrap()
    }

    /// Every row of every table, as text, but for the hash of a random session token.
    fn every_row(h: &H) -> Vec<String> {
        let db = raw(h);
        let rows = |sql: &str| -> Vec<String> {
            let mut all = db.prepare(sql).unwrap();
            let all = all.query_map([], |r| r.get(0)).unwrap();
            all.map(Result::unwrap).collect()
        };
        let tables = rows(
            "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite%'
             ORDER BY name",
        );
        let mut out = Vec::new();
        for t in tables {
            let columns = rows(&format!(
                "SELECT 'quote(\"' || name || '\")' FROM pragma_table_info('{t}')
                 WHERE '{t}' <> 'credentials' OR name <> 'token_hash'"
            ));
            let row = columns.join(" || ' ' || ");
            out.extend(rows(&format!(
                "SELECT '{t} ' || {row} FROM \"{t}\" ORDER BY 1"
            )));
        }
        out
    }

    /// The cases start on copies of a kernel that was prepared once. A copy does what that
    /// kernel would have done, also where only its memory says what: the time of a lease, an
    /// attachment, the damage it has met. And no copy sees what another did.
    #[test]
    fn a_copy_goes_on_as_the_kernel_itself() {
        let f = fixture();
        let goes_on = |mut h: H, damaged: bool| {
            let mut seen = vec![format!("{:?}", every_row(&h))];
            for ms in [1, 90_000, 20_000, 400_000, 90_000_000] {
                let served = [BAD, GOOD].map(|s| h.service.is_served(&s.parse().unwrap()));
                assert_eq!(served, [!damaged, true]);
                h.clock.advance(ms);
                seen.push(format!("{:?}", h.tick()));
                seen.push(format!("{:?}", h.service.take_notes()));
                seen.push(format!("{:?}", lease(&mut h, 5)));
                seen.push(format!("{:?}", every_row(&h)));
            }
            seen
        };
        let damaged = |make: &dyn Fn() -> H| {
            let mut h = make();
            raw(&h)
                .execute(
                    "UPDATE deliveries SET state = 'x' WHERE swarm = ?1 AND seq = 1",
                    [BAD],
                )
                .unwrap();
            // The lease has some of its time left.
            h.clock.advance(20_000);
            let _ = h.tick();
            assert!(!h.service.take_notes().is_empty());
            h
        };
        let itself = || filled_with(&f);
        let copy = || itself().prepared().unwrap().copy().unwrap();
        let sound = goes_on(itself(), false);
        assert_eq!(goes_on(copy(), false), sound);
        let want = goes_on(damaged(&itself), true);
        assert_ne!(want, sound);
        let prepared = damaged(&itself).prepared().unwrap();
        for _ in 0..2 {
            assert_eq!(goes_on(prepared.copy().unwrap(), true), want);
        }
    }

    fn filled_with(fixture: &Value) -> H {
        let mut h = authority_harness::<SqliteStore>(fixture).unwrap();
        for (n, expires) in [(1, NOW + 60_000), (2, NOW + 90_000), (3, NOW + 90_000_000)] {
            let new = NewCredential {
                credential: Credential {
                    credential_id: id("cred", BAD, n).parse().unwrap(),
                    swarm: h.swarm,
                    member: "bob".parse().unwrap(),
                    session: session(BAD, "bob").parse().unwrap(),
                    epoch: Epoch::new(1).unwrap(),
                    ceiling: None,
                    issued_by: PrincipalRef::Operator(OP.parse().unwrap()),
                    issued_at: WallMs(NOW),
                    expires_at: WallMs(expires),
                    state: CredentialState::Live,
                },
                token_hash: [u8::try_from(n).unwrap(); 32],
                audit: AuditEvent {
                    kind: "credential.issued",
                    detail: String::new(),
                },
                operation: None,
            };
            let store = h.service.store_mut();
            store.issue_credential(new, WallMs(NOW)).unwrap();
        }
        let db = raw(&h);
        // What only time or the extension writes.
        db.execute_batch(&format!(
            "UPDATE credentials SET state = 'expired', state_at = 1000 WHERE credential_id = '{}';
             UPDATE lineage SET terminated_at = 1000 WHERE member_id = 'gone';
             UPDATE deliveries SET terminal_at = 1000 WHERE seq = 5;
             UPDATE deliveries SET admission_order = admission_order * 10;
             INSERT INTO lanes VALUES ('{BAD}', 'lead', 'alice', 1);
             INSERT INTO paseo_shadow_windows (window_id, swarm_id, observer, operator, state, opened_at,
                 closed_at, policy_revision, control_revision, mode_revision, trust,
                 baseline_trusted, control_rollback, comparator_version, policy, open_operation,
                 observations, facts, simulated_seq, scope_project, scope_workspace)
               VALUES ('{window}', '{BAD}', 'obs_2123456789ABCDEFGHJKMNPQRS', '{OP}', 'closed', {NOW},
                 {NOW}, 1, 0, 0, CAST('{{\"host\":\"unknown\",\"members_sandboxed\":false,
                     \"operator_approved_baseline\":false}}' AS BLOB),
                 0, 0, 'v', x'7b7d', 'open', 0, 0, 0, '', '');
             INSERT INTO paseo_shadow_attempts VALUES ('{window}', 'a',
                 CAST('{{\"operation\":\"direct_send\",\"recorded\":[],\"pending\":[]}}' AS BLOB),
                 {NOW});",
            id("cred", BAD, 2),
            window = id("win", BAD, 1),
        ))
        .unwrap();
        for table in [
            "sessions",
            "messages",
            "deliveries",
            "policies",
            "availability",
            "lineage",
            "intents",
            "proposals",
            "credentials",
            "lanes",
            "seqs",
            "paseo_shadow_windows",
            "paseo_shadow_attempts",
            "used_members",
        ] {
            copy(&db, table);
        }
        // The leases of `GOOD` are those of `BAD`, so its driver has the same attachment.
        db.execute_batch(&format!(
            "UPDATE grants AS g SET (attach_epoch, worker_generation, kinds) =
                 (SELECT attach_epoch, worker_generation, kinds FROM grants AS b
                  WHERE b.principal = g.principal AND b.swarm_id = '{BAD}')
               WHERE swarm_id = '{GOOD}' AND principal IN
                 (SELECT principal FROM grants WHERE swarm_id = '{BAD}');
             UPDATE swarm_authority SET driver_epoch = max(driver_epoch,
                 (SELECT driver_epoch FROM swarm_authority WHERE swarm_id = '{BAD}'))
               WHERE swarm_id = '{GOOD}'"
        ))
        .unwrap();
        // The digest of a proposal names its Swarm.
        let good: SwarmId = GOOD.parse().unwrap();
        for p in h.service.store().pending_proposals(&good).unwrap() {
            let digest = proposal_digest(good, &p).unwrap();
            let sql = "UPDATE proposals SET proposal_digest = ?1 WHERE proposal_id = ?2";
            let changed = db
                .execute(sql, (digest, p.proposal_id.to_string()))
                .unwrap();
            assert_eq!(changed, 1);
        }
        // The counters stand where these numbers would have come from.
        db.execute_batch(
            "INSERT OR REPLACE INTO counters
               SELECT 'admission_order', max(admission_order) FROM deliveries
                     HAVING count(*) > 0;
             INSERT OR REPLACE INTO counters SELECT 'lease_order', max(position) FROM lanes HAVING count(*) > 0;",
        )
        .unwrap();
        let mut h = h
            .restart_with(|c| c.retention_ms = Some(86_400_000))
            .unwrap();
        for swarm in [BAD, GOOD] {
            let p = json!({"swarm_id": swarm, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": format!("attach-{swarm}")});
            ok(&call(&mut h, "driver", "driver.attach", &p));
        }
        assert_eq!(lease(&mut h, 2), [id("dlv", BAD, 1), id("dlv", GOOD, 1)]);
        h
    }

    /// The rows of `BAD` once more for `GOOD`. Its deliveries come right after their
    /// originals in admission order.
    fn copy(db: &Connection, table: &str) {
        let mut names: Vec<(String, String)> = Vec::new();
        let mut stmt = db
            .prepare(&format!(
                "SELECT name, type FROM pragma_table_info('{table}')"
            ))
            .unwrap();
        for row in stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap() {
            names.push(row.unwrap());
        }
        let values: Vec<String> = names
            .iter()
            .map(|(name, kind)| match (name.as_str(), kind.as_str()) {
                ("admission_order", _) => "admission_order + 5".to_owned(),
                ("token_hash", _) => "randomblob(32)".to_owned(),
                (name, "TEXT") => {
                    format!("replace(replace({name}, '{BAD}', '{GOOD}'), '_0A', '_1A')")
                }
                (name, _) => name.to_owned(),
            })
            .collect();
        let sql = format!(
            "INSERT OR REPLACE INTO {table} SELECT {} FROM {table}",
            values.join(", ")
        );
        assert!(db.execute(&sql, []).unwrap() > 0, "{table}");
    }

    /// A connection that writes what no kernel writes.
    fn raw(h: &H) -> Connection {
        let c = Connection::open(h.service.store().dir().unwrap().join("ledger.sqlite3")).unwrap();
        c.execute_batch(
            "PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON;
             PRAGMA synchronous = OFF",
        )
        .unwrap();
        c
    }

    /// Makes Swarms that were never under the kernel out of those whose ID is `LIKE` `swarms`:
    /// `native` with `mode_revision` 0, and without a row or a number that only a kernel with the
    /// authority writes (SPEC §15.11).
    fn never_switched(h: &H, swarms: &str) {
        let db = raw(h);
        let run = |sql: &str| db.execute(sql, [swarms]).unwrap();
        run("DELETE FROM paseo_switch_settlements WHERE transition_id IN
             (SELECT transition_id FROM paseo_swarm_transitions WHERE swarm_id LIKE ?1)");
        for (table, column) in [
            ("paseo_swarm_transitions", "swarm_id"),
            ("sessions", "swarm_id"),
            ("credentials", "swarm_id"),
            ("availability", "swarm_id"),
            ("lanes", "swarm"),
            ("seqs", "swarm"),
            ("messages", "swarm"),
            ("deliveries", "swarm"),
            ("idempotency", "swarm"),
            ("lineage", "swarm_id"),
            ("member_launch", "swarm_id"),
            ("spawn_history", "swarm_id"),
            ("proposals", "swarm_id"),
            ("intents", "swarm_id"),
            ("paseo_intents", "swarm_id"),
        ] {
            run(&format!("DELETE FROM {table} WHERE {column} LIKE ?1"));
        }
        run(
            "UPDATE grants SET attach_epoch = 0, worker_generation = 0, kinds = ''
             WHERE swarm_id LIKE ?1",
        );
        run(
            "UPDATE swarm_authority SET authority = 'native', driver_epoch = 0,
             worker_generation = 0, lineage_revision = 0, placement_revision = 0
             WHERE swarm_id LIKE ?1",
        );
        run(
            "UPDATE paseo_swarms SET native_mode = 'shadow', mode_revision = 0,
             placement_project = '', placement_workspace = '', placed_by = ''
             WHERE swarm_id LIKE ?1",
        );
    }

    /// Whether a log line says that a `kind` row of `BAD` is kept back while the Swarm is served
    /// (SPEC §15.11).
    fn says_kept_back(lines: &[String], kind: &str) -> bool {
        let line = format!(
            "swarm {BAD}: a stored {kind} row is damaged; that record is not shown, and the \
             swarm is served"
        );
        lines.contains(&line)
    }

    /// The hand-back records of the ledger.
    fn hand_backs(h: &H) -> Vec<String> {
        let db = raw(h);
        let mut s = db
            .prepare("SELECT handback_id FROM paseo_handbacks")
            .unwrap();
        let ids = s.query_map([], |r| r.get(0)).unwrap();
        ids.map(Result::unwrap).collect()
    }

    /// Whether nobody gets anything of the record `id`: no part of it, and no consumption.
    fn is_refused(
        service: &mut swarm_kernel_server::service::Service<SqliteStore>,
        c: &Caller,
        id: &str,
    ) -> bool {
        let mut refused = |method: &str, p: &Value| {
            let raw = answer_of(service, c, method, p).0;
            ["corrupt_store", "not_found"]
                .iter()
                .any(|code| raw.contains(&format!("\"{code}\"")))
        };
        ["header", "policy", "lineage", "intents", "deliveries"]
            .iter()
            .all(|part| {
                let p = json!({"swarm_id": BAD, "handback_id": id, "part": part});
                refused("paseo.swarm.handback.get", &p)
            })
            && refused(
                "paseo.swarm.handback.consume",
                &json!({"swarm_id": BAD, "handback_id": id, "consumer_operation_id": "kept-back",
                    "handback_digest": format!("sha256:{}", "0".repeat(64))}),
            )
    }

    /// Whether the start of `service` kept back a record of `BAD`: the log says so, and one of the
    /// records `before` the damage is refused. The number beside a record is not a part of it,
    /// so a line about that is enough.
    fn kept_back(
        service: &mut swarm_kernel_server::service::Service<SqliteStore>,
        c: &Caller,
        before: &[String],
    ) -> bool {
        let lines = service.take_notes();
        if says_kept_back(&lines, "handback") || says_kept_back(&lines, "handback item") {
            return before.iter().any(|id| is_refused(service, c, id));
        }
        says_kept_back(&lines, "handback number")
    }

    fn call(h: &mut H, who: &str, method: &str, p: &Value) -> Response {
        let connection = ConnectionId(if who == "driver" { 1 } else { 2 });
        let mut c = h.caller(who).unwrap().on(connection);
        c.credential_epoch = Some(1);
        h.call(&c, method, p)
    }

    #[track_caller]
    fn ok(r: &Response) -> Value {
        Value::Object(
            r.ok()
                .unwrap_or_else(|| panic!("{}", String::from_utf8_lossy(&r.raw)))
                .clone(),
        )
    }

    fn lease(h: &mut H, max: usize) -> Vec<String> {
        let r = call(h, "driver", "driver.lease", &json!({"max": max}));
        ok(&r)["leases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["delivery_id"].as_str().unwrap().to_owned())
            .collect()
    }

    const TABLES: [(&str, &str); 13] = [
        ("deliveries", "swarm"),
        ("messages", "swarm"),
        ("lanes", "swarm"),
        ("availability", "swarm_id"),
        ("credentials", "swarm_id"),
        ("lineage", "swarm_id"),
        ("intents", "swarm_id"),
        ("proposals", "swarm_id"),
        ("sessions", "swarm_id"),
        ("swarm_authority", "swarm_id"),
        ("paseo_swarms", "swarm_id"),
        ("paseo_shadow_windows", "swarm_id"),
        ("paseo_shadow_attempts", "window_id"),
    ];

    /// Every row of a Swarm, without the values that differ from run to run. `lanes`
    /// positions count the leases of all Swarms.
    fn state(h: &H, swarm: &str) -> Vec<String> {
        let db = raw(h);
        let mut out = Vec::new();
        for (table, key) in TABLES {
            let whose = if key == "window_id" {
                id("win", swarm, 1)
            } else {
                swarm.to_owned()
            };
            let mut stmt = db
                .prepare(&format!("SELECT * FROM {table} WHERE {key} = '{whose}'"))
                .unwrap();
            let names: Vec<String> = stmt.column_names().map(str::to_owned).collect();
            let mut rows = stmt.query([]).unwrap();
            let mut found = Vec::new();
            while let Some(r) = rows.next().unwrap() {
                let columns: Vec<String> = names
                    .iter()
                    .enumerate()
                    .filter(|(_, n)| {
                        !["token_hash", "position", "intent_id", "depends_on"].contains(&n.as_str())
                    })
                    .map(|(i, n)| {
                        let v = r.get_ref(i).unwrap();
                        let text = v.as_str().map(|t| format!("{t:?}"));
                        let other = |_| format!("{v:?}");
                        format!("{n}={}", text.unwrap_or_else(other))
                    })
                    .collect();
                found.push(format!("{table} {}", columns.join(" ")));
            }
            found.sort();
            out.extend(found);
        }
        out
    }

    /// The deliveries of `swarm` that events name.
    fn sent(events: &[Event], swarm: &str) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = events
            .iter()
            .filter_map(|e| match e {
                Event::MessageState {
                    swarm: s, params, ..
                } if s.to_string() == swarm => Some((
                    params.delivery_id.to_string(),
                    format!("{:?}", params.state),
                )),
                _ => None,
            })
            .collect();
        out.sort();
        out
    }

    struct Damage {
        /// The kind of row the log names.
        kind: &'static str,
        /// Damages one row of `BAD`.
        sql: String,
        /// The timer pass meets the row, or only a lease does.
        by_tick: bool,
        /// The Swarm of the row can still be read.
        named: bool,
    }

    fn damages() -> Vec<Damage> {
        let set = |kind, table: &str, set: &str, rest: &str, by_tick| Damage {
            kind,
            sql: format!(
                "UPDATE {table} SET {set} WHERE {} = '{BAD}' {rest}",
                if ["deliveries", "messages", "lanes"].contains(&table) {
                    "swarm"
                } else {
                    "swarm_id"
                }
            ),
            by_tick,
            named: true,
        };
        let due = "AND seq = 2";
        let waiting = "AND seq = 3";
        let mut all = vec![
            set("delivery", "deliveries", "sender = ''", due, true),
            set("delivery", "deliveries", "expires_at = -1", due, true),
            set(
                "delivery",
                "deliveries",
                "stranded = 1, holder = 'x'",
                due,
                true,
            ),
            set("delivery", "deliveries", "delivery_id = 'x'", due, true),
            // Leased when the damage happens: the lease timer reads it.
            set(
                "delivery",
                "deliveries",
                "holder = 'x'",
                "AND seq = 1",
                true,
            ),
            // A message that was never settled does not go, whatever its retention says.
            set(
                "delivery",
                "deliveries",
                "state = 'uncertain'",
                "AND seq = 5",
                true,
            ),
            set("delivery", "deliveries", "sender = ''", waiting, false),
            set("delivery", "deliveries", "state = 'x'", waiting, false),
            set("message", "messages", "content = x'7b'", waiting, false),
            set("message", "messages", "admitted_at = -1", waiting, false),
            set("lane", "lanes", "position = -1", "", false),
            set("lane", "lanes", "sender = ''", "", false),
            set("availability", "availability", "state = 'x'", "", true),
            set("availability", "availability", "epoch = -1", "", true),
            set(
                "credential",
                "credentials",
                "member = ''",
                "AND state = 'live'",
                true,
            ),
            set(
                "credential",
                "credentials",
                "issued_by = 'x'",
                "AND state = 'live'",
                true,
            ),
            set("swarm", "swarms", "project_id = 'x'", "", true),
            set("swarm", "swarms", "team_id = ''", "", true),
            set("authority", "swarm_authority", "authority = 'x'", "", true),
            set(
                "authority",
                "swarm_authority",
                "lineage_revision = -1",
                "",
                true,
            ),
            set(
                "policy",
                "policies",
                "policy = x'7b', revision = 2",
                "",
                true,
            ),
            set(
                "policy",
                "policies",
                "policy = x'7b7d', revision = 2",
                "",
                true,
            ),
            set("policy", "policies", "revision = -1", "", true),
            set(
                "lineage member",
                "lineage",
                "origin_node = 'x'",
                "AND member_id = 'kid'",
                true,
            ),
            set(
                "lineage member",
                "lineage",
                "grants = x'7b'",
                "AND member_id = 'kid'",
                true,
            ),
            set("intent", "intents", "kind = 'x'", "", true),
            set("intent", "intents", "state = 'x'", "", true),
            set("proposal", "proposals", "reasons = 'x'", "", true),
            // A lapsing lease and a lease both read the recipient's session.
            set(
                "session",
                "sessions",
                "binding = x'7b'",
                "AND member = 'alice'",
                true,
            ),
            set(
                "session",
                "sessions",
                "replaced_at = 5",
                "AND member = 'alice'",
                true,
            ),
            set(
                "session",
                "sessions",
                "driver = 'x'",
                "AND member = 'lead'",
                false,
            ),
            set("shadow attempt", "paseo_shadow_attempts", "", "", true),
            set("shadow attempt", "paseo_shadow_attempts", "", "", true),
        ];
        let window = id("win", BAD, 1);
        let mut attempts = all.iter_mut().rev();
        for value in ["state = x'7b'", "attempt_id = CAST(x'ff' AS TEXT)"] {
            attempts.next().unwrap().sql =
                format!("UPDATE paseo_shadow_attempts SET {value} WHERE window_id = '{window}'");
        }
        // The open switch of the Swarm, and the manifest a drain leases from.
        let transition = |from: &str| {
            format!(
                "INSERT INTO paseo_swarm_transitions (transition_id, swarm_id, operation_id,
                     from_authority, to_authority, phase, started_at, drain_deadline, principal,
                     begin_params, mode_revision, policy_revision, lineage_revision,
                     placement_revision, begin_policy_digest)
                 VALUES ('{t}', '{BAD}', 'op', '{from}', 'native', 'draining_out', 1, {NOW}, '{OP}',
                     x'7b7d', 1, 1, 0, 0, 'none');
                 INSERT INTO paseo_switch_manifest VALUES ('{t}', '{d}', 'delivery', 'queued', 0)",
                t = id("tr", BAD, 1),
                d = id("dlv", BAD, 3),
            )
        };
        all.push(Damage {
            kind: "authority",
            sql: transition("x"),
            by_tick: true,
            named: true,
        });
        all.push(Damage {
            kind: "manifest item",
            sql: format!(
                "{}; UPDATE paseo_switch_manifest SET outcome_unknown = 7, state = CAST(x'ff' AS TEXT)",
                transition("kernel")
            ),
            by_tick: false,
            named: true,
        });
        for (kind, table, column, rest, by_tick) in [
            ("delivery", "deliveries", "swarm", "seq = 2", true),
            ("availability", "availability", "swarm_id", "1", true),
            (
                "credential",
                "credentials",
                "swarm_id",
                "state = 'live'",
                true,
            ),
            ("swarm", "swarms", "swarm_id", "1", true),
            (
                "grant",
                "grants",
                "swarm_id",
                "principal LIKE 'drv%'",
                false,
            ),
        ] {
            all.push(Damage {
                kind,
                sql: format!(
                    "UPDATE {table} SET {column} = 'x' WHERE {column} = '{BAD}' AND {rest}"
                ),
                by_tick,
                named: false,
            });
        }
        all
    }

    /// What the healthy Swarm got.
    #[derive(Debug, PartialEq, Eq)]
    struct Served {
        leases: Vec<String>,
        events: Vec<(String, String)>,
        state: Vec<String>,
    }

    fn difference(got: &Served, want: &Served) -> String {
        let only = |a: &Served, b: &Served| -> Vec<String> {
            let rows = a.state.iter().filter(|r| !b.state.contains(r));
            rows.cloned().collect()
        };
        format!(
            "leases {:?} for {:?}\nevents {:?} for {:?}\nrows {:#?} for {:#?}",
            got.leases,
            want.leases,
            got.events,
            want.events,
            only(got, want),
            only(want, got)
        )
    }

    struct Run {
        good: Served,
        notes: Vec<String>,
        h: H,
    }

    /// One tick when everything is due, and one lease, in either order. In the control
    /// nothing waits in `BAD`.
    fn run(damage: Option<&Damage>, lease_first: bool) -> Run {
        let mut h = harness();
        let db = raw(&h);
        match damage {
            Some(d) => db.execute_batch(&d.sql).unwrap(),
            None => db
                .execute_batch(&format!("DELETE FROM deliveries WHERE swarm = '{BAD}'"))
                .unwrap(),
        }
        let mut leases = Vec::new();
        let mut take = |h: &mut H, round: &str| {
            // Twice two, so that a place taken by the damaged Swarm would show.
            for _ in 0..2 {
                let got = lease(h, 2);
                leases.extend(
                    got.into_iter()
                        .filter(|d| *d != id("dlv", BAD, 0))
                        .map(|d| format!("{round} {d}")),
                );
            }
        };
        let mut notes = Vec::new();
        if lease_first {
            take(&mut h, "before");
        }
        h.clock.advance(LATER);
        let events = h.tick().unwrap();
        notes.extend(h.service.take_notes());
        take(&mut h, "after");
        leases.retain(|l| l.contains(&id("dlv", GOOD, 0)[..8]));
        let good = Served {
            leases,
            events: sent(&events, GOOD),
            state: state(&h, GOOD),
        };
        Run { good, notes, h }
    }

    #[test]
    fn the_control_has_work_for_every_part_of_the_pass() {
        let Run { good, .. } = run(None, false);
        let text = good.state.join("\n");
        assert_eq!(good.leases.len(), 2, "{:?}", good.leases);
        assert_eq!(good.events.len(), 2, "{:?}", good.events);
        for (what, there) in [
            ("state=\"expired\"", true),
            ("state=\"probing\"", true),
            ("state=\"failed\"", true),
            ("reason=\"expired\"", true),
            ("never_bound", true),
            ("member_id=\"gone\"", false),
            ("seq=Integer(5)", false),
            ("next_deadline=Null", true),
        ] {
            assert_eq!(text.contains(what), there, "{what}");
        }
        let dead = id("cred", GOOD, 2);
        assert!(!text.contains(&dead));
    }

    /// Runs `f` for every item on a few threads and returns what it reports.
    fn sweep<T: Sync>(items: &[T], f: impl Fn(&T) -> Result<(), String> + Sync) -> Vec<String> {
        let next = AtomicUsize::new(0);
        let failed = Mutex::new(Vec::new());
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    while let Some(item) = items.get(next.fetch_add(1, Ordering::Relaxed)) {
                        if let Err(e) = f(item) {
                            failed.lock().unwrap().push(e);
                        }
                    }
                });
            }
        });
        failed.into_inner().unwrap()
    }

    #[test]
    fn a_damaged_row_stops_nothing_for_another_swarm() {
        let damages = damages();
        let controls = [run(None, false).good, run(None, true).good];
        let cases: Vec<(&Damage, bool)> = damages
            .iter()
            .flat_map(|d| [(d, false), (d, true)])
            .collect();
        let failed = sweep(&cases, |(d, lease_first)| {
            let Run { good, notes, mut h } = run(Some(d), *lease_first);
            let case = format!("{} (lease first: {lease_first}): {}", d.kind, d.sql);
            let control = &controls[usize::from(*lease_first)];
            if good != *control {
                return Err(format!(
                    "{case}
{}",
                    difference(&good, control)
                ));
            }
            // One line, with the Swarm and the kind of row. A request returns its own,
            // so a mark set by the lease is not among the notes of the pass.
            let line = if d.named {
                format!("swarm {BAD}: a stored {} row is damaged", d.kind)
            } else {
                format!("a stored {} row is damaged and names no swarm", d.kind)
            };
            let marks = notes.iter().filter(|n| n.contains("is damaged")).count();
            if d.by_tick
                && !lease_first
                && (marks != 1 || !notes.iter().any(|n| n.starts_with(&line)))
            {
                return Err(format!("{case}\nnotes {notes:#?}"));
            }
            if d.named {
                unserved(&mut h).map_err(|e| format!("{case}\n{e}"))?;
            }
            Ok(())
        });
        assert!(
            failed.is_empty(),
            "{}:\n{}",
            failed.len(),
            failed.join("\n\n")
        );
    }

    /// Nothing more is settled, leased, pruned, sent or answered for the marked Swarm.
    fn unserved(h: &mut H) -> Result<(), String> {
        let before = state(h, BAD);
        let mut late = Vec::new();
        for _ in 0..2 {
            h.clock.advance(100 * 86_400_000);
            let events = h.tick()?;
            late.extend(sent(&events, BAD));
            let notes = h.service.take_notes();
            if notes.iter().any(|n| n.contains(BAD)) {
                return Err(format!("logged again: {notes:?}"));
            }
            for d in lease(h, 9) {
                if d.contains("_0A") {
                    return Err(format!("leased {d}"));
                }
            }
        }
        if !late.is_empty() {
            return Err(format!("sent {late:?}"));
        }
        // Credentials still expire there.
        let kept = |all: &[String]| -> Vec<String> {
            all.iter()
                .filter(|r| !r.starts_with("credentials"))
                .cloned()
                .collect()
        };
        let after = state(h, BAD);
        if kept(&before) != kept(&after) {
            return Err(format!("changed\n{before:#?}\n{after:#?}"));
        }
        for (who, method, p) in [
            ("operator", "swarm.status", json!({"swarm_id": BAD})),
            ("operator", "message.list", json!({"swarm_id": BAD})),
            ("operator", "paseo.swarm.mode.get", json!({"swarm_id": BAD})),
            ("driver", "driver.intents", json!({"swarm_id": BAD})),
        ] {
            let r = call(h, who, method, &p);
            if r.code() != Some("corrupt_store") {
                return Err(format!("{method}: {:?}", r.result));
            }
            let mut p = p.clone();
            p["swarm_id"] = json!(GOOD);
            let r = call(h, who, method, &p);
            if r.code().is_some() {
                return Err(format!("{method} in the healthy one: {:?}", r.result));
            }
        }
        Ok(())
    }

    fn marked() -> H {
        once("marked", || {
            let mut h = harness();
            raw(&h)
                .execute(
                    &format!("UPDATE intents SET kind = 'x' WHERE swarm_id = '{BAD}'"),
                    [],
                )
                .unwrap();
            h.tick().unwrap();
            assert_eq!(h.service.take_notes().len(), 1);
            h
        })
    }

    /// Lead #420, amendment 1: what only removes power goes on.
    #[test]
    fn a_marked_swarm_still_loses_power() {
        let mut h = marked();
        let live = |h: &H, n: usize| -> String {
            raw(h)
                .query_row(
                    "SELECT state FROM credentials WHERE credential_id = ?1",
                    [id("cred", BAD, n)],
                    |r| r.get(0),
                )
                .unwrap()
        };
        let revoke = json!({"swarm_id": BAD, "credential_id": id("cred", BAD, 3)});
        ok(&call(
            &mut h,
            "operator",
            "session.credential.revoke",
            &revoke,
        ));
        assert_eq!(live(&h, 3), "revoked");
        assert_eq!(live(&h, 1), "live");
        h.clock.advance(LATER);
        h.tick().unwrap();
        assert_eq!(live(&h, 1), "expired");
        // The kernel keeps no list of who sees the Swarm: a foreign caller learns nothing.
        let mut stranger = h.caller("operator").unwrap();
        stranger.principal =
            PrincipalRef::Operator("op_3123456789ABCDEFGHJKMNPQRS".parse().unwrap());
        stranger.scopes.clear();
        let r = h.call(&stranger, "swarm.status", &json!({"swarm_id": BAD}));
        assert_eq!(r.code(), Some("not_found"));
    }

    /// A credential dies whatever else of its Swarm cannot be read.
    #[test]
    fn a_credential_is_revoked_beside_any_other_damage() {
        for sql in [
            "UPDATE policies SET policy = x'7b', revision = 2",
            "UPDATE swarm_authority SET authority = 'x'",
            "UPDATE swarms SET project_id = 'x'",
            "UPDATE lineage SET origin_node = 'x'",
        ] {
            let mut h = harness();
            let where_bad = format!("{sql} WHERE swarm_id = '{BAD}'");
            raw(&h).execute(&where_bad, []).unwrap();
            h.tick().unwrap();
            assert!(!h.service.is_served(&BAD.parse().unwrap()), "{sql}");
            let p = json!({"swarm_id": BAD, "credential_id": id("cred", BAD, 3)});
            let r = call(&mut h, "operator", "session.credential.revoke", &p);
            assert_eq!(ok(&r)["revoked"], json!([id("cred", BAD, 3)]), "{sql}");
        }
    }

    /// Its own session row does not keep it alive either, before and after the mark.
    #[test]
    fn a_credential_is_revoked_beside_its_damaged_session() {
        for (set, marks) in [("binding = x'7b'", false), ("driver = 'x'", true)] {
            for marked in [false, true] {
                let mut h = harness();
                let bob = session(BAD, "bob");
                let sql = format!("UPDATE sessions SET {set} WHERE session_id = '{bob}'");
                raw(&h).execute(&sql, []).unwrap();
                if marked {
                    lease(&mut h, 9);
                    assert!(!h.service.is_served(&BAD.parse().unwrap()));
                }
                let by_session = json!({"swarm_id": BAD,
                    "session": {"session_id": bob, "epoch": 1}});
                let r = call(&mut h, "driver", "session.credential.revoke", &by_session);
                assert_eq!(r.code(), marks.then_some("corrupt_store"), "{set}");
                if marks {
                    assert!(!h.service.is_served(&BAD.parse().unwrap()));
                }
                let r = call(&mut h, "operator", "session.credential.revoke", &by_session);
                assert_eq!(ok(&r)["revoked"].as_array().unwrap().is_empty(), !marks);
            }
        }
    }

    /// `session.end` and the operator's `member.terminate` pass the mark. They still
    /// need the records they change, so the damage here is in a row they do not read.
    #[test]
    fn sessions_and_members_still_end_in_a_marked_swarm() {
        let mut h = harness();
        raw(&h)
            .execute(
                &format!("UPDATE lanes SET position = -1 WHERE swarm = '{BAD}'"),
                [],
            )
            .unwrap();
        lease(&mut h, 9);
        let refused = json!({"swarm_id": BAD});
        assert_eq!(
            call(&mut h, "operator", "swarm.status", &refused).code(),
            Some("corrupt_store")
        );
        let end = json!({"swarm_id": BAD, "reason": "lost", "operation_id": "end",
            "session": {"session_id": session(BAD, "carol"), "epoch": 1}});
        assert_eq!(
            ok(&call(&mut h, "driver", "session.end", &end)),
            json!({"ended": true})
        );
        for (scope, target) in [("remove", Some("kid")), ("stop_all", None)] {
            let mut p = json!({"swarm_id": BAD, "scope": scope, "operation_id": scope});
            if let Some(t) = target {
                p["target_member_id"] = json!(t);
            }
            ok(&call(&mut h, "operator", "member.terminate", &p));
        }
        let one = json!({"swarm_id": BAD, "scope": "one", "operation_id": "one",
            "target_member_id": "kid",
            "actor": {"session_id": session(BAD, "alice"), "epoch": 1}});
        assert_eq!(
            call(&mut h, "driver", "member.terminate", &one).code(),
            Some("corrupt_store")
        );
    }

    /// A marked Swarm whose rows are all sound again.
    fn repaired() -> H {
        once("repaired", || {
            let mut h = harness();
            let lane = |h: &H, position: i64| {
                let sql = format!("UPDATE lanes SET position = {position} WHERE swarm = '{BAD}'");
                raw(h).execute(&sql, []).unwrap();
            };
            lane(&h, -1);
            lease(&mut h, 9);
            assert!(!h.service.is_served(&BAD.parse().unwrap()));
            lane(&h, 1);
            h
        })
    }

    /// The mark alone keeps the timer and a report away, although a deadline, a wait, a
    /// lease, an intent and a proposal are due.
    #[test]
    fn a_mark_outlives_the_repair_of_the_row() {
        let mut h = repaired();
        let before = state(&h, BAD);
        let session = json!({"session_id": session(BAD, "alice"), "epoch": 1});
        let p = json!({"sessions": [{"state": "idle", "session": session}],
            "deliveries": [{"delivery_id": id("dlv", BAD, 1), "lease_epoch": 1,
                "evidence": "handed_off"}]});
        let r = call(&mut h, "driver", "driver.reconcile", &p);
        assert_eq!(ok(&r)["resolved"], json!([]));
        assert_eq!(state(&h, BAD), before);
        unserved(&mut h).unwrap();
    }

    /// The leases of a closed connection lapse at once, but not in a marked Swarm.
    #[test]
    fn a_closed_connection_changes_nothing_in_a_marked_swarm() {
        let mut h = repaired();
        let before = state(&h, BAD);
        let mut events = h.service.connection_closed(ConnectionId(1));
        assert!(!sent(&events, GOOD).is_empty());
        events.extend(h.tick().unwrap());
        assert_eq!(sent(&events, BAD), []);
        assert_eq!(state(&h, BAD), before);
    }

    /// The pass settles a deadline and then meets the damage: nobody hears of it.
    #[test]
    fn a_pass_sends_nothing_for_a_swarm_it_marks() {
        let mut h = harness();
        let sql = format!("UPDATE intents SET kind = 'x' WHERE swarm_id = '{BAD}'");
        raw(&h).execute(&sql, []).unwrap();
        h.clock.advance(LATER);
        let events = h.tick().unwrap();
        assert!(state(&h, BAD).join("\n").contains("state=\"expired\""));
        assert_eq!(sent(&events, BAD), []);
        assert!(!sent(&events, GOOD).is_empty());
    }

    /// The row that sets the mark and sound rows of its Swarm are due in one list.
    #[test]
    fn the_sound_rows_beside_a_damaged_one_stay_too() {
        for (table, sound, damage) in [
            (
                "deliveries",
                format!("UPDATE deliveries SET expires_at = {NOW} WHERE seq IN (2, 3)"),
                "sender = '' WHERE seq = 2 AND swarm",
            ),
            (
                "availability",
                "INSERT INTO availability SELECT * FROM availability".to_owned(),
                "state = 'x' WHERE member_id = 'carol' AND swarm_id",
            ),
            (
                "deliveries",
                "UPDATE deliveries SET state = 'handed_off', terminal_at = 1000 WHERE seq = 4;
                 UPDATE messages SET admitted_at = 1000 WHERE seq = 4"
                    .to_owned(),
                "state = 'uncertain' WHERE seq = 5 AND swarm",
            ),
        ] {
            let mut h = harness();
            let db = raw(&h);
            if table == "availability" {
                let mut stmt = db
                    .prepare("SELECT name FROM pragma_table_info('availability')")
                    .unwrap();
                let names: Vec<String> = stmt
                    .query_map([], |r| r.get(0))
                    .unwrap()
                    .map(Result::unwrap)
                    .collect();
                let values = names.join(", ").replace("member_id", "'alice'");
                db.execute_batch(&sound.replace('*', &values)).unwrap();
            } else {
                db.execute_batch(&sound).unwrap();
            }
            db.execute(&format!("UPDATE {table} SET {damage} = '{BAD}'"), [])
                .unwrap();
            let rows = |h: &H| -> Vec<String> {
                let all = state(h, BAD).into_iter();
                all.filter(|r| r.starts_with(table)).collect()
            };
            let before = rows(&h);
            h.clock.advance(LATER);
            h.tick().unwrap();
            assert!(!h.service.is_served(&BAD.parse().unwrap()), "{damage}");
            // The lease of seq 1 and the deadline of seq 2 may pass before the row is met.
            let kept = |all: Vec<String>| -> Vec<String> {
                all.into_iter()
                    .filter(|r| !r.contains("seq=Integer(1)") && !r.contains("seq=Integer(2)"))
                    .collect()
            };
            assert_eq!(kept(rows(&h)), kept(before), "{damage}");
        }
    }

    /// The request that meets the row sets the mark, also when it is refused before its
    /// method, and so does a revocation.
    #[test]
    fn a_mark_is_set_by_the_call_that_meets_the_row() {
        let damaged = |table: &str, set: &str| {
            let h = harness();
            let sql = format!("UPDATE {table} SET {set} WHERE swarm_id = '{BAD}'");
            raw(&h).execute(&sql, []).unwrap();
            h
        };
        let swarm = BAD.parse().unwrap();
        let mut h = damaged("credentials", "member = ''");
        let mut agent =
            Caller::session(id("cred", BAD, 3).parse().unwrap(), swarm).on(ConnectionId(9));
        agent.credential_epoch = Some(1);
        let r = h.call(&agent, "session.info", &json!({}));
        assert_eq!(r.code(), Some("unauthenticated"));
        assert!(!h.service.is_served(&swarm));
        let mut h = damaged("intents", "kind = 'x'");
        let operator = PrincipalRef::Operator(OP.parse().unwrap());
        h.service.revoke_principal(&operator).unwrap();
        assert!(!h.service.is_served(&swarm));
    }

    /// Content that a member or the operator reads (Lead #479).
    #[test]
    fn unreadable_content_marks_its_swarm_for_every_reader() {
        let reads = |swarm: &str| {
            let node = swarm_kernel_testkit::harness::NODE;
            let message = json!({"swarm_id": swarm, "origin_node": node, "origin_seq": 4});
            [
                ("message.list", json!({"swarm_id": swarm})),
                ("message.get", json!({"message_id": message})),
            ]
        };
        for (n, (method, _)) in reads(BAD).iter().enumerate() {
            let mut h = harness();
            let sql = format!("UPDATE messages SET content = x'7b' WHERE swarm = '{BAD}'");
            raw(&h).execute(&sql, []).unwrap();
            let (_, p) = &reads(BAD)[n];
            assert_eq!(
                call(&mut h, "operator", method, p).code(),
                Some("corrupt_store")
            );
            assert!(!h.service.is_served(&BAD.parse().unwrap()), "{method}");
            for (method, p) in reads(GOOD) {
                ok(&call(&mut h, "operator", method, &p));
            }
            // One line, without the content.
            let mut h = h.restart().unwrap();
            let mut notes = Vec::new();
            for _ in 0..2 {
                notes.extend(reply(&mut h, "operator", method, p).notes);
            }
            assert_eq!(notes.len(), 1, "{method} {notes:?}");
            assert!(notes[0].contains("message") && !notes[0].contains('{'));
        }
    }

    /// The same for a member's own inbox.
    #[test]
    fn unreadable_content_in_an_inbox_marks_its_swarm() {
        let mut h = harness();
        let sql = format!("UPDATE messages SET content = x'7b' WHERE swarm = '{BAD}'");
        raw(&h).execute(&sql, []).unwrap();
        let mut agent = Caller::session(id("cred", BAD, 3).parse().unwrap(), BAD.parse().unwrap())
            .on(ConnectionId(9));
        agent.credential_epoch = Some(1);
        let r = h.call(&agent, "message.inbox", &json!({}));
        assert_eq!(r.code(), Some("corrupt_store"));
        assert!(!h.service.is_served(&BAD.parse().unwrap()));
        assert!(h.service.is_served(&GOOD.parse().unwrap()));
    }

    /// The mark is in memory only. A row that the check of the start decodes marks its
    /// Swarm again at once; the content of a message is decoded when it is read.
    #[test]
    fn a_restart_serves_the_swarm_again_until_the_row_is_met() {
        let status = json!({"swarm_id": BAD});
        let mut h = marked().restart().unwrap();
        assert_eq!(h.service.take_notes().len(), 1);
        assert_eq!(
            call(&mut h, "operator", "paseo.swarm.mode.get", &status).code(),
            Some("corrupt_store")
        );
        let repair = format!("UPDATE intents SET kind = 'reset' WHERE swarm_id = '{BAD}'");
        raw(&h).execute(&repair, []).unwrap();
        let mut h = h.restart().unwrap();
        h.tick().unwrap();
        ok(&call(&mut h, "operator", "paseo.swarm.mode.get", &status));

        let sql = format!("UPDATE messages SET content = x'7b' WHERE swarm = '{BAD}'");
        raw(&h).execute(&sql, []).unwrap();
        let list = json!({"swarm_id": BAD});
        for _ in 0..2 {
            h = h.restart().unwrap();
            ok(&call(&mut h, "operator", "paseo.swarm.mode.get", &status));
            for (method, p) in [("message.list", &list), ("paseo.swarm.mode.get", &status)] {
                let r = call(&mut h, "operator", method, p);
                assert_eq!(r.code(), Some("corrupt_store"), "{method}");
            }
        }
    }

    /// Only a stored row that cannot be read sets the mark (Lead #420, amendment 2).
    #[test]
    fn a_missing_row_and_a_request_set_no_mark() {
        let mut h = harness();
        let requests = [
            (
                "driver",
                "driver.report",
                json!({"delivery_id": id("dlv", BAD, 9), "lease_epoch": 1,
                "outcome": {"kind": "handed_off"}}),
            ),
            (
                "driver",
                "driver.report",
                json!({"delivery_id": id("dlv", BAD, 1),
                "lease_epoch": 9_007_199_254_740_991_u64, "outcome": {"kind": "handed_off"}}),
            ),
            (
                "driver",
                "driver.occupancy",
                json!({"sessions": [{"state": "idle", "session":
                {"session_id": session(BAD, "alice"), "epoch": 9_007_199_254_740_991_u64}}]}),
            ),
            (
                "driver",
                "message.send",
                json!({"swarm_id": BAD, "to": "nobody", "thread_id": "t",
                "from": {"session_id": session(BAD, "alice"), "epoch": 9_007_199_254_740_991_u64},
                "summary": "\u{0}\u{202e}", "body": "\u{0}", "idempotency_key": "k"}),
            ),
            (
                "operator",
                "message.list",
                json!({"swarm_id": BAD, "cursor": "AAAA"}),
            ),
            (
                "operator",
                "intent.list",
                json!({"swarm_id": BAD, "member_id": "x y"}),
            ),
            ("operator", "swarm.status", json!({"swarm_id": BAD, "x": 1})),
        ];
        for (who, method, p) in &requests {
            call(&mut h, who, method, p);
        }
        assert!(h.service.take_notes().is_empty());
        // Missing: the content of a delivery, then the policy and the authority record.
        let db = raw(&h);
        for sql in [
            format!("DELETE FROM messages WHERE swarm = '{BAD}' AND seq = 3"),
            format!("DELETE FROM policies WHERE swarm_id = '{BAD}'"),
            format!("DELETE FROM swarm_authority WHERE swarm_id = '{BAD}'"),
        ] {
            db.execute(&sql, []).unwrap();
            // The pass comes first: a lease would return its notes with its answer.
            h.tick().unwrap();
            let notes = h.service.take_notes();
            assert_eq!(
                lease(&mut h, 9)
                    .iter()
                    .filter(|d| d.contains("_0A"))
                    .count(),
                0,
                "{sql}"
            );
            assert!(h.service.is_served(&BAD.parse().unwrap()), "{sql}");
            assert!(
                !notes.iter().any(|n| n.contains("is damaged")),
                "{sql} {notes:?}"
            );
        }
        assert!(h.service.is_served(&BAD.parse().unwrap()));
    }

    /// `driver.occupancy` and `driver.reconcile` go on with the entries of the other
    /// Swarm.
    #[test]
    fn a_driver_reports_what_the_healthy_swarm_needs() {
        for sql in [
            format!(
                "UPDATE sessions SET binding = x'7b' WHERE session_id = '{}'",
                session(BAD, "alice")
            ),
            format!(
                "UPDATE deliveries SET holder = 'x' WHERE delivery_id = '{}'",
                id("dlv", BAD, 1)
            ),
            format!("UPDATE intents SET kind = 'x' WHERE swarm_id = '{BAD}'"),
        ] {
            let mut h = harness();
            raw(&h).execute(&sql, []).unwrap();
            let sessions: Vec<Value> = [BAD, GOOD]
                .iter()
                .map(|s| {
                    json!({"state": "idle",
                    "session": {"session_id": session(s, "alice"), "epoch": 1}})
                })
                .collect();
            ok(&call(
                &mut h,
                "driver",
                "driver.occupancy",
                &json!({"sessions": sessions}),
            ));
            let deliveries: Vec<Value> = [BAD, GOOD]
                .iter()
                .map(|s| {
                    json!({"delivery_id": id("dlv", s, 1), "lease_epoch": 1,
                    "evidence": "handed_off"})
                })
                .collect();
            let r = ok(&call(
                &mut h,
                "driver",
                "driver.reconcile",
                &json!({"sessions": sessions, "deliveries": deliveries}),
            ));
            let resolved = r["resolved"].as_array().unwrap();
            assert!(
                resolved
                    .iter()
                    .any(|d| d["delivery_id"] == json!(id("dlv", GOOD, 1))
                        && d["state"] == json!("handed_off")),
                "{sql} {r}"
            );
            let stale = r["stale_sessions"].to_string();
            assert!(!stale.contains(&session(GOOD, "alice")), "{sql} {r}");
        }
    }

    /// The kernel never writes a number that it would take for damage (Lead #467): the
    /// request fails instead, and the Swarm is served as before.
    #[test]
    fn a_number_that_could_not_be_read_back_is_not_written() {
        const LARGEST: u64 = (1 << 53) - 1;
        const EXPIRY: u64 = 30 * 60_000;
        let mut f = fixture();
        f["clock"]["now_utc_ms"] = json!(LARGEST - EXPIRY);
        for rows in ["messages", "deliveries", "lineage", "proposals", "intents"] {
            f[rows] = json!([]);
        }
        f["availability"] = json!({});
        let mut h = authority_harness::<SqliteStore>(&f).unwrap();
        let attach = json!({"swarm_id": BAD, "worker_generation": 1,
            "binding_kinds": ["paseo"], "operation_id": "attach"});
        ok(&call(&mut h, "driver", "driver.attach", &attach));
        let send = |h: &mut H, key: &str| {
            let p = json!({"swarm_id": BAD, "to": "bob", "thread_id": "t",
                "from": {"session_id": session(BAD, "alice"), "epoch": 1}, "summary": "s",
                "body": "b", "idempotency_key": key});
            call(h, "driver", "message.send", &p)
        };
        ok(&send(&mut h, "largest"));
        h.clock.advance(1);
        assert_eq!(send(&mut h, "above").code(), Some("internal"));
        let leases = ok(&call(&mut h, "driver", "driver.lease", &json!({"max": 8})));
        let ends: i64 = raw(&h)
            .query_row("SELECT expires_at FROM deliveries", [], |r| r.get(0))
            .unwrap();
        assert_eq!(u64::try_from(ends), Ok(LARGEST));
        assert_eq!(leases["leases"].as_array().unwrap().len(), 1, "{leases}");
    }

    /// B2 of the verifier (#459): a number that no lease can follow, and a row that
    /// contradicts itself, mark their Swarm. The other one gets its leases in the same
    /// call, not an `internal`.
    #[test]
    fn a_lease_passes_over_deliveries_that_contradict_themselves() {
        for set in [
            // The last number the protocol has, so there is no next lease.
            "lease_epoch = 9007199254740991, in_history = 1",
            "lease_epoch = 9007199254740992, in_history = 1",
            "lease_epoch = 9223372036854775807, in_history = 1",
            "stranded = 1",
            // Whatever was shown is in history (SPEC §15.9).
            "exposed = 1",
            "admission_order = 9007199254740992",
            "expires_at = 9007199254740992",
        ] {
            let mut h = harness();
            let sql = format!("UPDATE deliveries SET {set} WHERE seq = 3 AND swarm = '{BAD}'");
            assert_eq!(raw(&h).execute(&sql, []).unwrap(), 1, "{set}");
            let leased = lease(&mut h, 64);
            assert!(leased.contains(&id("dlv", GOOD, 3)), "{set}: {leased:?}");
            assert!(
                leased.iter().all(|d| !d.contains("_0A")),
                "{set}: {leased:?}"
            );
            assert!(!h.service.is_served(&BAD.parse().unwrap()), "{set}");
            assert!(h.service.is_served(&GOOD.parse().unwrap()), "{set}");
        }
        // The epoch before the last one still leads to a lease.
        let mut h = harness();
        let sql = format!(
            "UPDATE deliveries SET lease_epoch = 9007199254740990, in_history = 1
             WHERE seq = 3 AND swarm = '{BAD}'"
        );
        raw(&h).execute(&sql, []).unwrap();
        assert!(lease(&mut h, 64).contains(&id("dlv", BAD, 3)));
    }

    /// What the kernel logs for a call that succeeds.
    fn logged(h: &mut H, who: &str, method: &str, p: &Value) -> Vec<String> {
        let reply = reply(h, who, method, p);
        assert!(reply.result.is_ok(), "{:?}", reply.result);
        reply.notes
    }

    /// The reply with its log lines.
    fn reply(h: &mut H, who: &str, method: &str, p: &Value) -> swarm_kernel_server::Reply {
        use swarm_kernel_server::conn::{Connection, Step};
        use swarm_kernel_testkit::{fakes::SeededRandom, harness::NoTokens};
        let c = h.caller(who).unwrap();
        let mut c = c.on(ConnectionId(if who == "driver" { 1 } else { 2 }));
        c.credential_epoch = Some(1);
        let mut conn = Connection::authenticated(c.clone());
        let payload = json!({"id": 1, "method": method, "params": p}).to_string();
        let step = conn.on_payload(payload.as_bytes(), &SeededRandom::new(1), &NoTokens);
        let Step::Execute { method, params, .. } = step else {
            panic!("not executed");
        };
        h.service.handle(&c, method, params)
    }

    /// B3 of the verifier (#459): a principal with one unreadable grant still logs in and
    /// acts in its other Swarms, and the log says it once. Who holds a Swarm is another
    /// question (Lead #461): the list of all principals stays unreadable, and nobody
    /// adopts the Swarm whose operator may only be hidden by the damage.
    #[test]
    fn an_unreadable_grant_costs_its_principal_only_that_swarm() {
        use swarm_kernel_core::traits::{PrincipalStore, StoreError};
        use swarm_kernel_proto::handshake::PrincipalKind;
        use swarm_kernel_proto::preauth::TokenVerifier;
        use swarm_kernel_server::auth::{PrincipalVerifier, create_principal, token_hash};
        use swarm_kernel_testkit::backend::FixtureStore;
        use swarm_kernel_testkit::fakes::SeededRandom;
        for (who, principal) in [("operator", OP), ("driver", DRV)] {
            let mut h = harness();
            let random = SeededRandom::new(5);
            let store = h.service.store_mut();
            let new = create_principal(store, &random, None, PrincipalKind::Operator, WallMs(NOW));
            let PrincipalRef::Operator(other) = new.unwrap().principal else {
                panic!("not an operator")
            };
            let db = raw(&h);
            let hash = token_hash(&[7; 32]);
            db.execute(
                "UPDATE principals SET token_hash = ?1 WHERE principal_id = ?2",
                rusqlite::params![&hash[..], principal],
            )
            .unwrap();
            let sql = format!(
                "UPDATE grants SET swarm_id = 'x' WHERE swarm_id = '{BAD}'
                 AND principal = '{principal}'"
            );
            assert_eq!(db.execute(&sql, []).unwrap(), 1);

            let found = PrincipalVerifier::new(h.service.store()).verify(&[7; 32]);
            let scopes: Vec<String> = found
                .expect("logs in")
                .scopes
                .iter()
                .map(|s| s.0.to_string())
                .collect();
            assert_eq!(scopes, [GOOD], "{who}");
            let mut notes = Vec::new();
            for _ in 0..3 {
                let p = json!({"swarm_id": GOOD});
                notes.extend(logged(&mut h, "operator", "swarm.status", &p));
                notes.extend(logged(&mut h, "driver", "driver.lease", &json!({"max": 1})));
                h.tick().unwrap();
                notes.extend(h.service.take_notes());
            }
            let said = notes.iter().filter(|n| n.contains("grant")).count();
            assert_eq!(said, 1, "{who} {notes:?}");
            for swarm in [BAD, GOOD] {
                assert!(h.service.is_served(&swarm.parse().unwrap()), "{who}");
            }

            assert_eq!(h.service.store().principals(), Err(StoreError::corrupt()));
            let before = h.service.store().snapshot_text();
            let adopted = h.service.adopt_check(other, &BAD.parse().unwrap());
            assert_eq!(
                adopted.map(drop).unwrap_err().code(),
                swarm_kernel_core::error::ErrorCode::CorruptStore,
                "{who}"
            );
            assert_eq!(h.service.store().snapshot_text(), before, "{who}");
        }
    }

    /// `swarm.list` leaves out no Swarm without saying so.
    #[test]
    fn a_list_never_hides_a_damaged_swarm() {
        for sql in [
            format!("UPDATE swarms SET team_id = '' WHERE swarm_id = '{BAD}'"),
            format!("UPDATE swarms SET swarm_id = 'x' WHERE swarm_id = '{BAD}'"),
            format!(
                "UPDATE grants SET swarm_id = 'x' WHERE swarm_id = '{BAD}' AND principal = '{OP}'"
            ),
            format!("UPDATE intents SET kind = 'x' WHERE swarm_id = '{BAD}'"),
        ] {
            let mut h = harness();
            h.tick().unwrap();
            let sound = ok(&call(&mut h, "operator", "swarm.list", &json!({})));
            let good = &sound["swarms"][1];
            assert_eq!(
                (&sound["swarms"][0]["swarm_id"], &good["swarm_id"]),
                (&json!(BAD), &json!(GOOD))
            );
            // A damaged one is named after the others. A grant that names no Swarm says only
            // that one may be missing; this connection still has the scope from before.
            let expected = if sql.starts_with("UPDATE grants") {
                json!({"swarms": sound["swarms"], "incomplete": true})
            } else {
                json!({"swarms": [good, {"damaged": true, "swarm_id": BAD}]})
            };
            raw(&h).execute(&sql, []).unwrap();
            h.tick().unwrap();
            for _ in 0..2 {
                let list = ok(&call(&mut h, "operator", "swarm.list", &json!({})));
                assert_eq!(list, expected, "{sql}");
            }
        }
    }

    // ------------------------------------------------ verifier, H1-5 group 0

    /// `sql` for every row of every table that holds rows of `BAD`, one column and value at
    /// a time. A value that moves a row to `GOOD` or gives it an ID of `GOOD` is no damage
    /// of `BAD` and is left out.
    fn every_damage(h: &H, tables: &[(&str, &str)], values: &[&str]) -> Vec<String> {
        let db = raw(h);
        let mut out = Vec::new();
        for (table, key) in tables {
            let whose = match *key {
                "window_id" => format!("= '{}'", id("win", BAD, 1)),
                "transition_id" => {
                    format!(
                        "IN (SELECT transition_id FROM paseo_swarm_transitions WHERE swarm_id = '{BAD}')"
                    )
                }
                "handback_id" => {
                    format!("IN (SELECT handback_id FROM paseo_handbacks WHERE swarm_id = '{BAD}')")
                }
                // The issuers of its credentials. They belong to no Swarm.
                "principal_id" => format!("IN ('{OP}', '{DRV}')"),
                _ => format!("= '{BAD}'"),
            };
            let mut columns = db
                .prepare(&format!("SELECT name FROM pragma_table_info('{table}')"))
                .unwrap();
            let columns: Vec<String> = columns
                .query_map([], |r| r.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            // `paseo_handback_items` has no rowid; its parts tell its rows apart.
            let row_key = if *table == "paseo_handback_items" {
                "part || seq"
            } else {
                "rowid"
            };
            let mut rows = db
                .prepare(&format!(
                    "SELECT quote({row_key}) FROM {table} WHERE {key} {whose}"
                ))
                .unwrap();
            let rows: Vec<String> = rows
                .query_map([], |r| r.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            assert!(!rows.is_empty(), "{table}");
            for row in rows {
                for column in &columns {
                    for value in values {
                        out.push(format!(
                            "UPDATE {table} SET {column} = {value} WHERE {row_key} = {row}"
                        ));
                    }
                }
            }
        }
        // Only what the ledger takes.
        out.retain(|sql| {
            db.execute_batch("BEGIN").unwrap();
            let taken = db.execute(sql, []).is_ok_and(|n| n == 1);
            db.execute_batch("ROLLBACK").unwrap();
            taken
        });
        out
    }

    /// A table, the column of its Swarm, the states of an open row, those of a row that is over,
    /// and the time that a row which is over has besides.
    type States = (
        &'static str,
        &'static str,
        &'static [&'static str],
        &'static [&'static str],
        &'static str,
    );
    /// The words that a state can be (SPEC §14.2 to §14.7).
    const STATES: [States; 4] = [
        (
            "lineage",
            "swarm_id",
            &["admitted", "active"],
            &["terminated"],
            "terminated_at",
        ),
        (
            "proposals",
            "swarm_id",
            &["pending"],
            &["approved", "rejected", "expired", "superseded"],
            "decided_at",
        ),
        (
            "intents",
            "swarm_id",
            &["pending", "dispatching", "uncertain"],
            &["done", "failed", "cancelled"],
            "settled_at",
        ),
        (
            "deliveries",
            "swarm",
            &["queued", "dispatching", "uncertain"],
            &["handed_off", "consumed", "failed", "expired"],
            "terminal_at",
        ),
    ];

    /// Every row of `BAD` with another word of its state, and with nothing else changed: the
    /// table, whether the row waited for something, whether the word says that it does, and
    /// the SQL.
    fn other_states(h: &H) -> Vec<(&'static str, bool, bool, String)> {
        let db = raw(h);
        let mut out = Vec::new();
        for (table, key, waits, over, _) in STATES {
            let sql = format!("SELECT rowid, state FROM {table} WHERE {key} = '{BAD}'");
            let mut stmt = db.prepare(&sql).unwrap();
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
            let rows: Vec<(i64, String)> = rows.map(Result::unwrap).collect();
            for (row, state) in rows {
                let waited = waits.contains(&&*state);
                assert!(waited || over.contains(&&*state), "{table} {state}");
                for word in waits.iter().chain(over).filter(|w| **w != state) {
                    let sql = format!("UPDATE {table} SET state = '{word}' WHERE rowid = {row}");
                    out.push((table, waited, waits.contains(word), sql));
                }
            }
        }
        out
    }

    /// What clients of the healthy Swarm get after the pass: the code or `ok` of each call.
    fn clients(h: &mut H, swarm: &str) -> Vec<String> {
        let who = |m: &str| json!({"session_id": session(swarm, m), "epoch": 1});
        let mut out = Vec::new();
        // One credential from the operator and one from the driver.
        for n in [3, 4] {
            let cred = id("cred", swarm, n).parse().unwrap();
            let mut agent = Caller::session(cred, swarm.parse().unwrap()).on(ConnectionId(9));
            agent.credential_epoch = Some(1);
            let r = h.call(&agent, "session.info", &json!({}));
            out.push(format!("session.info {:?}", r.code()));
        }
        for (from, method, p) in [
            (
                "driver",
                "message.send",
                json!({"swarm_id": swarm, "from": who("alice"),
                "to": "lead", "thread_id": "t", "summary": "s", "body": "b",
                "idempotency_key": "new"}),
            ),
            ("operator", "message.list", json!({"swarm_id": swarm})),
            ("operator", "swarm.status", json!({"swarm_id": swarm})),
            ("operator", "policy.get", json!({"swarm_id": swarm})),
            ("operator", "lineage.get", json!({"swarm_id": swarm})),
            ("operator", "intent.list", json!({"swarm_id": swarm})),
            ("operator", "member.proposals", json!({"swarm_id": swarm})),
            (
                "operator",
                "paseo.swarm.mode.get",
                json!({"swarm_id": swarm}),
            ),
            ("driver", "driver.intents", json!({"swarm_id": swarm})),
            (
                "driver",
                "driver.occupancy",
                json!({"sessions": [{"state": "idle", "session": who("alice")}]}),
            ),
            ("driver", "driver.lease", json!({"max": 64})),
            (
                "driver",
                "session.end",
                json!({"swarm_id": swarm, "reason": "lost",
                "operation_id": "end", "session": who("carol")}),
            ),
        ] {
            let r = call(h, from, method, &p);
            out.push(format!("{method} {:?}", r.code()));
        }
        out
    }

    /// The driver as the ledger of a real kernel has it, which the harness leaves out: with
    /// a grant for each Swarm, and a credential of `GOOD` that it issued.
    fn driver_principal(h: &H) {
        let db = raw(h);
        for swarm in [BAD, GOOD] {
            let sql = "INSERT OR IGNORE INTO grants VALUES (?1, ?2, 0, 0, '')";
            db.execute(sql, [DRV, swarm]).unwrap();
        }
        let columns: String = db
            .query_row(
                "SELECT group_concat(name, ', ') FROM pragma_table_info('credentials')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let values = columns
            .replace("credential_id", "?1")
            .replace("token_hash", "randomblob(32)")
            .replace("issued_by", "?2");
        let sql = format!(
            "INSERT INTO credentials ({columns}) SELECT {values} FROM credentials
             WHERE credential_id = ?3"
        );
        let ids = [&id("cred", GOOD, 4), DRV, &id("cred", GOOD, 3)];
        assert_eq!(db.execute(&sql, ids).unwrap(), 1);
    }

    /// Whatever one stored value of `BAD` is, the pass, a lease and every client do for
    /// `GOOD` what they do without it, and only `BAD` is ever marked.
    /// `begin` makes the two Swarms; `own` is what clients of `BAD` do before the pass and
    /// after it, and all of it works without damage.
    fn contained(
        damages: &[String],
        begin: impl Fn() -> H + Sync,
        own: impl Fn(&mut H) -> Vec<Response> + Sync,
    ) -> Vec<String> {
        let met = AtomicUsize::new(0);
        let one = |sql: Option<&str>| {
            let mut h = begin();
            driver_principal(&h);
            if let Some(sql) = sql
                && !raw(&h).execute(sql, []).is_ok_and(|n| n == 1)
            {
                return None;
            }
            let mut refused = false;
            for r in own(&mut h) {
                assert!(sql.is_some() || r.code().is_none(), "{:?}", r.result);
                refused |= r.code().is_some();
            }
            h.clock.advance(LATER);
            let tick = |h: &mut H| h.tick().map(|e| sent(&e, GOOD));
            let mut events = vec![tick(&mut h)];
            let r = call(&mut h, "driver", "driver.lease", &json!({"max": 64}));
            let leases = r.ok().map_or_else(
                || format!("{:?}", r.code()),
                |r| {
                    let all = r["leases"].as_array().unwrap().iter();
                    let ids = all.map(|l| l["delivery_id"].to_string());
                    ids.filter(|d| d.contains("_1A")).collect()
                },
            );
            h.clock.advance(1_000);
            events.push(tick(&mut h));
            let clients = clients(&mut h, GOOD);
            let good = h.service.is_served(&GOOD.parse().unwrap());
            if refused || !h.service.is_served(&BAD.parse().unwrap()) {
                met.fetch_add(1, Ordering::Relaxed);
            }
            let mut state = state(&h, GOOD);
            // `clients` admitted a message with a random ID: the last one.
            let random = ["seq=Integer(1)", "seq=Integer(6)", "seq=Integer(7)"];
            state.retain(|r| !random.iter().any(|n| r.contains(n)));
            Some((good, leases, events, clients, state))
        };
        let control = one(None).unwrap();
        assert!(control.0);
        for c in &control.3 {
            assert!(c.ends_with(" None"), "{c}");
        }
        let failed = sweep(damages, |sql| match one(Some(sql)) {
            Some(got) if got != control => Err(format!(
                "{sql}: served {} lease {} events {} clients {:?} state {}",
                got.0,
                if got.1 == control.1 { "same" } else { &got.1 },
                got.2 == control.2,
                got.3
                    .iter()
                    .filter(|c| !control.3.contains(c))
                    .collect::<Vec<_>>(),
                got.4 == control.4
            )),
            _ => Ok(()),
        });
        // The damage was not out of everybody's sight.
        let met = met.into_inner();
        assert!(met > 5, "{met} of {}", damages.len());
        failed
    }

    /// The attachment to each Swarm, for a world that hands out other grants.
    struct Attached(Vec<(String, u32, u32, String)>);

    impl Attached {
        fn take(db: &Connection) -> Self {
            let sql = "SELECT swarm_id, attach_epoch, worker_generation, kinds FROM grants
                WHERE attach_epoch > 0";
            let mut stmt = db.prepare(sql).unwrap();
            let rows = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                .unwrap();
            Self(rows.map(Result::unwrap).collect())
        }

        fn give(&self, db: &Connection, to: [(&str, &str); 2]) {
            for (driver, swarm) in to {
                for (_, epoch, generation, kinds) in self.0.iter().filter(|a| a.0 == swarm) {
                    let sql = "UPDATE grants SET attach_epoch = ?3, worker_generation = ?4,
                        kinds = ?5 WHERE principal = ?1 AND swarm_id = ?2";
                    let row = rusqlite::params![driver, swarm, epoch, generation, kinds];
                    assert_eq!(db.execute(sql, row).unwrap(), 1);
                }
            }
        }
    }

    const VALUES: [&str; 4] = ["NULL", "9223372036854775807", "'x'", "x'7b'"];

    /// Part `n` of the damages of `TABLES` and of what a Swarm itself is. The parts are
    /// tests of their own because one of them alone takes half a minute.
    fn part(n: usize) {
        let mut tables = TABLES.to_vec();
        tables.extend([
            ("policies", "swarm_id"),
            ("swarms", "swarm_id"),
            ("grants", "swarm_id"),
        ]);
        let h = harness();
        driver_principal(&h);
        let mut damages = every_damage(&h, &tables, &VALUES);
        assert!(damages.len() > 700, "{}", damages.len());
        let mut i = 0_usize;
        damages.retain(|_| {
            i = i.saturating_add(1);
            i % PARTS == n
        });
        let failed = contained(&damages, harness, |_| Vec::new());
        assert!(failed.is_empty(), "{}: {failed:#?}", failed.len());
    }

    const PARTS: usize = 4;

    #[test]
    fn no_stored_value_of_one_swarm_reaches_another_0() {
        part(0);
    }

    #[test]
    fn no_stored_value_of_one_swarm_reaches_another_1() {
        part(1);
    }

    #[test]
    fn no_stored_value_of_one_swarm_reaches_another_2() {
        part(2);
    }

    #[test]
    fn no_stored_value_of_one_swarm_reaches_another_3() {
        part(3);
    }

    /// The Swarms after `paseo.swarm.mode.begin` of `BAD`, which its operator confirmed.
    fn begun(to: &Value, prepare: fn(&H)) -> H {
        let mut h = harness();
        prepare(&h);
        let r = call(
            &mut h,
            "operator",
            "paseo.swarm.mode.get",
            &json!({"swarm_id": BAD}),
        );
        let now = ok(&r);
        let mut p = json!({"swarm_id": BAD, "operation_id": "op-begin",
            "expected_mode_revision": now["record"]["mode_revision"],
            "expected_policy_revision": now["policy_revision"],
            "expected_lineage_revision": now["lineage_revision"],
            "expected_placement_revision": now["record"]["placement_revision"],
            "expected_driver_epoch": now["record"]["driver_epoch"],
            "drain_timeout_ms": 60_000,
            "host": {"control_revision": 7, "worker_ref": "w",
                "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}}});
        let fields = p.as_object_mut().unwrap();
        fields.extend(to.as_object().unwrap().clone());
        if fields["to"] == "native" {
            // Members and drivers change both, so the request does not name them.
            fields.remove("expected_lineage_revision");
            fields.remove("expected_placement_revision");
            fields.remove("expected_driver_epoch");
        }
        // What `operator approve` stores.
        let params = p.as_object().unwrap();
        let digest = request_digest_bytes("paseo.swarm.mode.begin", params).unwrap();
        let grant = Grant {
            grant_id: GrantId::from_bytes([1; 32]),
            principal: OP.parse().unwrap(),
            node: h.node,
            instance: h.service.config().kernel_instance.unwrap(),
            kind: GrantKind::Operation,
            method: "paseo.swarm.mode.begin".into(),
            swarm: Some(h.swarm),
            operation_id: Some("op-begin".parse().unwrap()),
            request_digest: Some(digest),
            facts_digest: Some(h.facts_digest("paseo.swarm.mode.begin", &json!(params))),
            issued_at: WallMs(NOW),
            expires_at: WallMs(NOW + 300_000),
            consumed_at: None,
        };
        h.service.store_mut().seed_grant(&grant).unwrap();
        ok(&call(&mut h, "operator", "paseo.swarm.mode.begin", &p));
        h
    }

    fn to_native() -> H {
        once("to_native", || {
            begun(&json!({"to": "native", "native_mode": "off"}), |_| ())
        })
    }

    /// `BAD` is `native` and on its way to `kernel`, with one settlement.
    fn to_kernel() -> H {
        once("to_kernel", || {
            let policy: PolicyWire = serde_json::from_value(fixture()["policy"].clone()).unwrap();
            let one = [("m1", SettlementKind::Message)];
            let mut h = begun(
                &json!({"to": "kernel",
                    "manifest_digest": manifest_digest(one.into_iter()).unwrap().as_str(),
                    "manifest_count": 1,
                    "placement": {"project_ref": "p", "workspace_ref": "w"},
                    "import": [], "parentless_generated": [],
                    "resulting_policy_digest": policy.digest().unwrap().as_str(),
                    "confirmed_differences": [], "drivers": [DRV], "last_native_seq": 0}),
                |h| never_switched(h, BAD),
            );
            let p = json!({"operation_id": "op-settle", "transition_id": transition(&h),
                "items": [{"item_ref": "m1", "kind": "message", "disposition": "delivered"}]});
            ok(&call(&mut h, "operator", "paseo.swarm.mode.settle", &p));
            h
        })
    }

    /// The transition of `BAD` as its operator knows it, whatever the row says now.
    fn transition(h: &H) -> String {
        let sql = "SELECT json_extract(CAST(result AS TEXT), '$.transition_id') FROM operations
             WHERE operation_id = 'op-begin'";
        raw(h).query_row(sql, [], |r| r.get(0)).unwrap()
    }

    fn mode_reads(h: &mut H) -> Vec<Response> {
        let t = transition(h);
        let of = json!({"swarm_id": BAD});
        let page = json!({"swarm_id": BAD, "transition_id": t});
        vec![
            call(h, "operator", "paseo.swarm.mode.get", &of),
            call(h, "operator", "paseo.swarm.mode.manifest", &page),
        ]
    }

    const SWITCH: [(&str, &str); 3] = [
        ("paseo_swarm_transitions", "swarm_id"),
        ("swarm_authority", "swarm_id"),
        ("paseo_swarms", "swarm_id"),
    ];

    #[test]
    fn no_stored_value_of_a_drain_reaches_another_swarm() {
        let tables = [
            SWITCH[0],
            SWITCH[1],
            SWITCH[2],
            ("paseo_switch_manifest", "transition_id"),
            ("operator_grants", "swarm_id"),
        ];
        let damages = every_damage(&to_native(), &tables, &VALUES);
        assert!(damages.len() > 60, "{}", damages.len());
        let failed = contained(&damages, to_native, |h| {
            let mut all = mode_reads(h);
            // The deadline is over: the commit settles what is left.
            h.clock.advance(60_000);
            let p = json!({"operation_id": "op-commit", "transition_id": transition(h)});
            all.push(call(h, "operator", "paseo.swarm.mode.commit", &p));
            all
        });
        assert!(failed.is_empty(), "{}: {failed:#?}", failed.len());
    }

    #[test]
    fn no_stored_value_of_an_upgrade_reaches_another_swarm() {
        let tables = [
            SWITCH[0],
            SWITCH[1],
            ("paseo_switch_settlements", "transition_id"),
        ];
        let damages = every_damage(&to_kernel(), &tables, &VALUES);
        assert!(damages.len() > 60, "{}", damages.len());
        let failed = contained(&damages, to_kernel, |h| {
            let mut all = mode_reads(h);
            let p = json!({"operation_id": "op-commit", "transition_id": transition(h),
                "bindings": []});
            all.push(call(h, "operator", "paseo.swarm.mode.commit", &p));
            all
        });
        assert!(failed.is_empty(), "{}: {failed:#?}", failed.len());
    }

    /// `BAD` was handed back to `native`.
    fn handed_back() -> H {
        once("handed_back", || {
            let mut h = to_native();
            h.clock.advance(60_000);
            let p = json!({"operation_id": "op-commit", "transition_id": transition(&h)});
            ok(&call(&mut h, "operator", "paseo.swarm.mode.commit", &p));
            h
        })
    }

    /// An item that is missing anywhere in a list, or has another number, is never
    /// passed over: the list is refused instead of answered without it.
    #[test]
    fn a_gap_in_a_hand_back_is_no_shorter_list() {
        let ask = |h: &mut H| {
            let id: String = raw(h)
                .query_row("SELECT handback_id FROM paseo_handbacks", [], |r| r.get(0))
                .unwrap();
            let p = json!({"swarm_id": BAD, "handback_id": id, "part": "deliveries"});
            call(h, "operator", "paseo.swarm.handback.get", &p)
        };
        let listed = ok(&ask(&mut handed_back()));
        let last = listed["deliveries"].as_array().unwrap().len() - 1;
        assert!(last > 2);
        for sql in [
            "DELETE FROM paseo_handback_items",
            "UPDATE paseo_handback_items SET seq = seq + 1000",
        ] {
            // The first, one in the middle, the last, and the last two.
            for which in [
                "seq = 0".to_owned(),
                "seq = 1".to_owned(),
                format!("seq = {last}"),
                format!("seq >= {}", last - 1),
            ] {
                let mut h = handed_back();
                let sql = format!("{sql} WHERE part = 'deliveries' AND {which}");
                assert!(raw(&h).execute(&sql, []).unwrap() > 0, "{sql}");
                for _ in 0..2 {
                    assert_eq!(ask(&mut h).code(), Some("corrupt_store"), "{sql}");
                }
                assert!(h.service.is_served(&BAD.parse().unwrap()), "{sql}");
            }
        }
    }

    #[test]
    fn no_stored_value_of_a_hand_back_reaches_another_swarm() {
        let tables = [
            SWITCH[0],
            SWITCH[1],
            ("paseo_handbacks", "swarm_id"),
            ("paseo_handback_items", "handback_id"),
        ];
        let first = handed_back();
        let damages = every_damage(&first, &tables, &VALUES);
        assert!(damages.len() > 60, "{}", damages.len());
        let failed = contained(&damages, handed_back, |h| {
            let sql = "SELECT json_extract(CAST(result AS TEXT), '$.handback_id'),
                    json_extract(CAST(result AS TEXT), '$.handback_digest')
                 FROM operations WHERE operation_id = 'op-commit'";
            let (id, digest): (String, String) = raw(h)
                .query_row(sql, [], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap();
            let mut all = vec![call(
                h,
                "operator",
                "paseo.swarm.mode.get",
                &json!({"swarm_id": BAD}),
            )];
            for part in ["header", "policy", "lineage", "intents", "deliveries"] {
                let p = json!({"swarm_id": BAD, "handback_id": id, "part": part});
                all.push(call(h, "operator", "paseo.swarm.handback.get", &p));
            }
            let p = json!({"swarm_id": BAD, "handback_id": id, "handback_digest": digest,
                "consumer_operation_id": "op-consume"});
            all.push(call(h, "operator", "paseo.swarm.handback.consume", &p));
            all
        });
        assert!(failed.is_empty(), "{}: {failed:#?}", failed.len());
    }

    /// Both Swarms with a launch, an earlier spawn, and a policy that lets `lead` spawn.
    fn launched() -> H {
        once("launched", || {
            let mut f = fixture();
            f["policy"]["roles"][0]["grants"] = json!([{"capability": "team.message", "scope": "*"},
                {"capability": "swarm.spawn"}]);
            f["policy"]["spawn_policy"] = json!({"auto_approve": true, "max_generated_members": 6,
                "max_depth": 2, "allowed_pools": ["codex"],
                "rate": {"window_minutes": 10, "max_spawns": 2}});
            let h = harness_of(&f);
            let db = raw(&h);
            db.execute_batch(&format!(
                "INSERT INTO member_launch (swarm_id, member_id, generation, launch_digest,
                     prompt_digest, binding_kind)
                   VALUES ('{BAD}', 'bob', 0, zeroblob(32), zeroblob(32), 'paseo');
                 UPDATE lineage SET counted = 1 WHERE member_id = 'gone';
                 INSERT INTO spawn_history VALUES ('{BAD}', 'gone', {NOW});"
            ))
            .unwrap();
            copy(&db, "member_launch");
            copy(&db, "spawn_history");
            let mut h = h;
            ok(&say(&mut h));
            h
        })
    }

    /// The same message of `BAD` each time, so the second one is a duplicate.
    fn say(h: &mut H) -> Response {
        say_in(h, BAD)
    }

    fn say_in(h: &mut H, swarm: &str) -> Response {
        let p = json!({"swarm_id": swarm, "to": "lead", "thread_id": "t",
            "from": {"session_id": session(swarm, "alice"), "epoch": 1},
            "summary": "s", "body": "b", "idempotency_key": "k"});
        call(h, "driver", "message.send", &p)
    }

    /// A reset and a spawn of `swarm`, which read its launches and its spawn history.
    fn grow(h: &mut H, swarm: &str) -> Vec<Response> {
        let who = |m: &str| json!({"session_id": session(swarm, m), "epoch": 1});
        let reset = json!({"swarm_id": swarm, "member_id": "bob", "expected_session": who("bob"),
            "replay_key": "rk-reset", "operation_id": format!("reset-{swarm}")});
        let spawn = json!({"swarm_id": swarm, "parent": who("lead"), "member_id": "new",
            "grants": [], "request_digest": digest("aa"), "launch_digest": digest("bb"),
            "prompt_digest": digest("cc"), "replay_key": "rk-spawn", "binding_kind": "paseo", "pool": "codex",
            "operation_id": format!("spawn-{swarm}")});
        vec![
            call(h, "operator", "member.reset", &reset),
            call(h, "driver", "member.spawn", &spawn),
        ]
    }

    #[test]
    fn no_stored_launch_or_spawn_of_one_swarm_reaches_another() {
        let tables = [
            ("member_launch", "swarm_id"),
            ("spawn_history", "swarm_id"),
            ("seqs", "swarm"),
            ("idempotency", "swarm"),
        ];
        let damages = every_damage(&launched(), &tables, &VALUES);
        assert!(damages.len() > 10, "{}", damages.len());
        let failed = contained(&damages, launched, |h| {
            let mut all = grow(h, BAD);
            all.push(say(h));
            for r in grow(h, GOOD) {
                assert!(r.code().is_none(), "{:?}", r.result);
                all.push(r);
            }
            all
        });
        assert!(failed.is_empty(), "{}: {failed:#?}", failed.len());
    }

    /// A report names a sound delivery first and the damaged one after it: the mark that
    /// the second sets keeps the first as it is (SPEC §15.11 "settles nothing").
    #[test]
    fn a_reconcile_settles_nothing_of_a_swarm_it_marks() {
        let mut h = harness();
        let db = raw(&h);
        // Leases the third delivery of both Swarms too.
        assert!(lease(&mut h, 64).contains(&id("dlv", BAD, 3)));
        let sql = format!("UPDATE deliveries SET sender = '' WHERE seq = 3 AND swarm = '{BAD}'");
        db.execute(&sql, []).unwrap();
        let before = state(&h, BAD);
        let entry = |swarm: &str, n: usize| {
            json!({"delivery_id": id("dlv", swarm, n), "lease_epoch": 1,
                "evidence": "handed_off"})
        };
        let p = json!({"sessions": [], "deliveries":
            [entry(BAD, 1), entry(BAD, 3), entry(GOOD, 1), entry(GOOD, 3)]});
        let r = ok(&call(&mut h, "driver", "driver.reconcile", &p));
        let resolved = r["resolved"].to_string();
        assert!(!h.service.is_served(&BAD.parse().unwrap()));
        assert!(!resolved.contains("_0A"), "{resolved}");
        assert!(resolved.contains(&id("dlv", GOOD, 1)), "{resolved}");
        assert!(resolved.contains(&id("dlv", GOOD, 3)), "{resolved}");
        assert_eq!(state(&h, BAD), before);
    }

    /// A wake-up that a failed read kept back is not sent once its Swarm is marked.
    #[test]
    fn a_missed_wake_up_is_not_sent_for_a_marked_swarm() {
        use swarm_kernel_store::points;
        let hints = |damaged: bool| -> usize {
            let mut h = harness();
            // The hints that wait already go out first.
            h.clock.advance(5_000);
            h.tick().unwrap();
            h.faults.arm_after(points::ADMIT_COMMIT, points::READ);
            let p = json!({"swarm_id": BAD, "to": "lead", "thread_id": "t",
                "from": {"session_id": session(BAD, "alice"), "epoch": 1},
                "summary": "s", "body": "b", "idempotency_key": "k"});
            ok(&call(&mut h, "driver", "message.send", &p));
            h.faults.disarm(points::READ);
            if damaged {
                let sql = format!("UPDATE lanes SET position = -1 WHERE swarm = '{BAD}'");
                raw(&h).execute(&sql, []).unwrap();
                h.call(
                    &h.caller("operator").unwrap(),
                    "swarm.status",
                    &json!({"swarm_id": BAD}),
                );
                assert!(!h.service.is_served(&BAD.parse().unwrap()));
            }
            h.clock.advance(5_000);
            let events = h.tick().unwrap();
            let hint = |e: &&Event| matches!(e, Event::DeliveryAvailable { .. });
            events.iter().filter(hint).count()
        };
        assert_eq!(hints(false), 1);
        assert_eq!(hints(true), 0);
    }

    /// The Swarms whose work waits for a paced `delivery.available` are remembered, so a
    /// mark takes away its own Swarm's part of the hint and no other.
    #[test]
    fn a_waiting_hint_is_not_sent_for_a_marked_swarm() {
        for (busy, damaged, native, want) in [
            (&[BAD][..], false, false, 1),
            (&[BAD], true, false, 0),
            (&[BAD, GOOD], true, false, 1),
            (&[BAD, GOOD], false, true, 1),
            (&[BAD, GOOD], true, true, 1),
        ] {
            let mut h = harness();
            // Room for new messages after the copied ones.
            raw(&h)
                .execute("UPDATE counters SET value = 1000", [])
                .unwrap();
            h.clock.advance(5_000);
            h.tick().unwrap();
            let send = |h: &mut H, swarm: &str, key: String| {
                let p = json!({"swarm_id": swarm, "to": "lead", "thread_id": "t",
                    "from": {"session_id": session(swarm, "alice"), "epoch": 1},
                    "summary": "s", "body": "b", "idempotency_key": key});
                let mut caller = h.caller("driver").unwrap().on(ConnectionId(1));
                caller.credential_epoch = Some(1);
                h.call(&caller, "message.send", &p)
            };
            // The first message is announced at once, the others wait for the interval.
            for (n, swarm) in [GOOD].iter().chain(busy).chain(busy).enumerate() {
                ok(&send(&mut h, swarm, format!("k{n}")));
            }
            if damaged {
                let sql = format!("UPDATE sessions SET epoch = -1 WHERE swarm_id = '{BAD}'");
                assert!(raw(&h).execute(&sql, []).unwrap() > 0);
                send(&mut h, BAD, "refused".to_owned());
                assert!(!h.service.is_served(&BAD.parse().unwrap()));
            }
            // It got its messages while the kernel had it (SPEC §14.2).
            if native {
                for set in [
                    "swarm_authority SET authority = 'native'",
                    "paseo_swarms SET native_mode = 'shadow', mode_revision = 0",
                ] {
                    let sql = format!("UPDATE {set} WHERE swarm_id = '{BAD}'");
                    assert_eq!(raw(&h).execute(&sql, []).unwrap(), 1);
                }
            }
            h.clock.advance(5_000);
            let events = h.tick().unwrap();
            // Every Swarm's own member has a hint for its inbox (SPEC §15.9).
            let mut inboxes: Vec<String> = Vec::new();
            let mut hints = 0;
            for e in &events {
                match e {
                    Event::DeliveryAvailable { .. } => hints += 1,
                    Event::InboxAvailable { swarm, .. } => inboxes.push(swarm.to_string()),
                    _ => {}
                }
            }
            let served = |s: &&&str| !(damaged && **s == BAD);
            let waiting: Vec<&str> = busy.iter().filter(served).copied().collect();
            assert_eq!(inboxes, waiting, "{busy:?} damaged {damaged}");
            assert_eq!(hints, want, "{busy:?} damaged {damaged} native {native}");
        }
    }

    /// The rows of the comparison windows of `swarm`.
    fn shadow_rows(h: &H, swarm: &str) -> Vec<String> {
        let db = raw(h);
        let mut all = Vec::new();
        for table in [
            "paseo_shadow_attempts",
            "paseo_shadow_aggregates",
            "paseo_shadow_gaps",
        ] {
            let sql = format!("SELECT * FROM {table} WHERE window_id = ?1 ORDER BY 1, 2, 3");
            let mut stmt = db.prepare(&sql).unwrap();
            let columns = stmt.column_count();
            let mut rows = stmt.query([id("win", swarm, 1)]).unwrap();
            while let Some(r) = rows.next().unwrap() {
                let row: Vec<_> = (0..columns).map(|c| r.get_ref(c).unwrap()).collect();
                all.push(format!("{table} {row:?}"));
            }
        }
        all
    }

    /// The pass over the comparison attempts writes nothing for a Swarm whose damaged row
    /// it meets, whichever row that is and wherever it stands in the list.
    #[test]
    fn a_comparison_pass_writes_nothing_for_a_swarm_it_marks() {
        let window = |n| id("win", BAD, n);
        let damage = |set: &str, of: &str| {
            format!(
                "UPDATE paseo_shadow_attempts SET {set} WHERE window_id = '{}' AND attempt_id = '{of}'",
                window(1)
            )
        };
        for damage in [
            // Met when the state is decoded, before and after the sound rows.
            damage("state = x'7b'", "a"),
            damage("state = x'7b'", "z"),
            // Met by the read of the list.
            damage("next_deadline = -1", "a"),
            damage("next_deadline = -1", "z"),
            // Met by the read of the window.
            format!(
                "UPDATE paseo_shadow_windows SET state = 'x' WHERE window_id = '{}'",
                window(1)
            ),
            String::new(),
        ] {
            let mut h = harness();
            let db = raw(&h);
            for swarm in [BAD, GOOD] {
                for n in ["m", "z"] {
                    let sql = format!(
                        "INSERT INTO paseo_shadow_attempts SELECT window_id, '{n}', state, next_deadline
                         FROM paseo_shadow_attempts WHERE attempt_id = 'a' AND window_id = '{}'",
                        id("win", swarm, 1)
                    );
                    assert_eq!(db.execute(&sql, []).unwrap(), 1);
                }
            }
            db.execute_batch(&damage).unwrap();
            let before = [shadow_rows(&h, BAD), shadow_rows(&h, GOOD)];
            h.clock.advance(LATER);
            h.tick().unwrap();
            let sound = damage.is_empty();
            assert_eq!(
                h.service.is_served(&BAD.parse().unwrap()),
                sound,
                "{damage}"
            );
            assert_eq!(shadow_rows(&h, BAD) == before[0], !sound, "{damage}");
            assert_ne!(shadow_rows(&h, GOOD), before[1], "{damage}");
        }
    }

    /// Drops that the transport counted and that wait for the next pass.
    #[test]
    fn waiting_drops_of_a_marked_swarm_are_not_written() {
        for (mark, damage) in [
            (false, None),
            // Marked before the pass.
            (true, Some("UPDATE intents SET kind = 'x' WHERE swarm_id")),
            // Marked by the pass, when it reads the window.
            (
                false,
                Some("UPDATE paseo_shadow_windows SET state = 'x' WHERE swarm_id"),
            ),
            // As above, by a column that the write does not read itself.
            (
                false,
                Some("UPDATE paseo_shadow_windows SET operator = 'x' WHERE swarm_id"),
            ),
        ] {
            let mut h = harness();
            let db = raw(&h);
            db.execute_batch(
                "DELETE FROM paseo_shadow_attempts;
                 UPDATE paseo_shadow_windows SET state = 'open', closed_at = NULL",
            )
            .unwrap();
            for swarm in [BAD, GOOD] {
                let window = id("win", swarm, 1).parse().unwrap();
                let watcher = WATCHER.parse().unwrap();
                h.service.note_queue_share_drops(watcher, window, 7);
            }
            if let Some(damage) = damage {
                db.execute(&format!("{damage} = '{BAD}'"), []).unwrap();
            }
            if mark {
                call(
                    &mut h,
                    "driver",
                    "driver.intents",
                    &json!({"swarm_id": BAD}),
                );
            }
            assert_eq!(h.service.is_served(&BAD.parse().unwrap()), !mark);
            h.clock.advance(5_000);
            h.tick().unwrap();
            assert_eq!(
                shadow_rows(&h, BAD).is_empty(),
                damage.is_some(),
                "{damage:?}"
            );
            assert_eq!(shadow_rows(&h, GOOD).len(), 1, "{damage:?}");
        }
    }

    /// A list names no Swarm, and still sets no mark for a caller without access.
    #[test]
    fn a_list_marks_no_foreign_swarm() {
        for access in [false, true] {
            let mut h = harness();
            let caller = caller_of(&h, "operator", access);
            let list = |h: &mut H| {
                let r = h.call(&caller, "swarm.list", &json!({}));
                let raw = String::from_utf8_lossy(&r.raw).into_owned();
                assert!(!raw.contains("\"error\""), "{raw}");
                raw.contains(&format!(r#"{{"damaged":true,"swarm_id":"{BAD}"}}"#))
            };
            raw(&h)
                .execute("DELETE FROM grants WHERE swarm_id = ?1", [BAD])
                .unwrap();
            assert!(!list(&mut h));
            let sql = "UPDATE swarms SET project_id = 'x' WHERE swarm_id = ?1";
            assert_eq!(raw(&h).execute(sql, [BAD]).unwrap(), 1);
            h.service.take_notes();
            assert_eq!(list(&mut h), access);
            assert_eq!(h.service.is_served(&BAD.parse().unwrap()), !access);
        }
    }

    /// The limit of a caller ends with its call: the pass that follows is the kernel's own
    /// work and marks every damaged Swarm it meets.
    #[test]
    fn the_pass_after_a_foreign_call_still_marks() {
        for frames in [false, true] {
            let mut h = harness();
            let sql = format!("UPDATE intents SET kind = 'x' WHERE swarm_id = '{BAD}'");
            raw(&h).execute(&sql, []).unwrap();
            raw(&h).execute("DELETE FROM grants", []).unwrap();
            if frames {
                let window = id("win", BAD, 1).parse().unwrap();
                h.service
                    .note_queue_share_drops(WATCHER.parse().unwrap(), window, 1);
            } else {
                let caller = caller_of(&h, "operator", false);
                h.call(&caller, "swarm.list", &json!({}));
            }
            assert!(h.service.is_served(&BAD.parse().unwrap()));
            h.clock.advance(LATER);
            h.tick().unwrap();
            assert!(!h.service.is_served(&BAD.parse().unwrap()), "{frames}");
        }
    }

    /// The transport names a window for an observer without a request (SPEC §13.7): the
    /// window of a Swarm it has no access to sets no mark either.
    #[test]
    fn dropped_frames_mark_no_foreign_swarm() {
        for access in [false, true] {
            let mut h = harness();
            let watcher = WATCHER.parse().unwrap();
            let db = raw(&h);
            db.execute("DELETE FROM paseo_shadow_attempts", []).unwrap();
            db.execute(
                &format!("UPDATE paseo_shadow_windows SET state = 'x' WHERE swarm_id = '{BAD}'"),
                [],
            )
            .unwrap();
            db.execute("DELETE FROM grants WHERE principal = ?1", [WATCHER])
                .unwrap();
            if access {
                db.execute(
                    "INSERT INTO grants VALUES (?1, ?2, 0, 0, '')",
                    [WATCHER, BAD],
                )
                .unwrap();
            }
            let window = id("win", BAD, 1).parse().unwrap();
            h.service.note_queue_share_drops(watcher, window, 7);
            h.tick().unwrap();
            assert_eq!(h.service.is_served(&BAD.parse().unwrap()), !access);
        }
    }

    /// An `idle` closes the open probe of a member, but not when another entry of the same
    /// call marks the Swarm.
    #[test]
    fn an_idle_closes_no_probe_of_a_swarm_it_marks() {
        for method in ["driver.occupancy", "driver.reconcile"] {
            let mut h = harness();
            // carol's wait ends, she gets her one delivery and it is handed off.
            h.clock.advance(LATER);
            h.tick().unwrap();
            let leases = call(&mut h, "driver", "driver.lease", &json!({"max": 64}));
            for swarm in [BAD, GOOD] {
                let probe = id("dlv", swarm, 4);
                let leases = ok(&leases);
                let mut all = leases["leases"].as_array().unwrap().iter();
                let lease = all.find(|l| l["delivery_id"] == json!(probe)).unwrap();
                let p = json!({"delivery_id": probe, "lease_epoch": lease["lease_epoch"],
                    "outcome": {"kind": "handed_off"}});
                ok(&call(&mut h, "driver", "driver.report", &p));
            }
            let db = raw(&h);
            let columns: String = db
                .query_row(
                    "SELECT group_concat(name, ', ') FROM pragma_table_info('availability')",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let values = columns.replace("member_id", "'alice'");
            let values = values.replacen(" state,", " 'x',", 1);
            let sql = format!(
                "INSERT INTO availability ({columns})
                 SELECT {values} FROM availability WHERE swarm_id = '{BAD}'"
            );
            assert_eq!(db.execute(&sql, []).unwrap(), 1);
            let carol = |h: &H, swarm: &str| -> Vec<String> {
                let mut rows = state(h, swarm);
                rows.retain(|r| r.starts_with("availability") && r.contains("carol"));
                rows
            };
            let before = [carol(&h, BAD), carol(&h, GOOD)];
            let idle = |swarm: &str, m: &str| {
                json!({"state": "idle",
                    "session": {"session_id": session(swarm, m), "epoch": 1}})
            };
            let mut p = json!({"sessions": [idle(BAD, "carol"), idle(BAD, "alice"),
                idle(GOOD, "carol")]});
            if method == "driver.reconcile" {
                p["deliveries"] = json!([]);
            }
            ok(&call(&mut h, "driver", method, &p));
            assert!(!h.service.is_served(&BAD.parse().unwrap()), "{method}");
            assert_eq!(carol(&h, BAD), before[0], "{method}");
            assert_ne!(carol(&h, GOOD), before[1], "{method}");
        }
    }

    // ------------------------------------------------ H1-5-VC1 D1: rows by ID

    const WATCHER: &str = "obs_2123456789ABCDEFGHJKMNPQRS";
    /// Nobody made this Swarm.
    const NOWHERE: &str = "swarm_3123456789ABCDEFGHJKMNPQRS";

    /// IDs a request can name: the rows of `BAD`, or rows that do not exist.
    #[derive(Clone)]
    struct Ids {
        session: String,
        delivery: String,
        intent: String,
        credential: String,
        proposal: String,
        window: String,
        transition: String,
        handback: String,
        /// The Swarm and the number of a message.
        message: (String, u64),
    }

    impl Ids {
        fn of_bad(h: &H) -> Self {
            let made = |field: &str, operation: &str| {
                let sql = format!(
                    "SELECT json_extract(CAST(result AS TEXT), '$.{field}') FROM operations
                     WHERE operation_id = '{operation}'"
                );
                raw(h).query_row(&sql, [], |r| r.get::<_, Option<String>>(0))
            };
            Self {
                session: session(BAD, "alice"),
                delivery: id("dlv", BAD, 3),
                intent: id("int", BAD, 1),
                credential: id("cred", BAD, 3),
                proposal: id("prop", BAD, 1),
                window: id("win", BAD, 1),
                transition: made("transition_id", "op-begin")
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| id("trn", BAD, 1)),
                handback: made("handback_id", "op-commit")
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| id("hbk", BAD, 1)),
                message: (BAD.into(), 3),
            }
        }

        fn unknown(swarm_of_message: &str) -> Self {
            Self {
                session: id("sess", BAD, 9),
                delivery: id("dlv", BAD, 9),
                intent: id("int", BAD, 9),
                credential: id("cred", BAD, 9),
                proposal: id("prop", BAD, 9),
                window: id("win", BAD, 9),
                transition: id("trn", BAD, 9),
                handback: id("hbk", BAD, 9),
                message: (swarm_of_message.into(), 99),
            }
        }
    }

    /// Methods whose params name no stored row: nothing of another Swarm is asked for.
    const NO_ROW: [&str; 10] = [
        "hello",
        "auth",
        "session.info",
        "swarm.list",
        "operation.lookup",
        "driver.lease",
        "message.inbox",
        // Their Swarm is new, or found by its natural key: see
        // `a_natural_key_of_a_damaged_swarm_reveals_nothing`.
        "swarm.create",
        "paseo.swarm.register",
        "policy.commit",
    ];

    /// Every other method with every kind of ID it takes. `swarm` is the Swarm a request
    /// names beside the ID.
    #[allow(clippy::too_many_lines)]
    fn by_id(x: &Ids, swarm: &str) -> Vec<(&'static str, &'static str, Value)> {
        let who = json!({"session_id": x.session, "epoch": 1});
        let own = json!({"session_id": session(GOOD, "alice"), "epoch": 1});
        let node = swarm_kernel_testkit::harness::NODE;
        let message =
            json!({"swarm_id": x.message.0, "origin_node": node, "origin_seq": x.message.1});
        let send = json!({"swarm_id": swarm, "to": "lead", "thread_id": "t", "summary": "s",
            "body": "b", "idempotency_key": "foreign"});
        let with = |base: &Value, more: Value| {
            let mut p = base.clone();
            let more = more.as_object().unwrap().clone();
            p.as_object_mut().unwrap().extend(more);
            p
        };
        let of = json!({"swarm_id": swarm});
        let operation = with(&of, json!({"operation_id": "op"}));
        let idle = json!([{"state": "idle", "session": who}]);
        let done = json!({"kind": "handed_off"});
        let check = json!({"capability": "team.message", "purpose": "other"});
        let mut all = vec![
            ("driver", "message.send", with(&send, json!({"from": who}))),
            (
                "driver",
                "message.send",
                with(&send, json!({"from": own, "reply_to": message})),
            ),
            (
                "session",
                "message.send",
                json!({"to": "lead", "thread_id": "t", "summary": "s", "body": "b",
                    "idempotency_key": "foreign", "reply_to": message}),
            ),
            ("session", "message.get", json!({"message_id": message})),
            ("operator", "message.get", json!({"message_id": message})),
            (
                "driver",
                "message.get",
                json!({"message_id": message, "viewer": own}),
            ),
            (
                "driver",
                "message.get",
                json!({"message_id": message, "viewer": who}),
            ),
            ("session", "message.list", of.clone()),
            ("operator", "message.list", of.clone()),
            ("driver", "message.list", with(&of, json!({"viewer": who}))),
            ("session", "message.ack", json!({"message_ids": [message]})),
            (
                "driver",
                "driver.report",
                json!({"delivery_id": x.delivery, "lease_epoch": 1, "outcome": done}),
            ),
            ("driver", "driver.occupancy", json!({"sessions": idle})),
            (
                "driver",
                "driver.reconcile",
                json!({"sessions": idle,
                    "deliveries": [{"delivery_id": x.delivery, "lease_epoch": 1,
                        "evidence": "handed_off"}],
                    "intents": [{"intent_id": x.intent, "lease_epoch": 1,
                        "evidence": "not_attempted"}]}),
            ),
            (
                "driver",
                "driver.availability",
                with(
                    &of,
                    json!({"session": who, "report_id": "r", "state": "available"}),
                ),
            ),
            ("driver", "driver.intents", of.clone()),
            (
                "driver",
                "driver.intent_report",
                json!({"intent_id": x.intent, "lease_epoch": 1,
                    "outcome": {"kind": "refused", "retryable": false, "reason": "r"}}),
            ),
            (
                "driver",
                "driver.attach",
                with(
                    &operation,
                    json!({"worker_generation": 1, "binding_kinds": ["paseo"]}),
                ),
            ),
            (
                "driver",
                "driver.detach",
                with(&operation, json!({"end_sessions": false})),
            ),
            (
                "driver",
                "session.bind",
                with(
                    &operation,
                    json!({"member_id": "alice", "intent_id": x.intent,
                        "binding": {"kind": "paseo", "handle": "a"}}),
                ),
            ),
            (
                "operator",
                "session.open",
                with(
                    &operation,
                    json!({"member_id": "alice", "expected_session": who}),
                ),
            ),
            (
                "driver",
                "member.spawn",
                with(
                    &operation,
                    json!({"parent": who, "member_id": "new", "grants": [],
                        "request_digest": digest("aa"), "launch_digest": digest("bb"),
                        "prompt_digest": digest("cc"), "replay_key": "rk", "binding_kind": "paseo", "pool": "codex"}),
                ),
            ),
            (
                "driver",
                "member.terminate",
                with(
                    &operation,
                    json!({"scope": "one", "actor": who, "target_member_id": "kid"}),
                ),
            ),
            (
                "operator",
                "member.terminate",
                with(&operation, json!({"scope": "stop_all"})),
            ),
            (
                "operator",
                "member.approve",
                with(
                    &operation,
                    json!({"proposal_id": x.proposal, "proposal_digest": digest("aa")}),
                ),
            ),
            (
                "operator",
                "member.reject",
                with(&operation, json!({"proposal_id": x.proposal})),
            ),
            (
                "operator",
                "member.reset",
                with(
                    &operation,
                    json!({"member_id": "alice", "expected_session": who,
                        "replay_key": "rk"}),
                ),
            ),
            (
                "operator",
                "member.release",
                with(&operation, json!({"member_id": "carol"})),
            ),
            (
                "operator",
                "intent.resolve",
                json!({"intent_id": x.intent, "action": "abandon", "operation_id": "op"}),
            ),
            (
                "operator",
                "delivery.resolve",
                with(
                    &operation,
                    json!({"delivery_id": x.delivery, "action": "abandon"}),
                ),
            ),
            (
                "driver",
                "capability.check",
                with(&with(&of, check.clone()), json!({"actor": who})),
            ),
            (
                "operator",
                "paseo.placement.change",
                with(
                    &operation,
                    json!({"expected_placement_revision": 0,
                        "placement": {"project_ref": "p", "workspace_ref": "w"},
                        "rebind": [{"member_id": "alice", "expected_session": who,
                            "replay_key": "rk"}]}),
                ),
            ),
            (
                "operator",
                "paseo.swarm.mode.begin",
                with(
                    &operation,
                    json!({"to": "native", "native_mode": "off", "expected_mode_revision": 1,
                        "expected_policy_revision": 1,
                        "drain_timeout_ms": 60_000, "host": {"control_revision": 7,
                            "worker_ref": "w", "barrier": {"closed_at_ms": NOW,
                                "workers_quiesced": true}}}),
                ),
            ),
            (
                "operator",
                "paseo.swarm.mode.settle",
                json!({"transition_id": x.transition, "operation_id": "op",
                    "items": [{"item_ref": "m1", "kind": "message",
                        "disposition": "delivered"}]}),
            ),
            (
                "operator",
                "paseo.swarm.mode.commit",
                json!({"transition_id": x.transition, "operation_id": "op"}),
            ),
            (
                "operator",
                "paseo.swarm.mode.abort",
                json!({"transition_id": x.transition, "operation_id": "op", "reason": "r"}),
            ),
            (
                "operator",
                "paseo.swarm.mode.manifest",
                with(&of, json!({"transition_id": x.transition})),
            ),
            (
                "operator",
                "paseo.swarm.handback.consume",
                with(
                    &of,
                    json!({"handback_id": x.handback, "handback_digest": digest("aa"),
                        "consumer_operation_id": "op"}),
                ),
            ),
            (
                "operator",
                "paseo.shadow.window.open",
                with(
                    &operation,
                    json!({"observer": WATCHER, "policy_revision": 1, "control_revision": 0,
                        "mode_revision": 0, "trust": {"host": "sandboxed",
                            "operator_approved_baseline": false, "members_sandboxed": false}}),
                ),
            ),
            (
                "operator",
                "paseo.shadow.window.close",
                json!({"window_id": x.window, "operation_id": "op", "reason": "r"}),
            ),
            (
                "operator",
                "paseo.shadow.window.discard",
                json!({"window_id": x.window, "operation_id": "op"}),
            ),
            (
                "observer",
                "paseo.shadow.submit",
                json!({"window_id": x.window, "observations": []}),
            ),
            (
                "observer",
                "paseo.shadow.gap",
                json!({"window_id": x.window, "gap_id": "g", "reason": "restart", "count": 1,
                    "from": NOW, "to": NOW}),
            ),
        ];
        for part in ["header", "policy", "lineage", "intents", "deliveries"] {
            let p = json!({"handback_id": x.handback, "part": part});
            all.push(("operator", "paseo.swarm.handback.get", with(&of, p)));
        }
        for caller in ["driver", "operator"] {
            let issue = with(&of, json!({"session": who}));
            all.push((caller, "session.credential.issue", issue.clone()));
            all.push((caller, "session.credential.revoke", issue));
            let p = with(&of, json!({"credential_id": x.credential}));
            all.push((caller, "session.credential.revoke", p));
            let p = with(&operation, json!({"session": who, "reason": "lost"}));
            all.push((caller, "session.end", p));
        }
        for method in ["paseo.shadow.report", "paseo.shadow.stages"] {
            all.push((
                "operator",
                method,
                with(&of, json!({"window_id": x.window})),
            ));
        }
        for method in [
            "policy.get",
            "swarm.status",
            "paseo.swarm.mode.get",
            "paseo.shadow.windows",
            "lineage.get",
            "intent.list",
            "member.proposals",
        ] {
            all.push(("operator", method, of.clone()));
        }
        all.push(("session", "capability.check", check));
        all
    }

    /// The four callers. Without `access` they may touch only `GOOD`.
    fn caller_of(h: &H, who: &str, access: bool) -> Caller {
        let mut c = match who {
            "session" => {
                let swarm = if access { BAD } else { GOOD };
                let cred = id("cred", swarm, 3).parse().unwrap();
                Caller::session(cred, swarm.parse().unwrap()).on(ConnectionId(9))
            }
            _ => h
                .caller(who)
                .unwrap()
                .on(ConnectionId(if who == "driver" { 1 } else { 2 })),
        };
        c.credential_epoch = (who != "observer").then_some(1);
        if !access {
            c.scopes.retain(|s| s.to_string() == GOOD);
        }
        c
    }

    /// The answer, the log lines and the events of one request.
    fn answer(h: &mut H, c: &Caller, method: &str, p: &Value) -> (String, Vec<String>, usize) {
        answer_of(&mut h.service, c, method, p)
    }

    fn answer_of(
        service: &mut swarm_kernel_server::service::Service<SqliteStore>,
        c: &Caller,
        method: &str,
        p: &Value,
    ) -> (String, Vec<String>, usize) {
        use swarm_kernel_server::conn::{Connection, Step};
        use swarm_kernel_testkit::{fakes::SeededRandom, harness::NoTokens};
        let mut conn = Connection::authenticated(c.clone());
        let payload = json!({"id": 1, "method": method, "params": p}).to_string();
        match conn.on_payload(payload.as_bytes(), &SeededRandom::new(1), &NoTokens) {
            Step::Execute { id, method, params } => {
                let reply = service.handle(c, method, params);
                let raw = conn.complete(id, &reply).unwrap_or_default();
                let raw = String::from_utf8(raw).unwrap();
                (raw, reply.notes, reply.events.len())
            }
            Step::Respond { reply, .. } => {
                let raw = String::from_utf8(reply.unwrap_or_default()).unwrap();
                (raw, Vec::new(), 0)
            }
            Step::Authenticated { .. } => unreachable!(),
        }
    }

    /// What `operator approve` stores for a gated request.
    fn approve(h: &mut H, method: &str, p: &Value, n: usize) {
        let swarm = p.get("swarm_id").and_then(|s| s.as_str());
        let operation = p.get("operation_id").and_then(|o| o.as_str());
        let mut grant_id = [9; 32];
        grant_id[..8].copy_from_slice(&u64::try_from(n).unwrap().to_be_bytes());
        let wall = swarm_kernel_core::traits::Clock::wall(&*h.clock);
        let grant = Grant {
            grant_id: GrantId::from_bytes(grant_id),
            principal: OP.parse().unwrap(),
            node: h.node,
            instance: h.service.config().kernel_instance.unwrap(),
            kind: GrantKind::Operation,
            method: method.into(),
            swarm: swarm.map(|s| s.parse().unwrap()),
            operation_id: operation.map(|o| o.parse().unwrap()),
            request_digest: Some(request_digest_bytes(method, p.as_object().unwrap()).unwrap()),
            facts_digest: Some(h.facts_digest(method, p)),
            issued_at: wall,
            expires_at: WallMs(wall.0.saturating_add(300_000)),
            consumed_at: None,
        };
        h.service.store_mut().seed_grant(&grant).unwrap();
    }

    /// A new method fails here until it is in one of the two lists.
    #[test]
    fn every_method_that_takes_an_id_is_tried() {
        use swarm_kernel_proto::envelope::Method;
        let tried: Vec<&str> = by_id(&Ids::unknown(NOWHERE), GOOD)
            .iter()
            .map(|(_, m, _)| *m)
            .collect();
        let mut h = harness();
        let mut malformed = Vec::new();
        for (who, method, p) in by_id(&Ids::unknown(NOWHERE), GOOD) {
            let c = caller_of(&h, who, false);
            let raw = answer(&mut h, &c, method, &p).0;
            let m = Method::ALL.iter().find(|m| m.as_str() == method).unwrap();
            if raw.contains("do not match") || !m.allowed(c.role()) {
                malformed.push(format!("{who} {method} {p}: {raw}"));
            }
        }
        assert!(malformed.is_empty(), "{malformed:#?}");
        for m in Method::ALL {
            let m = m.as_str();
            assert!(
                tried.contains(&m) != NO_ROW.contains(&m),
                "{m}: list it in `by_id` with every ID its params take, or in `NO_ROW`"
            );
        }
    }

    /// `message.send` with a `reply_to` whose delivery lost its message: an integrity
    /// failure without a damaged row.
    #[test]
    fn a_foreign_delivery_without_its_message_is_an_unknown_one() {
        let mut h = harness();
        let sql = format!("DELETE FROM messages WHERE swarm = '{BAD}' AND seq = 3");
        let db = raw(&h);
        db.execute(&sql, []).unwrap();
        db.execute("DELETE FROM grants WHERE swarm_id = ?1", [BAD])
            .unwrap();
        let p = json!({"message_id": {"swarm_id": BAD,
            "origin_node": swarm_kernel_testkit::harness::NODE, "origin_seq": 3}});
        for (access, code) in [(false, "not_found"), (true, "corrupt_store")] {
            let c = caller_of(&h, "operator", access);
            let (raw, ..) = answer(&mut h, &c, "message.get", &p);
            assert!(raw.contains(code), "{raw}");
        }
    }

    /// The natural key of a Swarm that the caller has no access to: `not_found`, as for a
    /// sound one.
    #[test]
    fn a_natural_key_of_a_damaged_swarm_reveals_nothing() {
        let mut h = harness();
        let db = raw(&h);
        db.execute("DELETE FROM grants WHERE swarm_id = ?1", [BAD])
            .unwrap();
        let sql = "SELECT locator, team_id FROM swarms WHERE swarm_id = ?1";
        let (locator, team): (String, String) = db
            .query_row(sql, [BAD], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap();
        let p = json!({"locator": locator, "team_id": team, "operation_id": "op"});
        let c = caller_of(&h, "operator", false);
        let sound = answer(&mut h, &c, "paseo.swarm.register", &p);
        assert!(sound.0.contains("not_found"), "{}", sound.0);
        for sql in ["project_id = 'x'", "project_id = ''"] {
            let sql = format!("UPDATE swarms SET {sql} WHERE swarm_id = '{BAD}'");
            db.execute(&sql, []).unwrap();
            assert_eq!(
                answer(&mut h, &c, "paseo.swarm.register", &p),
                sound,
                "{sql}"
            );
            assert!(h.service.is_served(&BAD.parse().unwrap()), "{sql}");
        }
        let c = caller_of(&h, "operator", true);
        let (raw, notes, _) = answer(&mut h, &c, "paseo.swarm.register", &p);
        assert!(raw.contains("corrupt_store") && notes.len() == 1, "{raw}");
        assert!(!h.service.is_served(&BAD.parse().unwrap()));
    }

    /// A Swarm found by its natural key whose ID cannot be read: `corrupt_store`, no
    /// mark, because the row says not whose it is, and one log line for the kind
    /// (verifier-critical #528).
    #[test]
    fn an_unreadable_id_found_by_its_key_is_logged_once() {
        let mut h = harness();
        let db = raw(&h);
        let sql = "SELECT locator, team_id FROM swarms WHERE swarm_id = ?1";
        let (locator, team): (String, String) = db
            .query_row(sql, [BAD], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap();
        let sql = "UPDATE swarms SET swarm_id = 'x' WHERE swarm_id = ?1";
        assert_eq!(db.execute(sql, [BAD]).unwrap(), 1);
        let p = json!({"locator": locator, "team_id": team, "operation_id": "op"});
        for access in [false, true] {
            let c = caller_of(&h, "operator", access);
            let (raw, notes, _) = answer(&mut h, &c, "paseo.swarm.register", &p);
            assert!(raw.contains("corrupt_store"), "{raw}");
            let line = "a stored swarm row is damaged and names no swarm; it is passed over";
            let want: &[&str] = if access { &[] } else { &[line] };
            assert_eq!(notes, want, "{access}");
            assert!(h.service.is_served(&BAD.parse().unwrap()));
            assert!(h.service.is_served(&GOOD.parse().unwrap()));
        }
    }

    /// A login that meets a damaged row is refused and marks no Swarm, because the token may
    /// have ended long ago. The log says it once for the kind (verifier-critical V2 of
    /// H1-5-VC3). Without damage a live token logs in and the log stays empty.
    #[test]
    fn a_login_marks_no_swarm() {
        use swarm_kernel_proto::preauth::TokenVerifier;
        use swarm_kernel_server::auth::{PrincipalVerifier, token_hash};
        let token = [7; 32];
        let hash = token_hash(&token);
        let verify = |h: &H| {
            let verifier = PrincipalVerifier::new(h.service.store()).at(WallMs(NOW));
            verifier.verify(&token).is_some()
        };
        let noted = |h: &mut H| {
            let c = caller_of(h, "operator", true);
            answer(h, &c, "message.list", &json!({"swarm_id": GOOD})).1
        };
        let line = |kind: &str| {
            format!(
                "a login met a damaged stored {kind} row and was refused; no swarm is marked \
                 for it"
            )
        };
        let ended = |state: &str, cause: &str| {
            format!("state = '{state}', state_at = {NOW}, end_cause = {cause}")
        };
        for state in [
            "state = 'live'".to_owned(),
            ended("revoked", "'revoked'"),
            ended("expired", "NULL"),
        ] {
            for damage in ["", ", epoch = -1", ", expires_at = -1", ", member = ''"] {
                let mut h = harness();
                let sql = format!(
                    "UPDATE credentials SET token_hash = ?1, {state}{damage}
                     WHERE credential_id = '{}'",
                    id("cred", BAD, 3)
                );
                assert_eq!(raw(&h).execute(&sql, [&hash[..]]).unwrap(), 1);
                let live = state == "state = 'live'" && damage.is_empty();
                for _ in 0..2 {
                    assert_eq!(verify(&h), live, "{sql}");
                }
                // Any request takes up what was met. It is not one that reads the row.
                let notes = noted(&mut h);
                let want: &[String] = if damage.is_empty() {
                    &[]
                } else {
                    &[line("credential")]
                };
                assert_eq!(notes, want, "{sql}");
                assert!(h.service.is_served(&BAD.parse().unwrap()), "{sql}");
            }
        }
        // The rows a login reads after the token's own one.
        for (kind, sql) in [
            (
                "policy",
                "UPDATE policies SET revision = -1 WHERE swarm_id = ?1",
            ),
            (
                "authority",
                "UPDATE swarm_authority SET authority = 'x' WHERE swarm_id = ?1",
            ),
        ] {
            let mut h = harness();
            let mut agent =
                Caller::session(id("cred", BAD, 3).parse().unwrap(), BAD.parse().unwrap());
            agent.credential_epoch = Some(1);
            assert!(h.service.login_current(&agent));
            assert!(raw(&h).execute(sql, [BAD]).unwrap() > 0);
            assert!(!h.service.login_current(&agent), "{kind}");
            assert_eq!(noted(&mut h), [line(kind)]);
            assert!(h.service.is_served(&BAD.parse().unwrap()), "{kind}");
        }
        // A principal's own row, by its token.
        let mut h = harness();
        let sql = "UPDATE principals SET token_hash = ?1, epoch = -1 WHERE principal_id = ?2";
        assert_eq!(
            raw(&h)
                .execute(sql, rusqlite::params![&hash[..], OP])
                .unwrap(),
            1
        );
        assert!(!verify(&h));
        // The request that takes it up is one of this principal, and meets the row too.
        let own = "a stored principal row is damaged and names no swarm; it is passed over";
        assert_eq!(noted(&mut h), [own.to_owned(), line("principal")]);

        // What a live credential rests on: at a login one line and no mark. At a request
        // of the session that logged in before, a session row marks its Swarm; an issuer
        // belongs to none.
        for (kind, sql) in [
            (
                "session",
                format!("UPDATE sessions SET end_reason = 'x' WHERE swarm_id = '{BAD}'"),
            ),
            (
                "principal",
                format!("UPDATE principals SET epoch = -1 WHERE principal_id = '{OP}'"),
            ),
        ] {
            let mut h = harness();
            let set = "UPDATE credentials SET token_hash = ?1 WHERE credential_id = ?2";
            let args = rusqlite::params![&hash[..], id("cred", BAD, 3)];
            assert_eq!(raw(&h).execute(set, args).unwrap(), 1);
            let mut agent =
                Caller::session(id("cred", BAD, 3).parse().unwrap(), BAD.parse().unwrap());
            agent.credential_epoch = Some(1);
            assert!(verify(&h));
            raw(&h).execute(&sql, []).unwrap();
            for _ in 0..2 {
                assert!(!verify(&h), "{kind}");
            }
            assert!(h.service.is_served(&BAD.parse().unwrap()), "{kind}");
            let (raw, notes, _) = answer(&mut h, &agent, "session.info", &json!({}));
            assert!(!raw.contains("\"result\""), "{kind}: {raw}");
            let own = if kind == "session" {
                format!("swarm {BAD}: a stored session row is damaged")
            } else {
                own.to_owned()
            };
            assert_eq!(notes.len(), 2, "{notes:?}");
            assert!(notes.contains(&line(kind)), "{notes:?}");
            assert!(notes.iter().any(|n| n.starts_with(&own)), "{notes:?}");
            let served = h.service.is_served(&BAD.parse().unwrap());
            assert_eq!(served, kind == "principal", "{kind}");
            assert!(h.service.is_served(&GOOD.parse().unwrap()), "{kind}");
        }
    }

    type Requests = Vec<(&'static str, &'static str, Value)>;

    /// The requests that answered `corrupt_store` without a mark and without a log line. For
    /// each damage the requests run one after the other until one meets it,
    /// each time from another start, so that every request is the first one for some.
    fn silent(damages: &[String], begin: fn() -> H, requests: fn(&H) -> Requests) -> Vec<String> {
        let met = AtomicUsize::new(0);
        let failed = sweep(damages, |sql| {
            let mut h = begin();
            raw(&h).execute(sql, []).unwrap();
            let requests = requests(&h);
            let first = damages.iter().position(|d| d == sql).unwrap();
            let turn = requests
                .iter()
                .cycle()
                .skip(first.checked_rem(requests.len()).unwrap());
            for (n, (who, method, p)) in turn.take(requests.len()).enumerate() {
                approve(&mut h, method, p, n);
                let c = caller_of(&h, who, true);
                let (raw, notes, _) = answer(&mut h, &c, method, p);
                let marked = !h.service.is_served(&BAD.parse().unwrap());
                if !raw.contains("corrupt_store") && notes.is_empty() && !marked {
                    continue;
                }
                met.fetch_add(1, Ordering::Relaxed);
                assert!(h.service.is_served(&GOOD.parse().unwrap()), "{sql}");
                if notes.is_empty() {
                    return Err(format!("{sql}: {who} {method}: marked {marked}"));
                }
                return Ok(());
            }
            Ok(())
        });
        assert!(met.into_inner() > 5);
        failed
    }

    /// The columns that another row finds this one by: changed, the row is a missing one,
    /// which marks nothing (SPEC §15.11).
    const KEYS: [&str; 10] = [
        "policies SET swarm_id",
        "sessions SET session_id",
        "credentials SET session_id",
        "messages SET swarm",
        "messages SET node",
        "messages SET seq",
        "swarm_authority SET swarm_id",
        "paseo_handbacks SET swarm_id",
        "paseo_handback_items SET handback_id",
        "paseo_handback_items SET part",
    ];

    /// Whoever answers `corrupt_store` says whose the damage is.
    fn never_silent(
        tables: &[(&str, &str)],
        begin: fn() -> H,
        requests: fn(&H) -> Requests,
        part: impl Fn(usize) -> bool,
    ) {
        let mut damages = every_damage(&begin(), tables, &VALUES);
        damages.retain(|d| !d.contains("SET token_hash"));
        let mut n = 0_usize;
        damages.retain(|_| {
            n = n.saturating_add(1);
            part(n)
        });
        let mut failed = silent(&damages, begin, requests);
        failed.retain(|f| {
            !KEYS
                .iter()
                .any(|k| f.starts_with(&format!("UPDATE {k} = ")))
        });
        assert!(failed.is_empty(), "{}: {failed:#?}", failed.len());
    }

    fn every_method(h: &H) -> Requests {
        by_id(&Ids::of_bad(h), BAD)
    }

    fn no_damage_is_answered_in_silence(part: usize) {
        let mut tables = TABLES.to_vec();
        tables.extend([
            ("policies", "swarm_id"),
            ("swarms", "swarm_id"),
            ("grants", "swarm_id"),
        ]);
        never_silent(&tables, harness, every_method, |n| n % 2 == part);
    }

    #[test]
    fn no_damage_is_answered_in_silence_0() {
        no_damage_is_answered_in_silence(0);
    }

    #[test]
    fn no_damage_is_answered_in_silence_1() {
        no_damage_is_answered_in_silence(1);
    }

    #[test]
    fn no_damage_of_a_drain_is_answered_in_silence() {
        let tables = [
            SWITCH[0],
            SWITCH[1],
            ("paseo_switch_manifest", "transition_id"),
        ];
        never_silent(&tables, to_native, every_method, |_| true);
    }

    #[test]
    fn no_damage_of_an_upgrade_is_answered_in_silence() {
        let tables = [
            SWITCH[0],
            SWITCH[1],
            ("paseo_switch_settlements", "transition_id"),
        ];
        never_silent(&tables, to_kernel, every_method, |_| true);
    }

    #[test]
    fn no_damage_of_a_hand_back_is_answered_in_silence() {
        let tables = [
            SWITCH[0],
            SWITCH[1],
            ("paseo_handbacks", "swarm_id"),
            ("paseo_handback_items", "handback_id"),
        ];
        never_silent(&tables, handed_back, every_method, |_| true);
    }

    /// `BAD` is `native`, and its open window has recorded a send, a spawn and two facts.
    fn compared() -> H {
        once("compared", || {
            let h = harness();
            never_switched(&h, "%");
            raw(&h)
                .execute_batch(
                    "DELETE FROM paseo_shadow_attempts; DELETE FROM paseo_shadow_windows;",
                )
                .unwrap();
            let mut h = h.restart().unwrap();
            let open = json!({"swarm_id": BAD, "observer": WATCHER, "operation_id": "open",
                "policy_revision": 1, "control_revision": 1, "mode_revision": 0,
                "trust": {"host": "sandboxed", "operator_approved_baseline": true,
                    "members_sandboxed": true}});
            let r = call(&mut h, "operator", "paseo.shadow.window.open", &open);
            let window = ok(&r)["window_id"].as_str().unwrap().to_owned();
            let grants = json!([{"capability": "team.message", "scope": "*"}]);
            let items = json!([
                fact(1, "alice"),
                fact(2, "lead"),
                stage(3, "a", "capped_send", "submit", &json!({})),
                stage(
                    4,
                    "b",
                    "spawn",
                    "submit",
                    &json!({"parent_member_id": "lead",
                    "provider": "codex", "requested_grants": grants, "proposal_ref": "p",
                    "new_member_id": "m1"})
                ),
            ]);
            let p = json!({"window_id": window, "observations": items});
            let r = ok(&call(&mut h, "observer", "paseo.shadow.submit", &p)).to_string();
            assert_eq!(r.matches("recorded").count(), 4, "{r}");
            let p = json!({"window_id": window, "gap_id": "g", "reason": "restart", "count": 1,
                "from": NOW, "to": NOW});
            ok(&call(&mut h, "observer", "paseo.shadow.gap", &p));
            let db = raw(&h);
            for (table, _) in COMPARED {
                let sql = format!("UPDATE {table} SET window_id = ?1 WHERE window_id = ?2");
                db.execute(&sql, [&id("win", BAD, 1), &window]).unwrap();
            }
            // A count for one code.
            let sql = "INSERT INTO paseo_shadow_aggregates VALUES (?1, 'spawn', 'submit', 'mismatch', 'c', 1)";
            db.execute(sql, [id("win", BAD, 1)]).unwrap();
            h.restart().unwrap()
        })
    }

    const COMPARED: [(&str, &str); 7] = [
        ("paseo_shadow_windows", "swarm_id"),
        ("paseo_shadow_observations", "window_id"),
        ("paseo_shadow_attempts", "window_id"),
        ("paseo_shadow_captures", "window_id"),
        ("paseo_shadow_lineage", "window_id"),
        ("paseo_shadow_gaps", "window_id"),
        ("paseo_shadow_aggregates", "window_id"),
    ];

    fn observation(n: u64, more: &Value) -> Value {
        let mut o = json!({"observation_id": format!("o{n}"), "observed_at": NOW,
            "capture": {"run_id": "r", "ordinal": n}});
        let more = more.as_object().unwrap().clone();
        o.as_object_mut().unwrap().extend(more);
        o
    }

    fn fact(n: u64, member: &str) -> Value {
        observation(
            n,
            &json!({"kind": "fact", "fact": "session_bound", "data": {"member_id": member,
                "agent_ref": format!("ag-{member}"), "provider": "codex", "generation": 1}}),
        )
    }

    fn stage(n: u64, attempt: &str, operation: &str, stage: &str, data: &Value) -> Value {
        observation(
            n,
            &json!({"kind": "stage", "attempt_id": attempt, "operation": operation,
                "stage": stage, "policy_revision": 1, "native": {"outcome": "allow"},
                "data": data}),
        )
    }

    fn comparisons(_: &H) -> Requests {
        let of = json!({"swarm_id": BAD, "window_id": id("win", BAD, 1)});
        let passed = json!({"live_sender": "passed", "grants": "passed", "ancestry": "passed",
            "project": "passed", "workspace": "passed"});
        let send = json!({"from_member_id": "lead", "to_member_id": "alice",
            "target_count": "one", "thread_id": "t", "body_bytes": 1, "summary_bytes": 1,
            "checks": passed, "label_routing": true, "sender_binding": "matched",
            "recipient_binding": "matched", "recipient_occupancy": "idle",
            "recipient_reserved": false});
        let items = json!([stage(9, "c", "direct_send", "submit", &send)]);
        let submit = json!({"window_id": of["window_id"], "observations": items});
        vec![
            ("operator", "paseo.shadow.report", of.clone()),
            ("operator", "paseo.shadow.stages", of),
            ("operator", "paseo.shadow.windows", json!({"swarm_id": BAD})),
            ("observer", "paseo.shadow.submit", submit),
        ]
    }

    /// Facts of the window that cannot be read refuse the submission that needs them.
    #[test]
    fn a_submission_marks_what_it_is_compared_with() {
        for damage in ["", "body = x'7b'", "body = x'5b5d'", "observed_at = -1"] {
            let mut h = compared();
            if !damage.is_empty() {
                let sql =
                    format!("UPDATE paseo_shadow_observations SET {damage} WHERE kind = 'fact'");
                assert_eq!(raw(&h).execute(&sql, []).unwrap(), 2);
            }
            let (who, method, p) = comparisons(&h).pop().unwrap();
            let before = shadow_rows(&h, BAD);
            let c = caller_of(&h, who, true);
            let (raw, notes, _) = answer(&mut h, &c, method, &p);
            let sound = damage.is_empty();
            assert_eq!(raw.contains("\"recorded\""), sound, "{damage}: {raw}");
            assert_eq!(raw.contains("corrupt_store"), !sound, "{damage}: {raw}");
            assert_eq!(notes.len(), usize::from(!sound), "{damage}: {notes:?}");
            assert_eq!(h.service.is_served(&BAD.parse().unwrap()), sound);
            assert_eq!(shadow_rows(&h, BAD) == before, !sound, "{damage}");
        }
    }

    /// The numbers that the writes of every Swarm take: whoever needs one gets
    /// `corrupt_store`, one line says so, and no Swarm is marked. Reads go on.
    #[test]
    fn a_damaged_counter_marks_no_swarm() {
        for value in ["-1", "9223372036854775807"] {
            let mut h = harness();
            copy(&raw(&h), "seqs");
            let sql = format!("UPDATE counters SET value = {value}");
            assert!(raw(&h).execute(&sql, []).unwrap() > 0);
            let mut lines = Vec::new();
            for swarm in [BAD, GOOD, BAD] {
                let p = json!({"swarm_id": swarm, "to": "lead", "thread_id": "t",
                    "summary": "s", "body": "b", "idempotency_key": "new",
                    "from": {"session_id": session(swarm, "alice"), "epoch": 1}});
                let c = caller_of(&h, "driver", true);
                let (raw, notes, _) = answer(&mut h, &c, "message.send", &p);
                assert!(raw.contains("corrupt_store"), "{value}: {raw}");
                lines.extend(notes);
            }
            let line = "the stored counter rows cannot be read; no swarm is marked for it";
            assert_eq!(lines, [line], "{value}");
            for swarm in [BAD, GOOD] {
                assert!(h.service.is_served(&swarm.parse().unwrap()), "{value}");
                let status = json!({"swarm_id": swarm});
                ok(&call(&mut h, "operator", "swarm.status", &status));
            }
        }
    }

    #[test]
    fn no_damage_of_a_comparison_is_answered_in_silence() {
        never_silent(&COMPARED, compared, comparisons, |_| true);
    }

    /// The end of carol's wait in each Swarm.
    fn wait_ends(h: &H) -> Vec<(String, i64)> {
        let db = raw(h);
        let sql = "SELECT swarm_id, wait_end FROM availability ORDER BY swarm_id";
        let mut stmt = db.prepare(sql).unwrap();
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        rows.map(Result::unwrap).collect()
    }

    const HOUR: u64 = 3_600_000;

    /// The correction of waits after a clock step is the kernel's own work at start
    /// (Lead #529): it is done before the first request, corrects the sound Swarm and
    /// marks the damaged one. The first request, of an operator with neither Swarm,
    /// writes and logs nothing about them.
    #[test]
    fn a_start_corrects_the_waits_before_the_first_request() {
        let h = harness();
        let db = raw(&h);
        let bad = "UPDATE availability SET epoch = -1 WHERE swarm_id = ?1";
        assert_eq!(db.execute(bad, [BAD]).unwrap(), 1);
        // Without a driver nobody may do anything, and the leases are those of nobody.
        db.execute_batch(
            "DELETE FROM grants;
             UPDATE deliveries SET holder = NULL, holder_attach_epoch = NULL, holder_driver_epoch = NULL, lease_open = 0,
                 terminal_at = iif(state = 'dispatching', 1, terminal_at),
                 state = iif(state = 'dispatching', 'failed', state);
             UPDATE intents SET lease_attach_epoch = NULL, lease_driver = NULL,
                 lease_driver_epoch = NULL, lease_idempotent = NULL",
        )
        .unwrap();
        let stretched = i64::try_from(NOW + 60_000).unwrap();
        assert!(wait_ends(&h).iter().all(|(_, end)| *end == stretched));
        h.clock.set_wall(WallMs(NOW - HOUR));

        let mut h = h.restart().unwrap();
        let corrected = vec![
            (BAD.to_owned(), stretched),
            (GOOD.to_owned(), stretched - 3_600_000),
        ];
        assert_eq!(wait_ends(&h), corrected);
        assert!(!h.service.is_served(&BAD.parse().unwrap()));
        assert!(h.service.is_served(&GOOD.parse().unwrap()));
        let notes = h.service.take_notes();
        let start = format!("swarm {BAD}: a stored availability row is damaged");
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes.iter().all(|n| n.starts_with(&start)), "{notes:?}");

        let mut c = caller_of(&h, "operator", false);
        c.scopes.clear();
        let before: i64 = db
            .query_row("PRAGMA data_version", [], |r| r.get(0))
            .unwrap();
        for swarm in [BAD, GOOD] {
            let p = json!({"swarm_id": swarm});
            let (raw, notes, events) = answer(&mut h, &c, "swarm.status", &p);
            assert!(raw.contains("not_found"), "{raw}");
            assert_eq!((notes, events), (Vec::new(), 0));
        }
        let after: i64 = db
            .query_row("PRAGMA data_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(after, before, "a request of a stranger wrote something");
    }

    /// A correction that could not be written at start is made by the timer pass and by
    /// no request, not even one of a caller with the Swarm. The start goes on.
    #[test]
    fn the_timer_repeats_a_failed_correction_of_waits() {
        use swarm_kernel_store::points;
        for point in [points::AVAILABILITY, points::AVAILABILITY_COMMIT] {
            let h = harness();
            h.clock.set_wall(WallMs(NOW - HOUR));
            // Both Swarms have one wait to correct.
            h.faults.arm(point, 4);
            let mut h = h.restart().unwrap();
            let stretched = i64::try_from(NOW + 60_000).unwrap();
            assert!(wait_ends(&h).iter().all(|(_, end)| *end == stretched));
            // One line for the failure, not one per pass.
            let notes = h.service.take_notes();
            assert!(
                notes.len() == 1 && notes[0].contains("correction of waits"),
                "{notes:?}"
            );
            h.tick().unwrap();
            assert!(wait_ends(&h).iter().all(|(_, end)| *end == stretched));
            assert_eq!(h.service.take_notes(), Vec::<String>::new());
            for swarm in [BAD, GOOD] {
                let p = json!({"swarm_id": swarm});
                ok(&call(&mut h, "operator", "swarm.status", &p));
                ok(&call(&mut h, "driver", "swarm.status", &p));
            }
            assert!(wait_ends(&h).iter().all(|(_, end)| *end == stretched));
            h.tick().unwrap();
            let corrected = stretched - 3_600_000;
            assert!(
                wait_ends(&h).iter().all(|(_, end)| *end == corrected),
                "{point}"
            );
        }
    }

    /// The other half of the rule: for a caller with access every one of these requests
    /// still meets damage of the Swarm, is refused, and marks it.
    #[test]
    fn a_caller_with_access_still_meets_the_damage() {
        let damages = [
            ("sessions", "swarm_id", "epoch = -1"),
            ("deliveries", "swarm", "sender = ''"),
            ("messages", "swarm", "admitted_at = -1"),
            ("intents", "swarm_id", "kind = 'x'"),
            ("proposals", "swarm_id", "state = 'x'"),
            ("credentials", "swarm_id", "member = ''"),
            ("paseo_shadow_windows", "swarm_id", "state = 'x'"),
            ("paseo_swarm_transitions", "swarm_id", "phase = 'x'"),
            ("paseo_handbacks", "swarm_id", "digest = 'x'"),
            ("swarm_authority", "swarm_id", "authority = 'x'"),
            ("swarms", "swarm_id", "team_id = ''"),
        ];
        // An entry of a damaged Swarm is ignored, and the rest of the call goes on.
        let goes_on = ["driver.reconcile", "driver.occupancy"];
        let sample = harness();
        let count = by_id(&Ids::of_bad(&sample), BAD).len();
        let cases: Vec<usize> = (0..count).collect();
        let failed = sweep(&cases, |n| {
            let mut last = String::new();
            for (table, key, set) in damages {
                let mut h = match table {
                    "paseo_swarm_transitions" => to_native(),
                    "paseo_handbacks" => handed_back(),
                    _ => harness(),
                };
                let (who, method, p) = by_id(&Ids::of_bad(&h), BAD).swap_remove(*n);
                approve(&mut h, method, &p, 0);
                let sql = format!("UPDATE {table} SET {set} WHERE {key} = '{BAD}'");
                assert!(raw(&h).execute(&sql, []).unwrap() > 0, "{sql}");
                let c = caller_of(&h, who, true);
                let (raw, notes, _) = answer(&mut h, &c, method, &p);
                let marked = !h.service.is_served(&BAD.parse().unwrap());
                if marked && notes.len() == 1 && h.service.is_served(&GOOD.parse().unwrap()) {
                    // A session's own damaged credential ends its connection.
                    let refused = raw.contains("corrupt_store") || raw.contains("unauthenticated");
                    if refused || goes_on.contains(&method) {
                        return Ok(());
                    }
                }
                last = format!("{who} {method} {p}: {raw} {notes:?}");
            }
            Err(last)
        });
        assert!(failed.is_empty(), "{}: {failed:#?}", failed.len());
    }

    // --------------------------------------------- DAMAGE-CONTAIN-2 part 2a

    /// A kernel starts on a ledger with one broken value (SPEC §15.11, Lead #535).
    mod start {
        use super::*;
        use swarm_kernel_core::traits::PrincipalStore;
        use swarm_kernel_store::OpenError;
        use swarm_kernel_testkit::fakes::Failpoints;

        /// The tables that hold rows of a Swarm in the fixture.
        pub(super) fn tables() -> Vec<(&'static str, &'static str)> {
            let mut tables = TABLES.to_vec();
            tables.extend([
                ("policies", "swarm_id"),
                ("swarms", "swarm_id"),
                ("seqs", "swarm"),
            ]);
            tables
        }

        fn begin() -> H {
            once("start::begin", || {
                let h = harness();
                copy(&raw(&h), "seqs");
                driver_principal(&h);
                h
            })
        }

        /// What `quick_check` says about the ledger, as an offline command asks it.
        pub(super) fn quick_check(h: &H) -> Vec<String> {
            let db = raw(h);
            db.execute_batch("PRAGMA ignore_check_constraints = OFF")
                .unwrap();
            let mut stmt = db.prepare("PRAGMA quick_check").unwrap();
            let rows = stmt.query_map([], |r| r.get(0)).unwrap();
            rows.map(Result::unwrap).collect()
        }

        /// Runs `sql` where `table` takes a NULL in every column, as after damage of the
        /// file. The stored schema is the old one again afterwards. Whether a row changed.
        pub(super) fn execute_loose(h: &H, table: &str, sql: &str) -> bool {
            let set = |from: &str, to: &str| {
                raw(h)
                    .execute_batch(&format!(
                        "PRAGMA writable_schema = ON;
                         UPDATE sqlite_schema SET sql = replace(sql, '{from}', '{to}')
                         WHERE type = 'table' AND name = '{table}';"
                    ))
                    .unwrap();
            };
            // `IS NOT NULL` inside a CHECK stays as it is.
            set("IS NOT NULL", "IS NOT  NULL");
            set("NOT NULL", "/*n n*/");
            // A key of a STRICT table takes no NULL either way.
            set(") STRICT", ") /*s*/");
            let changed = raw(h).execute(sql, []).is_ok_and(|n| n > 0);
            set(") /*s*/", ") STRICT");
            set("/*n n*/", "NOT NULL");
            set("IS NOT  NULL", "IS NOT NULL");
            changed
        }

        /// The log lines of the check at start.
        fn notes(h: &H) -> Result<Vec<String>, OpenError> {
            let dir = h.service.store().dir().unwrap();
            let faults = std::sync::Arc::new(Failpoints::new());
            SqliteStore::open_to_serve(dir, faults).map(|mut s| s.take_start_notes())
        }

        pub(super) fn offline_refuses(h: &H) -> bool {
            let dir = h.service.store().dir().unwrap();
            let faults = std::sync::Arc::new(Failpoints::new());
            matches!(SqliteStore::open(dir, faults), Err(OpenError::Corrupt))
        }

        pub(super) type Got = (
            bool,
            Vec<String>,
            Vec<Vec<(String, String)>>,
            Vec<String>,
            Vec<String>,
        );

        /// What the healthy Swarm gets from a kernel that starts with the damage.
        pub(super) fn healthy(h: H) -> Result<(Got, H), String> {
            let mut h = h.restart()?;
            let p = json!({"swarm_id": GOOD, "worker_generation": 2,
                "binding_kinds": ["paseo"], "operation_id": "attach-again"});
            let r = call(&mut h, "driver", "driver.attach", &p);
            if r.code().is_some() {
                return Err(format!("driver.attach {:?}", r.code()));
            }
            h.clock.advance(LATER);
            let mut events = vec![sent(&h.tick()?, GOOD)];
            let r = call(&mut h, "driver", "driver.lease", &json!({"max": 64}));
            let r = r.ok().ok_or(format!("driver.lease {:?}", r.code()))?;
            let all = r["leases"].as_array().unwrap().iter();
            let ids = all.map(|l| l["delivery_id"].to_string());
            let leases = ids.filter(|d| d.contains("_1A")).collect();
            h.clock.advance(1_000);
            events.push(sent(&h.tick()?, GOOD));
            let clients = clients(&mut h, GOOD);
            let served = h.service.is_served(&GOOD.parse().unwrap());
            let mut state = state(&h, GOOD);
            let random = ["seq=Integer(1)", "seq=Integer(6)", "seq=Integer(7)"];
            state.retain(|r| !random.iter().any(|n| r.contains(n)));
            Ok(((served, leases, events, clients, state), h))
        }

        /// One damage, a start, and the healthy Swarm as in `control`. `mark`: the start
        /// itself has to find the damage and mark `BAD`, and offline commands refuse it.
        fn check(h: H, mark: bool, control: &Got) -> Result<(), String> {
            if mark {
                let h2 = h.restart()?;
                if h2.service.is_served(&BAD.parse().unwrap()) {
                    return Err("not marked at start".into());
                }
                return compare(healthy(h2)?.0, control);
            }
            compare(healthy(h)?.0, control)
        }

        fn compare(got: Got, control: &Got) -> Result<(), String> {
            if &got == control {
                return Ok(());
            }
            let clients: Vec<_> = got.3.iter().filter(|c| !control.3.contains(c)).collect();
            Err(format!(
                "served {} leases {} events {} state {} clients {clients:?}",
                got.0,
                got.1 == control.1,
                got.2 == control.2,
                got.4 == control.4
            ))
        }

        /// A column by whose words rows are selected without a `CHECK`.
        const WORDS: [(&str, &str); 6] = [
            ("deliveries", "state"),
            ("lineage", "state"),
            ("intents", "state"),
            ("proposals", "state"),
            ("swarm_authority", "authority"),
            ("paseo_swarms", "native_mode"),
        ];

        /// Part `n` of every value of the fixture's rows of `BAD`. The start marks `BAD`
        /// for each one that the integrity check reports or that is an unknown word.
        fn part(n: usize) {
            let control = healthy(begin()).unwrap().0;
            assert!(control.0 && !control.1.is_empty());
            assert!(
                control.3.iter().all(|c| c.ends_with(" None")),
                "{control:?}"
            );
            let mut damages = every_damage(&begin(), &tables(), &VALUES);
            let mut i = 0_usize;
            damages.retain(|_| {
                i = i.saturating_add(1);
                i % PARTS == n
            });
            let marked = AtomicUsize::new(0);
            let failed = sweep(&damages, |sql| {
                let h = begin();
                assert_eq!(raw(&h).execute(sql, []).unwrap(), 1);
                let word = WORDS
                    .iter()
                    .any(|(t, c)| sql.starts_with(&format!("UPDATE {t} SET {c} = ")));
                let broken = quick_check(&h) != ["ok"];
                if broken != offline_refuses(&h) {
                    return Err(format!("{sql}: offline"));
                }
                // The Swarm of the row itself cannot be read.
                let nobody = ["swarm", "swarm_id", "window_id"]
                    .iter()
                    .any(|c| sql.contains(&format!(" SET {c} = ")));
                if nobody {
                    let refused = matches!(notes(&h), Err(OpenError::Corrupt));
                    return refused.then_some(()).ok_or(format!("{sql}: started"));
                }
                let mark = word || broken;
                if mark {
                    marked.fetch_add(1, Ordering::Relaxed);
                }
                check(h, mark, &control).map_err(|e| format!("{sql}: {e}"))
            });
            assert!(failed.is_empty(), "{}: {failed:#?}", failed.len());
            assert!(marked.into_inner() > 10);
        }

        #[test]
        fn a_start_beside_every_broken_value_0() {
            part(0);
        }

        #[test]
        fn a_start_beside_every_broken_value_1() {
            part(1);
        }

        #[test]
        fn a_start_beside_every_broken_value_2() {
            part(2);
        }

        #[test]
        fn a_start_beside_every_broken_value_3() {
            part(3);
        }

        /// The same for a NULL where the schema allows none.
        #[test]
        fn a_start_beside_every_missing_value() {
            let control = healthy(begin()).unwrap().0;
            let h = begin();
            let db = raw(&h);
            let mut damages = Vec::new();
            for (table, key) in tables() {
                let whose = if key == "window_id" {
                    id("win", BAD, 1)
                } else {
                    BAD.to_owned()
                };
                let sql = "SELECT name FROM pragma_table_info(?1) WHERE \"notnull\" AND name <> ?2";
                let mut stmt = db.prepare(sql).unwrap();
                let columns = stmt.query_map([table, key], |r| r.get(0)).unwrap();
                for column in columns.map(Result::<String, _>::unwrap) {
                    damages.push((
                        table,
                        format!("UPDATE {table} SET {column} = NULL WHERE {key} = '{whose}'"),
                    ));
                }
            }
            let taken = AtomicUsize::new(0);
            let failed = sweep(&damages, |(table, sql)| {
                let h = begin();
                if !execute_loose(&h, table, sql) {
                    return Ok(());
                }
                taken.fetch_add(1, Ordering::Relaxed);
                assert!(quick_check(&h)[0].starts_with("NULL value in "), "{sql}");
                assert!(offline_refuses(&h));
                // The rows below a window without its ID name no Swarm any more.
                if sql.contains("paseo_shadow_windows SET window_id") {
                    return refused(&h).then_some(()).ok_or(format!("{sql}: started"));
                }
                check(h, true, &control).map_err(|e| format!("{sql}: {e}"))
            });
            assert!(failed.is_empty(), "{}: {failed:#?}", failed.len());
            let taken = taken.into_inner();
            assert!(taken > 80, "{taken} of {}", damages.len());
        }

        fn refused(h: &H) -> bool {
            matches!(notes(h), Err(OpenError::Corrupt))
        }

        /// Rows that belong to no Swarm: what rests on them stops, and one line says so.
        #[test]
        fn a_start_passes_over_rows_that_mark_no_swarm() {
            let audit = "a stored audit row is damaged; it marks no swarm and is passed over";
            let operation =
                "a stored operation row is damaged; it marks no swarm and is passed over";
            let phrase = "a stored passphrase row is damaged; it marks no swarm and is passed over";
            let approval = "a stored approval row is damaged; it marks no swarm and is passed over";
            let of = |p: &str, kind: &str| {
                format!(
                    "{p}: a stored {kind} row is damaged; what rests on it is refused until it is \
                     repaired"
                )
            };
            let grant = format!(
                "INSERT INTO operator_grants (grant_id, principal_id, node_id, instance_id, kind,
                     method, used, issued_at, expires_at)
                 VALUES (x'01', '{OP}', 'n', 'i', NULL, 'm', 0, 1, 2)"
            );
            let phc = format!(
                "INSERT INTO operator_passphrase VALUES ('{OP}', NULL, 'r', 1, 1, 1, 0, 0, NULL)"
            );
            for (table, sql, line) in [
                (
                    "audit",
                    "INSERT INTO audit (at, kind, detail, actor) VALUES (1, NULL, 'd', 'kernel')",
                    audit,
                ),
                (
                    "audit",
                    &format!(
                        "INSERT INTO audit (at, swarm, kind, detail, actor)
                         VALUES (1, '{BAD}', NULL, 'd', 'kernel')"
                    ),
                    audit,
                ),
                (
                    "operations",
                    "UPDATE operations SET result = NULL",
                    operation,
                ),
                ("operator_passphrase", &phc, phrase),
                ("operator_grants", &grant, approval),
                (
                    "principals",
                    &format!("UPDATE principals SET kind = 'x' WHERE principal_id = '{DRV}'"),
                    &of(DRV, "principal"),
                ),
                (
                    "principals",
                    &format!("UPDATE principals SET epoch = NULL WHERE principal_id = '{OP}'"),
                    &of(OP, "principal"),
                ),
                (
                    "grants",
                    &format!("INSERT INTO grants VALUES ('{DRV}', NULL, 0, 0, '')"),
                    &of(DRV, "grant"),
                ),
            ] {
                let h = begin();
                if table == "operator_passphrase" {
                    let has = "UPDATE principals SET has_passphrase = 1 WHERE principal_id = ?1";
                    assert_eq!(raw(&h).execute(has, [OP]), Ok(1));
                }
                assert!(execute_loose(&h, table, sql), "{sql}");
                assert!(offline_refuses(&h), "{sql}");
                assert_eq!(notes(&h).unwrap(), [line], "{sql}");
                let mut h = h.restart().unwrap();
                h.tick().unwrap();
                for swarm in [BAD, GOOD] {
                    assert!(h.service.is_served(&swarm.parse().unwrap()), "{sql}");
                }
            }
        }

        /// Two broken values in one row, a `CHECK` and a `NOT NULL`, are one finding for
        /// whom the row belongs to: one line for a principal, one mark with one line for a
        /// Swarm.
        #[test]
        fn two_broken_values_in_one_row_are_one_finding() {
            let h = begin();
            let sql = format!(
                "UPDATE principals SET kind = 'x', epoch = NULL WHERE principal_id = '{DRV}'"
            );
            assert!(execute_loose(&h, "principals", &sql));
            assert_eq!(quick_check(&h).len(), 2);
            let line = format!(
                "{DRV}: a stored principal row is damaged; what rests on it is refused until it is \
                 repaired"
            );
            assert_eq!(notes(&h).unwrap(), [line]);

            let h = begin();
            let sql = format!(
                "UPDATE credentials SET issued_at = -1, issued_by = NULL WHERE rowid =
                     (SELECT min(rowid) FROM credentials WHERE swarm_id = '{BAD}')"
            );
            assert!(execute_loose(&h, "credentials", &sql));
            assert_eq!(quick_check(&h).len(), 2);
            let mut h = h.restart().unwrap();
            assert!(!h.service.is_served(&BAD.parse().unwrap()));
            assert!(h.service.is_served(&GOOD.parse().unwrap()));
            let notes = h.service.take_notes();
            let line = format!("swarm {BAD}: a stored credential row is damaged");
            assert_eq!(notes.len(), 1, "{notes:?}");
            assert!(notes.iter().all(|n| n.starts_with(&line)), "{notes:?}");
        }

        /// No approval is in force at a start, which deletes them. So a broken one stops no
        /// Swarm, also when it names one, and gives one line.
        #[test]
        fn a_broken_approval_of_a_swarm_marks_none() {
            let h = begin();
            let sql = format!(
                "INSERT INTO operator_grants (grant_id, principal_id, node_id, instance_id, kind,
                     method, used, swarm_id, issued_at, expires_at)
                 VALUES (x'01', '{OP}', 'n', 'i', NULL, 'm', 0, '{BAD}', 1, 2)"
            );
            assert!(execute_loose(&h, "operator_grants", &sql));
            let line = "a stored approval row is damaged; it marks no swarm and is passed over";
            assert_eq!(notes(&h).unwrap(), [line]);
            let h = h.restart().unwrap();
            for swarm in [BAD, GOOD] {
                assert!(h.service.is_served(&swarm.parse().unwrap()), "{swarm}");
            }
        }

        /// Nobody knows what rests on these: the kernel does not start.
        #[test]
        fn a_start_refuses_what_it_cannot_assign() {
            for (table, sql) in [
                (
                    "counters",
                    "INSERT INTO counters VALUES ('c', NULL)".to_owned(),
                ),
                ("meta", "INSERT INTO meta VALUES ('m', NULL)".to_owned()),
                (
                    "deliveries",
                    format!(
                        "UPDATE deliveries SET swarm = 'x', stranded = 7 WHERE swarm = '{BAD}'"
                    ),
                ),
                (
                    "deliveries",
                    format!("UPDATE deliveries SET swarm = 'x', state = 'y' WHERE swarm = '{BAD}'"),
                ),
                // A window that is not there, and one that does not say whose it is.
                (
                    "paseo_shadow_attempts",
                    "INSERT INTO paseo_shadow_attempts VALUES ('win_x', 'a', NULL, 1)".to_owned(),
                ),
                (
                    "principals",
                    format!(
                        "UPDATE principals SET kind = 'x', principal_id = 'y' WHERE principal_id = '{DRV}'"
                    ),
                ),
            ] {
                let h = begin();
                assert!(execute_loose(&h, table, &sql), "{sql}");
                assert!(refused(&h), "{sql}");
                assert!(h.restart().is_err(), "{sql}");
            }
        }

        /// Every write of every Swarm adds an audit row, numbered after the last one. A
        /// damaged number is passed over while enough numbers follow it, and stops the
        /// start when they do not (Lead #548).
        #[test]
        fn a_start_refuses_when_audit_rows_have_no_numbers_left() {
            let row = |id: i64| {
                format!(
                    "INSERT INTO audit (id, at, kind, detail, actor)
                     VALUES ({id}, 1, 'k', 'd', 'kernel')"
                )
            };
            let seq =
                |n: &str| format!("UPDATE sqlite_sequence SET seq = {n} WHERE name = 'audit'");
            let (safe, end) = ((1_i64 << 53) - 1, 1_i64 << 62);
            let line =
                "a stored audit row has a damaged number; new audit rows are numbered after it";
            let noted: &[&str] = &[line];
            for (sql, want) in [
                (row(safe), Some(&[][..])),
                (row(safe + 1), Some(noted)),
                (row(end - 1), Some(noted)),
                (row(end), None),
                (row(i64::MAX), None),
                (seq(&safe.to_string()), Some(&[][..])),
                (seq(&(safe + 1).to_string()), Some(noted)),
                (seq(&(end - 1).to_string()), Some(noted)),
                (seq(&end.to_string()), None),
                (seq("'x'"), None),
            ] {
                let h = begin();
                assert_eq!(raw(&h).execute(&sql, []).unwrap(), 1, "{sql}");
                let Some(want) = want else {
                    let refused = notes(&h).unwrap_err();
                    assert_eq!(refused, OpenError::AuditNumbers, "{sql}");
                    assert!(refused.to_string().contains("audit"));
                    assert!(h.restart().is_err(), "{sql}");
                    continue;
                };
                assert_eq!(notes(&h).unwrap(), want, "{sql}");
                // Every Swarm goes on, and its writes succeed.
                let mut h = h.restart().unwrap();
                h.tick().unwrap();
                for swarm in [BAD, GOOD] {
                    assert!(h.service.is_served(&swarm.parse().unwrap()), "{sql}");
                    let p = json!({"swarm_id": swarm, "worker_generation": 2,
                        "binding_kinds": ["paseo"], "operation_id": format!("again-{swarm}")});
                    ok(&call(&mut h, "driver", "driver.attach", &p));
                }
            }
        }

        /// A broken value never hides damage of the file itself, not even behind more
        /// findings than SQLite reports by itself.
        #[test]
        fn a_start_refuses_a_damaged_file_beside_broken_values() {
            for damage in ["none", "tree", "free list"] {
                let h = begin();
                let db = raw(&h);
                db.execute_batch(&format!(
                    "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 300)
                     INSERT INTO paseo_shadow_gaps (window_id, gap_id, source, reason, count, from_ms, to_ms)
                       SELECT '{}', 'g' || i, 'x', 'r', 1, 1, 1 FROM n;",
                    id("win", BAD, 1)
                ))
                .unwrap();
                if damage == "tree" {
                    // The root of an index now points at the page of a table.
                    db.execute_batch(
                        "PRAGMA writable_schema = ON;
                         UPDATE sqlite_schema SET rootpage =
                             (SELECT rootpage FROM sqlite_schema WHERE name = 'swarms')
                         WHERE name = 'paseo_switch_manifest';",
                    )
                    .unwrap();
                }
                if damage == "free list" {
                    // The file header counts one unused page more than there are. Every
                    // table reads as before: only the check itself can say this.
                    use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
                    db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
                        .unwrap();
                    let path = h.service.store().dir().unwrap().join("ledger.sqlite3");
                    let mut file = std::fs::OpenOptions::new();
                    let mut file = file.read(true).write(true).open(path).unwrap();
                    let mut count = [0; 4];
                    file.seek(SeekFrom::Start(36)).unwrap();
                    file.read_exact(&mut count).unwrap();
                    let more = u32::from_be_bytes(count).checked_add(1).unwrap();
                    file.seek(SeekFrom::Start(36)).unwrap();
                    file.write_all(&more.to_be_bytes()).unwrap();
                }
                drop(db);
                assert!(offline_refuses(&h), "{damage}");
                assert_eq!(refused(&h), damage != "none", "{damage}");
            }
        }

        /// A principal with a broken row cannot act, and neither can a credential that it
        /// issued. What another principal issued goes on.
        #[test]
        fn a_broken_principal_stops_what_rests_on_it() {
            for sql in [
                format!("UPDATE principals SET kind = 'x' WHERE principal_id = '{DRV}'"),
                format!("UPDATE principals SET operator = NULL WHERE principal_id = '{DRV}'"),
                format!("UPDATE principals SET epoch = NULL WHERE principal_id = '{DRV}'"),
                format!("UPDATE principals SET revoked = NULL WHERE principal_id = '{DRV}'"),
            ] {
                let h = begin();
                assert!(execute_loose(&h, "principals", &sql), "{sql}");
                let mut h = h.restart().unwrap();
                for (n, want) in [(3, None), (4, Some("unauthenticated"))] {
                    let cred = id("cred", GOOD, n).parse().unwrap();
                    let mut agent =
                        Caller::session(cred, GOOD.parse().unwrap()).on(ConnectionId(9));
                    agent.credential_epoch = Some(1);
                    let r = h.call(&agent, "session.info", &json!({}));
                    assert_eq!(r.code(), want, "{sql} {n}");
                }
                let list = json!({"swarm_id": GOOD});
                ok(&call(&mut h, "operator", "message.list", &list));
                // A list of all refuses a row that it cannot read or that contradicts itself.
                assert!(h.service.store().principals().is_err(), "{sql}");
                let lease = call(&mut h, "driver", "driver.lease", &json!({"max": 1}));
                // Which of the two depends on whether the row can be read at all.
                let refused = [Some("unauthenticated"), Some("corrupt_store")];
                assert!(refused.contains(&lease.code()), "{sql}: {:?}", lease.code());
            }
        }

        /// A request that meets a broken record of itself is refused, not carried out
        /// again.
        #[test]
        fn a_broken_operation_is_not_repeated() {
            let mut h = begin();
            let p = json!({"swarm_id": GOOD, "worker_generation": 5,
                "binding_kinds": ["paseo"], "operation_id": "once"});
            ok(&call(&mut h, "driver", "driver.attach", &p));
            for column in ["result", "params_digest"] {
                let sql =
                    format!("UPDATE operations SET {column} = NULL WHERE operation_id = 'once'");
                assert!(execute_loose(&h, "operations", &sql));
            }
            let mut h = h.restart().unwrap();
            let before = state(&h, GOOD);
            let r = call(&mut h, "driver", "driver.attach", &p);
            assert_eq!(r.code(), Some("corrupt_store"));
            assert_eq!(state(&h, GOOD), before);
            assert!(h.service.is_served(&GOOD.parse().unwrap()));
        }
    }

    /// Written by the verifier from SPEC §15.11 and Lead #495, #500 and #507.
    mod strangers {
        use super::*;
        const OP2: &str = "op_1A23456789ABCDEFGHJKMNPQRS";
        const DRV2: &str = "drv_1A23456789ABCDEFGHJKMNPQRS";
        const OBS: &str = "obs_2123456789ABCDEFGHJKMNPQRS";
        const OBS2: &str = "obs_1A23456789ABCDEFGHJKMNPQRS";
        /// A Swarm that does not exist; IDs that begin with `_2A` do not either.
        const NONE: &str = "swarm_2123456789ABCDEFGHJKMNPQRS";

        type Refused = std::collections::BTreeSet<(String, String)>;
        pub(super) type Callers = std::collections::BTreeMap<&'static str, Caller>;

        /// `GOOD` gets an operator, a driver and an observer of its own, and everybody loses
        /// the other Swarm. Returns the callers that hold `BAD` and those that hold `GOOD`.
        pub(super) fn divided(begin: fn() -> H) -> (H, Callers, Callers) {
            let h = begin();
            let db = raw(&h);
            copy(&db, "seqs");
            driver_principal(&h);
            // The fifth message was handed off, so its recipient has seen it.
            let attached = Attached::take(&db);
            db.execute_batch(
                "DELETE FROM grants; UPDATE deliveries SET in_history = 1 WHERE seq = 5",
            )
            .unwrap();
            for (kind, id, operator, swarm) in [
                ("operator", OP, None, BAD),
                ("driver", DRV, Some(OP), BAD),
                ("observer", OBS, Some(OP), BAD),
                ("operator", OP2, None, GOOD),
                ("driver", DRV2, Some(OP2), GOOD),
                ("observer", OBS2, Some(OP2), GOOD),
            ] {
                db.execute(
                    "INSERT OR IGNORE INTO principals (principal_id, kind, operator, epoch,
                     token_hash, revoked, has_passphrase)
                 VALUES (?1, ?2, ?3, 1, randomblob(32), 0, 0)",
                    (id, kind, operator),
                )
                .unwrap();
                let sql = "INSERT INTO grants VALUES (?1, ?2, 0, 0, '')";
                db.execute(sql, [id, swarm]).unwrap();
            }
            attached.give(&db, [(DRV, BAD), (DRV2, GOOD)]);
            for (table, key, column) in [
                ("sessions", "swarm_id", "driver"),
                ("deliveries", "swarm", "holder"),
                ("deliveries", "swarm", "domain_driver"),
                ("intents", "swarm_id", "lease_driver"),
                ("credentials", "swarm_id", "issued_by"),
                ("paseo_shadow_windows", "swarm_id", "operator"),
                ("paseo_shadow_windows", "swarm_id", "observer"),
            ] {
                let sql = format!(
                "UPDATE {table} SET {column} = replace(replace(replace({column}, '{OP}', '{OP2}'),
                     '{DRV}', '{DRV2}'), '{OBS}', '{OBS2}') WHERE {key} = '{GOOD}'"
            );
                db.execute(&sql, []).unwrap();
            }
            let mut h = h.restart().unwrap();
            let callers = |h: &H, swarm: &str, op: &str, drv: &str, obs: &str, connection: u64| {
                let scope: swarm_kernel_core::ids::SwarmId = swarm.parse().unwrap();
                let mut driver = h.caller("driver").unwrap();
                driver.principal = PrincipalRef::Driver(drv.parse().unwrap());
                driver.scopes = [scope].into();
                let all = [
                    (
                        "operator",
                        Caller::operator(op.parse().unwrap(), [scope]).with_extension(true),
                    ),
                    ("driver", driver),
                    (
                        "observer",
                        Caller::observer(obs.parse().unwrap(), [scope]).with_extension(true),
                    ),
                    (
                        "session",
                        Caller::session(id("cred", swarm, 3).parse().unwrap(), scope),
                    ),
                ];
                let mut out = Callers::new();
                for ((role, caller), n) in all.into_iter().zip(connection..) {
                    let mut caller = caller.on(ConnectionId(n)).with_availability(true);
                    caller.credential_epoch = Some(1);
                    out.insert(role, caller);
                }
                out
            };
            let theirs = callers(&h, BAD, OP, DRV, OBS, 20);
            let own = callers(&h, GOOD, OP2, DRV2, OBS2, 30);
            for (swarm, who) in [(BAD, &theirs), (GOOD, &own)] {
                let p = json!({"swarm_id": swarm, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": "attach-again"});
                let (answer, _) = ask(&mut h, &who["driver"], "driver.attach", &p);
                // A hand-back ended the kernel's authority over `BAD`.
                assert!(swarm == BAD || answer.contains("driver_epoch"), "{answer}");
            }
            (h, theirs, own)
        }

        /// The answer, and everything else somebody could notice: log lines and events.
        pub(super) fn ask(
            h: &mut H,
            who: &Caller,
            method: &str,
            p: &Value,
        ) -> (String, Vec<String>) {
            use swarm_kernel_server::conn::{Connection, Step};
            use swarm_kernel_testkit::{fakes::SeededRandom, harness::NoTokens};
            let who = who.clone();
            let mut conn = Connection::authenticated(who.clone());
            let payload = json!({"id": 1, "method": method, "params": p}).to_string();
            match conn.on_payload(payload.as_bytes(), &SeededRandom::new(1), &NoTokens) {
                Step::Execute { id, method, params } => {
                    let reply = h.service.handle(&who, method, params);
                    let mut seen: Vec<String> = reply.notes.clone();
                    seen.extend(h.service.take_notes());
                    seen.extend(reply.events.iter().map(|e| format!("{e:?}")));
                    let raw = conn.complete(id, &reply).unwrap_or_default();
                    (String::from_utf8_lossy(&raw).into_owned(), seen)
                }
                Step::Respond { reply, .. } => {
                    let raw = reply.unwrap_or_default();
                    (String::from_utf8_lossy(&raw).into_owned(), Vec::new())
                }
                Step::Authenticated { .. } => unreachable!(),
            }
        }

        type Probe = (&'static str, &'static str, Value);

        /// What the switch and the hand-back of `BAD` are called.
        #[derive(Default)]
        pub(super) struct Switch {
            transition: Option<String>,
            handback: Option<(String, String)>,
        }

        /// Every method that takes an ID, for every role that may call it, with IDs of `BAD`
        /// and `named` as the Swarm of the request.
        pub(super) fn probes(named: &str, switch: &Switch) -> Vec<Probe> {
            let node = swarm_kernel_testkit::harness::NODE;
            let who = |m: &str| json!({"session_id": session(BAD, m), "epoch": 1});
            let own = |m: &str| json!({"session_id": session(GOOD, m), "epoch": 1});
            let message = |n: u64| json!({"swarm_id": BAD, "origin_node": node, "origin_seq": n});
            let policy = fixture()["policy"].clone();
            let swarm = json!({"swarm_id": named});
            let with = |more: Value| {
                let mut p = swarm.clone();
                p.as_object_mut()
                    .unwrap()
                    .extend(more.as_object().unwrap().clone());
                p
            };
            let text = |more: Value| {
                let mut p = json!({"to": "lead", "thread_id": "t", "summary": "s", "body": "b",
                "idempotency_key": "foreign"});
                p.as_object_mut()
                    .unwrap()
                    .extend(more.as_object().unwrap().clone());
                p
            };
            let binding = json!({"kind": "paseo", "handle": "elsewhere"});
            let window = id("win", BAD, 1);
            let intent = id("int", BAD, 1);
            let mut out: Vec<Probe> = vec![
                (
                    "driver",
                    "message.send",
                    text(with(json!({"from": who("alice")}))),
                ),
                (
                    "driver",
                    "message.send",
                    text(json!({"swarm_id": GOOD, "from": own("alice"),
                "reply_to": message(1)})),
                ),
                (
                    "driver",
                    "message.get",
                    json!({"message_id": message(1), "viewer": who("alice")}),
                ),
                (
                    "driver",
                    "message.get",
                    json!({"message_id": message(1), "viewer": own("alice")}),
                ),
                (
                    "driver",
                    "message.list",
                    with(json!({"viewer": who("alice")})),
                ),
                (
                    "driver",
                    "session.bind",
                    with(json!({"member_id": "alice", "binding": binding,
                "intent_id": intent, "operation_id": "f-bind"})),
                ),
                (
                    "driver",
                    "driver.availability",
                    with(json!({"session": who("alice"),
                "report_id": "f", "state": "unavailable", "reason": "network"})),
                ),
                (
                    "driver",
                    "driver.availability",
                    with(json!({"session": who("carol"),
                "report_id": "f2", "state": "available"})),
                ),
                (
                    "driver",
                    "member.spawn",
                    with(json!({"parent": who("lead"), "member_id": "new",
                "grants": [], "request_digest": digest("aa"), "launch_digest": digest("bb"),
                "prompt_digest": digest("cc"), "replay_key": "f-spawn", "binding_kind": "paseo", "pool": "codex",
                "operation_id": "f-spawn"})),
                ),
                (
                    "driver",
                    "member.terminate",
                    with(json!({"scope": "one", "actor": who("alice"),
                "target_member_id": "kid", "operation_id": "f-end-one"})),
                ),
                ("driver", "driver.intents", swarm.clone()),
                (
                    "driver",
                    "driver.detach",
                    json!({"swarm_id": BAD, "end_sessions": false,
                "operation_id": "f-detach"}),
                ),
                (
                    "driver",
                    "driver.attach",
                    json!({"swarm_id": BAD, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": "f-attach"}),
                ),
                (
                    "driver",
                    "capability.check",
                    with(json!({"actor": who("alice"),
                "capability": "shell", "purpose": "other"})),
                ),
                (
                    "driver",
                    "driver.occupancy",
                    json!({"sessions": [{"state": "idle", "session": who("alice")}]}),
                ),
                (
                    "driver",
                    "driver.reconcile",
                    json!({"deliveries": [], "sessions": [{"state": "idle", "session": who("bob")}]}),
                ),
                (
                    "driver",
                    "operation.lookup",
                    json!({"method": "driver.attach", "operation_id": format!("attach-{BAD}")}),
                ),
                (
                    "operator",
                    "operation.lookup",
                    json!({"method": "paseo.swarm.mode.begin", "operation_id": "op-begin"}),
                ),
                (
                    "operator",
                    "policy.commit",
                    json!({"swarm_id": BAD, "expected_revision": 1, "policy": policy,
                "digest": digest("dd"), "plan": [], "operation_id": "f-policy"}),
                ),
                (
                    "operator",
                    "member.reset",
                    with(json!({"member_id": "bob",
                "expected_session": who("bob"), "replay_key": "f-reset",
                "operation_id": "f-reset"})),
                ),
                (
                    "operator",
                    "member.release",
                    json!({"swarm_id": BAD, "member_id": "carol", "operation_id": "f-release"}),
                ),
                (
                    "operator",
                    "session.open",
                    with(json!({"member_id": "bob",
                "expected_session": who("bob"), "operation_id": "f-open"})),
                ),
                (
                    "operator",
                    "paseo.placement.change",
                    with(json!({"expected_placement_revision": 0,
                "placement": {"project_ref": "p", "workspace_ref": "w"}, "rebind": [{
                    "member_id": "bob", "expected_session": who("bob"), "replay_key": "f-move"}],
                "operation_id": "f-place"})),
                ),
                (
                    "operator",
                    "paseo.shadow.window.open",
                    json!({"swarm_id": BAD, "observer": OBS,
                "operation_id": "f-window", "policy_revision": 1, "control_revision": 1,
                "mode_revision": 1, "trust": {"host": "sandboxed",
                    "operator_approved_baseline": true, "members_sandboxed": true}}),
                ),
                (
                    "operator",
                    "paseo.shadow.window.close",
                    json!({"window_id": window, "operation_id": "f-close", "reason": "r"}),
                ),
                (
                    "operator",
                    "paseo.shadow.window.discard",
                    json!({"window_id": window, "operation_id": "f-discard"}),
                ),
                (
                    "operator",
                    "paseo.shadow.report",
                    with(json!({"window_id": window})),
                ),
                (
                    "operator",
                    "paseo.shadow.stages",
                    with(json!({"window_id": window})),
                ),
                (
                    "observer",
                    "paseo.shadow.gap",
                    json!({"window_id": window, "gap_id": "f",
                "reason": "restart", "count": 1, "from": NOW, "to": NOW}),
                ),
                (
                    "observer",
                    "paseo.shadow.submit",
                    json!({"window_id": window, "observations": [{
                "observation_id": "f", "observed_at": NOW, "capture": {"run_id": "r",
                    "ordinal": 1}, "kind": "stage", "attempt_id": "a",
                "operation": "direct_send", "stage": "submit", "policy_revision": 1,
                "native": {"outcome": "allow"}, "data": {}}]}),
                ),
                (
                    "session",
                    "message.send",
                    text(json!({"reply_to": message(5)})),
                ),
                ("session", "message.get", json!({"message_id": message(5)})),
                ("session", "message.list", json!({"swarm_id": BAD})),
                (
                    "session",
                    "message.ack",
                    json!({"message_ids": [message(2), message(4)]}),
                ),
                ("session", "message.inbox", json!({})),
                ("operator", "message.get", json!({"message_id": message(1)})),
                (
                    "operator",
                    "paseo.swarm.mode.begin",
                    json!({"swarm_id": BAD, "operation_id": "f-begin",
                "to": "native", "native_mode": "off", "expected_mode_revision": 1,
                "expected_policy_revision": 1,
                "drain_timeout_ms": 60_000, "host": {"control_revision": 7, "worker_ref": "w",
                    "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}}}),
                ),
            ];
            for n in [1, 3] {
                for outcome in [
                    json!({"kind": "handed_off"}),
                    json!({"kind": "refused", "retryable": true, "reason": "r"}),
                    json!({"kind": "uncertain", "reason": "r"}),
                ] {
                    out.push((
                    "driver",
                    "driver.report",
                    json!({"delivery_id": id("dlv", BAD, n), "lease_epoch": 1, "outcome": outcome}),
                ));
                }
                out.push((
                    "driver",
                    "driver.reconcile",
                    json!({"sessions": [], "deliveries": [{
                "delivery_id": id("dlv", BAD, n), "lease_epoch": 1, "evidence": "handed_off"}]}),
                ));
                for action in ["abandon", "requeue"] {
                    out.push((
                        "operator",
                        "delivery.resolve",
                        with(json!({
                    "delivery_id": id("dlv", BAD, n), "action": action,
                    "operation_id": format!("f-{action}-{n}")})),
                    ));
                }
            }
            for outcome in [
                json!({"kind": "done"}),
                json!({"kind": "refused", "retryable": true, "reason": "r"}),
                json!({"kind": "uncertain"}),
            ] {
                out.push((
                    "driver",
                    "driver.intent_report",
                    json!({"intent_id": intent, "lease_epoch": 1, "outcome": outcome}),
                ));
            }
            out.push((
                "driver",
                "driver.reconcile",
                json!({"sessions": [], "deliveries": [],
            "intents": [{"intent_id": intent, "lease_epoch": 1, "evidence": "done"}]}),
            ));
            for action in ["abandon", "retry"] {
                out.push((
                    "operator",
                    "intent.resolve",
                    json!({"intent_id": intent,
                "action": action, "operation_id": format!("f-intent-{action}")}),
                ));
            }
            out.push((
                "operator",
                "session.credential.issue",
                with(json!({"session": who("bob"), "operation_id": "f-issue"})),
            ));
            out.push((
                "driver",
                "session.credential.issue",
                with(json!({"session": who("bob")})),
            ));
            for role in ["operator", "driver"] {
                out.extend([
                    (
                        role,
                        "session.end",
                        with(json!({"reason": "lost", "session": who("carol"),
                    "operation_id": "f-end"})),
                    ),
                    (
                        role,
                        "session.credential.revoke",
                        with(json!({"credential_id": id("cred", BAD, 3)})),
                    ),
                    (
                        role,
                        "session.credential.revoke",
                        with(json!({"session": who("bob")})),
                    ),
                ]);
                for method in [
                    "lineage.get",
                    "member.proposals",
                    "intent.list",
                    "swarm.status",
                    "paseo.swarm.mode.get",
                ] {
                    out.push((role, method, json!({"swarm_id": BAD})));
                }
            }
            for method in [
                "policy.get",
                "message.list",
                "paseo.shadow.windows",
                "paseo.shadow.report",
                "paseo.shadow.stages",
            ] {
                out.push(("operator", method, json!({"swarm_id": BAD})));
            }
            for role in ["operator", "driver", "observer"] {
                out.push((role, "swarm.list", json!({})));
            }
            for scope in ["remove", "stop_all"] {
                let mut p = json!({"swarm_id": BAD, "scope": scope,
                "operation_id": format!("f-{scope}")});
                if scope == "remove" {
                    p["target_member_id"] = json!("kid");
                }
                out.push(("operator", "member.terminate", p));
            }
            let proposal = id("prop", BAD, 1);
            out.extend([
                (
                    "operator",
                    "member.approve",
                    with(json!({"proposal_id": proposal,
                "proposal_digest": digest("aa"), "operation_id": "f-approve"})),
                ),
                (
                    "operator",
                    "member.reject",
                    with(json!({"proposal_id": proposal, "operation_id": "f-reject"})),
                ),
            ]);
            if let Some(t) = &switch.transition {
                out.extend([
                    (
                        "operator",
                        "paseo.swarm.mode.settle",
                        json!({"transition_id": t,
                    "operation_id": "f-settle", "items": [{"item_ref": "m1", "kind": "message",
                        "disposition": "delivered"}]}),
                    ),
                    (
                        "operator",
                        "paseo.swarm.mode.commit",
                        json!({"transition_id": t, "operation_id": "f-commit"}),
                    ),
                    (
                        "operator",
                        "paseo.swarm.mode.abort",
                        json!({"transition_id": t, "operation_id": "f-abort", "reason": "r"}),
                    ),
                    (
                        "operator",
                        "paseo.swarm.mode.manifest",
                        with(json!({"transition_id": t})),
                    ),
                ]);
            }
            if let Some((handback, digest)) = &switch.handback {
                for part in ["header", "policy", "lineage", "intents", "deliveries"] {
                    out.push((
                        "operator",
                        "paseo.swarm.handback.get",
                        with(json!({"handback_id": handback, "part": part})),
                    ));
                }
                out.push((
                    "operator",
                    "paseo.swarm.handback.consume",
                    with(json!({
                "handback_id": handback, "handback_digest": digest,
                "consumer_operation_id": "f-consume"})),
                ));
            }
            out
        }

        /// The same request with IDs that name nothing.
        fn unknown(text: &str, switch: &Switch) -> String {
            let mut text = text.replace(BAD, NONE).replace("_0A", "_2A");
            if let Some(t) = &switch.transition {
                text = text.replace(t, &format!("{}ZZZZ", t.split_at(26).0));
            }
            if let Some((t, _)) = &switch.handback {
                text = text.replace(t, &format!("{}ZZZZ", t.split_at(26).0));
            }
            text
        }

        /// The confirmation of the caller's own operator for this request, as `operator
        /// approve` stores it.
        fn confirm(h: &mut H, operator: &str, n: usize, (_, method, p): &Probe) {
            let operation = ["operation_id", "consumer_operation_id"]
                .iter()
                .find_map(|k| p[*k].as_str());
            let Some(operation) = operation.filter(|o| !o.starts_with("un")) else {
                return;
            };
            let mut grant_id = [0; 32];
            grant_id[..8].copy_from_slice(&u64::try_from(n).unwrap().to_be_bytes());
            let grant = Grant {
                grant_id: GrantId::from_bytes(grant_id),
                principal: operator.parse().unwrap(),
                node: h.node,
                instance: h.service.config().kernel_instance.unwrap(),
                kind: GrantKind::Operation,
                method: (*method).into(),
                swarm: p["swarm_id"].as_str().map(|s| s.parse().unwrap()),
                operation_id: Some(operation.parse().unwrap()),
                request_digest: Some(request_digest_bytes(method, p.as_object().unwrap()).unwrap()),
                facts_digest: Some(h.facts_digest(method, p)),
                issued_at: WallMs(NOW),
                expires_at: WallMs(NOW + 300_000),
                consumed_at: None,
            };
            h.service.store_mut().seed_grant(&grant).unwrap();
        }

        /// Confirmations are good for one call, and every round asks everything once.
        fn renew(h: &H) {
            let sql = "UPDATE operator_grants SET used = 0, consumed_at = NULL";
            raw(h).execute(sql, []).unwrap();
        }

        fn switch_of(h: &H) -> Switch {
            let ask = |operation: &str, field: &str| -> Option<String> {
                let sql = format!(
                    "SELECT json_extract(CAST(result AS TEXT), '$.{field}') FROM operations
                 WHERE operation_id = '{operation}'"
                );
                raw(h).query_row(&sql, [], |r| r.get(0)).ok().flatten()
            };
            Switch {
                transition: ask("op-begin", "transition_id"),
                handback: ask("op-commit", "handback_id").zip(ask("op-commit", "handback_digest")),
            }
        }

        /// A kernel with both Swarms, and what those who hold only `GOOD` ask it.
        struct Strangers {
            h: H,
            own: Callers,
            switch: Switch,
            /// Each request about `BAD`, and what it gets with IDs that name nothing.
            asked: Vec<(Probe, String)>,
            /// The log lines about rows that belong to nobody.
            passed_over: Vec<String>,
        }

        impl Strangers {
            fn new(begin: fn() -> H, mark: bool) -> Self {
                let (mut h, theirs, own) = divided(begin);
                let switch = switch_of(&h);
                let mut all = probes(GOOD, &switch);
                for p in probes(BAD, &switch) {
                    if !all.contains(&p) {
                        all.push(p);
                    }
                }
                // Once more without the operator's confirmation.
                for n in 0..all.len() {
                    let (role, method, mut p) = all[n].clone();
                    for key in ["operation_id", "consumer_operation_id"] {
                        let Some(operation) = p[key].as_str().map(str::to_owned) else {
                            continue;
                        };
                        p[key] = json!(format!("un{operation}"));
                        if role == "operator" && operation.starts_with("f-") {
                            all.push((role, method, p.clone()));
                        }
                    }
                }
                let nowhere: Vec<Probe> = all
                    .iter()
                    .map(|(role, method, p)| {
                        let p = unknown(&p.to_string(), &switch);
                        (*role, *method, serde_json::from_str(&p).unwrap())
                    })
                    .collect();
                for (n, p) in all.iter().chain(&nowhere).enumerate() {
                    if p.0 == "operator" {
                        confirm(&mut h, OP2, n, p);
                    }
                }
                if mark {
                    let sql = format!("SELECT quote(team_id) FROM swarms WHERE swarm_id = '{BAD}'");
                    let was: String = raw(&h).query_row(&sql, [], |r| r.get(0)).unwrap();
                    let sql = format!("UPDATE swarms SET team_id = '' WHERE swarm_id = '{BAD}'");
                    raw(&h).execute(&sql, []).unwrap();
                    let of = json!({"swarm_id": BAD});
                    ask(&mut h, &theirs["operator"], "paseo.swarm.mode.get", &of);
                    let sql = format!("UPDATE swarms SET team_id = {was} WHERE swarm_id = '{BAD}'");
                    raw(&h).execute(&sql, []).unwrap();
                    assert!(!h.service.is_served(&BAD.parse().unwrap()));
                }
                // What a first call changes in `GOOD` is changed before the comparison.
                let mut run = || -> Vec<String> {
                    renew(&h);
                    let one = |(role, method, p): &Probe| ask(&mut h, &own[role], method, p).0;
                    nowhere.iter().map(one).collect()
                };
                run();
                let answers = run();
                for ((a, b), p) in run().iter().zip(&answers).zip(&nowhere) {
                    assert_eq!(a, b, "{p:?}");
                }
                Self {
                    h,
                    own,
                    switch,
                    asked: all.into_iter().zip(answers).collect(),
                    passed_over: Vec::new(),
                }
            }

            /// Whatever differs from an unknown ID.
            fn differences(&mut self) -> Vec<String> {
                let mut out = Vec::new();
                let before = self.rows();
                let served = self.h.service.is_served(&BAD.parse().unwrap());
                renew(&self.h);
                for ((role, method, p), want) in &self.asked {
                    let (answer, seen) = ask(&mut self.h, &self.own[role], method, p);
                    // Such a row belongs to nobody, and the log says so once (SPEC §15.11).
                    let nobodys = |s: &String| s.ends_with("names no swarm; it is passed over");
                    let (passed, seen): (Vec<String>, Vec<String>) =
                        seen.into_iter().partition(nobodys);
                    self.passed_over.extend(passed);
                    let still = self.h.service.is_served(&BAD.parse().unwrap()) == served;
                    if unknown(&answer, &self.switch) != *want || !seen.is_empty() || !still {
                        let shape = if p.to_string().contains(GOOD) {
                            "in its own"
                        } else {
                            ""
                        };
                        out.push(format!(
                        "{role} {method} {shape}: {answer} instead of {want}; marks {}; {seen:?}",
                        !still
                    ));
                    }
                    if !still {
                        // Every later answer would say so.
                        return out;
                    }
                }
                if !self.h.service.is_served(&GOOD.parse().unwrap()) {
                    out.push("the caller's own Swarm is marked".to_owned());
                }
                if self.rows() != before {
                    out.push("rows of the other Swarm changed".to_owned());
                }
                out
            }

            fn rows(&self) -> (Vec<String>, i64) {
                let sql = format!("SELECT count(*) FROM audit WHERE swarm = '{BAD}'");
                let audited = raw(&self.h).query_row(&sql, [], |r| r.get(0)).unwrap();
                (state(&self.h, BAD), audited)
            }
        }

        const WORLDS: [fn() -> H; 4] = [harness, to_native, to_kernel, handed_back];

        /// The requests above cover every method for every role that may call it, except those
        /// that name nothing of a Swarm.
        #[test]
        fn strangers_call_every_method_that_names_something() {
            use swarm_kernel_proto::envelope::Method;
            use swarm_kernel_proto::handshake::ClientRole;
            let mut asked = std::collections::BTreeSet::new();
            for begin in WORLDS {
                let switch = switch_of(&begin());
                for (role, method, _) in probes(BAD, &switch) {
                    asked.insert((role, method));
                }
            }
            let nothing = [
                "hello",
                "auth",
                "driver.lease",
                "session.info",
                "paseo.swarm.register",
                "swarm.create",
            ];
            let mut missing = Vec::new();
            for m in Method::ALL {
                for (role, name) in [
                    (ClientRole::Operator, "operator"),
                    (ClientRole::Driver, "driver"),
                    (ClientRole::Observer, "observer"),
                    (ClientRole::Session, "session"),
                ] {
                    let names_one = !nothing.contains(&m.as_str())
                        && !(name == "session" && m == Method::CapabilityCheck);
                    if names_one && m.allowed(role) && !asked.contains(&(name, m.as_str())) {
                        missing.push((name, m.as_str()));
                    }
                }
            }
            assert!(missing.is_empty(), "{missing:?}");
        }

        /// Each method finds its row for the callers that hold the Swarm: nothing else than
        /// the scope keeps a stranger from it.
        #[test]
        fn the_requests_of_strangers_name_what_exists() {
            let found = Mutex::new(std::collections::BTreeSet::new());
            let mut asked = std::collections::BTreeSet::new();
            for begin in WORLDS {
                let switch = switch_of(&begin());
                let mut all = probes(BAD, &switch);
                // `GOOD` is part of the requests that need a session of the stranger.
                all.retain(|p| !p.2.to_string().contains("sess_1A"));
                asked.extend(all.iter().map(|p| (p.0, p.1)));
                let all: Vec<usize> = (0..all.len()).collect();
                sweep(&all, |n| {
                    let (mut h, theirs, _) = divided(begin);
                    let mut all = probes(BAD, &switch_of(&h));
                    all.retain(|p| !p.2.to_string().contains("sess_1A"));
                    let p = all.remove(*n);
                    if p.0 == "operator" {
                        confirm(&mut h, OP, 0, &p);
                    }
                    let (answer, _) = ask(&mut h, &theirs[p.0], p.1, &p.2);
                    if ["not_found", "invalid_params", "absent"]
                        .iter()
                        .any(|c| answer.contains(c))
                    {
                        println!("{} {}: {}", p.0, p.1, answer);
                    } else {
                        found.lock().unwrap().insert((p.0, p.1));
                    }
                    Ok(())
                });
            }
            let found = found.into_inner().unwrap();
            let lost: Vec<_> = asked.difference(&found).collect();
            assert!(lost.is_empty(), "{lost:#?}");
        }

        #[test]
        fn a_stranger_cannot_tell_a_sound_row_from_none() {
            for begin in WORLDS {
                for mark in [false, true] {
                    let differ = Strangers::new(begin, mark).differences();
                    assert!(differ.is_empty(), "marked {mark}: {differ:#?}");
                }
            }
        }

        /// A value of the column that says which Swarm the row belongs to.
        fn names_its_swarm(sql: &str) -> bool {
            sql.contains(" SET swarm = ") || sql.contains(" SET swarm_id = ")
        }

        /// One damaged value of `BAD` after the other in one kernel, as long as no request
        /// marks it. Returns what a stranger can tell, and the requests that got
        /// `corrupt_store` for a row that belongs to nobody: `(table, request)`.
        fn betrayed(begin: fn() -> H, mark: bool, damages: &[String]) -> (Vec<String>, Refused) {
            let mut kernel = Strangers::new(begin, mark);
            let mut out = Vec::new();
            let mut refused = Refused::new();
            for sql in damages {
                // `UPDATE t SET c = v WHERE k = row`
                let (head, row) = sql.split_once(" WHERE ").unwrap();
                let (table, set) = head[7..].split_once(" SET ").unwrap();
                let column = set.split_once(" = ").unwrap().0;
                let db = raw(&kernel.h);
                let old = format!("SELECT quote({column}) FROM {table} WHERE {row}");
                let old: String = db.query_row(&old, [], |r| r.get(0)).unwrap();
                assert_eq!(db.execute(sql, []), Ok(1), "{sql}");
                let differ = kernel.differences();
                let clean = differ.is_empty();
                for d in differ {
                    let (request, rest) = d.split_once(':').unwrap_or((&d, ""));
                    let answer = rest.split(" instead of ").next().unwrap();
                    // Lead #507: nobody can say whose the row is, so whoever names it by its
                    // ID gets `corrupt_store`; no mark, no write, one log line for the kind.
                    if names_its_swarm(sql)
                        && answer.contains(r#""code":"corrupt_store""#)
                        && rest.ends_with("; marks false; []")
                    {
                        refused.insert((table.to_owned(), request.trim().to_owned()));
                    } else {
                        out.push(format!("{sql}\n    {d}"));
                    }
                }
                let lines = &kernel.passed_over;
                let once: std::collections::BTreeSet<_> = lines.iter().collect();
                if once.len() != lines.len() || (!clean && names_its_swarm(sql) && once.is_empty())
                {
                    out.push(format!("{sql}\n    log lines: {lines:?}"));
                }
                let back = format!("UPDATE {table} SET {column} = {old} WHERE {row}");
                if !clean || db.execute(&back, []) != Ok(1) {
                    kernel = Strangers::new(begin, mark);
                }
            }
            (out, refused)
        }

        /// Lead #495, D1 of `verifier-critical`: whatever one stored value of `BAD` is, a
        /// caller that does not hold `BAD` gets for each of its rows what an unknown ID gets,
        /// and leaves no mark, log line, event or write, whether or not `BAD` is marked.
        /// `nobodys`: the requests that name a row by its ID alone, for the rows whose Swarm
        /// is unreadable.
        fn strangers_and_damage(
            begin: fn() -> H,
            tables: &[(&str, &str)],
            mark: bool,
            nobodys: &[(&str, &str)],
        ) {
            let (h, _, _) = divided(begin);
            let damages = every_damage(&h, tables, &VALUES);
            drop(h);
            let size = damages.len().div_ceil(16).max(1);
            let parts: Vec<&[String]> = damages.chunks(size).collect();
            let told = Mutex::new((Vec::new(), Refused::new()));
            sweep(&parts, |part| {
                let (out, refused) = betrayed(begin, mark, part);
                let mut told = told.lock().unwrap();
                told.0.extend(out);
                told.1.extend(refused);
                Ok(())
            });
            let (told, refused) = told.into_inner().unwrap();
            assert!(
                told.is_empty(),
                "{} of {}: {told:#?}",
                told.len(),
                damages.len()
            );
            let nobodys: Refused = nobodys
                .iter()
                .map(|n| (n.0.to_owned(), n.1.to_owned()))
                .collect();
            assert_eq!(refused, nobodys);
        }

        const SWITCHED: [(&str, &str); 4] = [
            (
                "paseo_swarm_transitions",
                "operator paseo.swarm.mode.settle",
            ),
            (
                "paseo_swarm_transitions",
                "operator paseo.swarm.mode.commit",
            ),
            ("paseo_swarm_transitions", "operator paseo.swarm.mode.abort"),
            (
                "paseo_swarm_transitions",
                "operator paseo.swarm.mode.manifest in its own",
            ),
        ];
        const HANDED_BACK: [(&str, &str); 6] = [
            SWITCHED[0],
            SWITCHED[1],
            SWITCHED[2],
            SWITCHED[3],
            (
                "paseo_handbacks",
                "operator paseo.swarm.handback.get in its own",
            ),
            (
                "paseo_handbacks",
                "operator paseo.swarm.handback.consume in its own",
            ),
        ];
        const NOBODYS: [(&str, &str); 24] = [
            ("credentials", "driver session.credential.revoke in its own"),
            (
                "credentials",
                "operator session.credential.revoke in its own",
            ),
            ("deliveries", "driver driver.report"),
            ("deliveries", "operator delivery.resolve in its own"),
            ("intents", "driver driver.intent_report"),
            ("intents", "driver session.bind in its own"),
            ("intents", "operator intent.resolve"),
            ("proposals", "operator member.approve in its own"),
            ("proposals", "operator member.reject in its own"),
            ("sessions", "driver capability.check in its own"),
            ("sessions", "driver driver.availability in its own"),
            ("sessions", "driver member.spawn in its own"),
            ("sessions", "driver member.terminate in its own"),
            ("sessions", "driver message.list in its own"),
            ("sessions", "driver message.send in its own"),
            ("sessions", "driver session.credential.issue in its own"),
            ("sessions", "operator session.credential.issue in its own"),
            ("sessions", "operator session.credential.revoke in its own"),
            ("paseo_shadow_windows", "observer paseo.shadow.gap"),
            ("paseo_shadow_windows", "observer paseo.shadow.submit"),
            (
                "paseo_shadow_windows",
                "operator paseo.shadow.report in its own",
            ),
            (
                "paseo_shadow_windows",
                "operator paseo.shadow.stages in its own",
            ),
            ("paseo_shadow_windows", "operator paseo.shadow.window.close"),
            (
                "paseo_shadow_windows",
                "operator paseo.shadow.window.discard",
            ),
        ];

        /// The rows that every Swarm has.
        fn rows() -> Vec<(&'static str, &'static str)> {
            let mut tables = TABLES.to_vec();
            tables.extend([
                ("policies", "swarm_id"),
                ("swarms", "swarm_id"),
                ("grants", "swarm_id"),
            ]);
            tables
        }

        #[test]
        fn a_stranger_cannot_tell_a_damaged_row_from_none() {
            strangers_and_damage(harness, &rows(), false, &NOBODYS);
        }

        #[test]
        fn a_stranger_cannot_tell_a_damaged_row_of_a_marked_swarm_from_none() {
            strangers_and_damage(harness, &rows(), true, &NOBODYS);
        }

        #[test]
        fn a_stranger_cannot_tell_a_damaged_drain_from_none() {
            strangers_and_damage(to_native, &SWITCH, false, &SWITCHED);
        }

        #[test]
        fn a_stranger_cannot_tell_a_damaged_upgrade_from_none() {
            strangers_and_damage(to_kernel, &SWITCH, false, &SWITCHED);
        }

        #[test]
        fn a_stranger_cannot_tell_a_damaged_hand_back_from_none() {
            let tables = [
                SWITCH[0],
                SWITCH[1],
                ("paseo_handbacks", "swarm_id"),
                ("paseo_handback_items", "handback_id"),
            ];
            strangers_and_damage(handed_back, &tables, false, &HANDED_BACK);
        }

        // ------------------------------------------------ D2, D3: the timer

        /// `BAD` and `GOOD` with due comparison attempts, dropped frames that wait to be
        /// counted, and in `BAD` a new message whose hint waits for the interval.
        fn waiting() -> H {
            once("strangers::waiting", || {
                let mut h = harness();
                let db = raw(&h);
                copy(&db, "seqs");
                db.execute_batch(
                    "UPDATE counters SET value = 1000;
                     UPDATE paseo_shadow_windows SET state = 'open', closed_at = NULL;
                     INSERT INTO paseo_shadow_attempts SELECT window_id, 'm', state, next_deadline
                       FROM paseo_shadow_attempts WHERE attempt_id = 'a';
                     CREATE TEMP TABLE second AS SELECT * FROM paseo_shadow_windows;
                     UPDATE second SET state = 'closed', closed_at = opened_at;
                     CREATE TEMP TABLE due AS SELECT * FROM paseo_shadow_attempts;",
                )
                .unwrap();
                // A second window of each Swarm, already closed, with the same attempts.
                for swarm in [BAD, GOOD] {
                    let (one, two) = (id("win", swarm, 1), id("win", swarm, 2));
                    db.execute_batch(&format!(
                        "UPDATE second SET window_id = '{two}' WHERE window_id = '{one}';
                         INSERT INTO due SELECT '{two}', attempt_id, state, next_deadline FROM due
                           WHERE window_id = '{one}'"
                    ))
                    .unwrap();
                }
                db.execute_batch("INSERT INTO paseo_shadow_windows SELECT * FROM second")
                    .unwrap();

                h.clock.advance(5_000);
                h.tick().unwrap();
                // That pass settled the attempts: they are due again.
                db.execute_batch(
                    "DELETE FROM paseo_shadow_attempts; INSERT INTO paseo_shadow_attempts SELECT * FROM due",
                )
                .unwrap();
                let mut caller = h.caller("driver").unwrap().on(ConnectionId(1));
                caller.credential_epoch = Some(1);
                for swarm in [GOOD, BAD] {
                    let p = json!({"swarm_id": swarm, "to": "lead", "thread_id": "t",
                        "from": {"session_id": session(swarm, "alice"), "epoch": 1},
                        "summary": "s", "body": "b", "idempotency_key": "waits"});
                    ok(&h.call(&caller, "message.send", &p));
                    let window = id("win", swarm, 1).parse().unwrap();
                    h.service
                        .note_queue_share_drops(WATCHER.parse().unwrap(), window, 7);
                }
                h
            })
        }

        /// The comparison rows of both windows of `swarm`.
        fn compared(h: &H, swarm: &str) -> Vec<String> {
            let mut all = shadow_rows(h, swarm);
            let db = raw(h);
            for table in [
                "paseo_shadow_attempts",
                "paseo_shadow_aggregates",
                "paseo_shadow_gaps",
            ] {
                let of = id("win", swarm, 2);
                let sql =
                    format!("SELECT * FROM {table} WHERE window_id = '{of}' ORDER BY 1, 2, 3");
                let mut stmt = db.prepare(&sql).unwrap();
                let columns = stmt.column_count();
                let mut rows = stmt.query([]).unwrap();
                while let Some(r) = rows.next().unwrap() {
                    let row: Vec<_> = (0..columns).map(|c| r.get_ref(c).unwrap()).collect();
                    all.push(format!("second {table} {row:?}"));
                }
            }
            all
        }

        /// What the timer may not touch: everything but the credentials, which still expire.
        fn quiet(h: &H, swarm: &str) -> Vec<String> {
            let mut all = state(h, swarm);
            all.retain(|r| !r.starts_with("credentials"));
            all.extend(compared(h, swarm));
            all
        }

        fn hints(events: &[Event]) -> usize {
            let hint = |e: &&Event| matches!(e, Event::DeliveryAvailable { .. });
            events.iter().filter(hint).count()
        }

        /// SPEC §15.11: whatever one stored value of `BAD` is. The pass that meets it writes
        /// nothing about the comparison and sends no hint; later passes change nothing at
        /// all and name nothing of `BAD`.
        #[test]
        fn the_timer_leaves_a_swarm_alone_whose_damage_it_met() {
            let mut control = waiting();
            let before = [quiet(&control, BAD), quiet(&control, GOOD)];
            control.clock.advance(5_000);
            assert_eq!(hints(&control.tick().unwrap()), 1);
            control.clock.advance(LATER);
            control.tick().unwrap();
            assert_ne!(quiet(&control, BAD), before[0]);
            assert_ne!(quiet(&control, GOOD), before[1]);
            let second = |rows: Vec<String>| -> Vec<String> {
                rows.into_iter()
                    .filter(|r| r.starts_with("second"))
                    .collect()
            };
            assert_ne!(second(quiet(&control, BAD)), second(before[0].clone()));

            let met = Mutex::new(std::collections::BTreeMap::<String, usize>::new());
            let h = waiting();
            let mut damages = every_damage(&h, &rows(), &VALUES);
            let attempts = [("paseo_shadow_attempts", "window_id")];
            damages.extend(every_damage(&h, &attempts, &["-1"]));
            drop(h);
            let one = |sql: &String| -> Result<(), String> {
                let mut h = waiting();
                raw(&h).execute(sql, []).unwrap();
                let served = |h: &H| h.service.is_served(&BAD.parse().unwrap());
                for (pass, wait) in [5_000, LATER, 5_000, LATER].into_iter().enumerate() {
                    let (was_served, all, shadow) = (served(&h), quiet(&h, BAD), compared(&h, BAD));
                    h.clock.advance(wait);
                    let events = h.tick().unwrap();
                    if served(&h) {
                        if pass == 0 {
                            continue;
                        }
                        // Neither pass met it.
                        break;
                    }
                    if was_served {
                        let table = sql.split(' ').nth(1).unwrap().to_owned();
                        let mut met = met.lock().unwrap();
                        let n = met.entry(table).or_default();
                        *n = n.wrapping_add(1);
                    }
                    if compared(&h, BAD) != shadow {
                        return Err(format!("{sql}: pass {pass} wrote a comparison"));
                    }
                    if pass == 0 && hints(&events) > 0 {
                        return Err(format!("{sql}: a hint was sent"));
                    }
                    if !sent(&events, BAD).is_empty() {
                        return Err(format!("{sql}: pass {pass} sent {:?}", sent(&events, BAD)));
                    }
                    if !was_served && quiet(&h, BAD) != all {
                        return Err(format!("{sql}: pass {pass} wrote"));
                    }
                }
                Ok(())
            };
            // Four sweeps at once: one alone takes more than a minute.
            let failed: Vec<String> = std::thread::scope(|s| {
                let parts = damages.chunks(damages.len().div_ceil(4));
                let runs: Vec<_> = parts.map(|part| s.spawn(|| sweep(part, one))).collect();
                runs.into_iter().flat_map(|r| r.join().unwrap()).collect()
            });
            assert!(failed.is_empty(), "{}: {failed:#?}", failed.len());
            let met = met.into_inner().unwrap();
            println!("{met:?} of {}", damages.len());
            for table in [
                "deliveries",
                "messages",
                "paseo_shadow_attempts",
                "paseo_shadow_windows",
            ] {
                assert!(met.contains_key(table), "{met:?}");
            }
        }
    }

    /// H1-5-VC2 (SPEC §15.11, Lead #529, #530): the kernel itself corrects the waits once at
    /// start. No request does it, whoever sends it and whatever it asks for.
    mod cold_start {
        use super::*;
        use swarm_kernel_server::Service;
        use swarm_kernel_store::points;

        /// Requests to one started kernel.
        const PER_START: usize = 64;
        const HOUR: u64 = 3_600_000;
        /// The longest wait `carol` may still have.
        const WAIT: u64 = 60_000;
        const OP3: &str = "op_3A23456789ABCDEFGHJKMNPQRS";
        const DRV3: &str = "drv_3A23456789ABCDEFGHJKMNPQRS";
        const OBS3: &str = "obs_3A23456789ABCDEFGHJKMNPQRS";

        /// The clock went back: `carol` of both Swarms waits hours too long. `damage` hits
        /// her row in `BAD`. Not started again yet.
        fn stopped(damage: Option<&str>) -> (H, Vec<(&'static str, Caller)>) {
            let (h, theirs, own) = strangers::divided(harness);
            let db = raw(&h);
            let sql = "UPDATE availability SET wait_end = ?1 WHERE member_id = 'carol'";
            let far = i64::try_from(NOW + 5 * HOUR).unwrap();
            assert_eq!(db.execute(sql, [far]).unwrap(), 2);
            if let Some(set) = damage {
                let sql = format!("UPDATE availability SET {set} WHERE swarm_id = '{BAD}'");
                assert_eq!(db.execute(&sql, []).unwrap(), 1, "{sql}");
            }
            let sql = "INSERT INTO principals (principal_id, kind, operator, epoch, revoked,
                     has_passphrase)
                 VALUES (?1, ?2, ?3, 1, 0, 0)";
            for (kind, id, operator) in [
                ("operator", OP3, None),
                ("driver", DRV3, Some(OP3)),
                ("observer", OBS3, Some(OP3)),
            ] {
                db.execute(sql, (id, kind, operator)).unwrap();
            }
            // Somebody with access to neither Swarm, then the people of `GOOD`, then of `BAD`.
            let mut driver = theirs["driver"].clone();
            driver.principal = PrincipalRef::Driver(DRV3.parse().unwrap());
            driver.scopes = std::collections::BTreeSet::default();
            let mut all = vec![
                (
                    "operator",
                    Caller::operator(OP3.parse().unwrap(), []).with_extension(true),
                ),
                ("driver", driver),
                (
                    "observer",
                    Caller::observer(OBS3.parse().unwrap(), []).with_extension(true),
                ),
            ];
            for (n, (_, c)) in all.iter_mut().enumerate() {
                let n = u64::try_from(n).unwrap().wrapping_add(40);
                *c = c.clone().on(ConnectionId(n)).with_availability(true);
                c.credential_epoch = Some(1);
            }
            all.extend(own);
            all.extend(theirs);
            (h, all)
        }

        fn waits(h: &H) -> Vec<(String, Option<i64>)> {
            let sql = "SELECT swarm_id || member_id, wait_end FROM availability ORDER BY 1";
            let db = raw(h);
            let mut stmt = db.prepare(sql).unwrap();
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
            rows.map(Result::unwrap).collect()
        }

        fn wait_of(h: &H, swarm: &str) -> Option<u64> {
            let row = waits(h)
                .into_iter()
                .find(|r| r.0 == format!("{swarm}carol"));
            row.unwrap().1.map(|t| u64::try_from(t).unwrap())
        }

        fn writes(h: &H) -> u64 {
            h.faults.hits(points::AVAILABILITY)
        }

        fn served(h: &H, swarm: &str) -> bool {
            h.service.is_served(&swarm.parse().unwrap())
        }

        /// The kernel starts with a wait that is too long in `GOOD` and a damaged one in
        /// `BAD`. Before anybody asks, the one is corrected and the other Swarm marked, with
        /// one line. The first request, of every role and every method, writes no wait and
        /// says nothing about either.
        #[test]
        fn the_first_request_corrects_and_marks_nothing() {
            let (h, all) = stopped(Some("epoch = 0"));
            drop(h);
            let switch = strangers::Switch::default();
            let mut cases = Vec::new();
            for (n, (role, _)) in all.iter().enumerate() {
                for named in [BAD, GOOD] {
                    let mut of = strangers::probes(named, &switch);
                    of.retain(|p| p.0 == *role);
                    // Whichever comes first, and the others after it.
                    let first = n.checked_rem(of.len()).unwrap();
                    of.rotate_left(first);
                    let own = of.into_iter().map(|(_, method, p)| (method, p));
                    let all: Vec<_> = [("session.info", json!({}))]
                        .into_iter()
                        .chain(own)
                        .collect();
                    for part in all.chunks(PER_START) {
                        cases.push((n, part.to_vec()));
                    }
                }
            }
            let failed = sweep(&cases, |(n, asks)| {
                let (h, all) = stopped(Some("epoch = 0"));
                let mut h = h.restart().unwrap();
                let notes = h.service.take_notes();
                if wait_of(&h, GOOD) != Some(NOW + WAIT) || served(&h, BAD) || !served(&h, GOOD) {
                    return Err(format!("start: {:?} {}", waits(&h), served(&h, BAD)));
                }
                if notes.iter().filter(|n| n.contains(BAD)).count() != 1 || notes.len() != 1 {
                    return Err(format!("start: {notes:?}"));
                }
                let (role, who) = &all[*n];
                for (method, p) in asks {
                    let (before, tried) = (waits(&h), writes(&h));
                    let (answer, seen) = strangers::ask(&mut h, who, method, p);
                    if seen.iter().any(|s| s.contains("availability row")) {
                        return Err(format!("{n} {role} {method}: {seen:?}"));
                    }
                    // Only the driver of `GOOD` may report about its own members.
                    let may = *method == "driver.availability" && answer.contains("result");
                    if !may && (waits(&h) != before || writes(&h) != tried) {
                        return Err(format!("{n} {role} {method} wrote: {answer}"));
                    }
                }
                Ok(())
            });
            assert!(failed.is_empty(), "{}: {failed:#?}", failed.len());
        }

        /// The write fails at start, before or at its commit. The start goes on, no request
        /// tries it again, and the timer does until it is written; then nobody writes it.
        #[test]
        fn only_the_timer_repeats_a_correction_that_failed() {
            for point in [points::AVAILABILITY, points::AVAILABILITY_COMMIT] {
                let (h, all) = stopped(None);
                h.faults.arm(point, u32::MAX);
                let mut h = h.restart().unwrap();
                let far = Some(NOW + 5 * HOUR);
                let start = writes(&h);
                assert!(
                    start >= 2,
                    "{point}: one that fails stops no other: {start}"
                );
                for armed in [true, false] {
                    if !armed {
                        h.faults.disarm(point);
                    }
                    for (role, who) in &all {
                        for (method, p) in [
                            ("swarm.list", json!({})),
                            ("swarm.status", json!({"swarm_id": GOOD})),
                            ("session.info", json!({})),
                            ("driver.lease", json!({"max": 1})),
                        ] {
                            strangers::ask(&mut h, who, method, &p);
                            assert_eq!(writes(&h), start, "{point} {role} {method}");
                        }
                    }
                    assert_eq!((wait_of(&h, GOOD), wait_of(&h, BAD)), (far, far), "{point}");
                }
                h.faults.arm(point, u32::MAX);
                h.tick().unwrap();
                assert!(writes(&h) > start, "{point}: the timer did not try");
                assert_eq!(wait_of(&h, GOOD), far, "{point}");
                h.faults.disarm(point);
                h.tick().unwrap();
                let end = Some(NOW + WAIT);
                assert_eq!((wait_of(&h, GOOD), wait_of(&h, BAD)), (end, end), "{point}");
                let done = writes(&h);
                h.tick().unwrap();
                assert_eq!(writes(&h), done, "{point}: written twice");
            }
        }

        /// One write of two fails: the other one is made at start, and the timer makes the
        /// rest, also when a mark hides the Swarm of the damaged row in between.
        #[test]
        fn a_failed_write_stops_no_other() {
            let (h, _) = stopped(None);
            h.faults.arm(points::AVAILABILITY, 1);
            let mut h = h.restart().unwrap();
            let end = Some(NOW + WAIT);
            let done = [BAD, GOOD].map(|s| wait_of(&h, s) == end);
            assert_eq!(done.iter().filter(|d| **d).count(), 1, "{done:?}");
            h.tick().unwrap();
            assert_eq!([BAD, GOOD].map(|s| wait_of(&h, s)), [end, end]);
        }

        /// No stored value of a wait stops the start or changes what `GOOD` gets.
        #[test]
        fn no_damaged_wait_stops_the_start() {
            let (h, _) = stopped(None);
            let mut damages = every_damage(&h, &[("availability", "swarm_id")], &VALUES);
            damages.extend(every_damage(
                &h,
                &[("availability", "swarm_id")],
                &["-1", "0", "''"],
            ));
            drop(h);
            assert!(damages.len() > 20, "{}", damages.len());
            let marked = AtomicUsize::new(0);
            let refused = AtomicUsize::new(0);
            let failed = sweep(&damages, |sql| {
                let (h, _) = stopped(None);
                raw(&h).execute(sql, []).unwrap();
                // Nobody knows whose wait it is: that alone refuses the start.
                if sql.contains(" SET swarm_id = ") {
                    refused.fetch_add(1, Ordering::Relaxed);
                    return match h.restart() {
                        Ok(_) => Err(format!("{sql}: started")),
                        Err(_) => Ok(()),
                    };
                }
                let h = h.restart().map_err(|e| format!("{sql}: {e}"))?;
                if !served(&h, BAD) {
                    marked.fetch_add(1, Ordering::Relaxed);
                }
                if wait_of(&h, GOOD) != Some(NOW + WAIT) || !served(&h, GOOD) {
                    return Err(format!("{sql}: {:?}", waits(&h)));
                }
                Ok(())
            });
            assert!(failed.is_empty(), "{}: {failed:#?}", failed.len());
            let marked = marked.into_inner();
            println!("{marked} of {} marked at start", damages.len());
            assert!(marked > 10 && refused.into_inner() > 3, "{marked}");
        }

        /// What the offline commands do: they open the ledger and make a [`Service`]. That
        /// alone writes no wait, also when the ledger can be written.
        #[test]
        fn a_service_alone_corrects_nothing() {
            use swarm_kernel_testkit::fakes::SeededRandom;
            let (h, _) = stopped(Some("epoch = 0"));
            let (before, tried) = (waits(&h), writes(&h));
            let config = *h.service.config();
            let store =
                SqliteStore::open(std::path::Path::new(&dir(&h)), h.faults.clone()).unwrap();
            let random = std::sync::Arc::new(SeededRandom::new(9));
            let mut s =
                Service::new(store, h.clock.clone(), random, h.faults.clone(), config).unwrap();
            assert!(s.take_notes().is_empty());
            assert!(s.is_served(&BAD.parse().unwrap()));
            drop(s);
            assert_eq!((waits(&h), writes(&h)), (before, tried));
        }

        fn dir(h: &H) -> String {
            let file: String = raw(h)
                .query_row(
                    "SELECT file FROM pragma_database_list WHERE name = 'main'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let parent = std::path::Path::new(&file).parent().unwrap();
            parent.to_str().unwrap().to_owned()
        }

        /// The Swarm that a natural key names has an ID that cannot be read. `corrupt_store`,
        /// no mark, and one line for its kind however often and by whichever of the two
        /// methods it is met.
        #[test]
        fn an_unreadable_swarm_behind_a_natural_key_is_logged_once() {
            for bad in ["'x'", "''", "'swarm_'"] {
                for order in [[0, 1], [1, 0]] {
                    let mut h = harness();
                    let sql =
                        format!("SELECT locator, team_id FROM swarms WHERE swarm_id = '{BAD}'");
                    let (locator, team): (String, String) = raw(&h)
                        .query_row(&sql, [], |r| Ok((r.get(0)?, r.get(1)?)))
                        .unwrap();
                    let c = caller_of(&h, "operator", true);
                    let key = json!({"locator": locator, "team_id": team});
                    let mut register = key.clone();
                    register["operation_id"] = json!("op-r");
                    let mut title = key;
                    title["title"] = json!("T");
                    let create = json!({"operation_id": "op-c", "registration": title,
                        "policy": fixture()["policy"], "plan": []});
                    let asks = [("paseo.swarm.register", register), ("swarm.create", create)];
                    let sql =
                        format!("UPDATE swarms SET swarm_id = {bad} WHERE swarm_id = '{BAD}'");
                    let db = raw(&h);
                    db.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
                    assert_eq!(db.execute(&sql, []).unwrap(), 1);
                    let mut lines = Vec::new();
                    for (grant, n) in order.into_iter().chain(order).enumerate() {
                        let (method, p) = &asks[n];
                        approve(&mut h, method, p, grant);
                        let (raw, notes, _) = answer(&mut h, &c, method, p);
                        assert!(raw.contains("corrupt_store"), "{bad} {method}: {raw}");
                        lines.extend(notes);
                        assert_eq!(lines.len(), 1, "{bad} {method}: {lines:?}");
                        assert!(served(&h, BAD) && served(&h, GOOD), "{bad} {method}");
                    }
                    assert!(
                        lines[0].contains("swarm") && !lines[0].contains(BAD),
                        "{lines:?}"
                    );
                    println!("{}", lines[0]);
                }
            }
        }
    }

    /// H1-5-VC3 (SPEC §15.11, Lead #541, #542): what `strangers` and `contained` leave out.
    /// Two `native` Swarms with an open comparison window each, whose people send every
    /// `shadow.*` method, and the login itself.
    /// Starts beside damage in the tables that the fixture leaves empty: a drain, an
    /// upgrade, a hand-back, launches and comparison windows (tests of the verifier).
    mod start_worlds {
        use super::native_and_login::{native, people};
        use super::start::{Got, execute_loose, healthy, offline_refuses, quick_check};
        use super::*;

        /// The words by which a query selects rows, where no `CHECK` knows them.
        const WORDS: [(&str, &str); 12] = [
            ("deliveries", "state"),
            ("lineage", "state"),
            ("intents", "state"),
            ("proposals", "state"),
            ("swarm_authority", "authority"),
            ("paseo_swarms", "native_mode"),
            ("paseo_swarm_transitions", "phase"),
            ("paseo_shadow_observations", "fact"),
            ("paseo_shadow_observations", "operation"),
            ("paseo_shadow_observations", "stage"),
            ("paseo_shadow_observations", "classification"),
            ("paseo_handback_items", "part"),
        ];
        const KEYS: [&str; 5] = [
            "swarm",
            "swarm_id",
            "window_id",
            "transition_id",
            "handback_id",
        ];
        /// The columns by which other rows find their Swarm.
        const PARENTS: [(&str, &str); 3] = [
            ("paseo_shadow_windows", "window_id"),
            ("paseo_swarm_transitions", "transition_id"),
            ("paseo_handbacks", "handback_id"),
        ];
        /// These rows mark no Swarm: `a_start_passes_over_rows_that_mark_no_swarm`.
        const OTHER: [&str; 2] = ["audit", "grants"];

        /// The start sweeps of the fixture have these.
        fn swept(table: &str) -> bool {
            table != "swarm_authority" && super::start::tables().iter().any(|(t, _)| *t == table)
        }

        /// The tables with a row of `BAD`, each with the column that says so.
        fn tables(h: &H) -> Vec<(String, &'static str)> {
            let db = raw(h);
            let sql = "SELECT name FROM sqlite_schema WHERE type = 'table'
                 AND name NOT LIKE 'sqlite%' ORDER BY name";
            let mut names = db.prepare(sql).unwrap();
            let names = names.query_map([], |r| r.get(0)).unwrap();
            let mut out = Vec::new();
            for name in names.map(Result::<String, _>::unwrap) {
                let has = "SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2";
                let has = |k: &&&str| db.prepare(has).unwrap().exists([name.as_str(), k]).unwrap();
                let Some(key) = KEYS.iter().find(has) else {
                    continue;
                };
                let of = match *key {
                    "window_id" => "SELECT window_id FROM paseo_shadow_windows WHERE swarm_id = ?1",
                    "transition_id" => {
                        "SELECT transition_id FROM paseo_swarm_transitions WHERE swarm_id = ?1"
                    }
                    "handback_id" => "SELECT handback_id FROM paseo_handbacks WHERE swarm_id = ?1",
                    _ => "SELECT ?1",
                };
                let sql = format!("SELECT 1 FROM {name} WHERE {key} IN ({of})");
                if !OTHER.contains(&name.as_str())
                    && !swept(&name)
                    && db.prepare(&sql).unwrap().exists([BAD]).unwrap()
                {
                    out.push((name, *key));
                }
            }
            out
        }

        /// The healthy Swarm after a start beside `sqls`: the start has to find the damage and
        /// to mark the Swarm. It refuses when `nobody` says whose a row is, and only then.
        fn one<T: PartialEq>(
            h: H,
            sqls: &[&(String, String)],
            nobody: bool,
            word: bool,
            control: &T,
            ask: fn(H) -> Result<T, String>,
            [marked, refused]: &[AtomicUsize; 2],
        ) -> Result<(), String> {
            let before = hand_backs(&h);
            for (table, sql) in sqls {
                if !execute_loose(&h, table, sql) {
                    return Ok(());
                }
            }
            let findings = quick_check(&h);
            let broken = findings != ["ok"];
            if broken != offline_refuses(&h) {
                return Err("offline".into());
            }
            let mut h = match h.restart() {
                Ok(_) if nobody => return Err(format!("started: {findings:?}")),
                Ok(h) => h,
                Err(_) if nobody => {
                    refused.fetch_add(1, Ordering::Relaxed);
                    return Ok(());
                }
                Err(e) => return Err(format!("not started: {e} {findings:?}")),
            };
            let served = h.service.is_served(&BAD.parse().unwrap());
            // No approval is in force at a start, so a damaged one marks nobody.
            let approval = |f: &String| f.contains("operator_grants");
            if (broken && !findings.iter().all(approval)) || word {
                // Damage of a hand-back record alone keeps back that record. Every changed row
                // is of one then, or an approval.
                let record = |(table, _): &&(String, String)| {
                    table.starts_with("paseo_hand") || table == "operator_grants"
                };
                let c = caller_of(&h, "operator", true);
                if served && !(sqls.iter().all(record) && kept_back(&mut h.service, &c, &before)) {
                    return Err(format!("not marked: {findings:?}"));
                }
                marked.fetch_add(1, Ordering::Relaxed);
            } else if !served && sqls.iter().all(|(table, _)| table == "operator_grants") {
                return Err(format!("marked by an approval: {findings:?}"));
            }
            if &ask(h)? != control {
                return Err("the healthy Swarm notices".into());
            }
            Ok(())
        }

        fn everything<T: PartialEq + Sync + Send>(
            begin: fn() -> H,
            ask: fn(H) -> Result<T, String>,
        ) {
            let control = ask(begin().restart().unwrap()).unwrap();
            let h = begin();
            let tables = tables(&h);
            println!("{tables:?}");
            let mut damages: Vec<(String, String)> = Vec::new();
            for (table, key) in &tables {
                let mut values = VALUES.to_vec();
                values.push("-1");
                let all = every_damage(&h, &[(table.as_str(), key)], &values);
                damages.extend(all.into_iter().map(|sql| (table.clone(), sql)));
                // A NULL that the schema forbids, which `every_damage` leaves out.
                let sql = "SELECT name FROM pragma_table_info(?1) WHERE \"notnull\"";
                let db = raw(&h);
                let mut columns = db.prepare(sql).unwrap();
                let columns = columns.query_map([table], |r| r.get(0)).unwrap();
                for c in columns.map(Result::<String, _>::unwrap) {
                    let row = damages
                        .iter()
                        .rfind(|(t, _)| t == table)
                        .and_then(|(_, sql)| sql.split_once(" WHERE "))
                        .map(|(_, row)| row.to_owned());
                    if let Some(row) = row {
                        damages.push((
                            table.clone(),
                            format!("UPDATE {table} SET {c} = NULL WHERE {row}"),
                        ));
                    }
                }
            }
            let set = |sql: &str| {
                let c = sql.split(" SET ").nth(1).unwrap();
                c.split(" = ").next().unwrap().to_owned()
            };
            let kind = |(table, sql): &(String, String)| {
                let c = set(sql);
                (
                    // Whose the row is, or whose the rows below it are. An approval may
                    // name a Swarm that nobody registered; it ends with its kernel.
                    table != "operator_grants"
                        && (tables.iter().any(|(t, k)| t == table && *k == c)
                            || PARENTS.contains(&(table.as_str(), c.as_str()))),
                    WORDS.contains(&(table.as_str(), c.as_str())) && !sql.contains("= NULL WHERE"),
                )
            };
            // The first and the last row of each table. A row number of all Swarms is open
            // until DAMAGE-CONTAIN step 2b (N1, Lead #547).
            let row = |d: &(String, String)| d.1.split_once(" WHERE ").unwrap().1.to_owned();
            let mut ends: std::collections::BTreeMap<String, [String; 2]> =
                std::collections::BTreeMap::new();
            for d in &damages {
                let e = ends.entry(d.0.clone()).or_insert_with(|| [row(d), row(d)]);
                e[1] = row(d);
            }
            damages.retain(|d| {
                ends[&d.0].contains(&row(d)) && !d.1.contains("paseo_shadow_observations SET seq")
            });
            // Alone, and with the damage some places further: often in the same row.
            let mut cases: Vec<Vec<&(String, String)>> = damages.iter().map(|d| vec![d]).collect();
            let far = damages.iter().zip(damages.iter().skip(7)).step_by(3);
            cases.extend(
                far.filter(|(a, b)| !kind(a).0 && !kind(b).0)
                    .map(|(a, b)| vec![a, b]),
            );
            let counts = [const { AtomicUsize::new(0) }; 2];
            let failed = sweep(&cases, |sqls| {
                let nobody = sqls.iter().any(|d| kind(d).0);
                let word = sqls.iter().any(|d| kind(d).1);
                one(begin(), sqls, nobody, word, &control, ask, &counts).map_err(|e| {
                    format!("{:?}: {e}", sqls.iter().map(|d| &d.1).collect::<Vec<_>>())
                })
            });
            println!("{} cases; marked, refused: {counts:?}", cases.len());
            assert!(failed.is_empty(), "{}: {failed:#?}", failed.len());
            let [marked, refused] = counts.map(AtomicUsize::into_inner);
            assert!(marked > 40 && refused > 10, "{marked} {refused}");
        }

        fn kernel(h: H) -> Result<Got, String> {
            Ok(healthy(h)?.0)
        }

        fn windows(mut h: H) -> Result<Vec<String>, String> {
            Ok(people(&mut h).0)
        }

        /// A part that no query asks for: the list went on with the next item and gave the
        /// last one twice.
        #[test]
        fn a_hand_back_with_an_unknown_part_is_not_listed() {
            let h = handed_back();
            let sql =
                "UPDATE paseo_handback_items SET part = 'x' WHERE part = 'deliveries' AND seq = 1";
            assert_eq!(raw(&h).execute(sql, []).unwrap(), 1);
            let mut h = h.restart().unwrap();
            let sql = "SELECT json_extract(CAST(result AS TEXT), '$.handback_id')
                 FROM operations WHERE operation_id = 'op-commit'";
            let id: String = raw(&h).query_row(sql, [], |r| r.get(0)).unwrap();
            let p = json!({"swarm_id": BAD, "handback_id": id, "part": "deliveries"});
            let r = call(&mut h, "operator", "paseo.swarm.handback.get", &p);
            assert_eq!(r.code(), Some("corrupt_store"));
            assert!(h.service.is_served(&BAD.parse().unwrap()));
        }

        #[test]
        fn beside_a_drain() {
            everything(to_native, kernel);
        }

        #[test]
        fn beside_an_upgrade() {
            everything(to_kernel, kernel);
        }

        #[test]
        fn beside_a_hand_back() {
            everything(handed_back, kernel);
        }

        #[test]
        fn beside_launches() {
            everything(launched, kernel);
        }

        #[test]
        fn beside_comparison_windows() {
            everything(|| native(None), windows);
        }
    }

    mod native_and_login {
        use super::*;

        const SHADOW: [(&str, &str); 7] = [
            ("paseo_shadow_windows", "swarm_id"),
            ("paseo_shadow_observations", "window_id"),
            ("paseo_shadow_attempts", "window_id"),
            ("paseo_shadow_captures", "window_id"),
            ("paseo_shadow_lineage", "window_id"),
            ("paseo_shadow_gaps", "window_id"),
            ("paseo_shadow_aggregates", "window_id"),
        ];

        fn stage(n: u64, attempt: &str, stage: &str, outcome: &str, data: &Value) -> Value {
            json!({"observation_id": format!("o{n}"), "observed_at": NOW,
                "capture": {"run_id": "r", "ordinal": n}, "kind": "stage",
                "attempt_id": attempt, "operation": "capped_send", "stage": stage,
                "policy_revision": 1, "native": {"outcome": outcome}, "data": data})
        }

        /// One new attempt, one that `begun` has begun, and one fact.
        fn observations(n: u64) -> Value {
            let queued = json!({"provider": "codex", "deadline_ms": NOW + 600_000,
                "delivery_ref": "d"});
            json!([stage(n, &format!("new{n}"), "submit", "allow", &json!({})),
                stage(n.wrapping_add(1), &format!("open{n}"), "enqueue", "queued", &queued),
                {"observation_id": format!("o{}", n.wrapping_add(2)), "observed_at": NOW,
                    "capture": {"run_id": "r", "ordinal": n.wrapping_add(2)}, "kind": "fact",
                    "fact": "session_bound", "data": {"member_id": "alice", "agent_ref": "ag",
                        "provider": "codex", "generation": 1}}])
        }

        fn open(swarm: &str, operation: &str) -> Value {
            json!({"swarm_id": swarm, "observer": WATCHER, "operation_id": operation,
                "policy_revision": 1, "control_revision": 1, "mode_revision": 0,
                "trust": {"host": "sandboxed", "operator_approved_baseline": true,
                    "members_sandboxed": true}})
        }

        /// Both Swarms were never switched, and each has one open window that has recorded something.
        pub(super) fn native(limits: Option<(u64, u64)>) -> H {
            let h = harness();
            super::never_switched(&h, "%");
            raw(&h)
                .execute_batch(
                    "DELETE FROM paseo_shadow_attempts; DELETE FROM paseo_shadow_windows;",
                )
                .unwrap();
            let mut h = h
                .restart_with(|c| {
                    if let Some((window, kernel)) = limits {
                        c.shadow.per_window = window;
                        c.shadow.per_kernel = kernel;
                    }
                })
                .unwrap();
            for swarm in [BAD, GOOD] {
                let r = call(
                    &mut h,
                    "operator",
                    "paseo.shadow.window.open",
                    &open(swarm, swarm),
                );
                let window = ok(&r)["window_id"].as_str().unwrap().to_owned();
                if limits.is_none() {
                    let items = json!([
                        stage(1, "open4", "submit", "allow", &json!({})),
                        stage(2, "open10", "submit", "allow", &json!({})),
                        stage(3, "open20", "submit", "allow", &json!({}))
                    ]);
                    let r = submit(&mut h, &window, items);
                    assert_eq!(statuses(&r), ["recorded"; 3], "{r}");
                    let r = submit(&mut h, &window, observations(4));
                    assert_eq!(statuses(&r), ["recorded"; 3], "{r}");
                    // A generated member: its row in the lineage of the window.
                    let mut spawn = stage(
                        7,
                        "spawn",
                        "submit",
                        "allow",
                        &json!({
                        "parent_member_id": "lead", "provider": "codex",
                        "requested_grants": [{"capability": "team.message", "scope": "*"}],
                        "proposal_ref": "p", "new_member_id": "m1"}),
                    );
                    spawn["operation"] = json!("spawn");
                    let r = submit(&mut h, &window, json!([spawn]));
                    assert_eq!(statuses(&r), ["recorded"], "{r}");
                    let p = json!({"window_id": window, "gap_id": "g", "reason": "restart",
                        "count": 1, "from": NOW, "to": NOW});
                    ok(&call(&mut h, "observer", "paseo.shadow.gap", &p));
                }
                // The IDs that the sweeps know.
                let db = raw(&h);
                for (table, _) in SHADOW {
                    let sql = format!("UPDATE {table} SET window_id = ?1 WHERE window_id = ?2");
                    db.execute(&sql, [&id("win", swarm, 1), &window]).unwrap();
                }
                let sql = "UPDATE paseo_shadow_observations
                     SET body = CAST(replace(CAST(body AS TEXT), ?2, ?1) AS BLOB)";
                db.execute(sql, [&id("win", swarm, 1), &window]).unwrap();
            }
            // Nothing of `BAD` is theirs from here on.
            raw(&h)
                .execute_batch(&format!(
                    "DELETE FROM grants WHERE swarm_id = '{BAD}';
                     UPDATE deliveries SET holder = NULL, holder_attach_epoch = NULL, holder_driver_epoch = NULL, lease_open = 0,
                 terminal_at = iif(state = 'dispatching', 1, terminal_at),
                 state = iif(state = 'dispatching', 'failed', state)
                       WHERE swarm = '{BAD}';
                     UPDATE intents SET lease_attach_epoch = NULL, lease_driver = NULL,
                         lease_driver_epoch = NULL, lease_idempotent = NULL
                       WHERE swarm_id = '{BAD}'"
                ))
                .unwrap();
            h.restart().unwrap()
        }

        fn submit(h: &mut H, window: &str, items: Value) -> String {
            let p = json!({"window_id": window, "observations": items});
            let mut c = caller_of(h, "observer", true);
            c.credential_epoch = Some(1);
            answer(h, &c, "paseo.shadow.submit", &p).0
        }

        /// The status of each item of `paseo.shadow.submit`, with its reason.
        fn statuses(answer: &str) -> Vec<String> {
            let v: Value = serde_json::from_str(answer).unwrap();
            let Some(all) = v["result"]["results"].as_array() else {
                return vec![v["error"]["code"].to_string()];
            };
            all.iter()
                .map(|r| {
                    let reason = r["reason"].as_str().map(|r| format!(" {r}"));
                    format!(
                        "{}{}",
                        r["status"].as_str().unwrap(),
                        reason.unwrap_or_default()
                    )
                })
                .collect()
        }

        /// The people of `GOOD` send every `shadow.*` method, before and after a timer pass:
        /// their answers, and what a request logged.
        pub(super) fn people(h: &mut H) -> (Vec<String>, Vec<String>) {
            let window = id("win", GOOD, 1);
            let of = json!({"swarm_id": GOOD, "window_id": window});
            let (mut answers, mut lines) = (Vec::new(), Vec::new());
            let mut ask = |h: &mut H, who: &str, method: &str, p: &Value| {
                let mut c = caller_of(h, who, false);
                c.credential_epoch = Some(1);
                let (raw, notes, _) = answer(h, &c, method, p);
                lines.extend(notes);
                answers.push(format!("{method} {raw}"));
                raw
            };
            let mut n = 10;
            for pass in ["1", "2"] {
                let items = json!({"window_id": window, "observations": observations(n)});
                ask(h, "observer", "paseo.shadow.submit", &items);
                n = 20;
                let p = json!({"window_id": window, "gap_id": pass, "reason": "restart",
                    "count": 1, "from": NOW, "to": NOW});
                ask(h, "observer", "paseo.shadow.gap", &p);
                for method in ["paseo.shadow.report", "paseo.shadow.stages"] {
                    ask(h, "operator", method, &of);
                }
                for method in ["paseo.shadow.windows", "paseo.swarm.mode.get"] {
                    ask(h, "operator", method, &json!({"swarm_id": GOOD}));
                }
                if pass == "1" {
                    h.tick().unwrap();
                    h.service.take_notes();
                }
            }
            let p = json!({"window_id": window, "operation_id": "c", "reason": "r"});
            ask(h, "operator", "paseo.shadow.window.close", &p);
            let raw = ask(
                h,
                "operator",
                "paseo.shadow.window.open",
                &open(GOOD, "again"),
            );
            let v: Value = serde_json::from_str(&raw).unwrap();
            let new = v["result"]["window_id"]
                .as_str()
                .unwrap_or("none")
                .to_owned();
            let items = json!({"window_id": new, "observations": observations(30)});
            ask(h, "observer", "paseo.shadow.submit", &items);
            let p = json!({"window_id": window, "operation_id": "d"});
            ask(h, "operator", "paseo.shadow.window.discard", &p);
            for a in &mut answers {
                *a = a.replace(&new, "NEW");
            }
            (answers, lines)
        }

        /// The numbers of the rows of a comparison are shared by all Swarms. One that stands
        /// right below the end of what the kernel gives out moves nobody else past it.
        #[test]
        fn the_last_sound_row_number_leaves_the_others_theirs() {
            let (want, _) = people(&mut native(None));
            for seq in [(1_i64 << 52) - 2, (1 << 52) - 1, 1 << 52, (1 << 53) - 1] {
                let mut h = native(None);
                let sql =
                    "UPDATE paseo_shadow_observations SET seq = ?1 WHERE seq = (SELECT max(seq)
                    FROM paseo_shadow_observations WHERE window_id = ?2)";
                let of = rusqlite::params![seq, id("win", BAD, 1)];
                assert_eq!(raw(&h).execute(sql, of).unwrap(), 1);
                let (got, lines) = people(&mut h);
                assert!(lines.is_empty(), "{seq}: {lines:?}");
                assert_eq!(got.len(), want.len());
                for (g, w) in got.iter().zip(&want) {
                    assert_eq!(g, w, "{seq}");
                }
                let mut h = h.restart().unwrap();
                let notes = h.service.take_notes();
                assert!(!notes.iter().any(|n| n.contains(GOOD)), "{seq}: {notes:?}");
            }
        }

        /// Whatever one stored value of a `native` Swarm is, the people of the other one get
        /// the same answers, and no request of theirs marks or names it.
        fn native_part(n: usize) {
            let mut control = native(None);
            let (want, lines) = people(&mut control);
            assert!(lines.is_empty(), "{lines:?}");
            assert_eq!(people(&mut native(None)).0, want, "two sound runs differ");
            for a in &want {
                assert!(a.contains("\"result\""), "{a}");
                let failed = a.starts_with("paseo.shadow.submit") && a.contains("reason");
                assert!(!failed, "{a}");
            }
            let mut tables = SHADOW.to_vec();
            tables.extend([
                ("swarm_authority", "swarm_id"),
                ("paseo_swarms", "swarm_id"),
                ("policies", "swarm_id"),
                ("swarms", "swarm_id"),
            ]);
            let mut values = VALUES.to_vec();
            // The numbers next to the limits of a count.
            values.extend(["-1", "9007199254740992"]);
            let mut damages = every_damage(&native(None), &tables, &values);
            // The row number is shared by all Swarms: a new row of `GOOD` gets the next one,
            // which it cannot read back. Open until DAMAGE-CONTAIN step 2b (N1, Lead #547).
            damages.retain(|d| !d.contains("paseo_shadow_observations SET seq"));
            assert!(damages.len() > 500, "{}", damages.len());
            let mut i = 0_usize;
            damages.retain(|_| {
                i = i.wrapping_add(1);
                i % 2 == n
            });
            let failed = sweep(&damages, |sql| {
                let mut h = native(None);
                raw(&h).execute(sql, []).unwrap();
                let (got, lines) = people(&mut h);
                if lines.iter().any(|l| l.contains(BAD))
                    || !h.service.is_served(&GOOD.parse().unwrap())
                {
                    return Err(format!("{sql}: {lines:?}"));
                }
                match got.iter().zip(&want).find(|(g, w)| g != w) {
                    Some((g, _)) => Err(format!(
                        "{sql}: {}",
                        g.chars().take(300).collect::<String>()
                    )),
                    None => Ok(()),
                }
            });
            assert!(
                failed.is_empty(),
                "{} of {}: {failed:#?}",
                failed.len(),
                damages.len()
            );
        }

        #[test]
        fn no_stored_value_of_a_native_swarm_reaches_another_0() {
            native_part(0);
        }

        #[test]
        fn no_stored_value_of_a_native_swarm_reaches_another_1() {
            native_part(1);
        }

        /// What a window of `BAD` takes from the limit of the kernel (Lead #541): a readable
        /// count at most what one window may have, and nothing when it is no count or its
        /// Swarm is marked. The limits: 3 for a window, 5 for the kernel.
        #[test]
        fn a_foreign_count_takes_at_most_one_window() {
            // The count, and how many of 4 new observations `GOOD` may still record.
            for (count, marked, left) in [
                ("0", false, 3),
                ("2", false, 3),
                ("3", false, 2),
                ("4", false, 2),
                ("5000000", false, 2),
                ("9007199254740991", false, 2),
                ("9007199254740992", false, 3),
                ("9223372036854775807", false, 3),
                ("-1", false, 3),
                ("-9223372036854775808", false, 3),
                ("3", true, 3),
                ("5000000", true, 3),
            ] {
                let case = format!("{count} {marked}");
                let mut h = native(Some((3, 5)));
                let sql = format!(
                    "UPDATE paseo_shadow_windows SET observations = {count} WHERE swarm_id = ?1"
                );
                assert_eq!(raw(&h).execute(&sql, [BAD]).unwrap(), 1);
                if marked {
                    // Met by a request of its own operator.
                    let sql = "UPDATE swarm_authority SET authority = 'x' WHERE swarm_id = ?1";
                    assert_eq!(raw(&h).execute(sql, [BAD]).unwrap(), 1);
                    call(
                        &mut h,
                        "operator",
                        "paseo.swarm.mode.get",
                        &json!({"swarm_id": BAD}),
                    );
                    assert!(!h.service.is_served(&BAD.parse().unwrap()), "{case}");
                }
                let items =
                    (1..=4).map(|n| stage(n, &format!("a{n}"), "submit", "allow", &json!({})));
                let r = submit(&mut h, &id("win", GOOD, 1), items.collect());
                let mut want = vec!["recorded".to_owned(); left];
                want.resize(4, "dropped store_full".to_owned());
                assert_eq!(statuses(&r), want, "{case}: {r}");
                assert_eq!(
                    h.service.is_served(&BAD.parse().unwrap()),
                    !marked,
                    "{case}"
                );
                assert!(h.service.take_notes().is_empty(), "{case}");
            }
        }

        /// The token of `cred_…3` of `BAD`, whose row says `state`.
        const TOKEN: [u8; 32] = [7; 32];

        fn login(h: &mut H, token: &[u8; 32]) -> bool {
            use swarm_kernel_proto::preauth::TokenVerifier;
            use swarm_kernel_server::auth::PrincipalVerifier;
            let now = h.service.observe_wall();
            let verifier = PrincipalVerifier::new(h.service.store()).at(now);
            let known = verifier.verify(token).is_some();
            let (epoch, expired) = (verifier.epoch(), verifier.expired());
            if let Some(id) = expired {
                h.service.record_expiry(&id, now);
            }
            // The transport reads the state of the member before it answers.
            known && {
                let mut c = caller_of(h, "session", true);
                c.credential_epoch = epoch;
                h.service.login_current(&c)
            }
        }

        fn with_token(state: &str) -> H {
            let h = harness();
            let (at, cause) = match state {
                "revoked" => ("1000", "'revoked'"),
                "expired" => ("1000", "NULL"),
                _ => ("NULL", "NULL"),
            };
            // `late` is live, and its time is over.
            let (stored, expires) = if state == "late" {
                ("live", NOW)
            } else {
                (state, NOW + 90_000_000)
            };
            let issued = NOW - 1000;
            let sql = format!(
                "UPDATE credentials SET state = '{stored}', state_at = {at}, end_cause = {cause},
                   issued_at = {issued},
                   expires_at = {expires}, token_hash = ?1 WHERE credential_id = ?2"
            );
            let hash = swarm_kernel_server::auth::token_hash(&TOKEN);
            let args = rusqlite::params![&hash[..], id("cred", BAD, 3)];
            assert_eq!(raw(&h).execute(&sql, args).unwrap(), 1);
            h
        }

        /// A login meets damage in any row that it reads, with a token that is live, ended or
        /// known to nobody. It marks no Swarm and names none; the tokens of `GOOD` and what
        /// the timer finds by itself stay as they are.
        fn logins(states: &[&str]) {
            let refused = AtomicUsize::new(0);
            let named = Mutex::new(std::collections::BTreeSet::new());
            for &state in states {
                let stored = if state == "unknown" { "live" } else { state };
                let token = if state == "unknown" { [8; 32] } else { TOKEN };
                let mut h = with_token(stored);
                assert_eq!(login(&mut h, &token), state == "live", "{state}");
                h.service.tick().unwrap();
                assert!(h.service.is_served(&BAD.parse().unwrap()), "{state}");
                assert!(h.service.take_notes().is_empty(), "{state}");

                let mut tables = vec![("credentials", "swarm_id")];
                if state == "live" {
                    tables.extend([
                        ("sessions", "swarm_id"),
                        ("lineage", "swarm_id"),
                        ("policies", "swarm_id"),
                        ("swarm_authority", "swarm_id"),
                        ("paseo_swarms", "swarm_id"),
                        ("swarms", "swarm_id"),
                    ]);
                }
                let mut values = VALUES.to_vec();
                values.extend(["-1", "''"]);
                let mut damages = every_damage(&with_token(stored), &tables, &values);
                // Another token is no damage.
                damages.retain(|d| !d.contains("SET token_hash"));
                let failed = sweep(&damages, |sql| {
                    let mut h = with_token(stored);
                    raw(&h).execute(sql, []).unwrap();
                    // Takes up whatever was met so far, before the timer reads.
                    let after = |h: &mut H| {
                        let c = caller_of(h, "operator", false);
                        let (raw, notes, _) =
                            answer(h, &c, "swarm.status", &json!({"swarm_id": GOOD}));
                        assert!(raw.contains("\"result\""), "{raw}");
                        (h.service.is_served(&BAD.parse().unwrap()), notes)
                    };
                    let (control, lines) = after(&mut h);
                    if !login(&mut h, &token) {
                        refused.fetch_add(1, Ordering::Relaxed);
                    }
                    let (served, notes) = after(&mut h);
                    if served != control || notes.iter().any(|n| n.contains(BAD)) {
                        return Err(format!("{state} {sql}: served {served}, {notes:?}"));
                    }
                    if !lines.is_empty() || notes.len() > 1 {
                        return Err(format!("{state} {sql}: {notes:?}"));
                    }
                    named.lock().unwrap().extend(notes);
                    Ok(())
                });
                assert!(failed.is_empty(), "{state} {}: {failed:#?}", failed.len());
            }
            println!(
                "{} refused; {:#?}",
                refused.into_inner(),
                named.into_inner().unwrap()
            );
        }

        #[test]
        fn a_login_with_a_live_token_marks_no_swarm() {
            logins(&["live"]);
        }

        #[test]
        fn a_login_with_any_other_token_marks_no_swarm() {
            logins(&["revoked", "expired", "late", "unknown"]);
        }

        /// One log line for the kind of row, however often somebody logs in. The operator of
        /// the Swarm who revokes a live one still meets the row, and that marks the Swarm.
        #[test]
        fn a_damaged_login_is_logged_once() {
            for state in ["live", "revoked", "expired"] {
                let mut h = with_token(state);
                let sql = "UPDATE credentials SET epoch = -1 WHERE credential_id = ?1";
                assert_eq!(raw(&h).execute(sql, [id("cred", BAD, 3)]).unwrap(), 1);
                let mut lines = Vec::new();
                for _ in 0..3 {
                    assert!(!login(&mut h, &TOKEN), "{state}");
                    // The timer would meet a live one itself: its epoch ends it, and damage
                    // ends no credential. A request for the other Swarm takes the note up.
                    if state == "live" {
                        let c = caller_of(&h, "operator", false);
                        let p = json!({"swarm_id": GOOD});
                        lines.extend(answer(&mut h, &c, "swarm.status", &p).1);
                    } else {
                        h.tick().unwrap();
                        lines.extend(h.service.take_notes());
                    }
                }
                assert_eq!(lines.len(), 1, "{state}: {lines:?}");
                assert!(
                    lines[0].contains("credential") && !lines[0].contains(BAD),
                    "{lines:?}"
                );
                assert!(!lines[0].contains("names no swarm"), "{lines:?}");
                assert!(h.service.is_served(&BAD.parse().unwrap()), "{state}");
                let c = caller_of(&h, "operator", true);
                let p = json!({"swarm_id": BAD, "credential_id": id("cred", BAD, 3)});
                let (raw, notes, _) = answer(&mut h, &c, "session.credential.revoke", &p);
                let marked = !h.service.is_served(&BAD.parse().unwrap());
                assert_eq!(
                    (marked, notes.len()),
                    (state == "live", usize::from(marked)),
                    "{raw}"
                );
            }
        }
    }

    /// What a start compares beyond the rules of the columns (SPEC §15.11,
    /// DAMAGE-CONTAIN-2A-FIX): a value that breaks no `CHECK` and still changes whose a row
    /// is, what somebody may do, or a number that the kernel gives.
    mod start_rules {
        use super::start::tables;
        use super::*;
        use std::sync::Arc;
        use swarm_kernel_core::credential::TTL_MAX_MS;
        use swarm_kernel_core::ids::NodeId;
        use swarm_kernel_core::traits::{DamageStore as _, NoFaults, PrincipalStore, StoreError};
        use swarm_kernel_server::Service;
        use swarm_kernel_store::{OpenError, points};
        use swarm_kernel_testkit::fakes::{Failpoints, SeededRandom};

        const DAY: u64 = 86_400_000;

        /// A Swarm ID in the right form that the ledger does not have.
        const PHANTOM: &str = "swarm_3123456789ABCDEFGHJKMNPQRS";

        pub(super) fn served(h: &H, swarm: &str) -> bool {
            h.service.is_served(&swarm.parse().unwrap())
        }

        pub(super) fn change(h: &H, sql: &str) {
            assert!(raw(h).execute(sql, []).unwrap() > 0, "{sql}");
        }

        /// The log lines of the check at start.
        fn notes(h: &H) -> Result<Vec<String>, OpenError> {
            let dir = h.service.store().dir().unwrap();
            SqliteStore::open_to_serve(dir, Arc::new(NoFaults)).map(|mut s| s.take_start_notes())
        }

        #[track_caller]
        fn refused(h: H, what: &str) {
            assert_eq!(notes(&h), Err(OpenError::Corrupt), "{what}");
            assert!(h.restart().is_err(), "{what}");
        }

        /// The start marks `BAD`, and only it. A note may say which rows of `BAD` it is about.
        #[track_caller]
        pub(super) fn marked(h: H, kind: &str) -> H {
            let bad = format!("swarm {BAD}: ");
            let notes = notes(&h).unwrap();
            assert!(notes.iter().all(|n| n.starts_with(&bad)), "{notes:?}");
            let mut h = h.restart().unwrap();
            assert!(!served(&h, BAD) && served(&h, GOOD), "{kind}");
            let lines = h.service.take_notes();
            assert_eq!(lines.len(), 1, "{lines:?}");
            let line = format!("swarm {BAD}: a stored {kind} row is damaged");
            assert!(lines[0].starts_with(&line), "{lines:?}");
            h
        }

        fn attach(worker: u64) -> Value {
            json!({"swarm_id": GOOD, "worker_generation": worker, "binding_kinds": ["paseo"],
                "operation_id": format!("w{worker}")})
        }

        fn world() -> H {
            harness()
        }

        /// A row whose Swarm is gone is found by no query. It refuses the start, whether
        /// the row is sound otherwise or not, and whether its Swarm is unreadable, one that
        /// the ledger does not have, or the right one in another spelling.
        #[test]
        fn a_row_without_a_registered_swarm_refuses_the_start() {
            let mut cases = Vec::new();
            for (table, key) in tables() {
                let whose = match key {
                    "window_id" => id("win", BAD, 1),
                    _ => BAD.to_owned(),
                };
                let phantom = match key {
                    "window_id" => id("win", PHANTOM, 7),
                    _ => PHANTOM.to_owned(),
                };
                for value in ["x".to_owned(), whose.to_lowercase(), phantom] {
                    cases.push(format!(
                        "UPDATE {table} SET {key} = '{value}'
                         WHERE rowid = (SELECT min(rowid) FROM {table} WHERE {key} = '{whose}')"
                    ));
                }
            }
            for (table, column, broken) in [
                ("credentials", "swarm_id", "state = 'livx'"),
                ("deliveries", "swarm", "state = 'x'"),
                ("intents", "swarm_id", "state = 'x'"),
                ("lineage", "swarm_id", "state = 'x'"),
                ("sessions", "swarm_id", "end_reason = 'x'"),
                ("paseo_shadow_windows", "swarm_id", "state = 'x'"),
            ] {
                cases.push(format!(
                    "UPDATE {table} SET {broken}, {column} = '{PHANTOM}' WHERE {column} = '{BAD}'"
                ));
            }
            assert!(cases.len() > 50, "{}", cases.len());
            let failed = sweep(&cases, |sql| {
                let h = world();
                change(&h, sql);
                let refused = notes(&h) == Err(OpenError::Corrupt) && h.restart().is_err();
                refused.then_some(()).ok_or_else(|| sql.clone())
            });
            assert!(failed.is_empty(), "{failed:#?}");
        }

        /// The same through the tables of a switch and of a hand-back.
        #[test]
        fn a_row_below_a_lost_parent_refuses_the_start() {
            for (table, key, parent, world) in [
                (
                    "paseo_switch_manifest",
                    "transition_id",
                    "paseo_swarm_transitions",
                    to_native as fn() -> H,
                ),
                (
                    "paseo_handback_items",
                    "handback_id",
                    "paseo_handbacks",
                    handed_back,
                ),
            ] {
                let any = format!("(SELECT min({key}) FROM {table})");
                for sql in [
                    format!("UPDATE {table} SET {key} = 'x' WHERE {key} = {any}"),
                    format!("UPDATE {parent} SET swarm_id = 'x' WHERE {key} = {any}"),
                    format!("UPDATE {parent} SET swarm_id = '{PHANTOM}' WHERE {key} = {any}"),
                    format!("DELETE FROM {parent} WHERE {key} = {any}"),
                ] {
                    let h = world();
                    change(&h, &sql);
                    refused(h, &sql);
                }
            }
        }

        /// Two windows with one ID, which only a broken index lets happen, leave open whose
        /// the rows below them are.
        #[test]
        fn two_parents_with_one_id_refuse_the_start() {
            let h = harness();
            change(
                &h,
                &format!(
                    "DELETE FROM paseo_shadow_attempts WHERE window_id = '{}'",
                    id("win", GOOD, 1)
                ),
            );
            assert!(notes(&h).is_ok());
            let table: String = raw(&h)
                .query_row(
                    "SELECT sql FROM sqlite_schema WHERE name = 'paseo_shadow_windows'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(table.contains("window_id TEXT PRIMARY KEY"), "{table}");
            let schema = |sql: &str| {
                let db = raw(&h);
                let version: i64 = db
                    .query_row("PRAGMA schema_version", [], |r| r.get(0))
                    .unwrap();
                db.execute_batch(&format!(
                    "PRAGMA writable_schema = ON; {sql}; PRAGMA schema_version = {}",
                    version.wrapping_add(1)
                ))
                .unwrap();
            };
            let index = "name = 'sqlite_autoindex_paseo_shadow_windows_1'";
            let page: i64 = raw(&h)
                .query_row(
                    &format!("SELECT rootpage FROM sqlite_schema WHERE {index}"),
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            // Without its key the table takes the second row.
            schema(&format!(
                "UPDATE sqlite_schema SET sql = replace(sql, 'window_id TEXT PRIMARY KEY',
                     'window_id TEXT') WHERE name = 'paseo_shadow_windows';
                 DELETE FROM sqlite_schema WHERE {index}"
            ));
            change(
                &h,
                &format!(
                    "UPDATE paseo_shadow_windows SET window_id = '{}' WHERE swarm_id = '{GOOD}'",
                    id("win", BAD, 1)
                ),
            );
            schema(&format!(
                "UPDATE sqlite_schema SET sql = replace(sql, 'window_id TEXT',
                     'window_id TEXT PRIMARY KEY') WHERE name = 'paseo_shadow_windows';
                 INSERT INTO sqlite_schema VALUES ('index', 'sqlite_autoindex_paseo_shadow_windows_1',
                     'paseo_shadow_windows', {page}, NULL)"
            ));
            let quick: String = raw(&h)
                .query_row("PRAGMA quick_check", [], |r| r.get(0))
                .unwrap();
            assert_eq!(quick, "ok");
            refused(h, "two windows with one ID");
        }

        /// The fence against an earlier worker stays: before this rule the row was passed
        /// over, and an old worker took the Swarm back.
        #[test]
        fn no_old_worker_takes_a_swarm_back() {
            let mut h = harness();
            ok(&call(&mut h, "driver", "driver.attach", &attach(9)));
            let mut h = h.restart().unwrap();
            let old = call(&mut h, "driver", "driver.attach", &attach(3));
            let old = String::from_utf8_lossy(&old.raw).into_owned();
            assert!(old.contains("stale_worker"), "{old}");
            // The number is in the row that gives the driver the Swarm: both are lost, or none.
            let sql = "UPDATE grants SET swarm_id = 'x' || rowid WHERE attach_epoch > 0";
            change(&h, sql);
            let mut h = h.restart().unwrap();
            let old = call(&mut h, "driver", "driver.attach", &attach(3));
            assert_eq!(old.code(), Some("corrupt_store"));
        }

        /// The number of an attachment comes from `driver_epoch`, and a lease has that of its
        /// attachment. A higher one somewhere says that a row was lost or put back, and an
        /// earlier worker or lease could count again. A grant that a human wrote again says 0,
        /// which fits every row that is settled, and every lease from before is over.
        #[test]
        fn no_number_is_above_the_one_it_came_from() {
            let numbered = || {
                let h = harness();
                raw(&h)
                    .execute_batch(&format!(
                        "UPDATE swarm_authority SET driver_epoch = 5 WHERE swarm_id = '{BAD}';
                         UPDATE grants SET attach_epoch = 5
                           WHERE swarm_id = '{BAD}' AND principal = '{DRV}';
                         UPDATE deliveries SET holder_attach_epoch = 5
                           WHERE swarm = '{BAD}' AND holder_attach_epoch IS NOT NULL;
                         UPDATE intents SET lease_attach_epoch = 5, lease_driver = '{DRV}',
                             lease_driver_epoch = 5, lease_idempotent = 0, lease_epoch = 1
                           WHERE rowid = (SELECT min(rowid) FROM intents WHERE swarm_id = '{BAD}')"
                    ))
                    .unwrap();
                h
            };
            let of = |table: &str, h: &H| -> i64 {
                let sql = format!("SELECT count(*) FROM {table}");
                raw(h).query_row(&sql, [], |r| r.get(0)).unwrap()
            };
            let h = numbered();
            assert!(of("deliveries WHERE holder_attach_epoch = 5", &h) > 0);
            assert!(of("intents WHERE lease_attach_epoch = 5", &h) > 0);
            assert!(served(&h.restart().unwrap(), BAD));
            let grant = format!("WHERE swarm_id = '{BAD}' AND principal = '{DRV}'");
            let epoch = |n: u8| {
                format!("UPDATE swarm_authority SET driver_epoch = {n} WHERE swarm_id = '{BAD}'")
            };
            let no_delivery =
                "UPDATE deliveries SET holder = NULL, holder_attach_epoch = NULL, holder_driver_epoch = NULL, lease_open = 0,
                 terminal_at = iif(state = 'dispatching', 1, terminal_at),
                 state = iif(state = 'dispatching', 'failed', state)";
            let no_intent = "UPDATE intents SET lease_attach_epoch = NULL, lease_driver = NULL,
                lease_driver_epoch = NULL, lease_idempotent = NULL";
            let again = format!(
                "UPDATE grants SET attach_epoch = 0, worker_generation = 0, kinds = '' {grant}"
            );
            for (sql, sound) in [
                (format!("UPDATE grants SET attach_epoch = 6 {grant}"), false),
                // Each kind of row alone tells it.
                (format!("{}; {no_delivery}; {no_intent}", epoch(4)), false),
                (format!("{}; {no_delivery}; {again}", epoch(4)), false),
                (format!("{}; {no_intent}; {again}", epoch(4)), false),
                (
                    format!("UPDATE grants SET attach_epoch = 4 {grant}; {no_delivery}"),
                    false,
                ),
                (
                    format!("UPDATE grants SET attach_epoch = 4 {grant}; {no_intent}"),
                    false,
                ),
                (format!("DELETE FROM grants {grant}; {no_delivery}"), false),
                (format!("DELETE FROM grants {grant}; {no_intent}"), false),
                (again.clone(), true),
                (epoch(9), true),
            ] {
                let h = numbered();
                raw(&h).execute_batch(&sql).unwrap();
                let h = h.restart().unwrap();
                assert_eq!((served(&h, BAD), served(&h, GOOD)), (sound, true), "{sql}");
            }
            // As a human repairs it: no number to write, and the next one is above them all.
            let h = numbered();
            raw(&h).execute_batch(&again).unwrap();
            let mut h = h.restart().unwrap();
            let mut p = attach(1);
            p["swarm_id"] = json!(BAD);
            ok(&call(&mut h, "driver", "driver.attach", &p));
            assert_eq!(of(&format!("grants {grant} AND attach_epoch = 6"), &h), 1);
        }

        /// A grant without a Swarm grants nothing and gives one line. Nobody else is
        /// concerned, unless the ledger says elsewhere that the principal has the Swarm: the
        /// operator of a driver that has it, and a driver that attached to it.
        #[test]
        fn a_grant_without_a_registered_swarm_is_one_line() {
            for value in ["x", PHANTOM] {
                for (who, kind) in [
                    (WATCHER, None),
                    (OP, Some("grant")),
                    (DRV, Some("attachment")),
                ] {
                    let h = harness();
                    change(
                        &h,
                        &format!(
                            "UPDATE grants SET swarm_id = '{value}'
                             WHERE principal = '{who}' AND swarm_id = '{BAD}'"
                        ),
                    );
                    let line = format!(
                        "{who}: a stored grant row is damaged; what rests on it is refused until \
                         it is repaired"
                    );
                    assert_eq!(notes(&h).unwrap(), [line], "{value}");
                    let mut h = h.restart().unwrap();
                    assert_eq!(served(&h, BAD), kind.is_none(), "{who} {value}");
                    assert!(served(&h, GOOD), "{who} {value}");
                    let lines = h.service.take_notes();
                    assert_eq!(lines.len(), usize::from(kind.is_some()), "{lines:?}");
                    for (line, kind) in lines.iter().zip(kind) {
                        assert!(line.contains(&format!("a stored {kind} row")), "{line}");
                    }
                }
            }
        }

        /// An approval may name a Swarm that this kernel never had, because nobody looks it
        /// up. It counts only for the kernel it was given to, so it stops no later start.
        #[test]
        fn an_approval_for_an_unknown_swarm_stops_no_start() {
            for swarm in [PHANTOM, "x"] {
                let h = harness();
                change(
                    &h,
                    &format!(
                        "INSERT INTO operator_grants (grant_id, principal_id, node_id, instance_id,
                             kind, method, used, swarm_id, issued_at, expires_at, facts_digest)
                         VALUES (zeroblob(32), '{OP}', 'n', 'i', 'operation', 'm', 0, '{swarm}', 1, 2,
                             zeroblob(32))"
                    ),
                );
                assert_eq!(notes(&h).unwrap(), Vec::<String>::new());
                let h = h.restart().unwrap();
                assert!(served(&h, BAD) && served(&h, GOOD));
                let sql = "SELECT count(*) FROM operator_grants";
                let left: i64 = raw(&h).query_row(sql, [], |r| r.get(0)).unwrap();
                assert_eq!(left, 0);
            }
        }

        /// A policy that still reads as one but is not what its digest was made of.
        #[test]
        fn a_changed_policy_marks_its_swarm() {
            let mut f = fixture();
            f["policy"]["roles"][0]["grants"] =
                json!([{"capability": "team.message", "scope": ["alice"]}]);
            let control = harness_of(&f).restart().unwrap();
            assert!(served(&control, BAD) && served(&control, GOOD));
            for sql in [
                "policy = CAST(replace(CAST(policy AS TEXT), '\"alice\"]', '\"carol\"]') AS BLOB)",
                "policy_digest = 'sha256:' || lower(hex(zeroblob(32)))",
            ] {
                let h = harness_of(&f);
                let (before, policy): (Vec<u8>, String) = raw(&h)
                    .query_row(
                        "SELECT policy, CAST(policy AS TEXT) FROM policies WHERE swarm_id = ?1",
                        [BAD],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .unwrap();
                assert!(policy.contains("\"alice\"]"), "{policy}");
                change(
                    &h,
                    &format!("UPDATE policies SET {sql} WHERE swarm_id = '{BAD}'"),
                );
                let after: Vec<u8> = raw(&h)
                    .query_row(
                        "SELECT policy FROM policies WHERE swarm_id = ?1",
                        [BAD],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert!(before != after || sql.starts_with("policy_digest"));
                let wire: PolicyWire = serde_json::from_slice(&after).unwrap();
                assert!(wire.to_core().is_ok());
                let mut h = marked(h, "policy");
                let c = caller_of(&h, "session", true);
                for to in ["alice", "carol"] {
                    let p = json!({"to": to, "thread_id": "t", "summary": "s", "body": "b",
                        "idempotency_key": to});
                    let (raw, ..) = answer(&mut h, &c, "message.send", &p);
                    assert!(raw.contains("corrupt_store"), "{raw}");
                }
            }
        }

        /// A credential never lasts longer than the protocol allows: the start marks its
        /// Swarm, and a running kernel refuses the credential.
        #[test]
        fn a_credential_never_outlives_the_longest_lifetime() {
            let max = NOW + TTL_MAX_MS;
            let last = id("cred", BAD, 3);
            for (end, sound) in [(max, true), (max + 1, false), (NOW + (1 << 42), false)] {
                let sql = format!(
                    "UPDATE credentials SET expires_at = {end} WHERE credential_id = '{last}'"
                );
                let info = |h: &mut H| {
                    let c = caller_of(h, "session", true);
                    answer(h, &c, "session.info", &json!({}))
                        .0
                        .contains("\"result\"")
                };
                let mut h = harness();
                assert!(info(&mut h));
                change(&h, &sql);
                assert_eq!(info(&mut h), sound, "{end}");

                let h = harness();
                change(&h, &sql);
                let mut h = if sound {
                    let h = h.restart().unwrap();
                    assert!(served(&h, BAD));
                    h
                } else {
                    marked(h, "credential")
                };
                assert_eq!(info(&mut h), sound, "{end}");
                h.clock.advance(400 * 86_400_000);
                h.tick().unwrap();
                assert!(!info(&mut h), "{end}");
            }
        }

        /// Runs `sql` without the index: while it is not in the schema, a write does not
        /// reach it.
        fn past_index(h: &H, index: &str, sql: &str) {
            let schema = |change: &str| {
                let db = raw(h);
                db.execute_batch("PRAGMA writable_schema = ON").unwrap();
                assert_eq!(db.execute(change, []).unwrap(), 1, "{change}");
                let version: i64 = db
                    .query_row("PRAGMA schema_version", [], |r| r.get(0))
                    .unwrap();
                db.execute_batch(&format!(
                    "PRAGMA schema_version = {}",
                    version.wrapping_add(1)
                ))
                .unwrap();
            };
            let row = "SELECT format('INSERT INTO sqlite_schema VALUES (%Q, %Q, %Q, %d, %Q)',
                           type, name, tbl_name, rootpage, sql)
                       FROM sqlite_schema WHERE name = ?1";
            let back: String = raw(h).query_row(row, [index], |r| r.get(0)).unwrap();
            schema(&format!("DELETE FROM sqlite_schema WHERE name = '{index}'"));
            change(h, sql);
            schema(&back);
        }

        /// The check at start reads the tables. An index that lost a row hides nothing.
        #[test]
        fn a_stale_index_hides_no_unknown_word() {
            for (index, sql) in [
                (
                    "intents_by_state",
                    format!("UPDATE intents SET state = 'pendxng' WHERE swarm_id = '{BAD}'"),
                ),
                (
                    "deliveries_by_state",
                    format!("UPDATE deliveries SET state = 'x' WHERE swarm = '{BAD}' AND seq = 3"),
                ),
            ] {
                let h = harness();
                past_index(&h, index, &sql);
                let found: String = raw(&h)
                    .query_row("PRAGMA integrity_check", [], |r| r.get(0))
                    .unwrap();
                assert!(found.contains(index), "{found}");
                let quick: String = raw(&h)
                    .query_row("PRAGMA quick_check", [], |r| r.get(0))
                    .unwrap();
                assert_eq!(quick, "ok");
                marked(
                    h,
                    if index.starts_with("intents") {
                        "intent"
                    } else {
                        "delivery"
                    },
                );
            }
        }

        /// The same for the pending proposals: the index of them names another row than the
        /// one that waits.
        #[test]
        fn a_stale_index_hides_no_changed_proposal() {
            let h = harness();
            change(
                &h,
                &format!(
                    "UPDATE proposals SET state = 'rejected', decided_at = 1
                         WHERE swarm_id = '{BAD}'"
                ),
            );
            past_index(
                &h,
                "proposals_pending",
                &format!(
                    "UPDATE proposals SET pool = iif(swarm_id = '{BAD}', 'claude', pool),
                         state = iif(swarm_id = '{BAD}', 'pending', 'rejected'),
                         decided_at = iif(swarm_id = '{BAD}', NULL, 1)"
                ),
            );
            let check = |pragma: &str| -> String {
                let sql = format!("PRAGMA {pragma}");
                raw(&h).query_row(&sql, [], |r| r.get(0)).unwrap()
            };
            assert!(check("integrity_check").contains("proposals_pending"));
            assert_eq!(check("quick_check"), "ok");
            marked(h, "proposal");
        }

        /// What the check found counts before the first request, also when the first read or
        /// write after it fails.
        #[test]
        fn a_failed_read_at_start_serves_no_damaged_swarm() {
            for point in [
                points::READ,
                points::AVAILABILITY,
                points::AVAILABILITY_COMMIT,
            ] {
                let mut h = harness();
                h.clock.set_wall(WallMs(NOW - HOUR));
                let first = id("cred", BAD, 1);
                change(
                    &h,
                    &format!("UPDATE credentials SET state = 'x' WHERE credential_id = '{first}'"),
                );
                let dir = h.service.store().dir().unwrap().to_owned();
                let faults = Arc::new(Failpoints::new());
                let store = SqliteStore::open_to_serve(&dir, faults.clone()).unwrap();
                let config = *h.service.config();
                let random = Arc::new(SeededRandom::new(9));
                let mut service =
                    Service::to_serve(store, h.clock.clone(), random, faults.clone(), config)
                        .unwrap();
                faults.arm(point, 1);
                let before = faults.hits(point);
                service.start().unwrap();
                assert!(faults.hits(point) > before, "{point}");
                assert!(!service.is_served(&BAD.parse().unwrap()), "{point}");
                assert!(service.is_served(&GOOD.parse().unwrap()), "{point}");
                let lines = service.take_notes();
                assert!(lines[0].contains("credential row is damaged"), "{lines:?}");
                h.service = service;
                let c = caller_of(&h, "session", true);
                let p = json!({"to": "lead", "thread_id": "t", "summary": "s", "body": "b",
                    "idempotency_key": "k"});
                let (raw, ..) = answer(&mut h, &c, "message.send", &p);
                assert!(raw.contains("corrupt_store"), "{point}: {raw}");
            }
        }

        /// The approval of the proposal that waits in `BAD`, with the digest that the
        /// operator reviewed.
        pub(super) fn reviewed(h: &H) -> Value {
            let p = h.service.store().pending_proposals(&BAD.parse().unwrap());
            let digest = p.unwrap()[0].proposal_digest;
            let digest: String = digest.iter().map(|b| format!("{b:02x}")).collect();
            json!({"swarm_id": BAD, "proposal_id": id("prop", BAD, 1),
                "proposal_digest": format!("sha256:{digest}"), "operation_id": "approve"})
        }

        /// An approval admits exactly what the digest was made of. A changed proposal marks
        /// its Swarm at the start, and in a running kernel when it is approved.
        #[test]
        fn a_changed_proposal_admits_nobody() {
            // The parent may spawn.
            let mut f = fixture();
            f["policy"]["roles"][0]["grants"] = json!([
                {"capability": "team.message", "scope": "*"}, {"capability": "swarm.spawn"}]);
            let all = "'[{\"capability\":\"team.message\",\"scope\":\"*\"},\
                        {\"capability\":\"swarm.spawn\"}]'";
            for set in [
                "",
                &format!("grants = CAST({all} AS BLOB)"),
                "grants = x'7b'",
                "pool = 'claude'",
                "member_id = 'other'",
                "parent_member_id = 'bob'",
                "depth = depth + 1",
                "launch_digest = zeroblob(32)",
                "reasons = 'disabled,disabled'",
                "proposal_digest = zeroblob(32)",
            ] {
                let first = id("prop", BAD, 1);
                let sql = format!("UPDATE proposals SET {set} WHERE proposal_id = '{first}'");
                let mut h = harness_of(&f);
                let p = reviewed(&h);
                approve(&mut h, "member.approve", &p, 1);
                if !set.is_empty() {
                    change(&h, &sql);
                }
                let r = call(&mut h, "operator", "member.approve", &p);
                let sound = set.is_empty();
                let raw_answer = String::from_utf8_lossy(&r.raw);
                assert_eq!(
                    r.code(),
                    (!sound).then_some("corrupt_store"),
                    "{set} {raw_answer}"
                );
                assert_eq!(served(&h, BAD), sound, "{set}");
                assert!(served(&h, GOOD), "{set}");
                let sql_members = "SELECT count(*) FROM lineage WHERE swarm_id = ?1
                                   AND member_id NOT IN ('gone', 'kid')";
                let new: i64 = raw(&h).query_row(sql_members, [BAD], |r| r.get(0)).unwrap();
                assert_eq!(new, i64::from(sound), "{set}");
                if !sound {
                    let h = harness_of(&f);
                    change(&h, &sql);
                    marked(h, "proposal");
                }
                // A closed one gives nothing.
                let h = harness_of(&f);
                change(
                    &h,
                    "UPDATE proposals SET state = 'rejected', decided_at = 1, pool = 'claude'",
                );
                let h = h.restart().unwrap();
                assert!(served(&h, BAD) && served(&h, GOOD));
            }
        }

        /// The check of the proposals at the start fails: the log says so, and the approval
        /// still finds the damage.
        #[test]
        fn a_failed_check_of_proposals_admits_nobody() {
            let h = harness();
            let p = reviewed(&h);
            change(
                &h,
                &format!("UPDATE proposals SET pool = 'claude' WHERE swarm_id = '{BAD}'"),
            );
            let dir = h.service.store().dir().unwrap().to_owned();
            let faults = Arc::new(Failpoints::new());
            let store = SqliteStore::open_to_serve(&dir, faults.clone()).unwrap();
            let config = *h.service.config();
            let mut h = h;
            let random = Arc::new(SeededRandom::new(9));
            h.service =
                Service::to_serve(store, h.clock.clone(), random, faults.clone(), config).unwrap();
            faults.arm(points::READ, 1);
            h.service.start().unwrap();
            let lines = h.service.take_notes();
            assert!(
                lines[0].starts_with("the check of the stored proposals failed"),
                "{lines:?}"
            );
            assert!(served(&h, BAD));
            approve(&mut h, "member.approve", &p, 1);
            let r = call(&mut h, "operator", "member.approve", &p);
            assert_eq!(r.code(), Some("corrupt_store"));
            assert!(!served(&h, BAD) && served(&h, GOOD));
        }

        /// A proposal waits 24 hours and no longer.
        #[test]
        fn a_proposal_never_outlives_its_day() {
            for (end, sound) in [
                (NOW + DAY, true),
                (NOW + DAY + 1, false),
                (NOW, false),
                (NOW + (1 << 42), false),
            ] {
                let sql = format!(
                    "UPDATE proposals SET expires_at = {end} WHERE proposal_id = '{}'",
                    id("prop", BAD, 1)
                );
                let mut h = harness();
                change(&h, &sql);
                let list = json!({"swarm_id": BAD});
                let r = call(&mut h, "operator", "member.proposals", &list);
                assert_eq!(r.code(), (!sound).then_some("corrupt_store"), "{end}");
                let h = harness();
                change(&h, &sql);
                if sound {
                    assert!(served(&h.restart().unwrap(), BAD));
                } else {
                    marked(h, "proposal");
                    // A list reads a settled one too.
                    let h = harness();
                    change(&h, &sql);
                    change(
                        &h,
                        "UPDATE proposals SET state = 'rejected', decided_at = 1",
                    );
                    marked(h, "proposal");
                }
            }
        }

        /// No message waits longer than 7 days after its admission, held or not. One that
        /// is settled waits for nothing.
        #[test]
        fn a_delivery_never_outlives_the_longest_policy() {
            let last = NOW + 7 * DAY;
            for (set, sound) in [
                (format!("expires_at = {last}"), true),
                (format!("expires_at = {}", last + 1), false),
                (format!("expires_at = {}", NOW + (1 << 42)), false),
                (
                    format!("expires_at = {last}, hard_end = {last}, hold = 'released'"),
                    true,
                ),
                (format!("hard_end = {}, hold = 'released'", last + 1), false),
            ] {
                // Every open one; the fifth is settled, and 40 days old.
                for n in 1..=5 {
                    let sql =
                        format!("UPDATE deliveries SET {set} WHERE swarm = '{BAD}' AND seq = {n}");
                    let h = harness();
                    change(&h, &sql);
                    if sound || n == 5 {
                        assert!(served(&h.restart().unwrap(), BAD), "{sql}");
                    } else {
                        marked(h, "delivery");
                    }
                }
            }
            // A sound hard end excuses no later deadline.
            let h = harness();
            change(
                &h,
                &format!(
                    "UPDATE deliveries SET expires_at = {}, hard_end = {last}, hold = 'released'
                     WHERE swarm = '{BAD}' AND seq = 3",
                    last + 1
                ),
            );
            let dir = h.service.store().dir().unwrap();
            let store = SqliteStore::open_to_serve(dir, Arc::new(NoFaults)).unwrap();
            assert_eq!(store.take_damage().len(), 1);
        }

        /// The message counter of a Swarm stands at or above every number that it gave,
        /// wherever the number is kept.
        #[test]
        fn a_message_number_is_given_once() {
            let no_message = format!("DELETE FROM messages WHERE swarm = '{BAD}' AND seq = 5;");
            let no_delivery = format!("DELETE FROM deliveries WHERE swarm = '{BAD}' AND seq = 5;");
            let gone = format!("{no_message} {no_delivery}");
            let kept = format!(
                "INSERT INTO idempotency (swarm, sender, key, fingerprint, node, seq, delivery_id,
                     admitted_at)
                 SELECT swarm, 'lead', 'k', zeroblob(32), node, 5, 'd', 1 FROM seqs
                 WHERE swarm = '{BAD}';"
            );
            let low = |n: u32| format!("UPDATE seqs SET last = {n} WHERE swarm = '{BAD}'");
            for (sql, sound) in [
                (low(5), true),
                (low(4), false),
                (format!("{gone} {}", low(4)), true),
                (format!("{gone} {}", low(3)), false),
                // Each of the two rows alone still tells the number.
                (format!("{no_delivery} {}", low(4)), false),
                (format!("{no_message} {}", low(4)), false),
                (format!("{gone} {kept} {}", low(5)), true),
                (format!("{gone} {kept} {}", low(4)), false),
                (format!("DELETE FROM seqs WHERE swarm = '{BAD}'"), false),
                (
                    format!(
                        "UPDATE seqs SET node = 'node_7123456789ABCDEFGHJKMNPQRS'
                         WHERE swarm = '{BAD}'"
                    ),
                    false,
                ),
            ] {
                let h = harness();
                raw(&h).execute_batch(&sql).unwrap();
                if sound {
                    assert!(served(&h.restart().unwrap(), BAD), "{sql}");
                } else {
                    marked(h, "message counter");
                }
            }
        }

        pub(super) const OP2: &str = "op_3123456789ABCDEFGHJKMNPQRS";
        pub(super) const DRV2: &str = "drv_3123456789ABCDEFGHJKMNPQRS";

        /// A second operator with a driver, and no Swarm.
        pub(super) fn two_operators() -> H {
            once("start_rules::two_operators", || {
                let mut h = harness();
                let store = h.service.store_mut();
                let (op, driver) = (OP2.parse().unwrap(), DRV2.parse().unwrap());
                store
                    .create_principal(PrincipalRef::Operator(op), None, [7; 32], WallMs(NOW))
                    .unwrap();
                store
                    .create_principal(PrincipalRef::Driver(driver), Some(op), [8; 32], WallMs(NOW))
                    .unwrap();
                h
            })
        }

        /// The driver of an attachment is a live one that has the Swarm: a revocation deletes
        /// the attachments and the grants. Under another ID the fence against earlier
        /// workers would be lost.
        #[test]
        fn an_attachment_belongs_to_a_driver_of_its_swarm() {
            let revoked = "UPDATE principals SET revoked = 1, token_hash = NULL";
            for sql in [
                "UPDATE grants SET principal = 'drv_7123456789ABCDEFGHJKMNPQRS'",
                &format!("UPDATE grants SET principal = '{DRV2}'"),
                "UPDATE grants SET principal = 'x'",
            ] {
                let h = two_operators();
                let of = format!("principal = '{DRV}' AND swarm_id = '{BAD}'");
                change(&h, &format!("{sql} WHERE {of}"));
                let mut h = marked(h, "attachment");
                let mut p = attach(3);
                p["swarm_id"] = json!(BAD);
                assert_eq!(
                    call(&mut h, "driver", "driver.attach", &p).code(),
                    Some("corrupt_store")
                );
            }
            // The mark of a revocation without the rest of it.
            let h = harness();
            change(&h, &format!("{revoked} WHERE principal_id = '{DRV}'"));
            let h = h.restart().unwrap();
            assert!(!served(&h, BAD) && !served(&h, GOOD));
            // All of it.
            let mut h = harness();
            h.service
                .revoke_principal(&PrincipalRef::Driver(DRV.parse().unwrap()))
                .unwrap();
            let h = h.restart().unwrap();
            assert!(served(&h, BAD) && served(&h, GOOD));
        }

        /// A driver has only Swarms of its operator, and at most one live operator has a
        /// Swarm: a grant that moved to somebody else gives nothing.
        #[test]
        fn a_moved_grant_marks_its_swarm() {
            let sound = two_operators().restart().unwrap();
            assert!(served(&sound, BAD) && served(&sound, GOOD));
            let grant =
                |who: &str| format!("INSERT INTO grants VALUES ('{who}', '{BAD}', 0, 0, '')");
            for sql in [
                format!(
                    "UPDATE grants SET principal = '{OP2}'
                     WHERE principal = '{OP}' AND swarm_id = '{BAD}'"
                ),
                grant(OP2),
                grant(DRV2),
                format!("DELETE FROM grants WHERE principal = '{OP}' AND swarm_id = '{BAD}'"),
            ] {
                let h = two_operators();
                change(&h, &sql);
                marked(h, "grant");
            }
            // The driver itself moved: neither Swarm is one of its new operator.
            let h = two_operators();
            change(
                &h,
                &format!("UPDATE principals SET operator = '{OP2}' WHERE principal_id = '{DRV}'"),
            );
            let h = h.restart().unwrap();
            assert!(!served(&h, BAD) && !served(&h, GOOD));
            // A revoked operator does not count, and neither does what is under it.
            for who in [OP2, DRV2] {
                let mut h = two_operators();
                h.service
                    .revoke_principal(&PrincipalRef::Operator(OP2.parse().unwrap()))
                    .unwrap();
                change(&h, &grant(who));
                change(
                    &h,
                    &format!(
                        "UPDATE principals SET revoked = 0, token_hash = randomblob(32)
                         WHERE principal_id = '{DRV2}'"
                    ),
                );
                let h = h.restart().unwrap();
                assert!(served(&h, BAD) && served(&h, GOOD), "{who}");
            }
        }

        /// Only a revocation takes the token away. A principal whose mark and token
        /// contradict each other does nothing and gets no new token; revoking it again ends
        /// it.
        #[test]
        fn a_half_revoked_principal_is_damaged() {
            use swarm_kernel_core::traits::WriteFence;
            use swarm_kernel_proto::preauth::TokenVerifier;
            use swarm_kernel_server::auth::{PrincipalVerifier, token_hash};
            let token = token_hash(&[7; 32]);
            for set in ["revoked = 1", "token_hash = NULL"] {
                for (who, waits) in [(OP, 3), (DRV, 4)] {
                    let h = harness();
                    driver_principal(&h);
                    let sql = "UPDATE principals SET token_hash = ?1 WHERE principal_id = ?2";
                    assert_eq!(raw(&h).execute(sql, (&token[..], who)).unwrap(), 1);
                    let verify = |h: &H| {
                        PrincipalVerifier::new(h.service.store())
                            .verify(&[7; 32])
                            .is_some()
                    };
                    assert!(verify(&h));
                    let info = |h: &mut H| {
                        let cred = id("cred", GOOD, waits).parse().unwrap();
                        let mut agent =
                            Caller::session(cred, GOOD.parse().unwrap()).on(ConnectionId(9));
                        agent.credential_epoch = Some(1);
                        h.call(&agent, "session.info", &json!({})).code()
                    };
                    let mut h = h;
                    assert_eq!(info(&mut h), None);
                    change(
                        &h,
                        &format!("UPDATE principals SET {set} WHERE principal_id = '{who}'"),
                    );
                    let line = format!(
                        "{who}: a stored principal row is damaged; what rests on it is refused \
                         until it is repaired"
                    );
                    assert_eq!(notes(&h).unwrap(), [line], "{set}");
                    let mut h = h.restart().unwrap();
                    assert!(served(&h, BAD) && served(&h, GOOD), "{set} {who}");
                    assert!(!verify(&h), "{set} {who}");
                    assert_eq!(info(&mut h), Some("unauthenticated"), "{set} {who}");
                    let whose = if who == OP {
                        PrincipalRef::Operator(OP.parse().unwrap())
                    } else {
                        PrincipalRef::Driver(DRV.parse().unwrap())
                    };
                    let store = h.service.store_mut();
                    // No write of its connections, nor of a driver under a damaged operator.
                    for principal in [whose, PrincipalRef::Driver(DRV.parse().unwrap())] {
                        store.set_write_fence(Some(WriteFence {
                            principal,
                            credential_epoch: Some(1),
                        }));
                        let audit = AuditEvent {
                            kind: "test",
                            detail: String::new(),
                        };
                        let cred = id("cred", GOOD, 3).parse().unwrap();
                        let out = store.expire_credential(&cred, WallMs(NOW), audit);
                        store.set_write_fence(None);
                        assert_eq!(out, Err(StoreError::Revoked), "{set} {who} {principal}");
                    }
                    assert_eq!(
                        store.rotate_principal(&whose, [5; 32], WallMs(NOW)),
                        Err(StoreError::corrupt()),
                        "{set} {who}"
                    );
                    h.service.revoke_principal(&whose).unwrap();
                    let p = h.service.store().principal(&whose).unwrap().unwrap();
                    assert!(p.revoked && p.token_hash.is_none() && p.scopes.is_empty());
                    let left: i64 = raw(&h)
                        .query_row(
                            "SELECT count(*) FROM grants WHERE principal = ?1",
                            [DRV],
                            |r| r.get(0),
                        )
                        .unwrap();
                    assert_eq!(left, 0, "{set} {who}");
                    assert_eq!(notes(&h).unwrap(), Vec::<String>::new());
                }
            }
        }

        /// The keys of `meta` and `counters` are a closed list, and no counter stands below
        /// a number that it gave.
        #[test]
        fn a_lost_key_or_counter_refuses_the_start() {
            for sql in [
                "UPDATE meta SET key = 'node_ie'",
                "UPDATE meta SET value = 'x'",
                "UPDATE meta SET value = lower(value)",
                "DELETE FROM meta",
                "INSERT INTO meta VALUES ('other', 'x')",
                "INSERT INTO counters VALUES ('other', 1)",
                "UPDATE counters SET name = 'admission_ordex' WHERE name = 'admission_order'",
                "UPDATE counters SET name = 'lease_ordex' WHERE name = 'lease_order'",
                "DELETE FROM counters WHERE name = 'admission_order'",
                "DELETE FROM counters WHERE name = 'lease_order'",
                "UPDATE counters SET value =
                   (SELECT max(admission_order) - 1 FROM deliveries) WHERE name = 'admission_order'",
                "UPDATE counters SET value =
                   (SELECT max(position) - 1 FROM lanes) WHERE name = 'lease_order'",
                "UPDATE counters SET value = -1 WHERE name = 'lease_order'",
            ] {
                let h = harness();
                change(&h, sql);
                refused(h, sql);
            }
            // Exactly the highest number is where a counter stands after it gave one.
            let h = harness();
            change(
                &h,
                "UPDATE counters SET value =
                   (SELECT max(admission_order) FROM deliveries) WHERE name = 'admission_order'",
            );
            assert!(h.restart().is_ok());
        }

        /// An offline command that needs the identity makes no second one either.
        #[test]
        fn no_new_identity_beside_a_swarm() {
            for sql in ["UPDATE meta SET key = 'node_ie'", "DELETE FROM meta"] {
                let h = harness();
                let dir = h.service.store().dir().unwrap().to_owned();
                change(&h, sql);
                let mut store = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
                let fresh = NodeId::from_u128(77);
                assert_eq!(store.node_id(fresh), Err(StoreError::corrupt()), "{sql}");
                let count = "SELECT count(*) FROM meta WHERE key = 'node_id'";
                let left: i64 = raw(&h).query_row(count, [], |r| r.get(0)).unwrap();
                assert_eq!(left, 0, "{sql}");
            }
        }
    }

    /// DAMAGE-CONTAIN 2A-FIX-2 (Lead #641): a value that another record of the same ledger
    /// contradicts. F1 to F9 are the findings of the second check (#640). Each change is one
    /// that gave somebody more than before.
    mod evidence {
        use std::sync::Arc;

        use super::start::execute_loose;
        use super::start_rules::{DRV2, change, marked, reviewed, served, two_operators};
        use super::*;
        use swarm_kernel_core::ext_paseo::switch::SwitchStore;
        use swarm_kernel_core::traits::{FaultInjector, InjectedFault};
        use swarm_kernel_server::service::Service;
        use swarm_kernel_store::points;
        use swarm_kernel_testkit::fakes::SeededRandom;

        fn restarted(h: H) -> (bool, bool) {
            let h = h.restart().unwrap();
            (served(&h, BAD), served(&h, GOOD))
        }

        /// `BAD` with a rejected proposal, a failed launch and an acknowledged delivery.
        fn settled() -> H {
            once("evidence::settled", || {
                let h = harness();
                raw(&h)
                    .execute_batch(&format!(
                        "UPDATE proposals SET state = 'rejected', decided_at = {NOW},
                             decided_by = '{OP}' WHERE swarm_id = '{BAD}';
                         UPDATE intents SET state = 'failed', settled_at = {NOW}
                           WHERE swarm_id = '{BAD}';
                         UPDATE deliveries SET state = 'consumed', in_history = 1
                           WHERE swarm = '{BAD}' AND seq = 5"
                    ))
                    .unwrap();
                h
            })
        }

        /// `BAD` with a message that `alice` sent to `lead`.
        fn sent() -> H {
            once("evidence::sent", || {
                let mut h = harness();
                ok(&say(&mut h));
                h
            })
        }

        fn upgraded() -> H {
            once("evidence::upgraded", || {
                let mut h = to_kernel();
                let p = json!({"operation_id": "op-commit", "transition_id": transition(&h)});
                ok(&call(&mut h, "operator", "paseo.swarm.mode.commit", &p));
                h
            })
        }

        type World = fn() -> H;

        const WORLDS: [(&str, World); 7] = [
            ("harness", harness),
            ("settled", settled),
            ("sent", sent),
            ("to_native", to_native),
            ("handed_back", handed_back),
            ("to_kernel", to_kernel),
            ("upgraded", upgraded),
        ];

        #[test]
        fn a_sound_ledger_has_no_contradiction() {
            for (name, world) in WORLDS {
                assert_eq!(restarted(world()), (true, true), "{name}");
            }
        }

        /// A `cleanup` waits for the driver of the session it follows from the beginning.
        #[test]
        fn a_waiting_cleanup_with_its_driver_is_sound() {
            let pin = format!("pin_driver = '{DRV}', pin_kind = 'paseo' WHERE swarm_id = '{BAD}'");
            for (kind, sound) in [("cleanup", true), ("archive", false)] {
                let h = harness();
                change(&h, &format!("UPDATE intents SET kind = '{kind}', {pin}"));
                assert_eq!(restarted(h), (sound, true), "{kind}");
            }
        }

        /// What the reads of a running kernel pass over or meet late (#692).
        #[test]
        fn a_value_outside_its_range_marks_at_the_start() {
            let of = "WHERE swarm_id = $BAD";
            for (set, kind) in [
                ("generation = 0", "intent"),
                ("binding = x'5b5d'", "intent"),
            ] {
                found(harness, &format!("UPDATE intents SET {set} {of}"), kind);
            }
            let sql = "UPDATE paseo_swarm_transitions SET begin_policy_digest = NULL";
            found(to_native, &format!("{sql} {of}"), "transition");
            let sql = "UPDATE paseo_shadow_observations SET seq = -1 WHERE seq =
                (SELECT min(seq) FROM paseo_shadow_observations JOIN paseo_shadow_windows USING (window_id)
                 WHERE swarm_id = $BAD)";
            found(compared, sql, "shadow observation");
        }

        /// Changes the hand-back record of `BAD`. The start keeps it back and serves both Swarms.
        #[track_caller]
        fn keeps_back(h: H, sql: &str) -> H {
            let before = hand_backs(&h);
            assert_eq!(before.len(), 1);
            change(&h, sql);
            let mut h = h.restart().unwrap();
            assert!(served(&h, BAD) && served(&h, GOOD), "{sql}");
            let lines = h.service.take_notes();
            assert_eq!(lines.len(), 1, "{lines:?}");
            assert!(says_kept_back(&lines, "handback"), "{lines:?}");
            let c = caller_of(&h, "operator", true);
            assert!(is_refused(&mut h.service, &c, &before[0]), "{sql}");
            h
        }

        /// Changes one value of `BAD` and expects the mark at the next start.
        #[track_caller]
        fn found(world: fn() -> H, sql: &str, kind: &str) {
            let h = world();
            change(&h, &sql.replace("$BAD", &format!("'{BAD}'")));
            marked(h, kind);
        }

        /// The same, and `read` meets it in the running kernel too.
        #[track_caller]
        fn found_and_met(world: fn() -> H, sql: &str, kind: &str, who: &str, method: &str) {
            found(world, sql, kind);
            let mut h = world();
            let p = json!({"swarm_id": BAD});
            ok(&call(&mut h, who, method, &p));
            change(&h, &sql.replace("$BAD", &format!("'{BAD}'")));
            let r = call(&mut h, who, method, &p);
            assert_eq!(r.code(), Some("corrupt_store"), "{sql}");
            assert!(!served(&h, BAD) && served(&h, GOOD), "{sql}");
        }

        #[test]
        fn f1_a_closed_proposal_stays_closed() {
            for sql in [
                "UPDATE proposals SET state = 'pending' WHERE swarm_id = $BAD",
                "UPDATE proposals SET decided_at = NULL WHERE swarm_id = $BAD",
            ] {
                found_and_met(settled, sql, "proposal", "operator", "member.proposals");
            }
            let sql = "UPDATE proposals SET state = 'approved' WHERE swarm_id = $BAD";
            found_and_met(harness, sql, "proposal", "operator", "member.proposals");
        }

        #[test]
        fn f2_the_authority_is_what_the_last_switch_left() {
            let to = |a: &str| {
                format!("UPDATE swarm_authority SET authority = '{a}' WHERE swarm_id = $BAD")
            };
            found(handed_back, &to("kernel"), "authority");
            found(upgraded, &to("native"), "authority");
            // A Swarm that never switched has the authority of its origin.
            for (authority, sound) in [("native", true), ("kernel", false)] {
                let h = harness();
                never_switched(&h, "%");
                raw(&h)
                    .execute_batch(&format!(
                        "UPDATE swarm_authority SET authority = '{authority}'
                           WHERE swarm_id = '{BAD}'"
                    ))
                    .unwrap();
                assert_eq!(restarted(h), (sound, true), "{authority}");
            }
        }

        /// `BAD` loses `column` in every row of `table` that has it, and the next start marks
        /// it.
        #[track_caller]
        fn lost(world: fn() -> H, table: &str, column: &str, kind: &str) {
            let h = world();
            let owner = if table == "deliveries" {
                "swarm"
            } else {
                "swarm_id"
            };
            let sql = format!(
                "UPDATE {table} SET {column} = NULL
                 WHERE {owner} = '{BAD}' AND {column} IS NOT NULL"
            );
            assert!(super::start::execute_loose(&h, table, &sql), "{sql}");
            assert_eq!(restarted(h), (false, true), "{table}.{column} {kind}");
        }

        /// Every value of a switch, of a hand-back and of a lease that is there once and is not
        /// there later is damage: a row says itself which of them it has.
        #[test]
        fn a_value_that_is_lost_is_not_one_that_never_was() {
            for column in [
                "principal",
                "begin_params",
                "mode_revision",
                "policy_revision",
                "lineage_revision",
                "placement_revision",
                "committed_at",
                "closed_at",
                "begin_policy_digest",
            ] {
                lost(handed_back, "paseo_swarm_transitions", column, "transition");
            }
            for column in [
                "holder",
                "holder_driver_epoch",
                "holder_attach_epoch",
                "domain_driver",
                "domain_kind",
                "domain_handle",
                "lease_session_id",
                "lease_session_epoch",
                "hold",
            ] {
                lost(harness, "deliveries", column, "delivery");
            }
        }

        #[test]
        fn f3_a_session_belongs_to_the_member_of_its_credentials() {
            let bob = session(BAD, "bob");
            let sql = format!("UPDATE sessions SET member = 'x9' WHERE session_id = '{bob}'");
            found(harness, &sql, "session or credential");
            // Whatever the state of the credential.
            let h = harness();
            change(
                &h,
                &format!(
                    "UPDATE credentials SET state = 'expired', state_at = {NOW} WHERE swarm_id = '{BAD}'"
                ),
            );
            assert_eq!(restarted(h), (true, true));
            let sql = format!(
                "UPDATE credentials SET member = 'lead', state = 'expired',
                     state_at = {NOW} WHERE session_id = '{bob}'"
            );
            found(harness, &sql, "session or credential");
        }

        const SENT: &str = "WHERE swarm = $BAD AND (node, seq) IN
            (SELECT node, seq FROM deliveries WHERE delivery_id IN
                (SELECT delivery_id FROM idempotency))";

        #[test]
        fn f4_an_unsettled_message_is_the_admitted_one() {
            for (from, to) in [
                ("\"body\":\"b\"", "\"body\":\"c\""),
                ("\"summary\":\"s\"", "\"summary\":\"t\""),
            ] {
                let sql = format!(
                    "UPDATE messages SET content =
                         CAST(replace(CAST(content AS TEXT), '{from}', '{to}') AS BLOB) {SENT}
                       AND instr(CAST(content AS TEXT), '{from}') > 0"
                );
                found(sent, &sql, "message, delivery or idempotency");
            }
        }

        #[test]
        fn f5_an_unsettled_message_has_its_sender_and_recipient() {
            for set in ["sender = 'bob'", "recipient = 'bob'"] {
                let sql = format!("UPDATE deliveries SET {set} {SENT}");
                found(sent, &sql, "message, delivery or idempotency");
            }
        }

        /// The sender used the key again after the window: what was remembered of the older
        /// message is gone. A settled message is history.
        #[test]
        fn f4_f5_a_message_without_its_second_record_is_sound() {
            let h = sent();
            change(&h, "DELETE FROM idempotency");
            assert_eq!(restarted(h), (true, true));
            let h = sent();
            let sql = format!(
                "UPDATE deliveries SET state = 'expired', terminal_at = {NOW}, sender = 'bob' {SENT}"
            );
            change(&h, &sql.replace("$BAD", &format!("'{BAD}'")));
            assert_eq!(restarted(h), (true, true));
        }

        #[test]
        fn f6_a_settled_delivery_stays_settled() {
            for (world, sql) in [
                (
                    settled as fn() -> H,
                    "UPDATE deliveries SET state = 'queued' WHERE swarm = $BAD AND seq = 5",
                ),
                (
                    harness,
                    "UPDATE deliveries SET state = 'consumed' WHERE swarm = $BAD AND seq = 3",
                ),
            ] {
                found(world, sql, "delivery");
            }
            // The running kernel meets it when it reads the row.
            let mut h = settled();
            change(
                &h,
                &format!(
                    "UPDATE deliveries SET state = 'queued' WHERE swarm = '{BAD}' AND seq = 5"
                ),
            );
            let node = swarm_kernel_testkit::harness::NODE;
            let p = json!({"message_id": {"swarm_id": BAD, "origin_node": node, "origin_seq": 5}});
            let r = call(&mut h, "operator", "message.get", &p);
            assert_eq!(r.code(), Some("corrupt_store"));
            assert!(!served(&h, BAD) && served(&h, GOOD));
        }

        #[test]
        fn f7_a_settled_intent_stays_settled() {
            for (world, sql) in [
                (
                    settled as fn() -> H,
                    "UPDATE intents SET state = 'pending' WHERE swarm_id = $BAD",
                ),
                (
                    harness,
                    "UPDATE intents SET state = 'failed' WHERE swarm_id = $BAD",
                ),
            ] {
                found_and_met(world, sql, "intent", "operator", "intent.list");
            }
        }

        #[test]
        fn f8_a_switch_does_not_end_without_its_time() {
            let sql = "UPDATE paseo_swarm_transitions SET phase = 'aborted'
                       WHERE swarm_id = $BAD AND phase = 'draining_out'";
            found(to_native, sql, "transition");
            // Without its revision a switch would say nothing about the authority.
            for world in [to_native, handed_back] {
                lost(
                    world,
                    "paseo_swarm_transitions",
                    "mode_revision",
                    "transition",
                );
            }
        }

        #[test]
        fn f9_a_closed_switch_stays_closed() {
            for set in [
                "phase = 'draining_out'",
                "committed_at = NULL",
                "phase = 'aborted'",
            ] {
                let sql = format!(
                    "UPDATE paseo_swarm_transitions SET {set}
                     WHERE swarm_id = $BAD AND operation_id = 'op-begin'"
                );
                if set.ends_with("'aborted'") {
                    // Nobody reads an aborted switch again, but it is the one that left `native`.
                    found(handed_back, &sql, "authority");
                } else {
                    let kind = if set.starts_with("phase") {
                        "authority"
                    } else {
                        "transition"
                    };
                    found_and_met(handed_back, &sql, kind, "operator", "paseo.swarm.mode.get");
                }
            }
        }

        /// A hand-back leaves its revision: at 0 the Swarm would look as if nobody had ever
        /// switched it, and the driver would write to it again.
        #[test]
        fn f10_the_revision_is_what_the_last_switch_left() {
            for (world, n) in [
                (handed_back as fn() -> H, "0"),
                (handed_back, "mode_revision - 1"),
                (handed_back, "mode_revision + 1"),
                (upgraded, "0"),
                (harness, "7"),
            ] {
                let sql =
                    format!("UPDATE paseo_swarms SET mode_revision = {n} WHERE swarm_id = $BAD");
                found(world, &sql, "authority");
            }
            // Without its transition the Swarm would have to be as it was registered.
            let h = handed_back();
            raw(&h)
                .execute_batch(&format!(
                    "DELETE FROM paseo_switch_settlements;
                     DELETE FROM paseo_swarm_transitions WHERE swarm_id = '{BAD}'
                       AND operation_id <> 'op-begin';
                     UPDATE paseo_swarm_transitions SET phase = 'aborted', committed_at = NULL
                       WHERE swarm_id = '{BAD}'"
                ))
                .unwrap();
            marked(h, "authority");
        }

        /// Only the driver of a session issues a credential for it, or an operator.
        #[test]
        fn a_credential_is_issued_by_the_driver_of_its_session() {
            let set = |h: &H, by: &str| {
                let sql = "UPDATE credentials SET issued_by = ?1 WHERE swarm_id = ?2";
                assert!(raw(h).execute(sql, [by, BAD]).unwrap() > 0);
            };
            let h = harness();
            set(&h, DRV);
            assert_eq!(restarted(h), (true, true));
            let h = two_operators();
            set(&h, DRV2);
            marked(h, "session or credential");
            let h = two_operators();
            set(&h, DRV);
            let bob = session(BAD, "bob");
            change(
                &h,
                &format!("UPDATE sessions SET driver = '{DRV2}' WHERE session_id = '{bob}'"),
            );
            marked(h, "session or credential");
        }

        /// The pairs within a row that a read refuses are found at the start too.
        #[test]
        fn c1_a_row_that_contradicts_itself_is_found_at_the_start() {
            let bob = session(BAD, "bob");
            for (prepare, sql, kind) in [
                (
                    format!(
                        "UPDATE sessions SET state = 'ended', ended_at = {NOW}, end_reason = 'exited'
                           WHERE session_id = '{bob}'"
                    ),
                    format!("UPDATE sessions SET ended_at = NULL WHERE session_id = '{bob}'"),
                    "session",
                ),
                (
                    String::new(),
                    format!("UPDATE sessions SET replaced_at = 5 WHERE session_id = '{bob}'"),
                    "session",
                ),
                (
                    String::new(),
                    format!(
                        "UPDATE lineage SET state = 'active'
                         WHERE member_id = 'gone' AND swarm_id = '{BAD}'"
                    ),
                    "lineage member",
                ),
                (
                    String::new(),
                    format!("UPDATE paseo_shadow_windows SET state = 'open' WHERE swarm_id = '{BAD}'"),
                    "shadow window",
                ),
                (
                    String::new(),
                    format!("UPDATE paseo_shadow_windows SET closed_at = NULL WHERE swarm_id = '{BAD}'"),
                    "shadow window",
                ),
            ] {
                let h = harness();
                raw(&h).execute_batch(&prepare).unwrap();
                assert_eq!(restarted(h), (true, true), "{prepare}");
                let h = harness();
                raw(&h).execute_batch(&prepare).unwrap();
                change(&h, &sql);
                marked(h, kind);
            }
            let consumed = format!(
                "UPDATE paseo_handbacks SET state = 'consumed', consumed_at = {NOW},
                     consumer_operation_id = 'x',
                     consumer = 'operator:{OP}'"
            );
            let h = handed_back();
            change(&h, &consumed);
            assert_eq!(restarted(h), (true, true));
            let h = handed_back();
            change(&h, &consumed);
            keeps_back(h, "UPDATE paseo_handbacks SET consumed_at = NULL");
        }

        /// The deadline and the direction of an open switch follow from what the operator
        /// asked for.
        #[test]
        fn c2_an_open_switch_is_the_one_that_was_begun() {
            for (world, set) in [
                (to_native as fn() -> H, "drain_deadline = started_at"),
                (to_native, "started_at = started_at + 1"),
                (to_native, "to_authority = 'kernel'"),
                (
                    to_native,
                    "from_authority = 'native', to_authority = 'kernel'",
                ),
                (to_native, "begin_params = x'00'"),
                (to_kernel, "to_authority = 'native'"),
                (to_kernel, "phase = 'draining_out'"),
                // Only the stored request says that this was a switch to `kernel`.
                (
                    to_kernel,
                    "phase = 'draining_out', from_authority = 'kernel', to_authority = 'native'",
                ),
            ] {
                let sql = format!(
                    "UPDATE paseo_swarm_transitions SET {set}
                     WHERE swarm_id = $BAD AND operation_id = 'op-begin'"
                );
                found(world, &sql, "transition");
            }
        }

        /// A flag is 0 or 1. Another number would be read as `true` and decide something.
        #[test]
        fn a_flag_is_nothing_but_0_or_1() {
            for (table, owner, column, kind) in [
                ("deliveries", "swarm", "outcome_unknown", "delivery"),
                ("deliveries", "swarm", "holder_idempotent", "delivery"),
                ("intents", "swarm_id", "outcome_unknown", "intent"),
                ("intents", "swarm_id", "exempt", "intent"),
                (
                    "paseo_shadow_windows",
                    "swarm_id",
                    "baseline_trusted",
                    "shadow window",
                ),
                (
                    "paseo_shadow_windows",
                    "swarm_id",
                    "control_rollback",
                    "shadow window",
                ),
            ] {
                for value in ["2", "-1"] {
                    let sql = format!("UPDATE {table} SET {column} = {value} WHERE {owner} = $BAD");
                    found(harness, &sql, kind);
                }
            }
        }

        /// Only `publish` and `workspace` act for no member (SPEC §14.7).
        #[test]
        fn an_intent_for_a_member_names_it() {
            let sql = "UPDATE intents SET member_id = NULL WHERE swarm_id = $BAD";
            found_and_met(harness, sql, "intent", "operator", "intent.list");
        }

        /// Every operation answered with something, so an empty answer is none that a
        /// repeated request may get. Such a row marks no Swarm.
        #[test]
        fn an_empty_answer_is_not_repeated() {
            let mut h = to_native();
            change(
                &h,
                "UPDATE operations SET result = CAST('{}' AS BLOB) WHERE operation_id = 'op-begin'",
            );
            let sql = "SELECT CAST(begin_params AS TEXT) FROM paseo_swarm_transitions
                       WHERE operation_id = 'op-begin'";
            let p: String = raw(&h).query_row(sql, [], |r| r.get(0)).unwrap();
            let mut p: Value = serde_json::from_str(&p).unwrap();
            // The switch keeps these three beside the request, which may not name them.
            for kept in [
                "expected_lineage_revision",
                "expected_placement_revision",
                "expected_driver_epoch",
            ] {
                assert!(p.as_object_mut().unwrap().remove(kept).is_some());
            }
            let again = |h: &mut H| call(h, "operator", "paseo.swarm.mode.begin", &p);
            assert_eq!(again(&mut h).code(), Some("corrupt_store"));
            let ask = json!({"method": "paseo.swarm.mode.begin", "operation_id": "op-begin"});
            let r = call(&mut h, "operator", "operation.lookup", &ask);
            assert_eq!(r.code(), Some("corrupt_store"));
            assert!(served(&h, BAD) && served(&h, GOOD));
        }

        /// The source of a gap is one of two words.
        #[test]
        fn a_gap_of_an_unknown_source_is_damage() {
            let mut h = compared();
            let sql = "SELECT window_id FROM paseo_shadow_gaps";
            let window: String = raw(&h).query_row(sql, [], |r| r.get(0)).unwrap();
            let report = |h: &mut H| {
                let p = json!({"swarm_id": BAD, "window_id": window});
                call(h, "operator", "paseo.shadow.report", &p)
            };
            ok(&report(&mut h));
            change(&h, "UPDATE paseo_shadow_gaps SET source = 'observex'");
            assert_eq!(report(&mut h).code(), Some("corrupt_store"));
            assert!(!served(&h, BAD) && served(&h, GOOD));
        }

        /// A switch that moved to another Swarm: the one it was begun for would admit
        /// messages again.
        #[test]
        fn f11_a_switch_stays_in_the_swarm_it_was_begun_for() {
            for world in [to_native as fn() -> H, handed_back, to_kernel, upgraded] {
                let h = world();
                change(
                    &h,
                    &format!(
                        "UPDATE paseo_swarm_transitions SET swarm_id = '{GOOD}'
                         WHERE swarm_id = '{BAD}' AND operation_id = 'op-begin'"
                    ),
                );
                // Either ID may be the changed one.
                assert_eq!(restarted(h), (false, false));
            }
        }

        /// The revisions and the operation of a switch are the ones of its request.
        #[test]
        fn f11_a_switch_has_the_revisions_it_was_begun_at() {
            for world in [to_native as fn() -> H, handed_back] {
                for set in [
                    "operation_id = 'op-other'",
                    "mode_revision = mode_revision + 1",
                    "policy_revision = policy_revision + 1",
                    "lineage_revision = lineage_revision + 1",
                    "placement_revision = placement_revision + 1",
                ] {
                    let h = world();
                    change(
                        &h,
                        &format!(
                            "UPDATE paseo_swarm_transitions SET {set}
                             WHERE swarm_id = '{BAD}' AND operation_id = 'op-begin'"
                        ),
                    );
                    assert_eq!(restarted(h), (false, true), "{set}");
                }
            }
        }

        const MANIFEST: &str = "WHERE transition_id IN
            (SELECT transition_id FROM paseo_swarm_transitions WHERE swarm_id = $BAD)";

        /// The manifest of a drain is the one that its begin answered: the commit would not
        /// wait for an item that is missing in it.
        #[test]
        fn f12_the_manifest_of_a_drain_is_the_one_that_was_frozen() {
            let an_intent = "AND kind = 'intent' AND item_ref IN (SELECT min(item_ref)
                FROM paseo_switch_manifest WHERE kind = 'intent')";
            let commit = |h: &mut H| {
                let p = json!({"operation_id": "op-commit", "transition_id": transition(h)});
                call(h, "operator", "paseo.swarm.mode.commit", &p)
            };
            for sql in [
                format!(
                    "UPDATE paseo_switch_manifest SET item_ref = 'int_0A23456789ABCDEFGHJKMNPQRN'
                     {MANIFEST} {an_intent}"
                ),
                format!("DELETE FROM paseo_switch_manifest {MANIFEST} {an_intent}"),
                format!("UPDATE paseo_switch_manifest SET kind = 'message' {MANIFEST} {an_intent}"),
            ] {
                found(to_native, &sql, "manifest item");
                // A running kernel compares it when it commits.
                let mut h = to_native();
                let waits = String::from_utf8(commit(&mut h).raw).unwrap();
                assert!(waits.contains("drain_pending"), "{waits}");
                change(&h, &sql.replace("$BAD", &format!("'{BAD}'")));
                assert_eq!(commit(&mut h).code(), Some("corrupt_store"), "{sql}");
                assert!(!served(&h, BAD) && served(&h, GOOD), "{sql}");
            }
        }

        /// Each drain is compared with its own answer, not with the ones of all others: the
        /// start would take time and memory that grow with the square of the drains.
        #[test]
        fn f12_a_drain_gets_only_its_own_answer() {
            let h = to_native();
            let own = format!(
                "(SELECT transition_id FROM paseo_swarm_transitions WHERE swarm_id = '{BAD}'
                AND phase = 'draining_out')"
            );
            for n in 0..20 {
                change(
                    &h,
                    &format!(
                        "INSERT INTO operations
                    (principal, method, operation_id, params_digest, request_digest,
                    auth_method, grant_id, result, at)
                    SELECT principal, method,
                    'op-more-{n}', params_digest, request_digest, auth_method, grant_id,
                    CAST(replace(CAST(result AS TEXT), {own}, 'trn_{n}') AS BLOB), at
                    FROM operations WHERE operation_id = 'op-begin'"
                    ),
                );
            }
            let drains = h.service.store().drains_at_start().unwrap();
            let bad = drains
                .iter()
                .find(|d| d.swarm == BAD.parse().unwrap())
                .unwrap();
            assert_eq!(bad.answers.len(), 1);
            assert!(bad.answers[0].0);
        }

        /// The answer is found by the request that the switch names and by the switch that
        /// the answer names. Without an answer nothing follows.
        #[test]
        fn f12_the_answer_to_the_begin_is_the_one_of_its_switch() {
            // An answer that names the sound switch of the other Swarm.
            let another = format!(
                "result = CAST(json_set(CAST(result AS TEXT), '$.transition_id',
                     (SELECT transition_id FROM paseo_swarm_transitions
                      WHERE swarm_id = '{GOOD}')) AS BLOB)"
            );
            for set in [
                another.as_str(),
                "result = CAST(replace(CAST(result AS TEXT), '\"manifest_count\":',
                     '\"manifest_count\":1') AS BLOB)",
                "result = CAST(replace(CAST(result AS TEXT), 'trn_', 'trx_') AS BLOB)",
                "operation_id = 'op-other'",
            ] {
                let sql = format!("UPDATE operations SET {set} WHERE operation_id = 'op-begin'");
                let h = to_native();
                change(&h, &sql);
                assert_eq!(restarted(h), (false, true), "{set}");
            }
            let h = to_native();
            change(&h, "DELETE FROM operations WHERE operation_id = 'op-begin'");
            assert_eq!(restarted(h), (true, true));
        }

        /// Fails the `.1`-th read of the ledger; `.0` counts them.
        struct FailRead(AtomicUsize, usize);

        impl FaultInjector for FailRead {
            fn check(&self, point: &'static str) -> Result<(), InjectedFault> {
                if point == points::READ && self.0.fetch_add(1, Ordering::Relaxed) == self.1 {
                    return Err(InjectedFault { point });
                }
                Ok(())
            }
        }

        /// Starts `h` again with one failed read, for each read of the start in turn, and
        /// returns for each whether the start went on and whether it serves all of `BAD`.
        fn failed_reads(h: &H, before: &[String]) -> Vec<(bool, bool)> {
            let c = caller_of(h, "operator", true);
            let dir = h.service.store().dir().unwrap().to_owned();
            (0..)
                .map_while(|n| {
                    // Nothing fails before the start begins to count.
                    let faults = Arc::new(FailRead(AtomicUsize::new(usize::MAX / 2), n));
                    let store = SqliteStore::open_to_serve(&dir, faults.clone()).unwrap();
                    let random = Arc::new(SeededRandom::new(9));
                    let config = *h.service.config();
                    let clock = h.clock.clone();
                    let mut service =
                        Service::to_serve(store, clock, random, faults.clone(), config).unwrap();
                    faults.0.store(0, Ordering::Relaxed);
                    let started = service.start().is_ok();
                    let reads = faults.0.load(Ordering::Relaxed);
                    assert!(service.is_served(&GOOD.parse().unwrap()));
                    let serves = service.is_served(&BAD.parse().unwrap())
                        && !kept_back(&mut service, &c, before);
                    (reads > n).then_some((started, serves))
                })
                .collect()
        }

        const BODY: &str = "UPDATE messages SET content =
            CAST(replace(CAST(content AS TEXT), '\"body\":\"b\"', '\"body\":\"c\"') AS BLOB)
            WHERE instr(CAST(content AS TEXT), '\"body\":\"b\"') > 0 AND swarm = $BAD";

        /// Nothing compares a message or a hand-back again before somebody gets it. One
        /// failed read at the start, whichever it is, serves no changed one.
        #[test]
        fn a_failed_check_serves_nothing_that_nobody_compared() {
            let canonical = "UPDATE paseo_handback_items SET canonical =
                CAST(replace(CAST(canonical AS TEXT), '\"alice\"', '\"bobby\"') AS BLOB)
                WHERE part = 'deliveries'";
            for (world, sql) in [(sent as fn() -> H, BODY), (handed_back, canonical)] {
                let h = world();
                let before = hand_backs(&h);
                change(&h, &sql.replace("$BAD", &format!("'{BAD}'")));
                let starts = failed_reads(&h, &before);
                assert!(starts.len() >= 4, "{starts:?}");
                assert!(starts.iter().all(|s| *s != (true, true)), "{starts:?}");
                // The start is refused for the read that the comparison needs, and goes on
                // without the ones that a later request repeats.
                assert!(starts.iter().any(|s| !s.0), "{starts:?}");
                assert!(starts.iter().any(|s| s.0), "{starts:?}");
            }
        }

        /// A row of one Swarm that does not read hides nothing of the other Swarm.
        #[test]
        fn an_unreadable_row_ends_no_comparison() {
            // Text that is no UTF-8, or no value at all.
            let texts = ["NULL", "CAST(x'ff' AS TEXT)"];
            let rows = [
                ("idempotency", "swarm", "fingerprint", &texts[..1]),
                ("idempotency", "swarm", "sender", &texts),
                ("idempotency", "swarm", "delivery_id", &texts),
                ("deliveries", "swarm", "delivery_id", &texts),
                ("deliveries", "swarm", "sender", &texts),
                ("deliveries", "swarm", "recipient", &texts),
                ("messages", "swarm", "node", &texts),
                ("messages", "swarm", "content", &texts[..1]),
            ];
            for (table, swarm, column, values) in rows {
                for value in values {
                    let mut h = harness();
                    ok(&say(&mut h));
                    ok(&say_in(&mut h, GOOD));
                    change(&h, &BODY.replace("$BAD", &format!("'{BAD}'")));
                    let sql = format!(
                        "UPDATE {table} SET {column} = {value} WHERE rowid =
                         (SELECT max(rowid) FROM {table} WHERE {swarm} = '{GOOD}')"
                    );
                    assert!(execute_loose(&h, table, &sql), "{sql}");
                    assert_eq!(restarted(h), (false, false), "{table}.{column} = {value}");
                }
            }
            // `BAD` misses an item of its manifest, and another row does not read.
            for (table, sql) in [
                ("paseo_switch_manifest", "kind = NULL"),
                ("paseo_switch_manifest", "item_ref = CAST(x'ff' AS TEXT)"),
                ("operations", "result = NULL"),
                ("operations", "principal = CAST(x'ff' AS TEXT)"),
            ] {
                let h = to_native();
                change(
                    &h,
                    &format!(
                        "DELETE FROM paseo_switch_manifest WHERE kind = 'intent' AND transition_id IN
                         (SELECT transition_id FROM paseo_swarm_transitions WHERE swarm_id = '{BAD}')"
                    ),
                );
                let set = format!(
                    "UPDATE {table} SET {sql} WHERE {}",
                    if table == "operations" {
                        "operation_id = 'op-begin'"
                    } else {
                        "(transition_id, item_ref) IN (SELECT transition_id, min(item_ref)
                         FROM paseo_switch_manifest GROUP BY 1 ORDER BY 1 DESC LIMIT 1)"
                    }
                );
                assert!(execute_loose(&h, table, &set), "{set}");
                assert!(!restarted(h).0, "{set}");
            }
        }

        /// The items of a hand-back are the ones its digest was made of. The changed ones
        /// are shown to nobody.
        #[test]
        fn c2_a_hand_back_is_shown_only_as_it_was_written() {
            let (from, to) = ("\"alice\"", "\"bobby\"");
            let h = handed_back();
            let id: String = raw(&h)
                .query_row("SELECT handback_id FROM paseo_handbacks", [], |r| r.get(0))
                .unwrap();
            let mut h = keeps_back(
                h,
                &format!(
                    "UPDATE paseo_handback_items SET canonical =
                         CAST(replace(CAST(canonical AS TEXT), '{from}', '{to}') AS BLOB)
                     WHERE part = 'deliveries' AND instr(CAST(canonical AS TEXT), '{from}') > 0"
                ),
            );
            let p = json!({"swarm_id": BAD, "handback_id": id, "part": "deliveries"});
            let r = call(&mut h, "operator", "paseo.swarm.handback.get", &p);
            assert_eq!(r.code(), Some("corrupt_store"));
            for sql in [
                "UPDATE paseo_handbacks SET digest = 'sha256:' || lower(hex(zeroblob(32)))",
                "UPDATE paseo_handbacks SET deliveries_count = deliveries_count - 1",
                "DELETE FROM paseo_handback_items WHERE part = 'policy'",
            ] {
                keeps_back(handed_back(), sql);
            }
        }

        /// A member that an approval admitted has the parent, the provider and the grants
        /// of its proposal.
        #[test]
        fn c3_a_member_is_the_one_that_was_approved() {
            let approved = || {
                let mut f = fixture();
                f["policy"]["roles"][0]["grants"] = json!([
                    {"capability": "team.message", "scope": "*"}, {"capability": "swarm.spawn"}]);
                let mut h = harness_of(&f);
                let p = reviewed(&h);
                approve(&mut h, "member.approve", &p, 1);
                ok(&call(&mut h, "operator", "member.approve", &p));
                // The stored answer names the member too (`g3_…`).
                change(&h, "DELETE FROM operations WHERE method = 'member.approve'");
                h
            };
            assert_eq!(restarted(approved()), (true, true));
            for set in [
                "parent_member_id = 'lead'",
                "pool = 'claude'",
                "grants = CAST('[{\"capability\":\"swarm.spawn\"}]' AS BLOB)",
                "grants = CAST('null' AS BLOB)",
            ] {
                let h = approved();
                change(
                    &h,
                    &format!("UPDATE lineage SET {set} WHERE member_id = 'asked'"),
                );
                marked(h, "lineage or proposal");
                // The proposal is as good as the member: one of the two is wrong.
                let h = approved();
                change(
                    &h,
                    &format!(
                        "UPDATE proposals SET {set} WHERE proposal_id = '{}'",
                        id("prop", BAD, 1)
                    )
                    .replace("CAST('null' AS BLOB)", "x'5b5d20'"),
                );
                assert!(!restarted(h).0, "{set}");
            }
            // Retention removes the proposal; nothing else says what was approved.
            let h = approved();
            change(&h, "DELETE FROM proposals WHERE state = 'approved'");
            assert_eq!(restarted(h), (true, true));
        }

        /// `asked` was approved and `auto` spawned; both have a session, and `alice` was
        /// reset twice.
        fn launched() -> H {
            once("evidence::launched", || {
                let mut f = fixture();
                f["policy"]["roles"][0]["grants"] = json!([
                    {"capability": "team.message", "scope": "*"}, {"capability": "swarm.spawn"}]);
                f["policy"]["spawn_policy"] = json!({"auto_approve": true, "max_generated_members": 8,
                    "max_depth": 2, "allowed_pools": ["codex"], "out_of_policy": "propose",
                    "rate": {"window_minutes": 10, "max_spawns": 9}});
                let mut h = harness_of(&f);
                let p = reviewed(&h);
                approve(&mut h, "member.approve", &p, 1);
                ok(&call(&mut h, "operator", "member.approve", &p));
                let p = json!({"swarm_id": BAD,
                    "parent": {"session_id": session(BAD, "lead"), "epoch": 1}, "member_id": "auto",
                    "grants": [], "request_digest": digest("aa"), "launch_digest": digest("bb"),
                    "prompt_digest": digest("cc"), "replay_key": "rk-auto", "binding_kind": "paseo", "pool": "codex",
                    "operation_id": "spawn"});
                ok(&call(&mut h, "driver", "member.spawn", &p));
                assert_eq!(bind_all(&mut h, "first"), ["alice", "asked", "auto"]);
                h.clock.advance(1_000);
                let of_alice =
                    "SELECT session_id FROM sessions WHERE member = 'alice' AND epoch = 2";
                let current: String = raw(&h).query_row(of_alice, [], |r| r.get(0)).unwrap();
                let p = json!({"swarm_id": BAD, "member_id": "alice", "replay_key": "again",
                    "expected_session": {"session_id": current, "epoch": 2},
                    "operation_id": "again"});
                ok(&call(&mut h, "operator", "member.reset", &p));
                assert_eq!(bind_all(&mut h, "second"), ["alice"]);
                h
            })
        }

        /// The driver binds every member that an intent asks for.
        fn bind_all(h: &mut H, round: &str) -> Vec<String> {
            let p = json!({"swarm_id": BAD, "max": 8});
            let mut bound = Vec::new();
            for i in ok(&call(h, "driver", "driver.intents", &p))["intents"]
                .as_array()
                .unwrap()
            {
                let kind = i["kind"].as_str().unwrap();
                if !["create", "reset"].contains(&kind) {
                    continue;
                }
                let member = i["member_id"].as_str().unwrap();
                let handle = format!("{round}-{member}");
                let p = json!({"swarm_id": BAD, "member_id": member,
                    "binding": {"kind": "paseo", "handle": handle},
                    "operation_id": handle, "intent_id": i["intent_id"]});
                ok(&call(h, "driver", "session.bind", &p));
                bound.push(member.to_owned());
            }
            bound.sort_unstable();
            bound
        }

        /// A kernel that runs says so in the log when the ID of a hand-back cannot be read, and
        /// `mode.get` says that the record is lost.
        #[test]
        fn a_record_without_a_readable_id_is_in_the_log() {
            let mut h = handed_back();
            change(&h, "UPDATE paseo_handbacks SET handback_id = 'x'");
            let c = caller_of(&h, "operator", true);
            let p = json!({"swarm_id": BAD});
            let (raw, lines, _) = answer(&mut h, &c, "paseo.swarm.mode.get", &p);
            assert!(raw.contains("\"handback_damaged\":true"), "{raw}");
            assert!(says_kept_back(&lines, "handback"), "{lines:?}");
            assert!(served(&h, BAD) && served(&h, GOOD));
        }

        /// A hand-back is of the Swarm, the switch and the ID that its header names. One
        /// that names the other Swarm is kept back, and its operator reads and consumes
        /// nothing of it, whether the kernel started with it or meets it while it runs.
        #[test]
        fn g1_a_hand_back_is_of_the_swarm_that_it_names() {
            let text = |h: &H, column: &str| -> String {
                let sql = format!("SELECT {column} FROM paseo_handbacks");
                raw(h).query_row(&sql, [], |r| r.get(0)).unwrap()
            };
            let ask = |h: &mut H, access: bool, swarm: &str| {
                let (hb, digest) = (text(h, "handback_id"), text(h, "digest"));
                let c = caller_of(h, "operator", access);
                let mut p = json!({"swarm_id": swarm, "handback_id": hb, "part": "deliveries"});
                let get = answer(h, &c, "paseo.swarm.handback.get", &p).0;
                p = json!({"swarm_id": swarm, "handback_id": hb, "handback_digest": digest,
                    "consumer_operation_id": "c"});
                [get, answer(h, &c, "paseo.swarm.handback.consume", &p).0]
            };
            let all = |answers: [String; 2], code: &str| {
                for a in answers {
                    assert!(a.contains(code), "{a}");
                }
            };
            let moved = format!("UPDATE paseo_handbacks SET swarm_id = '{GOOD}'");
            // `BAD` lost its record, and `GOOD` did not get one, whatever its revision is.
            let not_the_last_of_good = |h: &mut H, id: &str| {
                let c = caller_of(h, "operator", true);
                let mut mode = |swarm: &str| {
                    answer(h, &c, "paseo.swarm.mode.get", &json!({"swarm_id": swarm})).0
                };
                let bad = mode(BAD);
                assert!(bad.contains("\"handback_damaged\":true"), "{bad}");
                assert!(!bad.contains("last_handback") && !bad.contains(id), "{bad}");
                let good = mode(GOOD);
                assert!(good.contains("\"result\"") && !good.contains(id), "{good}");
            };

            let h = handed_back();
            change(&h, &moved);
            // The log names both Swarms, and both are served.
            let mut h = h.restart().unwrap();
            let lines = h.service.take_notes();
            for swarm in [BAD, GOOD] {
                assert!(served(&h, swarm), "{swarm}");
                let of = format!("swarm {swarm}: a stored handback row is damaged; that record");
                assert!(lines.iter().any(|l| l.starts_with(&of)), "{lines:?}");
            }
            let id = text(&h, "handback_id");
            not_the_last_of_good(&mut h, &id);
            for access in [false, true] {
                let mut h = handed_back();
                change(&h, &moved);
                if !access {
                    let sql = format!("DELETE FROM grants WHERE swarm_id = '{BAD}'");
                    change(&h, &sql);
                }
                // The log names the other Swarm only when the caller has it.
                let c = caller_of(&h, "operator", access);
                let id = text(&h, "handback_id");
                let p = json!({"swarm_id": GOOD, "handback_id": id, "part": "deliveries"});
                let lines = answer(&mut h, &c, "paseo.swarm.handback.get", &p).1;
                assert_eq!(says_kept_back(&lines, "handback"), access, "{lines:?}");
                all(ask(&mut h, access, GOOD), "corrupt_store");
                assert_eq!((served(&h, BAD), served(&h, GOOD)), (true, true));
                if access {
                    not_the_last_of_good(&mut h, &id);
                }
                assert_eq!(text(&h, "ifnull(consumed_at, 'never')"), "never");
            }

            for change_of in [
                "transition_id = NULL",
                "transition_id = 'trn_1A23456789ABCDEFGHJKMNPQRS'",
                "handback_id = 'hbk_1A23456789ABCDEFGHJKMNPQRS'",
            ] {
                let sql = format!("UPDATE paseo_handbacks SET {change_of}");
                let h = handed_back();
                if change_of.starts_with("handback_id") {
                    // Its items name no hand-back any more, so nobody knows whose they are.
                    change(&h, &sql);
                    assert!(h.restart().is_err());
                } else {
                    keeps_back(h, &sql);
                }
                let mut h = handed_back();
                change(&h, &sql);
                all(ask(&mut h, true, BAD), "corrupt_store");
                assert_eq!((served(&h, BAD), served(&h, GOOD)), (true, true));
            }
            // The command line reads a record without the check of a start.
            for (sql, read) in [
                ("consumed_at = NULL", true),
                ("transition_id = NULL", false),
                ("transition_id = 'trn_1A23456789ABCDEFGHJKMNPQRS'", false),
            ] {
                let h = handed_back();
                change(&h, &format!("UPDATE paseo_handbacks SET {sql}"));
                let id = text(&h, "handback_id").parse().unwrap();
                assert_eq!(h.service.handback_record(&id).is_ok(), read, "{sql}");
            }
            let mut h = handed_back().restart().unwrap();
            all(ask(&mut h, false, GOOD), "not_found");
            all(ask(&mut h, true, BAD), "\"result\"");
        }

        /// The driver creates an approved member with the launch of its proposal.
        #[test]
        fn g2a_an_approved_member_is_created_with_the_approved_launch() {
            for column in ["launch_digest", "prompt_digest"] {
                for of in [
                    "intents SET $ WHERE member_id = 'asked' AND kind = 'create'",
                    "proposals SET $ WHERE member_id = 'asked' AND state = 'approved'",
                ] {
                    let set = format!("{column} = zeroblob(32)");
                    let h = launched();
                    change(&h, &format!("UPDATE {}", of.replace('$', &set)));
                    let mut h = h.restart().unwrap();
                    assert!(!served(&h, BAD) && served(&h, GOOD), "{of} {set}");
                    let lines = h.service.take_notes().concat();
                    assert!(lines.contains("intent or proposal"), "{lines}");
                }
            }
            // Nothing says what was approved once retention removed the proposal.
            let h = launched();
            change(&h, "DELETE FROM proposals WHERE state = 'approved'");
            assert_eq!(restarted(h), (true, true));
        }

        /// Two members were approved and wait for their bind. The `create` of one names the
        /// other: the second would run with the launch approved for the first (C8).
        #[test]
        fn c8_an_approved_member_is_the_one_that_is_created() {
            let world = || {
                let mut h = launched();
                for (n, member) in [(1, "second"), (2, "third")] {
                    let p = json!({"swarm_id": BAD,
                        "parent": {"session_id": session(BAD, "lead"), "epoch": 1},
                        "member_id": member, "grants": [], "request_digest": digest("aa"),
                        "launch_digest": digest(&format!("b{n}")), "prompt_digest": digest("cc"),
                        "replay_key": format!("rk-{member}"), "binding_kind": "paseo", "pool": "claude",
                        "operation_id": format!("ask-{member}")});
                    ok(&call(&mut h, "driver", "member.spawn", &p));
                    let pending = h.service.store().pending_proposals(&BAD.parse().unwrap());
                    let asked = pending.unwrap().remove(0);
                    assert_eq!(asked.member_id.as_str(), member);
                    let hex: String = asked
                        .proposal_digest
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect();
                    let p = json!({"swarm_id": BAD, "proposal_id": asked.proposal_id.to_string(),
                        "proposal_digest": format!("sha256:{hex}"),
                        "operation_id": format!("approve-{member}")});
                    approve(&mut h, "member.approve", &p, n + 1);
                    ok(&call(&mut h, "operator", "member.approve", &p));
                }
                h
            };
            assert_eq!(restarted(world()), (true, true));
            for (table, more) in [
                ("intents", "AND kind = 'create'"),
                ("proposals", "AND state = 'approved'"),
            ] {
                let sql = format!(
                    "UPDATE {table} SET member_id = 'third' WHERE member_id = 'second' {more}"
                );
                found(world, &sql, "intent or proposal");
            }
            // Nothing says who was approved once retention removed the proposals.
            let h = world();
            change(&h, "DELETE FROM proposals WHERE state = 'approved'");
            change(
                &h,
                "UPDATE intents SET member_id = 'third' WHERE member_id = 'second'",
            );
            assert_eq!(restarted(h), (true, true));
        }

        /// A reset uses the launch that the member was last bound with.
        #[test]
        fn g2b_a_reset_uses_the_launch_of_the_last_bind() {
            assert_eq!(restarted(launched()), (true, true));
            for column in ["launch_digest", "prompt_digest"] {
                for member in ["asked", "auto", "alice"] {
                    let h = launched();
                    let sql = format!(
                        "UPDATE member_launch SET {column} = zeroblob(32) WHERE member_id = '{member}'"
                    );
                    change(&h, &sql);
                    marked(h, "launch or intent");
                }
            }
            let h = launched();
            change(
                &h,
                "DELETE FROM intents WHERE state = 'done' AND kind IN ('create', 'reset')",
            );
            change(&h, "UPDATE member_launch SET launch_digest = zeroblob(32)");
            assert_eq!(restarted(h), (true, true));
        }

        /// The last bind is the one with the highest number, also when the clock went back
        /// between the two, and retention does not remove it before the older one.
        #[test]
        fn g2b_the_last_bind_outlives_the_ones_before_it() {
            const DAY: u64 = 86_400_000;
            let older = "member_id = 'alice' AND state = 'done' AND seq =
                (SELECT min(seq) FROM intents WHERE member_id = 'alice')";
            let set_back = || {
                let h = launched();
                change(
                    &h,
                    &format!(
                        "UPDATE intents SET launch_digest = zeroblob(32),
                             settled_at = settled_at + {} WHERE {older}",
                        5 * DAY
                    ),
                );
                h
            };
            assert_eq!(restarted(set_back()), (true, true));
            let h = set_back();
            change(
                &h,
                "UPDATE member_launch SET launch_digest = zeroblob(32) WHERE member_id = 'alice'",
            );
            marked(h, "launch or intent");

            let stored = |h: &H| -> i64 {
                let sql = "SELECT count(*) FROM intents WHERE state = 'done'
                             AND member_id = 'alice' AND kind = 'reset'";
                raw(h).query_row(sql, [], |r| r.get(0)).unwrap()
            };
            let mut h = set_back();
            h.clock.advance(31 * DAY);
            h.tick().unwrap();
            assert_eq!(stored(&h), 2);
            let mut h = h.restart().unwrap();
            assert!(served(&h, BAD) && served(&h, GOOD));
            h.clock.advance(5 * DAY);
            h.tick().unwrap();
            assert_eq!(stored(&h), 0);
            assert_eq!(restarted(h), (true, true));
        }

        /// A generated member is the one that the answer to its spawn or approval names,
        /// also when neither its proposal nor its intent is stored any more.
        #[test]
        fn g3_a_member_is_the_one_that_was_answered() {
            let forget = "DELETE FROM proposals WHERE state = 'approved';
                          DELETE FROM intents WHERE swarm_id = $BAD";
            let world = |later: bool| {
                let h = launched();
                if later {
                    let sql = forget.replace("$BAD", &format!("'{BAD}'"));
                    raw(&h).execute_batch(&sql).unwrap();
                }
                h
            };
            for later in [false, true] {
                assert_eq!(restarted(world(later)), (true, true));
                for member in ["asked", "auto"] {
                    for set in [
                        "parent_member_id = 'bob'",
                        "pool = 'claude'",
                        "depth = depth - 1",
                        "grants = CAST('[{\"capability\":\"swarm.spawn\"}]' AS BLOB)",
                        "admitted_at = admitted_at + 1",
                    ] {
                        // Without the intent only the time says which answer it was.
                        if later && set.starts_with("admitted_at") {
                            continue;
                        }
                        let h = world(later);
                        let sql = format!("UPDATE lineage SET {set} WHERE member_id = '{member}'");
                        change(&h, &sql);
                        // The spawn that counts for the rate names the time too.
                        assert_eq!(restarted(h), (false, true), "{later} {member} {set}");
                    }
                }
            }
        }

        /// An intent that was leased once may have run: it never waits for a first lease.
        #[test]
        fn g4_a_leased_intent_does_not_wait_for_its_first_lease() {
            let leased = || {
                let mut h = harness();
                let p = json!({"swarm_id": BAD, "max": 8});
                ok(&call(&mut h, "driver", "driver.intents", &p));
                h
            };
            let sql = "UPDATE intents SET state = 'pending'
                       WHERE state = 'dispatching' AND swarm_id = $BAD";
            assert_eq!(restarted(leased()), (true, true));
            found(leased, sql, "intent");
        }

        /// A spawn counts for the rate at the time of its member's admission, and retention
        /// keeps the member as long as it counts, also when the clock went back.
        #[test]
        fn g5_a_spawn_counts_when_its_member_was_admitted() {
            const DAY: u64 = 86_400_000;
            for set in ["at = at - 1", "member_id = 'nobody'"] {
                let sql = format!("UPDATE spawn_history SET {set}");
                found(launched, &sql, "spawn history or lineage");
            }
            let mut h = launched();
            // It ended by a clock that was 40 days behind the one of its admission.
            change(
                &h,
                &format!(
                    "UPDATE lineage SET state = 'terminated', terminated_reason = 'terminated',
                         terminated_at = {} WHERE member_id = 'auto'",
                    NOW - 40 * DAY
                ),
            );
            change(
                &h,
                &format!(
                    "UPDATE intents SET state = 'cancelled', settled_at = {}
                       WHERE member_id = 'auto'",
                    NOW - 40 * DAY
                ),
            );
            let members = |h: &H| -> i64 {
                let sql = "SELECT count(*) FROM lineage WHERE member_id = 'auto'";
                raw(h).query_row(sql, [], |r| r.get(0)).unwrap()
            };
            h.tick().unwrap();
            assert_eq!(members(&h), 1);
            h.clock.advance(2 * DAY);
            h.tick().unwrap();
            h.clock.advance(DAY);
            h.tick().unwrap();
            assert_eq!(members(&h), 0);
            assert_eq!(restarted(h), (true, true));
        }

        /// A message, its delivery and its admission are of one Swarm. The Swarm that lost
        /// one of the three is marked, and so is the one that has it now.
        #[test]
        fn g6_a_message_stays_in_the_swarm_it_was_admitted_to() {
            let world = || {
                let mut h = harness();
                let p = json!({"swarm_id": BAD, "from": {"session_id": session(BAD, "lead"),
                    "epoch": 1}, "to": "carol", "thread_id": "t", "summary": "s", "body": "b",
                    "idempotency_key": "g6"});
                ok(&call(&mut h, "driver", "message.send", &p));
                h
            };
            let of = "(SELECT delivery_id FROM idempotency WHERE key = 'g6')";
            let number = "(SELECT seq FROM idempotency WHERE key = 'g6')";
            assert_eq!(restarted(world()), (true, true));
            for (sql, good) in [
                (
                    format!("UPDATE deliveries SET swarm = '{GOOD}' WHERE delivery_id = {of}"),
                    false,
                ),
                (
                    format!("UPDATE idempotency SET swarm = '{GOOD}' WHERE key = 'g6'"),
                    false,
                ),
                (
                    format!(
                        "UPDATE messages SET swarm = '{GOOD}' WHERE swarm = '{BAD}' AND seq = {number}"
                    ),
                    false,
                ),
                (
                    "UPDATE idempotency SET seq = seq + 1 WHERE key = 'g6'".to_owned(),
                    true,
                ),
                (
                    format!("UPDATE deliveries SET seq = seq + 1 WHERE delivery_id = {of}"),
                    true,
                ),
                (
                    format!("DELETE FROM messages WHERE swarm = '{BAD}' AND seq = {number}"),
                    true,
                ),
            ] {
                let h = world();
                change(&h, &sql);
                assert_eq!(restarted(h), (false, good), "{sql}");
            }
        }

        /// An authority record that every read refuses marks its Swarm at the start.
        #[test]
        fn an_authority_record_that_contradicts_itself_marks_its_swarm() {
            for set in [
                "paseo_swarms SET placement_project = 'p', placement_workspace = ''",
                "paseo_swarms SET placed_by = 'operator'",
                "paseo_swarms SET registration_title = 't', registration_project = ''",
                "paseo_swarms SET registration_revision = 1",
                "swarm_authority SET created_title = 'title'",
            ] {
                let sql = format!("UPDATE {set} WHERE swarm_id = $BAD");
                found(harness, &sql, "authority");
            }
        }

        /// Binds with new launches, resets, spawns, approvals, terminations and new
        /// generations, while the clock jumps both ways and retention removes what is old:
        /// a start after any of it finds each launch where the last bind left it.
        #[test]
        fn g2_no_history_of_binds_makes_a_sound_ledger_look_damaged() {
            const DAY: u64 = 86_400_000;
            let mut done = std::collections::BTreeMap::<&str, usize>::new();
            for seed in 1..=12u64 {
                let mut f = fixture();
                f["policy"]["roles"][0]["grants"] = json!([
                    {"capability": "team.message", "scope": "*"}, {"capability": "swarm.spawn"}]);
                f["policy"]["spawn_policy"] = json!({"auto_approve": true, "max_depth": 2,
                    "max_generated_members": 6, "allowed_pools": ["codex"],
                    "out_of_policy": "propose", "rate": {"window_minutes": 1, "max_spawns": 60}});
                let policy = f["policy"].clone();
                let wire: PolicyWire = serde_json::from_value(policy.clone()).unwrap();
                let policy_digest = wire.digest().unwrap().as_str().to_owned();
                let mut h = harness_of(&f);
                let mut random = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
                let mut below = |n: u64| {
                    random ^= random.wrapping_shl(13);
                    random ^= random.wrapping_shr(7);
                    random ^= random.wrapping_shl(17);
                    random.checked_rem(n).unwrap()
                };
                for step in 1..=70usize {
                    let op = format!("s{step}");
                    let launch = |n: u64| digest(&format!("{:02x}", n.saturating_add(16)));
                    let member =
                        ["alice", "bob", "m0", "m1", "m2"][usize::try_from(below(5)).unwrap()];
                    let one = |h: &H, sql: &str, p: &[&dyn rusqlite::ToSql]| -> Option<Value> {
                        let row = |r: &rusqlite::Row<'_>| {
                            Ok(json!({"session_id": r.get::<_, String>(0)?,
                                "epoch": r.get::<_, i64>(1)?}))
                        };
                        raw(h).query_row(sql, p, row).ok()
                    };
                    let last = "SELECT session_id, epoch FROM sessions
                        WHERE swarm_id = ?1 AND member = ?2 ORDER BY epoch DESC LIMIT 1";
                    let current = one(&h, last, &[&BAD, &member]);
                    let what = match below(10) {
                        // A plan gives a configured member a new launch.
                        0 | 1 => {
                            let revision = "SELECT '', max(revision) FROM policies
                                WHERE swarm_id = ?1";
                            let revision = one(&h, revision, &[&BAD]).unwrap()["epoch"].clone();
                            let p = json!({"swarm_id": BAD, "expected_revision": revision,
                                "digest": policy_digest, "policy": policy, "operation_id": op,
                                "plan": [{"action": "reset", "binding_kind": "paseo", "member_id": member,
                                    "replay_key": op, "expected_session": current,
                                    "launch_digest": launch(below(200)),
                                    "prompt_digest": launch(below(200))}]});
                            approve(&mut h, "policy.commit", &p, step);
                            let r = call(&mut h, "operator", "policy.commit", &p);
                            r.code().is_none().then_some("plan")
                        }
                        2 => {
                            let p = json!({"swarm_id": BAD, "member_id": member,
                                "replay_key": op, "expected_session": current,
                                "operation_id": op});
                            let r = call(&mut h, "operator", "member.reset", &p);
                            r.code().is_none().then_some("reset")
                        }
                        n @ 3..=5 => {
                            let provider = if n == 5 { "other" } else { "codex" };
                            let p = json!({"swarm_id": BAD, "member_id": member, "grants": [],
                                "parent": {"session_id": session(BAD, "lead"), "epoch": 1},
                                "request_digest": digest("aa"), "replay_key": op,
                                "launch_digest": launch(below(200)),
                                "prompt_digest": launch(below(200)),
                                "binding_kind": "paseo", "pool": provider, "operation_id": op});
                            let r = call(&mut h, "driver", "member.spawn", &p);
                            let good = r.code().is_none();
                            let open = h.service.store().pending_proposals(&BAD.parse().unwrap());
                            for (n, p) in open.unwrap().iter().enumerate() {
                                let hex: String = p
                                    .proposal_digest
                                    .iter()
                                    .map(|b| format!("{b:02x}"))
                                    .collect();
                                let p = json!({"swarm_id": BAD,
                                    "proposal_id": p.proposal_id.to_string(),
                                    "proposal_digest": format!("sha256:{hex}"),
                                    "operation_id": format!("a{step}-{n}")});
                                let grant = step.saturating_mul(1_000).saturating_add(n);
                                approve(&mut h, "member.approve", &p, grant);
                                let r = call(&mut h, "operator", "member.approve", &p);
                                if r.code().is_none() {
                                    *done.entry("approval").or_default() += 1;
                                }
                            }
                            good.then_some("spawn")
                        }
                        6 => {
                            let p = json!({"swarm_id": BAD, "scope": "remove",
                                "target_member_id": member, "operation_id": op});
                            let r = call(&mut h, "operator", "member.terminate", &p);
                            r.code().is_none().then_some("termination")
                        }
                        7 => {
                            let now = swarm_kernel_core::traits::Clock::wall(&*h.clock).0;
                            let back = below(9).saturating_mul(DAY);
                            h.clock.set_wall(WallMs(now.saturating_sub(back)));
                            Some("clock back")
                        }
                        _ => {
                            h.clock
                                .advance(below(14).saturating_mul(DAY).saturating_add(1));
                            h.tick().unwrap();
                            Some("time")
                        }
                    };
                    if let Some(what) = what {
                        *done.entry(what).or_default() += 1;
                    }
                    if below(3) > 0 {
                        let n = bind_all(&mut h, &op).len();
                        *done.entry("bind").or_default() += n;
                    }
                    if below(4) == 0 {
                        h = h.restart().unwrap();
                        let lines = h.service.take_notes();
                        assert!(
                            served(&h, BAD) && served(&h, GOOD) && lines.is_empty(),
                            "seed {seed} step {step}: {lines:?}"
                        );
                        let p = json!({"swarm_id": BAD, "worker_generation": step.saturating_add(1),
                            "binding_kinds": ["paseo"], "operation_id": op});
                        ok(&call(&mut h, "driver", "driver.attach", &p));
                        *done.entry("start").or_default() += 1;
                    }
                }
            }
            for what in [
                "approval",
                "bind",
                "clock back",
                "plan",
                "reset",
                "spawn",
                "start",
                "termination",
                "time",
            ] {
                assert!(done.get(what).is_some_and(|n| *n > 9), "{what}: {done:?}");
            }
            println!("{done:?}");
        }

        /// Two generations of a member admitted within one millisecond: the proposal has to
        /// agree with one of them, whichever that is.
        #[test]
        fn c3_a_proposal_agrees_with_one_of_the_generations_of_its_time() {
            let world = |first: &str, second: &str| {
                let mut f = fixture();
                f["policy"]["roles"][0]["grants"] = json!([
                    {"capability": "team.message", "scope": "*"}, {"capability": "swarm.spawn"}]);
                let mut h = harness_of(&f);
                let p = reviewed(&h);
                approve(&mut h, "member.approve", &p, 1);
                ok(&call(&mut h, "operator", "member.approve", &p));
                raw(&h)
                    .execute_batch(&format!(
                        "CREATE TEMP TABLE two AS SELECT * FROM lineage WHERE member_id = 'asked';
                         UPDATE two SET generation = generation + 1, parent_member_id = {second};
                         UPDATE lineage SET parent_member_id = {first}, state = 'terminated',
                             (terminated_at, terminated_reason, terminated_by) =
                                 (SELECT terminated_at, terminated_reason, terminated_by
                                  FROM lineage WHERE member_id = 'gone' AND swarm_id = '{BAD}')
                           WHERE member_id = 'asked';
                         INSERT INTO lineage SELECT * FROM two;
                         -- The answer names the parent too (G3).
                         DELETE FROM operations WHERE method = 'member.approve';"
                    ))
                    .unwrap();
                let two =
                    "SELECT count(*) FROM lineage l JOIN proposals p USING (swarm_id, member_id)
                    WHERE l.member_id = 'asked' AND l.admitted_at = p.decided_at";
                assert_eq!(raw(&h).query_row(two, [], |r| r.get::<_, i64>(0)), Ok(2));
                h
            };
            let (same, other) = ("parent_member_id", "'lead'");
            assert_eq!(restarted(world(same, other)), (true, true));
            assert_eq!(restarted(world(other, same)), (true, true));
            marked(world(other, other), "lineage or proposal");
        }
    }

    /// Names whose earlier holder has a session that the native host got back (SPEC §14.9),
    /// on sound ledgers. A later holder that never bound has no session, so its end touches
    /// none and archives none: the agent may be somebody else's by now.
    mod handed_back {
        use super::gains::{
            begin_switch, caller, done, number, plain, spawned_as_by_an_older_kernel, who,
        };
        use super::*;
        use std::collections::{BTreeMap, BTreeSet};
        use swarm_kernel_server::OfflineRequest;

        pub(super) fn attach(h: &mut H, operation: &str) {
            let d = caller(h, "driver");
            let p = json!({"swarm_id": BAD, "worker_generation": 9, "binding_kinds": ["paseo"],
                "operation_id": operation});
            done(h, &d, "driver.attach", &p);
        }

        pub(super) fn spawn(h: &mut H, operation: &str, name: &str, parent: &Value) {
            let d = caller(h, "driver");
            let p = json!({"swarm_id": BAD, "operation_id": operation, "parent": parent,
                "member_id": name, "grants": [], "request_digest": digest("aa"),
                "launch_digest": digest("bb"), "prompt_digest": digest("cc"),
                "replay_key": operation, "binding_kind": "paseo", "pool": "codex"});
            spawned_as_by_an_older_kernel(h, &d, &p);
        }

        fn intents(h: &mut H) -> Vec<Value> {
            let d = caller(h, "driver");
            let r = done(h, &d, "driver.intents", &json!({"swarm_id": BAD}));
            r["intents"].as_array().unwrap().clone()
        }

        /// `x` works for a while with the agent `agent-1`.
        fn worked() -> H {
            once("handed_back::worked", || {
                let mut h = plain();
                attach(&mut h, "attach-1");
                spawn(&mut h, "first", "x", &who(1, 1));
                bind(&mut h, "x", "agent-1");
                h
            })
        }

        /// The session that the `create` of `name` gives it.
        fn bind(h: &mut H, name: &str, agent: &str) -> Value {
            let all = intents(h);
            let of = |i: &&Value| i["kind"] == "create" && i["member_id"] == name;
            let create = all.iter().find(of).unwrap();
            let d = caller(h, "driver");
            let p = json!({"swarm_id": BAD, "operation_id": format!("bind-{name}-{agent}"),
                "member_id": name, "intent_id": create["intent_id"],
                "binding": {"kind": "paseo", "handle": agent}});
            done(h, &d, "session.bind", &p)["session"].clone()
        }

        /// Runs `change`, a change of authority, and leaves the ledger as a kernel before
        /// HANDED-BACK-SESSIONS did: it ended no session and stranded no delivery. Such a
        /// ledger opens as it is, so what is tested here still holds for it.
        pub(super) fn as_before(h: &mut H, change: impl FnOnce(&mut H)) {
            let db = raw(h);
            db.execute_batch(
                "ATTACH ':memory:' AS old; CREATE TABLE old.stranded AS
                 SELECT delivery_id FROM deliveries WHERE stranded = 1",
            )
            .unwrap();
            change(h);
            db.execute_batch(
                "UPDATE sessions AS s SET state = 'open', ended_at = NULL, end_reason = NULL, replaced_at =
                     (SELECT s.ended_at FROM sessions AS t WHERE t.swarm_id = s.swarm_id
                          AND t.member = s.member AND t.epoch = s.epoch + 1)
                     WHERE end_reason = 'authority_changed';
                 UPDATE deliveries SET stranded = 0
                     WHERE delivery_id NOT IN (SELECT delivery_id FROM old.stranded)",
            )
            .unwrap();
        }

        /// Runs `change`, a `policy.commit` on a `native` Swarm, and leaves the sessions open as
        /// a kernel before H1-6 did: it ended none when a member was removed there.
        pub(super) fn removed_as_before<T>(h: &mut H, change: impl FnOnce(&mut H) -> T) -> T {
            let db = raw(h);
            db.execute_batch(
                "ATTACH ':memory:' AS old; CREATE TABLE old.open AS
                 SELECT session_id FROM sessions WHERE ended_at IS NULL",
            )
            .unwrap();
            let out = change(h);
            db.execute_batch(
                "UPDATE sessions SET state = 'open', ended_at = NULL, end_reason = NULL
                     WHERE session_id IN (SELECT session_id FROM old.open)",
            )
            .unwrap();
            out
        }

        fn hand_back(h: &mut H) {
            as_before(h, downgrade);
        }

        fn downgrade(h: &mut H) {
            downgrade_as(h, "offline");
        }

        pub(super) fn downgrade_as(h: &mut H, operation: &str) {
            let o = caller(h, "operator");
            let now = done(h, &o, "paseo.swarm.mode.get", &json!({"swarm_id": BAD}));
            let p = json!({"swarm_id": BAD, "operation_id": operation, "native_mode": "off",
                "expected_mode_revision": now["record"]["mode_revision"],
                "expected_policy_revision": now["policy_revision"],
                "expected_lineage_revision": now["lineage_revision"],
                "expected_placement_revision": now["record"]["placement_revision"],
                "expected_driver_epoch": now["record"]["driver_epoch"]});
            let request = OfflineRequest {
                operator: OP.parse().unwrap(),
                params: serde_json::from_value(p).unwrap(),
                request_digest: [1; 32],
            };
            swarm_kernel_testkit::harness::offline_downgrade(&mut h.service, &request, 1).unwrap();
        }

        /// A policy with `add` and without `out`.
        pub(super) fn policy(h: &mut H, operation: &str, add: Option<Value>, out: &str) {
            policy_with(h, operation, add, out, &json!([]));
        }

        /// On a `kernel` Swarm with `plan`, or the `archive` of the member that goes.
        fn policy_with(h: &mut H, operation: &str, add: Option<Value>, out: &str, plan: &Value) {
            let o = caller(h, "operator");
            let now = done(h, &o, "policy.get", &json!({"swarm_id": BAD}));
            let mut policy = now["policy"].clone();
            let members = policy["members"].as_array_mut().unwrap();
            members.retain(|m| m["member_id"] != out);
            members.extend(add);
            let mut p = json!({"swarm_id": BAD, "expected_revision": now["revision"],
                "digest": digest("dd"), "policy": policy, "operation_id": operation});
            let mode = done(h, &o, "paseo.swarm.mode.get", &json!({"swarm_id": BAD}));
            if mode["record"]["authority"] == "kernel" {
                p["plan"] = plan.clone();
            }
            if p.get("plan").is_some() && !out.is_empty() {
                assert_eq!(out, "dora");
                p["plan"] = json!([{"action": "archive", "member_id": out,
                    "replay_key": operation, "expected_session": who(5, 1)}]);
            }
            approve(h, "policy.commit", &p, number(operation));
            done(h, &o, "policy.commit", &p);
        }

        pub(super) fn stored(h: &mut H) -> PolicyWire {
            let o = caller(h, "operator");
            let now = done(h, &o, "policy.get", &json!({"swarm_id": BAD}));
            serde_json::from_value(now["policy"].clone()).unwrap()
        }

        /// The switch back to `kernel`; `resulting` is the policy without the imported.
        fn take_over(h: &mut H, resulting: &PolicyWire, import: &Value, bindings: &Value) {
            as_before(h, |h| switch_back(h, resulting, import, bindings));
            attach(h, "attach-2");
        }

        /// The switch as this kernel makes it.
        pub(super) fn switch_back(
            h: &mut H,
            resulting: &PolicyWire,
            import: &Value,
            bindings: &Value,
        ) {
            switch_back_as(h, ["take-over", "commit"], resulting, import, bindings);
        }

        /// The operations are the begin and the commit.
        pub(super) fn switch_back_as(
            h: &mut H,
            operations: [&str; 2],
            resulting: &PolicyWire,
            import: &Value,
            bindings: &Value,
        ) {
            use swarm_kernel_proto::ext_paseo::switch::manifest_digest;
            let o = caller(h, "operator");
            let none = manifest_digest(std::iter::empty::<(&str, SettlementKind)>()).unwrap();
            let t = begin_switch(
                h,
                operations[0],
                &json!({"to": "kernel", "manifest_digest": none.as_str(), "manifest_count": 0,
                    "placement": {"project_ref": "p", "workspace_ref": "w"},
                    "import": import, "parentless_generated": [],
                    "resulting_policy_digest": resulting.digest().unwrap().as_str(),
                    "confirmed_differences": [], "drivers": [DRV], "last_native_seq": 0}),
            );
            let p =
                json!({"operation_id": operations[1], "transition_id": t, "bindings": bindings});
            done(h, &o, "paseo.swarm.mode.commit", &p);
        }

        /// `dora` as a member that may spawn; `x` and `bob` are her children.
        fn parent() -> Value {
            json!({"member_id": "dora", "role_id": "boss", "pool": "codex"})
        }

        /// The native host gives the agent of `x` to the configured member `y`, and `x` is
        /// spawned again.
        fn agent_of_another() -> H {
            once("handed_back::agent_of_another", || {
                let mut h = worked();
                hand_back(&mut h);
                policy(&mut h, "parent", Some(parent()), "dora");
                let y = json!({"member_id": "y", "role_id": "boss", "pool": "codex"});
                policy(&mut h, "with-y", Some(y), "");
                let resulting = stored(&mut h);
                let y = json!([{"member_id": "y", "driver_id": DRV,
                    "binding": {"kind": "paseo", "handle": "agent-1"}}]);
                take_over(&mut h, &resulting, &json!([]), &y);
                spawn(&mut h, "second", "x", &who(5, 1));
                h
            })
        }

        /// `x` is imported without a binding.
        fn imported() -> H {
            once("handed_back::imported", || imported_with(&json!([])))
        }

        fn imported_with(bindings: &Value) -> H {
            let mut h = worked();
            hand_back(&mut h);
            policy(&mut h, "parent", Some(parent()), "dora");
            let resulting = stored(&mut h);
            let x = json!({"member_id": "x", "role_id": "worker", "pool": "codex",
                "parent_member_id": "dora"});
            policy(&mut h, "with-x", Some(x), "");
            take_over(&mut h, &resulting, &json!(["x"]), bindings);
            h
        }

        /// The configured `bob` leaves the policy on the native Swarm, and another `bob` is
        /// spawned later.
        fn configured() -> H {
            once("handed_back::configured", || {
                let mut h = plain();
                attach(&mut h, "attach-1");
                hand_back(&mut h);
                policy(&mut h, "parent", Some(parent()), "dora");
                removed_as_before(&mut h, |h| policy(h, "without-bob", None, "bob"));
                let resulting = stored(&mut h);
                take_over(&mut h, &resulting, &json!([]), &json!([]));
                spawn(&mut h, "second", "bob", &who(5, 1));
                h
            })
        }

        /// `x` is gone, and nobody has its name.
        fn retired() -> H {
            once("handed_back::retired", || retired_with(&|_| {}))
        }

        /// As [`retired`], with something that happens before the switch back.
        pub(super) fn retired_with(meanwhile: &dyn Fn(&H)) -> H {
            let mut h = worked();
            hand_back(&mut h);
            meanwhile(&h);
            h.clock.advance(1_000);
            let resulting = stored(&mut h);
            take_over(&mut h, &resulting, &json!([]), &json!([]));
            h
        }

        /// Every way in which a hand-back leaves an open session behind.
        pub(super) fn worlds() -> [H; 4] {
            [retired(), agent_of_another(), imported(), configured()]
        }

        fn sessions(h: &H) -> Vec<String> {
            let db = raw(h);
            let mut stmt = db
                .prepare(
                    "SELECT member || ' ' || session_id || ' ' || coalesce(ended_at, '-')
                     FROM sessions WHERE swarm_id = ?1 AND member IN ('x', 'y', 'bob')
                     ORDER BY 1",
                )
                .unwrap();
            let rows = stmt.query_map([BAD], |r| r.get(0)).unwrap();
            rows.map(Result::unwrap).collect()
        }

        #[test]
        fn a_member_that_never_bound_ends_no_session_of_its_name() {
            type World = fn() -> H;
            let worlds: [(&str, World); 3] = [
                ("x", agent_of_another),
                ("x", imported),
                ("bob", configured),
            ];
            for (n, (name, world)) in worlds.into_iter().enumerate() {
                for how in ["deadline", "one", "remove", "stop_all", "parent"] {
                    let mut h = world();
                    let before = sessions(&h);
                    let open = before.iter().filter(|s| s.ends_with(" -")).count();
                    assert_eq!(open, [3, 2, 1][n], "{before:?}");
                    let mut p = json!({"swarm_id": BAD, "operation_id": "end", "scope": how});
                    if how != "stop_all" {
                        p["target_member_id"] = json!(name);
                    }
                    if how == "deadline" {
                        h.clock.advance(16 * 60_000);
                        h.tick().unwrap();
                    } else if how == "parent" {
                        policy(&mut h, "without-parent", None, "dora");
                    } else if how == "one" {
                        p["actor"] = who(5, 1);
                        let d = caller(&h, "driver");
                        done(&mut h, &d, "member.terminate", &p);
                    } else {
                        let o = caller(&h, "operator");
                        done(&mut h, &o, "member.terminate", &p);
                    }
                    let state: i64 = raw(&h)
                        .query_row(
                            "SELECT count(*) FROM lineage
                             WHERE swarm_id = ?1 AND member_id = ?2 AND state = 'admitted'",
                            [BAD, name],
                            |r| r.get(0),
                        )
                        .unwrap();
                    assert_eq!(state, 0, "{n} {how}: the member is over");
                    assert_eq!(sessions(&h), before, "{n} {how}");
                    let kinds: Vec<_> = intents(&mut h)
                        .iter()
                        .filter(|i| i["kind"] == "archive" && i["member_id"] == name)
                        .cloned()
                        .collect();
                    assert!(kinds.is_empty(), "{n} {how}: {kinds:?}");
                }
            }
        }

        /// The same when the left-over session cannot be read: it is that of an earlier holder
        /// all the same, and nobody is told to end the agent behind it (Lead #746).
        #[test]
        fn a_member_that_never_bound_ends_no_damaged_session_of_its_name() {
            type World = fn() -> H;
            let worlds: [(&str, World); 3] = [
                ("x", agent_of_another),
                ("x", imported),
                ("bob", configured),
            ];
            let damages = [
                "binding = x'00'",
                "driver = 'x'",
                "driver = CAST(x'ff' AS TEXT)",
                "replaced_at = 5",
                "replaced_at = -1",
                "epoch = -1",
            ];
            for (name, world) in worlds {
                for how in ["remove", "stop_all"] {
                    for damage in damages {
                        let case = format!("{name} {how} {damage}");
                        let mut h = world();
                        let left = raw(&h)
                            .execute(
                                &format!(
                                    "UPDATE sessions SET {damage} WHERE swarm_id = ?1
                                     AND member = ?2 AND ended_at IS NULL AND replaced_at IS NULL"
                                ),
                                [BAD, name],
                            )
                            .unwrap();
                        assert_eq!(left, 1, "{case}");
                        let before = sessions(&h);
                        let mut p = json!({"swarm_id": BAD, "operation_id": "end", "scope": how});
                        if how == "remove" {
                            p["target_member_id"] = json!(name);
                        }
                        let o = caller(&h, "operator");
                        let r = done(&mut h, &o, "member.terminate", &p);
                        let ended = r["terminated"].as_array().unwrap();
                        assert!(ended.iter().any(|m| m["member_id"] == name), "{case}: {r}");
                        assert!(r.get("unarchived_members").is_none(), "{case}: {r}");
                        assert_eq!(sessions(&h), before, "{case}");
                        let archived: i64 = raw(&h)
                            .query_row(
                                "SELECT count(*) FROM intents WHERE swarm_id = ?1
                                 AND member_id = ?2 AND kind = 'archive'",
                                [BAD, name],
                                |r| r.get(0),
                            )
                            .unwrap();
                        assert_eq!(archived, 0, "{case}");
                    }
                }
            }
        }

        /// `x` has bound a session of her own beside the one that an earlier holder left. A
        /// row that reads as older than her activation is not hers: it stays, and it is no
        /// reason to name her. One that no longer says how old it is may be hers.
        #[test]
        fn an_active_member_ends_no_older_damaged_session_of_its_name() {
            // The row that is damaged, whether `x` is named, and whether the left-over ends.
            for (own, damage, named, ends) in [
                (false, "replaced_at = NULL", false, false),
                (false, "replaced_at = NULL, binding = x'00'", false, false),
                (true, "member = ''", true, false),
                (true, "epoch = -1", true, false),
                (true, "epoch = 0", true, false),
                (
                    false,
                    "replaced_at = NULL, epoch = 9223372036854775807",
                    true,
                    true,
                ),
            ] {
                for how in ["remove", "stop_all"] {
                    let case = format!("own {own} {damage} {how}");
                    let mut h = agent_of_another();
                    let old: String = raw(&h)
                        .query_row(
                            "SELECT session_id FROM sessions WHERE swarm_id = ?1 AND member = 'x'",
                            [BAD],
                            |r| r.get(0),
                        )
                        .unwrap();
                    let session = bind(&mut h, "x", "agent-9");
                    let new = session["session_id"].as_str().unwrap().to_owned();
                    let sql = format!("UPDATE sessions SET {damage} WHERE session_id = ?1");
                    let row = if own { &new } else { &old };
                    assert_eq!(raw(&h).execute(&sql, [row]).unwrap(), 1);
                    let mut p = json!({"swarm_id": BAD, "operation_id": "end", "scope": how});
                    if how == "remove" {
                        p["target_member_id"] = json!("x");
                    }
                    let o = caller(&h, "operator");
                    let r = done(&mut h, &o, "member.terminate", &p);
                    let ended = |id: &str| -> bool {
                        let sql = "SELECT ended_at IS NOT NULL FROM sessions WHERE session_id = ?1";
                        raw(&h).query_row(sql, [id], |r| r.get(0)).unwrap()
                    };
                    let expected = named.then(|| json!(["x"]));
                    assert_eq!(
                        r.get("unarchived_members"),
                        expected.as_ref(),
                        "{case}: {r}"
                    );
                    assert_eq!(ended(&old), ends, "{case}");
                    // Only a row that does not say whose it is stays open.
                    assert_eq!(ended(&new), damage != "member = ''", "{case}");
                }
            }
        }

        /// Beside a left-over session, a member whose own session ended before leaves nothing
        /// behind: the left-over row says readably that it is not this member's.
        #[test]
        fn a_left_over_session_is_nobodys_unarchived_one() {
            for how in ["remove", "stop_all"] {
                let mut h = agent_of_another();
                spawn(&mut h, "third", "z", &who(5, 1));
                let session = bind(&mut h, "z", "agent-9");
                let d = caller(&h, "driver");
                let p = json!({"swarm_id": BAD, "operation_id": "exit", "session": session,
                    "reason": "exited"});
                assert_eq!(done(&mut h, &d, "session.end", &p)["ended"], true);
                let mut p = json!({"swarm_id": BAD, "operation_id": "end", "scope": how});
                if how == "remove" {
                    p["target_member_id"] = json!("z");
                }
                let o = caller(&h, "operator");
                let r = done(&mut h, &o, "member.terminate", &p);
                let ended = r["terminated"].as_array().unwrap();
                assert!(ended.iter().any(|m| m["member_id"] == "z"), "{r}");
                assert!(r.get("unarchived_members").is_none(), "{r}");
                assert!(h.service.is_served(&BAD.parse().unwrap()), "{how}");
            }
        }

        /// The worlds with the name whose earlier holder left a session behind. The later
        /// holder never bound, works with an agent of its own, or did so before.
        pub(super) fn left_over(n: usize) -> (&'static str, H) {
            let own = json!([{"member_id": "x", "driver_id": DRV,
                "binding": {"kind": "paseo", "handle": "agent-2"}}]);
            let (name, mut h) = match n {
                0 | 3 | 6 => ("x", agent_of_another()),
                1 => ("x", imported()),
                4 | 7 => ("x", imported_with(&own)),
                _ => ("bob", configured()),
            };
            if n >= 3 && n % 3 != 1 {
                bind(&mut h, name, "agent-2");
            }
            if n >= 6 {
                let (id, epoch) = session_in(&h, latest(&h, name));
                let d = caller(&h, "driver");
                let p = json!({"swarm_id": BAD, "operation_id": "exit", "reason": "exited",
                    "session": {"session_id": id, "epoch": epoch}});
                assert_eq!(done(&mut h, &d, "session.end", &p)["ended"], true);
            }
            (name, h)
        }

        /// Every row that may end, with what says so.
        fn standing(h: &H) -> BTreeMap<String, String> {
            let db = raw(h);
            let mut all = BTreeMap::new();
            for (table, says) in [
                (
                    "sessions",
                    "quote(ended_at) || quote(end_reason) || quote(replaced_at)",
                ),
                ("credentials", "quote(state)"),
                ("lineage", "quote(state)"),
                ("deliveries", "quote(state) || quote(stranded)"),
                ("intents", "quote(kind) || quote(member_id) || quote(state)"),
            ] {
                let sql = format!("SELECT '{table} ' || rowid, {says} FROM {table}");
                let mut stmt = db.prepare(&sql).unwrap();
                let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
                all.extend(rows.map(Result::<(String, String), _>::unwrap));
            }
            all
        }

        /// What `how` changed, the members that it names, or its error.
        #[derive(Clone, Debug)]
        struct Did {
            changed: BTreeSet<String>,
            named: Vec<String>,
            /// What `session.end` says.
            ended: Option<bool>,
            refused: Option<String>,
        }

        fn end_beside(h: &mut H, name: &str, how: &str, left: &(String, i64)) -> Did {
            let mut p = json!({"swarm_id": BAD, "operation_id": "end"});
            let (who, method) = match how {
                "session.end" => {
                    p["session"] = json!({"session_id": left.0, "epoch": left.1});
                    p["reason"] = json!("lost");
                    ("driver", how)
                }
                "driver.detach" => {
                    p["end_sessions"] = json!(true);
                    ("driver", how)
                }
                _ => {
                    p["scope"] = json!(how);
                    if how == "remove" {
                        p["target_member_id"] = json!(name);
                    }
                    ("operator", "member.terminate")
                }
            };
            let before = standing(h);
            let c = caller(h, who);
            let r: Value = serde_json::from_str(&answer(h, &c, method, &p).0).unwrap();
            let after = standing(h);
            let changed = after
                .iter()
                .filter(|(row, says)| before.get(*row) != Some(says));
            // The rowid of a new intent says nothing.
            let changed = changed.map(|(row, says)| match before.get(row) {
                None => format!("new {} {says}", row.split(' ').next().unwrap()),
                Some(_) => row.clone(),
            });
            let named = r["result"]["unarchived_members"].as_array();
            let named = named
                .into_iter()
                .flatten()
                .map(|m| m.as_str().unwrap().to_owned());
            Did {
                changed: changed.collect(),
                named: named.collect(),
                ended: r["result"]["ended"].as_bool(),
                refused: r.get("error").map(Value::to_string),
            }
        }

        /// The latest session of `name`.
        fn latest(h: &H, name: &str) -> i64 {
            let sql = "SELECT rowid FROM sessions WHERE swarm_id = ?1 AND member = ?2
                       ORDER BY epoch DESC";
            raw(h).query_row(sql, [BAD, name], |r| r.get(0)).unwrap()
        }

        fn session_in(h: &H, row: i64) -> (String, i64) {
            let sql = "SELECT session_id, epoch FROM sessions WHERE rowid = ?1";
            let read = |r: &rusqlite::Row<'_>| Ok((r.get(0)?, r.get(1)?));
            raw(h).query_row(sql, [row], read).unwrap()
        }

        const HOW: [&str; 4] = ["remove", "stop_all", "session.end", "driver.detach"];

        /// What [`Did`] may differ from the same request in the sound ledger, beside one damaged
        /// row: the damage itself explains it (Lead #747, #751).
        fn unexplained(
            how: &str,
            damage: &str,
            did: &Did,
            sound: &Did,
            world: &World,
        ) -> Vec<&'static str> {
            let (table, rest) = damage["UPDATE ".len()..].split_once(" SET ").unwrap();
            let column = rest.split(' ').next().unwrap();
            let row = format!("{table} {}", rest.rsplit(' ').next().unwrap());
            let more: Vec<_> = did.changed.difference(&sound.changed).collect();
            let less: Vec<_> = sound.changed.difference(&did.changed).collect();
            // Another value that is allowed too: nothing shows that it is damage. This one effect
            // of each is known and left to DAMAGE-CONTAIN-4.
            let known = [
                ("lineage SET generation = 5 ", "ends less and names nobody"),
                ("lineage SET activated_epoch = 5 ", "names somebody"),
                ("sessions SET epoch = 5 ", "ends less"),
            ];
            let known = known.map(|(d, what)| (damage["UPDATE ".len()..].starts_with(d), what));
            let mut wrong = Vec::new();
            let mut allow = |fine: bool, what| {
                if !fine && !known.contains(&(true, what)) {
                    wrong.push(what);
                }
            };
            let own = world.own.as_ref() == Some(&row);
            let of_name = own || world.older.contains(&row);
            if let Some(why) = &did.refused {
                allow(did.changed.is_empty(), "refused, and changed something");
                allow(
                    match how {
                        // A driver has to attach again after a start. The request names the
                        // session, and the row has to agree.
                        "session.end" => {
                            why.contains("not_attached")
                                || row == world.left
                                    && ["session_id", "epoch", "driver", "swarm_id"]
                                        .contains(&column)
                        }
                        "driver.detach" => why.contains("not_attached"),
                        _ => table == "lineage",
                    },
                    "refused",
                );
                return wrong;
            }
            match how {
                "session.end" => {
                    allow(more.iter().all(|m| **m == world.left), "ends another row");
                    allow(less.is_empty() || row == world.left, "ends less");
                    let ends = did.changed.contains(&world.left);
                    allow(did.ended == Some(ends), "says something else than it does");
                }
                "driver.detach" => {
                    // All sessions of the driver, those that others left too.
                    let its =
                        |m: &&String| world.older.contains(*m) || world.own.as_ref() == Some(*m);
                    allow(more.iter().all(its), "ends another row");
                    allow(
                        less.iter().all(|l| **l == row) && ["driver", "swarm_id"].contains(&column)
                            || less.is_empty(),
                        "ends less",
                    );
                }
                _ => {
                    // The row of an earlier holder may be the member's only when its epoch does
                    // not say that it is older. A member that never bound has none.
                    let perhaps = world.own.is_some() && of_name && (own || column == "epoch");
                    allow(
                        more.is_empty() || perhaps && more == [&row],
                        "ends another row",
                    );
                    // The lineage row says another name, or none.
                    let renamed = table == "lineage" && ["member_id", "swarm_id"].contains(&column);
                    allow(did.named.is_empty() || perhaps || renamed, "names somebody");
                    allow(
                        less.is_empty() || !did.named.is_empty() || renamed,
                        "ends less and names nobody",
                    );
                }
            }
            wrong
        }

        /// The rows of `sessions` under the name of a world: that of its present holder, those
        /// of earlier ones, and the one that is left over among these.
        struct World {
            name: &'static str,
            own: Option<String>,
            older: BTreeSet<String>,
            left: String,
        }

        /// Every single damage of a session or lineage row under a name whose earlier holder
        /// left a session behind.
        #[test]
        fn beside_damage_nothing_more_ends_and_nobody_else_is_named() {
            let mut cases = Vec::new();
            let mut sound = Vec::new();
            let mut worlds = Vec::new();
            for world in 0..9 {
                let (name, h) = left_over(world);
                let left = latest(&left_over(world % 3).1, name);
                let own = (world >= 3).then(|| format!("sessions {}", latest(&h, name)));
                let mut older: BTreeSet<String> = {
                    let sql = "SELECT 'sessions ' || rowid FROM sessions
                               WHERE swarm_id = ?1 AND member = ?2";
                    let db = raw(&h);
                    let mut stmt = db.prepare(sql).unwrap();
                    let rows = stmt.query_map([BAD, name], |r| r.get(0)).unwrap();
                    rows.map(Result::unwrap).collect()
                };
                older.retain(|r| own.as_ref() != Some(r));
                let mut values = VALUES.to_vec();
                values.extend(["-1", "0", "5", "''"]);
                let of = [("sessions", "swarm_id"), ("lineage", "swarm_id")];
                let mut damages = every_damage(&h, &of, &values);
                damages.retain(|d| {
                    let (table, rest) = d["UPDATE ".len()..].split_once(' ').unwrap();
                    let row = rest.rsplit(' ').next().unwrap();
                    let column = if table == "sessions" {
                        "member"
                    } else {
                        "member_id"
                    };
                    let sql = format!("SELECT {column} FROM {table} WHERE rowid = {row}");
                    let whose: String = raw(&h).query_row(&sql, [], |r| r.get(0)).unwrap();
                    whose == name
                });
                for (n, how) in HOW.iter().enumerate() {
                    let mut h = left_over(world).1;
                    let of = session_in(&h, left);
                    let did = end_beside(&mut h, name, how, &of);
                    assert!(
                        did.refused.is_none() && did.named.is_empty(),
                        "{world} {how}: {did:?}"
                    );
                    sound.push(did);
                    for d in &damages {
                        cases.push((world, n, d.clone(), false, left));
                        cases.push((world, n, d.clone(), true, left));
                    }
                }
                let left = format!("sessions {left}");
                assert!(older.contains(&left));
                worlds.push(World {
                    name,
                    own,
                    older,
                    left,
                });
            }
            assert!(cases.len() > 15_000, "{}", cases.len());
            let cases: Vec<_> = part_of(&cases);
            let failed = sweep(&cases, |(world, n, damage, restart, left)| {
                let mut h = left_over(*world).1;
                let left = session_in(&h, *left);
                assert_eq!(raw(&h).execute(damage, []).unwrap(), 1);
                if *restart {
                    let Ok(again) = h.restart() else {
                        return Ok(());
                    };
                    h = again;
                }
                let (how, sound) = (HOW[*n], &sound[world * HOW.len() + n]);
                let did = end_beside(&mut h, worlds[*world].name, how, &left);
                let wrong = unexplained(how, damage, &did, sound, &worlds[*world]);
                if wrong.is_empty() {
                    return Ok(());
                }
                Err(format!(
                    "{wrong:?} | {world} {how}, restart {restart}: {damage} | {did:?} | sound {:?}",
                    sound.changed
                ))
            });
            assert!(failed.is_empty(), "{}: {failed:#?}", failed.len());
        }

        /// The part of `cases` that this run takes.
        pub(super) fn part_of<T: Clone>(cases: &[T]) -> Vec<T> {
            let part = std::env::var("VERIFIER_PART").unwrap_or_else(|_| "0/240".into());
            let (first, of) = part.split_once('/').unwrap();
            let (first, of): (usize, usize) = (first.parse().unwrap(), of.parse().unwrap());
            cases.iter().skip(first).step_by(of).cloned().collect()
        }

        /// A request on the connection that this module attaches.
        fn tell(h: &mut H, who: &str, method: &str, p: &Value) -> Response {
            let c = caller(h, who);
            h.call(&c, method, p)
        }

        /// The own session of a member that ends is not found, with or without the session of
        /// an earlier holder beside it, and a delivery to it may have been handed off. The
        /// member comes back to the same native session: it does not get that delivery again
        /// (Lead #751).
        #[test]
        fn a_member_whose_session_is_not_found_gets_no_delivery_twice() {
            let mut failed = Vec::new();
            let mut back = 0;
            for world in ["alone", "left over", "imported", "configured"] {
                for damage in [
                    "member = ''",
                    "member = CAST(x'ff' AS TEXT)",
                    "swarm_id = 'x'",
                    "epoch = -1",
                ] {
                    for how in ["remove", "stop_all"] {
                        for restart in [false, true] {
                            let case = format!("{world}, {damage}, {how}, restart {restart}");
                            let (name, mut h) = match world {
                                "alone" => ("x", worked()),
                                "left over" => left_over(3),
                                "imported" => left_over(4),
                                _ => left_over(5),
                            };
                            let p = json!({"swarm_id": BAD, "from": who(1, 1), "to": name,
                                "thread_id": "twice", "summary": "s", "body": "b",
                                "idempotency_key": "twice"});
                            ok(&tell(&mut h, "driver", "message.send", &p));
                            ok(&tell(&mut h, "driver", "driver.lease", &json!({"max": 64})));
                            let sql = "SELECT delivery_id, lease_epoch FROM deliveries
                                 WHERE state = 'dispatching' AND swarm = ?1 AND recipient = ?2";
                            let (delivery, lease): (String, i64) = raw(&h)
                                .query_row(sql, [BAD, name], |r| Ok((r.get(0)?, r.get(1)?)))
                                .unwrap();
                            let p = json!({"delivery_id": delivery, "lease_epoch": lease,
                                "outcome": {"kind": "uncertain"}});
                            ok(&tell(&mut h, "driver", "driver.report", &p));
                            let own = latest(&h, name);
                            let old: (String, String, i64, String) = raw(&h)
                                .query_row(
                                    "SELECT swarm_id, member, epoch, CAST(binding AS TEXT)
                                     FROM sessions WHERE rowid = ?1",
                                    [own],
                                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                                )
                                .unwrap();
                            let sql = format!("UPDATE sessions SET {damage} WHERE rowid = {own}");
                            assert_eq!(raw(&h).execute(&sql, []).unwrap(), 1);
                            if restart {
                                // No Swarm has the name `x`: a kernel does not start then.
                                let Ok(again) = h.restart() else {
                                    assert_eq!(damage, "swarm_id = 'x'", "{case}");
                                    continue;
                                };
                                h = again;
                            }
                            let mut p = json!({"swarm_id": BAD, "operation_id": "end",
                                "scope": how});
                            if how == "remove" {
                                p["target_member_id"] = json!(name);
                            }
                            let r = ok(&tell(&mut h, "operator", "member.terminate", &p));
                            assert_eq!(r["unarchived_members"], json!([name]), "{case}");
                            let sql = "SELECT stranded FROM deliveries WHERE delivery_id = ?1";
                            let stranded: bool =
                                raw(&h).query_row(sql, [&delivery], |r| r.get(0)).unwrap();
                            // Somebody repairs the row, and the driver goes on.
                            let sql = "UPDATE sessions SET swarm_id = ?1, member = ?2, epoch = ?3
                                       WHERE rowid = ?4";
                            let p = (&old.0, &old.1, old.2, own);
                            assert_eq!(raw(&h).execute(sql, p).unwrap(), 1);
                            h = h.restart().unwrap();
                            let p = json!({"swarm_id": BAD, "worker_generation": 10,
                                "binding_kinds": ["paseo"], "operation_id": "again"});
                            ok(&tell(&mut h, "driver", "driver.attach", &p));
                            let m = json!({"member_id": name, "role_id": "worker",
                                "pool": "codex"});
                            let plan = json!([{"action": "create", "binding_kind": "paseo", "member_id": name,
                                "replay_key": "back", "launch_digest": digest("bb"),
                                "prompt_digest": digest("cc")}]);
                            policy_with(&mut h, "back", Some(m), "", &plan);
                            let all = intents(&mut h);
                            let of = |i: &&Value| i["kind"] == "create" && i["member_id"] == name;
                            let binding: Value = serde_json::from_str(&old.3).unwrap();
                            let p = json!({"swarm_id": BAD, "operation_id": "bind-back",
                                "member_id": name, "binding": binding,
                                "intent_id": all.iter().find(of).unwrap()["intent_id"]});
                            ok(&tell(&mut h, "driver", "session.bind", &p));
                            back += 1;
                            let p = json!({"swarm_id": BAD, "delivery_id": delivery,
                                "action": "requeue", "accept_duplicate": true,
                                "operation_id": "requeue"});
                            approve(&mut h, "delivery.resolve", &p, 600);
                            let q = tell(&mut h, "operator", "delivery.resolve", &p);
                            let q = String::from_utf8_lossy(&q.raw).into_owned();
                            let l = tell(&mut h, "driver", "driver.lease", &json!({"max": 64}));
                            let twice = String::from_utf8_lossy(&l.raw).contains(&delivery);
                            if !stranded || twice || !q.contains("owner_changed") {
                                failed.push(format!("{case}: {stranded}, {twice}, {q}"));
                            }
                        }
                    }
                }
            }
            assert_eq!(back, 56);
            assert!(failed.is_empty(), "{}: {failed:#?}", failed.len());
        }

        /// A delivery to the earlier holder of a name may have been handed off before the
        /// hand-back. The end of a later holder that never bound leaves it as it is, also
        /// beside damage (Lead #751).
        #[test]
        fn a_member_that_never_bound_strands_no_delivery_of_its_name() {
            for how in ["remove", "stop_all"] {
                for damage in [None, Some("binding = x'00'"), Some("member = ''")] {
                    let mut h = worked();
                    let p = json!({"swarm_id": BAD, "from": who(1, 1), "to": "x",
                        "thread_id": "old", "summary": "s", "body": "b",
                        "idempotency_key": "old"});
                    ok(&tell(&mut h, "driver", "message.send", &p));
                    ok(&tell(&mut h, "driver", "driver.lease", &json!({"max": 64})));
                    hand_back(&mut h);
                    policy(&mut h, "parent", Some(parent()), "dora");
                    let resulting = stored(&mut h);
                    take_over(&mut h, &resulting, &json!([]), &json!([]));
                    spawn(&mut h, "second", "x", &who(5, 1));
                    if let Some(damage) = damage {
                        let row = latest(&h, "x");
                        let sql = format!("UPDATE sessions SET {damage} WHERE rowid = {row}");
                        assert_eq!(raw(&h).execute(&sql, []).unwrap(), 1);
                    }
                    let mut p = json!({"swarm_id": BAD, "operation_id": "end", "scope": how});
                    if how == "remove" {
                        p["target_member_id"] = json!("x");
                    }
                    let r = ok(&tell(&mut h, "operator", "member.terminate", &p));
                    let ended = r["terminated"].as_array().unwrap();
                    assert!(ended.iter().any(|m| m["member_id"] == "x"), "{r}");
                    let sql = "SELECT state, stranded FROM deliveries
                               WHERE swarm = ?1 AND recipient = 'x'";
                    let read = |r: &rusqlite::Row<'_>| Ok((r.get(0)?, r.get(1)?));
                    let after: (String, bool) = raw(&h).query_row(sql, [BAD], read).unwrap();
                    assert_eq!(after, ("uncertain".into(), false), "{how} {damage:?}");
                }
            }
        }

        /// Every row of `table`, as text.
        fn rows(h: &H, table: &str) -> Vec<String> {
            let db = raw(h);
            let mut stmt = db.prepare(&format!("SELECT * FROM {table}")).unwrap();
            let n = stmt.column_count();
            let rows = stmt.query_map([], |r| {
                let of = |i| {
                    r.get::<_, rusqlite::types::Value>(i)
                        .map(|v| format!("{v:?}"))
                };
                (0..n).map(of).collect::<Result<Vec<_>, _>>()
            });
            rows.unwrap().map(|r| r.unwrap().join("|")).collect()
        }

        /// `session.end` and `driver.detach` go by the session row alone, so they also end
        /// the kernel's record of a left-over session. That asks nobody to do anything and
        /// changes nothing of the later holder of the name.
        #[test]
        fn the_end_of_a_left_over_session_is_only_a_record() {
            type World = fn() -> H;
            let worlds: [(&str, World); 3] = [
                ("x", agent_of_another),
                ("x", imported),
                ("bob", configured),
            ];
            for (name, world) in worlds {
                for how in ["session.end", "driver.detach"] {
                    let mut h = world();
                    let d = caller(&h, "driver");
                    let p = json!({"swarm_id": BAD, "thread_id": "t", "summary": "s",
                        "from": who(1, 1), "to": name, "body": "b", "idempotency_key": "k"});
                    let sent = answer(&mut h, &d, "message.send", &p).0;
                    // Nobody can write to a member that never bound, so it has no delivery.
                    assert!(sent.contains("not_found"), "{sent}");
                    let left: (String, u32) = raw(&h)
                        .query_row(
                            "SELECT session_id, epoch FROM sessions WHERE swarm_id = ?1
                             AND member = ?2 ORDER BY epoch DESC",
                            [BAD, name],
                            |r| Ok((r.get(0)?, r.get(1)?)),
                        )
                        .unwrap();
                    let kept = [
                        "intents",
                        "lineage",
                        "deliveries",
                        "messages",
                        "spawn_history",
                    ];
                    let before = kept.map(|t| rows(&h, t));
                    let others = format!("sessions WHERE session_id <> '{}'", left.0);
                    let beside = (rows(&h, &others), rows(&h, "credentials"));
                    let mut p = json!({"swarm_id": BAD, "operation_id": "end"});
                    if how == "session.end" {
                        p["session"] = json!({"session_id": left.0, "epoch": left.1});
                        p["reason"] = json!("lost");
                    } else {
                        p["end_sessions"] = json!(true);
                    }
                    let r = done(&mut h, &d, how, &p);
                    let ended = format!(
                        "sessions WHERE session_id = '{}' AND ended_at IS NOT NULL",
                        left.0
                    );
                    assert_eq!(rows(&h, &ended).len(), 1, "{name} {how}: {r}");
                    // A detach ends every session of the driver.
                    if how == "session.end" {
                        assert_eq!((rows(&h, &others), rows(&h, "credentials")), beside);
                    }
                    for (t, before) in kept.iter().zip(before) {
                        assert_eq!(rows(&h, t), before, "{name} {how}: {t}");
                    }
                }
            }
        }
    }

    /// A policy gives a used ID again only while no unsettled row is damaged (SPEC §14.8,
    /// §15.11): what such a row hides could take effect for that member after the repair.
    mod name_again {
        use super::gains::{begin_switch, caller, number, plain, who};
        use super::handed_back::{attach, part_of};
        use super::*;

        /// The rows that a commit reads first, and the IDs that the Swarm has used.
        const TABLES: [(&str, &str); 6] = [
            ("sessions", "swarm_id"),
            ("deliveries", "swarm"),
            ("proposals", "swarm_id"),
            ("intents", "swarm_id"),
            ("lineage", "swarm_id"),
            ("used_members", "swarm_id"),
        ];
        const MORE: [&str; 5] = ["-1", "0", "''", "'zed'", "CAST(x'ff' AS TEXT)"];

        fn tell(h: &mut H, who: &str, method: &str, p: &Value) -> Response {
            let c = caller(h, who);
            h.call(&c, method, p)
        }

        /// `once` ended after it had a session; `soon` is admitted and waits for its first one.
        /// The Swarm has work in every state besides.
        fn world() -> H {
            once("name_again::world", || {
                let mut h = plain();
                attach(&mut h, "attach-n");
                let p = json!({"swarm_id": BAD, "from": who(1, 1), "to": "alice", "thread_id": "t",
                    "summary": "s", "body": "b", "idempotency_key": "sent"});
                ok(&tell(&mut h, "driver", "message.send", &p));
                for name in ["once", "soon"] {
                    let p = json!({"swarm_id": BAD, "operation_id": name, "parent": who(1, 1),
                        "member_id": name, "grants": [{"capability": "swarm.spawn"}],
                        "request_digest": digest("aa"), "launch_digest": digest("bb"),
                        "prompt_digest": digest("cc"), "replay_key": name, "binding_kind": "paseo", "pool": "codex"});
                    assert_eq!(
                        ok(&tell(&mut h, "driver", "member.spawn", &p))["outcome"],
                        "admitted"
                    );
                    if name == "soon" {
                        continue;
                    }
                    let r = ok(&tell(
                        &mut h,
                        "driver",
                        "driver.intents",
                        &json!({"swarm_id": BAD}),
                    ));
                    let all = r["intents"].as_array().unwrap();
                    let create = all.iter().find(|i| i["member_id"] == name).unwrap();
                    let p = json!({"swarm_id": BAD, "operation_id": "bind", "member_id": name,
                        "intent_id": create["intent_id"], "binding": {"kind": "paseo", "handle": "g"}});
                    ok(&tell(&mut h, "driver", "session.bind", &p));
                    let p = json!({"swarm_id": BAD, "operation_id": "end", "scope": "remove",
                        "target_member_id": name});
                    ok(&tell(&mut h, "operator", "member.terminate", &p));
                }
                h
            })
        }

        /// The same after the hand-back.
        fn native() -> H {
            once("name_again::native", || {
                let mut h = world();
                let to = json!({"to": "native", "native_mode": "off"});
                let t = begin_switch(&mut h, "drain", &to);
                h.clock.advance(60_000);
                let p = json!({"operation_id": "back", "transition_id": t});
                ok(&tell(&mut h, "operator", "paseo.swarm.mode.commit", &p));
                h
            })
        }

        type World = (&'static str, fn() -> H);
        const WORLDS: [World; 2] = [("kernel", world), ("native", native)];

        /// The policy with `name`.
        fn commit(h: &mut H, name: &str) -> Response {
            let r = tell(h, "operator", "policy.get", &json!({"swarm_id": BAD}));
            let now = ok(&r);
            let mut policy = now["policy"].clone();
            let members = policy["members"].as_array_mut().unwrap();
            members.push(json!({"member_id": name, "role_id": "worker", "pool": "codex"}));
            let mut p = json!({"swarm_id": BAD, "expected_revision": now["revision"],
                "digest": digest("dd"), "policy": policy, "operation_id": "again"});
            let sql = "SELECT authority = 'kernel' FROM swarm_authority WHERE swarm_id = ?1";
            if raw(h).query_row(sql, [BAD], |r| r.get(0)).unwrap() {
                p["plan"] = json!([]);
            }
            approve(h, "policy.commit", &p, number("again"));
            tell(h, "operator", "policy.commit", &p)
        }

        /// Every row of the ledger but the audit and the approvals.
        fn whole(h: &H) -> Vec<String> {
            let db = raw(h);
            let mut out = Vec::new();
            for (table, _) in TABLES
                .iter()
                .chain(&[("policies", ""), ("credentials", "")])
            {
                let mut stmt = db.prepare(&format!("SELECT * FROM {table}")).unwrap();
                let n = stmt.column_count();
                let mut rows = stmt.query([]).unwrap();
                while let Some(r) = rows.next().unwrap() {
                    out.push(format!(
                        "{table} {:?}",
                        (0..n).map(|i| r.get_ref(i)).collect::<Vec<_>>()
                    ));
                }
            }
            out
        }

        /// Whether the row that `damage` changed waits for something, or says nothing readable
        /// about it. Written from SPEC §15.11, not from the check.
        fn open(h: &H, table: &str, row: &str) -> bool {
            let over = match table {
                "sessions" => {
                    "replaced_at >= 0 OR (ended_at >= 0 AND end_reason IN ('archived', 'exited',
                     'lost', 'terminated', 'revoked', 'detached', 'authority_changed'))"
                        .to_owned()
                }
                // It counts for as long as it is there.
                "used_members" => "FALSE".to_owned(),
                // The word alone does not say it: a row that is over has its time.
                other => {
                    let of = STATES.iter().find(|(table, ..)| *table == other);
                    let (_, _, _, words, time) = of.unwrap_or_else(|| panic!("{other}"));
                    format!("state IN ('{}') AND {time} IS NOT NULL", words.join("', '"))
                }
            };
            let sql =
                format!("SELECT NOT coalesce({over}, FALSE) FROM {table} WHERE rowid = {row}");
            raw(h).query_row(&sql, [], |r| r.get(0)).unwrap()
        }

        /// What a start makes of the Swarm: whether it serves it.
        fn starts(h: H) -> bool {
            h.restart()
                .is_ok_and(|h| h.service.is_served(&BAD.parse().unwrap()))
        }

        #[test]
        fn a_sound_ledger_gives_every_name_again() {
            for (world, made) in WORLDS {
                for name in ["once", "soon"] {
                    let mut h = made();
                    assert_eq!(commit(&mut h, name).code(), None, "{world} {name}");
                    assert!(starts(h), "{world} {name}");
                }
            }
        }

        /// The commit is refused when a start would not serve the Swarm, and then it changed
        /// nothing. It goes on when a start would serve it, or when the damaged row is over: then
        /// nothing waits in it for the member. An open row without a Swarm marks none.
        #[test]
        fn beside_damage_a_commit_goes_by_the_start() {
            let mut values = VALUES.to_vec();
            values.extend(MORE);
            let mut damages = Vec::new();
            for world in WORLDS {
                let of = every_damage(&world.1(), &TABLES, &values);
                assert!(of.len() > 2_000, "{}", of.len());
                damages.extend(of.into_iter().map(|d| (d, world)));
            }
            let cases: Vec<_> = part_of(&damages)
                .into_iter()
                .enumerate()
                .map(|(n, d)| (d, ["once", "soon"][n % 2]))
                .collect();
            by_the_start(&cases);
        }

        /// The same for every other word that the state of a row can have. A settled word
        /// without its time is damage: the row still waits, and is there again after the
        /// repair.
        fn beside_another_state_a_commit_goes_by_the_start(p: Part) {
            let mut cases = Vec::new();
            for world in WORLDS {
                let mut hidden = std::collections::BTreeSet::new();
                for (table, waited, waits, damage) in other_states(&world.1()) {
                    if waited && !waits {
                        hidden.insert(table);
                    }
                    cases.extend(["once", "soon"].map(|name| ((damage.clone(), world), name)));
                }
                // The hand-back leaves no open intent and no open proposal.
                let all: &[&str] = match world.0 {
                    "kernel" => &["deliveries", "intents", "lineage", "proposals"],
                    _ => &["deliveries", "lineage"],
                };
                assert!(hidden.iter().eq(all), "{} {hidden:?}", world.0);
            }
            by_the_start(&p.take(cases));
        }

        in_parts!(beside_another_state_a_commit_goes_by_the_start: part_0 part_1);

        /// See `beside_damage_a_commit_goes_by_the_start`.
        fn by_the_start(cases: &[((String, World), &str)]) {
            let failed = sweep(cases, |((damage, (world, made)), name)| {
                let damaged = || {
                    let h = made();
                    assert_eq!(raw(&h).execute(damage, []).unwrap(), 1);
                    h
                };
                let served = starts(damaged());
                let table = damage.split(' ').nth(1).unwrap();
                let row = damage.rsplit(' ').next().unwrap();
                let mut h = damaged();
                let is_open = open(&h, table, row);
                let nowhere =
                    damage.contains(" SET swarm = ") || damage.contains(" SET swarm_id = ");
                let before = whole(&h);
                let r = commit(&mut h, name);
                let refused = r.code() == Some("corrupt_store");
                let marked = !h.service.is_served(&BAD.parse().unwrap());
                let case = format!(
                    "{world} {name}, {damage}: {:?}, marked {marked}, open {is_open}, a start serves {served}",
                    r.code()
                );
                let right = if refused {
                    // Some rows stop a commit whatever names it gives. One without a Swarm
                    // stops this one only while it is open.
                    let any = || commit(&mut damaged(), "fresh").code() == Some("corrupt_store");
                    (!served && (is_open || marked) || any()) && whole(&h) == before
                } else {
                    r.code().is_none() && (!is_open || (served && !nowhere))
                };
                if right && !(nowhere && is_open && marked) {
                    return Ok(());
                }
                Err(case)
            });
            assert!(
                failed.is_empty(),
                "{} of {}: {failed:#?}",
                failed.len(),
                cases.len()
            );
        }

        /// Damage outside the five tables that contradicts a row that waits in them: the record of
        /// a spawn whose member has another time or name, and a credential for another member or
        /// from another driver than its session's. Only one check each finds it.
        #[test]
        fn a_commit_compares_what_waits_with_its_spawn_and_its_credentials() {
            for damage in [
                "UPDATE spawn_history SET at = at - 1 WHERE swarm_id = ?1 AND member_id = 'soon'",
                "UPDATE spawn_history SET member_id = 'alice' WHERE swarm_id = ?1
                     AND member_id = 'soon'",
                "UPDATE credentials SET member = 'alice' WHERE swarm_id = ?1 AND member = 'gen'",
                "UPDATE credentials SET issued_by = 'drv_7123456789ABCDEFGHJKMNPQRS'
                     WHERE swarm_id = ?1 AND member = 'dora'",
            ] {
                for (name, code) in [("fresh", None), ("once", Some("corrupt_store"))] {
                    let mut h = world();
                    assert_eq!(raw(&h).execute(damage, [BAD]).unwrap(), 1, "{damage}");
                    let before = whole(&h);
                    assert_eq!(commit(&mut h, name).code(), code, "{name}: {damage}");
                    if code.is_some() {
                        assert!(
                            whole(&h) == before,
                            "{damage}: the refusal changed something"
                        );
                        assert!(!h.service.is_served(&BAD.parse().unwrap()), "{damage}");
                    }
                    assert!(!starts(h), "{name}: {damage}");
                }
            }
        }

        /// A commit that gives no used ID goes on, whatever waits for its repair.
        #[test]
        fn a_new_name_is_given_beside_damage() {
            for damage in [
                "UPDATE deliveries SET sender = 'zed' WHERE swarm = ?1 AND state = 'queued'",
                "UPDATE proposals SET grants = x'ff' WHERE swarm_id = ?1",
                // Another name that the Swarm has used: a delivery that the sender did not
                // address so, and the parent of a live member who has ended.
                "UPDATE deliveries SET recipient = 'once' WHERE swarm = ?1 AND recipient = 'alice'",
                "UPDATE lineage SET parent_member_id = 'once' WHERE swarm_id = ?1
                     AND member_id = 'soon'",
            ] {
                for (name, code) in [("fresh", None), ("once", Some("corrupt_store"))] {
                    let mut h = world();
                    assert!(raw(&h).execute(damage, [BAD]).unwrap() > 0, "{damage}");
                    assert_eq!(commit(&mut h, name).code(), code, "{name}: {damage}");
                    assert!(name == "fresh" || !starts(h), "{name}: {damage}");
                }
            }
        }

        /// A settled word in `state` does not say that an open row is over: the time of the end
        /// is missing. A start finds that, and so does the commit, which would otherwise let the
        /// row take effect for the member that came back.
        #[test]
        fn a_settled_word_alone_settles_nothing() {
            let mut cases = 0;
            for (world, made) in WORLDS {
                for (table, swarm, words, time) in [
                    (
                        "deliveries",
                        "swarm",
                        "handed_off consumed failed expired",
                        "terminal_at",
                    ),
                    ("intents", "swarm_id", "done failed cancelled", "settled_at"),
                    ("lineage", "swarm_id", "terminated", "terminated_at"),
                    (
                        "proposals",
                        "swarm_id",
                        "approved rejected expired superseded",
                        "decided_at",
                    ),
                ] {
                    let sql = format!(
                        "SELECT CAST(rowid AS TEXT) FROM {table} WHERE {swarm} = ?1 AND {time} IS NULL"
                    );
                    let db = raw(&made());
                    let mut open = db.prepare(&sql).unwrap();
                    let open: Vec<String> = open
                        .query_map([BAD], |r| r.get(0))
                        .unwrap()
                        .map(Result::unwrap)
                        .collect();
                    for (row, word) in open
                        .iter()
                        .flat_map(|row| words.split(' ').map(move |w| (row, w)))
                    {
                        let case = format!("{world}: {table} {row} {word}");
                        let mut h = made();
                        let sql =
                            format!("UPDATE {table} SET state = '{word}' WHERE rowid = {row}");
                        assert_eq!(raw(&h).execute(&sql, []).unwrap(), 1);
                        let before = whole(&h);
                        assert_eq!(
                            commit(&mut h, "once").code(),
                            Some("corrupt_store"),
                            "{case}"
                        );
                        assert!(whole(&h) == before, "{case}");
                        assert!(!h.service.is_served(&BAD.parse().unwrap()), "{case}");
                        assert!(!starts(h), "{case}");
                        cases += 1;
                    }
                }
            }
            assert!(cases > 20, "{cases}");
            // An end that lost its time is no end either.
            for (table, time, row) in [
                ("lineage", "terminated_at", "member_id = 'once'"),
                (
                    "intents",
                    "settled_at",
                    "member_id = 'once' AND state = 'done'",
                ),
            ] {
                let mut h = world();
                let sql = format!("UPDATE {table} SET {time} = NULL WHERE swarm_id = ?1 AND {row}");
                assert_eq!(raw(&h).execute(&sql, [BAD]).unwrap(), 1, "{table}");
                assert_eq!(
                    commit(&mut h, "once").code(),
                    Some("corrupt_store"),
                    "{table}"
                );
                assert!(!starts(h), "{table}");
            }
        }

        /// A row that is over and names no Swarm hides nothing that could still happen. The next
        /// start refuses the ledger for it, as before.
        #[test]
        fn a_settled_row_without_a_swarm_stops_no_commit() {
            for (table, row) in [
                ("sessions", "member = 'once'"),
                ("intents", "state = 'done' AND member_id = 'once'"),
                ("proposals", "state <> 'pending'"),
            ] {
                let mut h = world();
                raw(&h)
                    .execute_batch(
                        "UPDATE proposals SET state = 'rejected', decided_at = created_at",
                    )
                    .unwrap();
                let sql = format!("UPDATE {table} SET swarm_id = 'x' WHERE {row}");
                assert!(raw(&h).execute(&sql, []).unwrap() > 0, "{table}");
                assert_eq!(commit(&mut h, "once").code(), None, "{table}");
                assert!(!starts(h), "{table}");
            }
        }

        /// A record of the used IDs that cannot be read may be the one of any name: no request
        /// adds a member beside it, and a spawn says `member_exists` only of an ID that another
        /// record names. A commit that adds nobody goes on.
        #[test]
        fn a_damaged_record_of_used_ids_admits_nobody() {
            let mut cases = Vec::new();
            for (set, readable) in [
                ("member_id = 'x y'", false),
                ("member_id = ''", false),
                ("member_id = 'é'", false),
                ("swarm_id = 'x'", true),
            ] {
                for of in ["once", "gen"] {
                    for by in ["spawn", "commit"] {
                        for asked in ["once", "fresh"] {
                            cases.push((set, readable, of, by, asked));
                        }
                    }
                }
            }
            for (set, readable, of, by, asked) in cases {
                let case = format!("{set} of {of}, {by} {asked}");
                let mut h = world();
                let sql = format!(
                    "UPDATE used_members SET {set} WHERE swarm_id = ?1 AND member_id = '{of}'"
                );
                assert_eq!(raw(&h).execute(&sql, [BAD]).unwrap(), 1, "{case}");
                let before = whole(&h);
                let r = if by == "commit" {
                    commit(&mut h, asked)
                } else {
                    let p = json!({"swarm_id": BAD, "operation_id": "s", "parent": who(1, 1),
                        "member_id": asked, "grants": [], "request_digest": digest("aa"),
                        "launch_digest": digest("bb"), "prompt_digest": digest("cc"),
                        "replay_key": "s", "binding_kind": "paseo", "pool": "codex"});
                    tell(&mut h, "driver", "member.spawn", &p)
                };
                let text = String::from_utf8_lossy(&r.raw).into_owned();
                let known = by == "spawn" && asked == "once" && of != "once";
                // A record without a Swarm concerns the ID in it, and every return.
                let free = readable && asked == "fresh";
                let says = match (known, free) {
                    (true, _) => "\"member_exists\"",
                    (_, true) => "\"result\"",
                    _ => "\"corrupt_store\"",
                };
                assert!(text.contains(says), "{case}: {text}");
                assert!(free || whole(&h) == before, "{case}: changed");
                let served = h.service.is_served(&BAD.parse().unwrap());
                assert_eq!(served, readable || known, "{case}");
                assert!(h.service.is_served(&GOOD.parse().unwrap()), "{case}");
                assert!(!starts(h), "{case}");
            }
            let mut h = world();
            let sql = "UPDATE used_members SET member_id = '' WHERE member_id = 'once'";
            assert!(raw(&h).execute(sql, []).unwrap() > 0);
            super::handed_back::policy(&mut h, "same-members", None, "");
            assert!(h.service.is_served(&BAD.parse().unwrap()));
        }
    }

    /// A ledger that a repair left with the live credential of a member who is gone, because
    /// the write that removed the member did not see the damaged row.
    #[test]
    fn a_repaired_ledger_gets_free_of_an_overlooked_credential() {
        use gains::who;
        use handed_back::{attach, policy, spawn};
        let cred = id("cred", BAD, 4);
        for (column, sound) in [("state", "live"), ("swarm_id", BAD)] {
            for first in ["member.spawn", "policy.commit"] {
                let mut h = gains::plain();
                let set = |h: &H, value: &str| {
                    let sql = format!(
                        "UPDATE credentials SET {column} = '{value}' WHERE credential_id = '{cred}'"
                    );
                    assert_eq!(raw(h).execute(&sql, []).unwrap(), 1);
                };
                let state = |h: &H| -> String {
                    let sql = "SELECT state FROM credentials WHERE credential_id = ?1";
                    raw(h).query_row(sql, [&cred], |r| r.get(0)).unwrap()
                };
                set(&h, "x");
                policy(&mut h, "without-dora", None, "dora");
                set(&h, sound);
                assert_eq!(state(&h), "live");
                let mut h = h.restart().unwrap();
                assert!(h.service.is_served(&BAD.parse().unwrap()));
                attach(&mut h, "attach");
                let mut writes = ["member.spawn", "policy.commit"];
                writes.sort_by_key(|w| *w != first);
                for write in writes {
                    if write == "member.spawn" {
                        spawn(&mut h, "spawn", "new", &who(1, 1));
                    } else {
                        policy(&mut h, "same-members", None, "");
                    }
                    assert_eq!(state(&h), "revoked", "{column}: {write}");
                }
            }
        }
    }

    /// What an end passed over is settled after the repair, before anything acts on it (SPEC
    /// §15.11 "After the repair"). Each case runs twice, on a sound ledger and beside damage
    /// that is repaired before the next start, and the two must agree afterwards.
    mod left_over {
        use super::gains::{caller, done, number, plain, spawned_as_by_an_older_kernel, who};
        use super::handed_back::{attach, spawn};
        use super::*;
        use swarm_kernel_store::points;

        /// A column of one row, and a value that cannot be read.
        struct Broken {
            table: &'static str,
            row: &'static str,
            column: &'static str,
            value: &'static str,
        }

        const fn broken(
            table: &'static str,
            row: &'static str,
            column: &'static str,
            value: &'static str,
        ) -> Broken {
            Broken {
                table,
                row,
                column,
                value,
            }
        }

        const N1: &str = "member = 'n1'";
        /// The operator of the other Swarm.
        const OP2: &str = "op_1A23456789ABCDEFGHJKMNPQRS";
        /// The delivery of [`message`].
        const LAST: &str =
            "seq = (SELECT max(seq) FROM deliveries AS o WHERE o.swarm = deliveries.swarm)";

        type Step = dyn Fn(&mut H);

        fn rows(h: &H, sql: &str) -> Vec<String> {
            let db = raw(h);
            let mut stmt = db.prepare(sql).unwrap();
            let rows = stmt.query_map([], |r| r.get(0)).unwrap();
            rows.map(Result::unwrap).collect()
        }

        /// Everything that an end settles, without the audit and the times. Which of two true
        /// causes ended a credential, and whether the lease of a settled intent lapsed first,
        /// depends on what could be read at that moment.
        fn left(h: &H) -> Vec<String> {
            let mut out = Vec::new();
            for sql in [
                "SELECT 'session ' || member || ' ' || epoch || ' ' || ifnull(end_reason, 'open')
                 FROM sessions WHERE swarm_id = $BAD ORDER BY member, epoch",
                "SELECT 'delivery ' || sender || ' ' || recipient || ' ' || state || ' '
                     || outcome_unknown || ' ' || lease_open || ' ' || stranded
                 FROM deliveries WHERE swarm = $BAD ORDER BY seq",
                "SELECT 'intent ' || kind || ' ' || ifnull(member_id, '') || ' '
                     || ifnull(generation, '') || ' ' || state || ' ' || ifnull(reason, '') || ' '
                     || origin
                 FROM intents WHERE swarm_id = $BAD ORDER BY 1",
                "SELECT 'proposal ' || parent_member_id || ' ' || member_id || ' ' || state
                 FROM proposals WHERE swarm_id = $BAD ORDER BY 1",
                "SELECT 'credential ' || member || ' ' || epoch || ' ' || state
                 FROM credentials WHERE swarm_id = $BAD ORDER BY 1",
                "SELECT 'lineage ' || member_id || ' ' || generation || ' ' || state || ' '
                     || ifnull(terminated_reason, '')
                 FROM lineage WHERE swarm_id = $BAD ORDER BY 1",
            ] {
                out.extend(rows(h, &sql.replace("$BAD", &format!("'{BAD}'"))));
            }
            out
        }

        /// Every row of every table, as text.
        fn whole(h: &H) -> Vec<String> {
            let tables = rows(
                h,
                "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
                 ORDER BY name",
            );
            let mut out = Vec::new();
            for table in tables {
                let columns = rows(
                    h,
                    &format!("SELECT group_concat(name) FROM pragma_table_info('{table}')"),
                );
                let quoted: Vec<String> = columns[0]
                    .split(',')
                    .map(|c| format!("quote({c})"))
                    .collect();
                let sql = format!(
                    "SELECT {} FROM {table} ORDER BY 1",
                    quoted.join(" || ',' || ")
                );
                out.extend(rows(h, &sql).into_iter().map(|r| format!("{table}: {r}")));
            }
            // Every start drops the grants of the kernel before it, and says so.
            out.retain(|r| {
                !r.starts_with("operator_grants: ") && !r.contains("operator.grant.purged")
            });
            out
        }

        /// The ledger of `h`, whose Swarm is served, holds the rows `before`.
        #[track_caller]
        fn untouched(h: &H, before: &[String], case: &str) {
            assert!(h.service.is_served(&BAD.parse().unwrap()), "{case}");
            same(&whole(h), before, case);
        }

        /// The two hold the same rows. The message names only the others.
        #[track_caller]
        fn same(now: &[String], before: &[String], case: &str) {
            let new: Vec<_> = now.iter().filter(|r| !before.contains(r)).collect();
            let gone: Vec<_> = before.iter().filter(|r| !now.contains(r)).collect();
            assert!(
                new.is_empty() && gone.is_empty() && now.len() == before.len(),
                "{case}: new {new:#?}, gone {gone:#?}"
            );
        }

        fn n1() -> H {
            once("left_over::n1", || {
                let mut h = plain();
                attach(&mut h, "attach-a");
                join(&mut h);
                h
            })
        }

        /// `lead` spawns `n1`, which may write to `lead` and spawn.
        fn join(h: &mut H) {
            child(h, "n1", &who(1, 1));
        }

        fn child(h: &mut H, name: &str, parent: &Value) {
            let d = caller(h, "driver");
            let p = json!({"swarm_id": BAD, "operation_id": format!("sp-{name}"),
                "parent": parent, "member_id": name, "request_digest": digest("aa"),
                "grants": [{"capability": "team.message", "scope": ["lead"]},
                    {"capability": "swarm.spawn"}],
                "launch_digest": digest("bb"), "prompt_digest": digest("cc"),
                "replay_key": format!("sp-{name}"), "binding_kind": "paseo", "pool": "codex"});
            assert_eq!(done(h, &d, "member.spawn", &p)["outcome"], "admitted");
        }

        fn lease_intents(h: &mut H) -> Vec<Value> {
            let d = caller(h, "driver");
            let r = done(h, &d, "driver.intents", &json!({"swarm_id": BAD}));
            r["intents"].as_array().unwrap().clone()
        }

        fn bind(h: &mut H, name: &str, operation: &str) -> Value {
            let d = caller(h, "driver");
            let mut all = lease_intents(h);
            // The `create` of a name waits for the `archive` of its earlier holder.
            for i in all.iter().filter(|i| i["kind"] == "archive") {
                let p = json!({"intent_id": i["intent_id"], "lease_epoch": i["lease_epoch"],
                    "outcome": {"kind": "done"}});
                done(h, &d, "driver.intent_report", &p);
            }
            all.extend(lease_intents(h));
            let of = |i: &&Value| i["kind"] == "create" && i["member_id"] == name;
            let create = all.iter().find(of).unwrap();
            let p = json!({"swarm_id": BAD, "operation_id": operation, "member_id": name,
                "intent_id": create["intent_id"],
                "binding": {"kind": "paseo", "handle": format!("agent-{name}")}});
            done(h, &d, "session.bind", &p)["session"].clone()
        }

        fn bound() -> H {
            once("left_over::bound", || {
                let mut h = n1();
                bind(&mut h, "n1", "bind-n1");
                h
            })
        }

        /// Generated members may have children.
        fn deeper(h: &mut H) {
            let o = caller(h, "operator");
            let now = done(h, &o, "policy.get", &json!({"swarm_id": BAD}));
            let mut policy = now["policy"].clone();
            policy["spawn_policy"]["max_depth"] = json!(3);
            let p = json!({"swarm_id": BAD, "expected_revision": now["revision"],
                "digest": digest("dd"), "policy": policy, "plan": [], "operation_id": "deeper"});
            approve(h, "policy.commit", &p, number("deeper"));
            done(h, &o, "policy.commit", &p);
        }

        fn session_of(h: &H, member: &str) -> Value {
            let of = |column: &str| {
                rows(
                    h,
                    &format!(
                        "SELECT CAST({column} AS TEXT) FROM sessions
                         WHERE swarm_id = '{BAD}' AND member = '{member}' AND ended_at IS NULL
                         ORDER BY epoch DESC"
                    ),
                )
                .remove(0)
            };
            json!({"session_id": of("session_id"), "epoch": of("epoch").parse::<u64>().unwrap()})
        }

        /// The one message of these tests, `queued`, `dispatching`, `uncertain` or `again`:
        /// put back into the queue although it may have been handed off.
        fn message(h: &mut H, from: &str, to: &str, state: &str) -> String {
            let d = caller(h, "driver");
            let p = json!({"swarm_id": BAD, "from": session_of(h, from), "to": to,
                "thread_id": "t", "summary": "s", "body": "work", "idempotency_key": to});
            done(h, &d, "message.send", &p);
            let newest = format!(
                "SELECT delivery_id FROM deliveries WHERE swarm = '{BAD}' ORDER BY seq DESC LIMIT 1"
            );
            let id = rows(h, &newest).remove(0);
            // Older ones of the fixture go first.
            if state == "queued" {
                return id;
            }
            loop {
                let r = done(h, &d, "driver.lease", &json!({"max": 8}));
                let leases = r["leases"].as_array().unwrap().clone();
                assert!(!leases.is_empty(), "{to} {state}");
                let mine = leases.iter().any(|l| l["delivery_id"] == id.as_str());
                if mine && state == "dispatching" {
                    break;
                }
                for l in leases {
                    let kind = if l["delivery_id"] == id.as_str() {
                        "uncertain"
                    } else {
                        "handed_off"
                    };
                    let p = json!({"delivery_id": l["delivery_id"],
                        "lease_epoch": l["lease_epoch"], "outcome": {"kind": kind}});
                    done(h, &d, "driver.report", &p);
                }
                if mine {
                    break;
                }
            }
            if state == "again" {
                let o = caller(h, "operator");
                let p = json!({"swarm_id": BAD, "delivery_id": id, "action": "requeue",
                    "accept_duplicate": true, "operation_id": "requeue"});
                approve(h, "delivery.resolve", &p, number("requeue"));
                done(h, &o, "delivery.resolve", &p);
            }
            id
        }

        fn terminate(scope: &'static str) -> impl Fn(&mut H) {
            move |h| {
                let o = caller(h, "operator");
                let mut p = json!({"swarm_id": BAD, "scope": scope, "operation_id": "the-end"});
                if scope == "remove" {
                    p["target_member_id"] = json!("n1");
                }
                done(h, &o, "member.terminate", &p);
            }
        }

        fn detach(h: &mut H) {
            let d = caller(h, "driver");
            let p = json!({"swarm_id": BAD, "end_sessions": true, "operation_id": "the-end"});
            done(h, &d, "driver.detach", &p);
        }

        fn revoke(h: &mut H) {
            let driver = PrincipalRef::Driver(DRV.parse().unwrap());
            h.service.revoke_principal(&driver).unwrap();
        }

        /// The state after `end` and a start, when the row `b` could not be read meanwhile.
        /// A start beside the damage leaves the Swarm out, so nothing binds or is sent before
        /// the rest is settled. Or it serves the Swarm, because it can read the row well
        /// enough to settle it: then the start after the repair writes nothing. A start after
        /// that finds nothing more to do.
        fn after(world: &dyn Fn() -> H, b: Option<&Broken>, end: &Step) -> H {
            let mut h = world();
            let mut repair = None;
            if let Some(b) = b {
                let of = format!(
                    "{} WHERE {} AND {}",
                    b.table,
                    if b.table == "deliveries" {
                        "swarm"
                    } else {
                        "swarm_id"
                    }
                    .to_owned()
                        + &format!(" = '{BAD}'"),
                    b.row
                );
                let row: i64 = raw(&h)
                    .query_row(&format!("SELECT rowid FROM {of}"), [], |r| r.get(0))
                    .unwrap();
                let one = format!("{} WHERE rowid = {row}", b.table);
                let was = rows(&h, &format!("SELECT quote({}) FROM {one}", b.column)).remove(0);
                let set = |value: &str| {
                    format!(
                        "UPDATE {} SET {} = {value} WHERE rowid = {row}",
                        b.table, b.column
                    )
                };
                assert_eq!(raw(&h).execute(&set(b.value), []).unwrap(), 1);
                repair = Some(set(&was));
            }
            end(&mut h);
            if let Some(repair) = repair {
                h = h.restart().unwrap();
                let of = |h: &H, swarm: &str| h.service.is_served(&swarm.parse().unwrap());
                assert!(of(&h, GOOD), "{repair}");
                assert_eq!(raw(&h).execute(&repair, []).unwrap(), 1);
                if of(&h, BAD) {
                    let settled = whole(&h);
                    h = h.restart().unwrap();
                    same(&whole(&h), &settled, &repair);
                }
            }
            let h = h.restart().unwrap();
            assert!(h.service.is_served(&BAD.parse().unwrap()));
            if b.is_none() {
                return h;
            }
            let once = whole(&h);
            let h = h.restart().unwrap();
            same(&whole(&h), &once, "again");
            h
        }

        /// `end` beside each of `damage` leaves the same as on a sound ledger, except for the
        /// lines that `except` names.
        fn agree(world: &dyn Fn() -> H, damage: &[Broken], end: &Step, except: &[&str]) -> H {
            let mut sound = after(world, None, end);
            let of = |h: &H| -> Vec<String> {
                let mut all = left(h);
                all.retain(|r| !except.iter().any(|e| r.starts_with(e)));
                all
            };
            // The start alone settles it. Only an open lease waits for the timer, because the
            // attachments of a marked Swarm end without their leases (SPEC §15.11).
            let leased = |rows: &[String]| rows.iter().any(|r| r.contains(" dispatching "));
            let started = of(&sound);
            let _ = sound.tick();
            for b in damage {
                let case = format!("{} {} = {}", b.table, b.column, b.value);
                let mut h = after(world, Some(b), end);
                if !leased(&of(&h)) {
                    same(&of(&h), &started, &case);
                }
                let _ = h.tick();
                same(&of(&h), &of(&sound), &case);
            }
            sound
        }

        fn has(h: &H, line: &str) {
            let all = left(h);
            assert!(all.iter().any(|r| r == line), "{line}: {all:#?}");
        }

        /// The session names nobody that can be read, and its deliveries wait for no second
        /// handoff (D1).
        #[test]
        fn a_delivery_to_a_session_of_nobody_is_stranded() {
            // The lease of a requeued one is over.
            for (state, open) in [("uncertain", 1), ("again", 0)] {
                let stranded = format!("delivery lead n1 uncertain 1 {open} 1");
                let world = || {
                    let mut h = bound();
                    message(&mut h, "lead", "n1", state);
                    h
                };
                let end = |h: &mut H| {
                    let d = caller(h, "driver");
                    let id = rows(
                        h,
                        "SELECT session_id FROM sessions ORDER BY rowid DESC LIMIT 1",
                    )
                    .remove(0);
                    let p = json!({"swarm_id": BAD, "session": {"session_id": id, "epoch": 1},
                        "reason": "exited", "operation_id": "the-end"});
                    done(h, &d, "session.end", &p);
                };
                let damage = [
                    broken("sessions", N1, "member", "''"),
                    broken("sessions", N1, "member", "'Not A Member'"),
                    broken("sessions", N1, "binding", "x'00'"),
                ];
                let sound = agree(&world, &damage, &end, &[]);
                has(&sound, "session n1 1 exited");
                has(&sound, &stranded);
                let sound = agree(&world, &damage, &detach, &[]);
                has(&sound, "session n1 1 detached");
            }
        }

        /// The delivery itself cannot be read (D3), whichever way the session ends.
        fn passed_over(state: &str) {
            for (from, to) in [("lead", "n1"), ("n1", "lead")] {
                let world = || {
                    let mut h = bound();
                    message(&mut h, from, to, state);
                    h
                };
                let damage = [
                    broken("deliveries", LAST, "lease_open", "7"),
                    broken("deliveries", LAST, "sender", "''"),
                    broken("deliveries", LAST, "recipient", "''"),
                    broken("deliveries", LAST, "state", "'x'"),
                ];
                let ends: [&Step; 4] = [
                    &terminate("remove"),
                    &terminate("stop_all"),
                    &detach,
                    &revoke,
                ];
                for (n, end) in ends.into_iter().enumerate() {
                    // Which column it is matters to no end: each meets all in one of them.
                    let some = if n == 0 { &damage[..] } else { &damage[..2] };
                    agree(&world, some, end, &[]);
                }
            }
        }

        #[test]
        fn a_queued_delivery_that_could_not_be_read_is_settled() {
            passed_over("queued");
        }

        #[test]
        fn a_dispatching_delivery_that_could_not_be_read_is_settled() {
            passed_over("dispatching");
        }

        #[test]
        fn an_uncertain_delivery_that_could_not_be_read_is_settled() {
            passed_over("uncertain");
        }

        #[test]
        fn a_requeued_delivery_that_could_not_be_read_is_settled() {
            passed_over("again");
        }

        /// No driver starts an agent for a member that has ended (D2).
        #[test]
        fn a_create_of_an_ended_member_is_never_leased() {
            let leased = || {
                let mut h = n1();
                lease_intents(&mut h);
                h
            };
            let worlds: [(&dyn Fn() -> H, &str); 2] = [
                (&n1, "intent create n1 1 cancelled superseded spawn"),
                (&leased, "intent create n1 1 failed superseded spawn"),
            ];
            let mine = "member_id = 'n1' AND kind = 'create'";
            let damage = [
                broken("intents", mine, "origin", "'x'"),
                broken("intents", mine, "state", "'x'"),
                broken("intents", mine, "launch_digest", "x'00'"),
                broken("intents", mine, "generation", "0"),
            ];
            for (world, line) in worlds {
                for scope in ["remove", "stop_all"] {
                    has(&agree(world, &damage, &terminate(scope), &[]), line);
                    for b in &damage {
                        let mut h = after(world, Some(b), &terminate(scope));
                        attach(&mut h, "attach-b");
                        let all = lease_intents(&mut h);
                        assert!(all.iter().all(|i| i["kind"] != "create"), "{all:?}");
                    }
                }
            }
        }

        /// A `reset` that was to replace an ended session.
        #[test]
        fn a_reset_of_an_ended_session_is_settled() {
            for lease in [false, true] {
                let world = || {
                    let mut h = bound();
                    let o = caller(&h, "operator");
                    let p = json!({"swarm_id": BAD, "member_id": "n1", "operation_id": "reset",
                        "expected_session": session_of(&h, "n1"), "replay_key": "reset"});
                    approve(&mut h, "member.reset", &p, number("reset"));
                    done(&mut h, &o, "member.reset", &p);
                    if lease {
                        lease_intents(&mut h);
                    }
                    h
                };
                let mine = "member_id = 'n1' AND kind = 'reset'";
                let damage = [
                    broken("intents", mine, "origin", "'x'"),
                    broken("intents", mine, "expected_epoch", "0"),
                    broken("sessions", N1, "member", "''"),
                ];
                agree(&world, &damage, &detach, &[]);
                agree(&world, &damage, &revoke, &[]);
                for scope in ["remove", "stop_all"] {
                    // The answer has named `n1` in `unarchived_members` instead.
                    let except = ["intent archive n1"];
                    agree(&world, &damage, &terminate(scope), &except);
                }
            }
        }

        /// Makes the one pending proposal of the Swarm a request of `n1`.
        fn proposed_by_n1(h: &H) {
            let set = "UPDATE proposals SET parent_member_id = 'n1', state = 'pending',
                decided_at = NULL WHERE swarm_id = ?1";
            assert_eq!(raw(h).execute(set, [BAD]).unwrap(), 1);
            let of = h.service.store().pending_proposals(&BAD.parse().unwrap());
            let digest = swarm_kernel_proto::lifecycle::proposal_digest(
                BAD.parse().unwrap(),
                &of.unwrap()[0],
            )
            .unwrap();
            let set = "UPDATE proposals SET proposal_digest = ?1 WHERE swarm_id = ?2";
            assert_eq!(raw(h).execute(set, (digest, BAD)).unwrap(), 1);
        }

        /// Nobody can approve what a member that has ended asked for.
        #[test]
        fn a_proposal_of_an_ended_member_is_superseded() {
            let world = || {
                let h = bound();
                proposed_by_n1(&h);
                h
            };
            let damage = [
                broken("proposals", "state = 'pending'", "reasons", "'x'"),
                broken("proposals", "state = 'pending'", "parent_member_id", "''"),
                broken("proposals", "state = 'pending'", "state", "'x'"),
            ];
            for scope in ["remove", "stop_all"] {
                let h = agree(&world, &damage, &terminate(scope), &[]);
                assert!(
                    left(&h).iter().any(|r| r.ends_with(" superseded")),
                    "{:#?}",
                    left(&h)
                );
            }
        }

        /// A session that names nobody stays open when its member ends, because nothing says
        /// that it is the member's. After the repair it does.
        #[test]
        fn a_session_of_an_ended_member_ends() {
            let world = || {
                let mut h = bound();
                message(&mut h, "lead", "n1", "uncertain");
                h
            };
            let damage = [
                broken("sessions", N1, "member", "''"),
                broken("sessions", N1, "binding", "x'00'"),
                broken("sessions", N1, "driver", "'x'"),
            ];
            for scope in ["remove", "stop_all"] {
                let except = ["intent archive n1"];
                let h = agree(&world, &damage, &terminate(scope), &except);
                has(&h, "session n1 1 terminated");
            }
            agree(&world, &damage, &revoke, &[]);
        }

        /// A child that could not be told from somebody else's ends with its parent, and
        /// everybody below it (#773): its agent is never started.
        #[test]
        fn a_child_of_an_ended_member_ends() {
            // `mid` has a session. `kid` waits for its `create`, or its driver knows of it.
            for state in ["pending", "dispatching"] {
                let world = || {
                    let mut h = plain();
                    attach(&mut h, "attach-a");
                    deeper(&mut h);
                    join(&mut h);
                    bind(&mut h, "n1", "bind-n1");
                    let parent = session_of(&h, "n1");
                    child(&mut h, "mid", &parent);
                    bind(&mut h, "mid", "bind-mid");
                    let parent = session_of(&h, "mid");
                    child(&mut h, "kid", &parent);
                    message(&mut h, "lead", "mid", "uncertain");
                    if state == "dispatching" {
                        lease_intents(&mut h);
                    }
                    h
                };
                let damage = [
                    broken("lineage", "member_id = 'mid'", "parent_member_id", "'5'"),
                    broken("lineage", "member_id = 'kid'", "parent_member_id", "'5'"),
                ];
                // The start names itself as the origin of what follows from an end.
                let except = ["intent archive", "intent cleanup"];
                let h = agree(&world, &damage, &terminate("remove"), &except);
                has(&h, "lineage kid 1 terminated ancestor_terminated");
                for b in &damage {
                    let h = after(&world, Some(b), &terminate("remove"));
                    if b.row.contains("mid") {
                        has(&h, "intent archive mid 1 pending  terminate");
                    }
                    let all = left(&h);
                    let cleanup = all.iter().any(|r| r.starts_with("intent cleanup kid"));
                    assert_eq!(cleanup, state == "dispatching", "{all:#?}");
                }
            }
        }

        /// A parent that nobody knows is a damaged name and no ended parent, so the child
        /// stays, and works again after the repair.
        #[test]
        fn a_child_of_an_unknown_parent_does_not_end() {
            let h = bound();
            let set = |h: &H, parent: &str| {
                let sql = "UPDATE lineage SET parent_member_id = ?1 WHERE member_id = 'n1'";
                assert_eq!(raw(h).execute(sql, [parent]).unwrap(), 1);
            };
            // The stored answer of the spawn would say it too; an imported member has none.
            assert_eq!(
                raw(&h)
                    .execute("DELETE FROM operations WHERE method = 'member.spawn'", [])
                    .unwrap(),
                1
            );
            let before = whole(&h);
            set(&h, "nobody");
            let h = h.restart().unwrap();
            assert!(!h.service.is_served(&BAD.parse().unwrap()));
            assert!(h.service.is_served(&GOOD.parse().unwrap()));
            set(&h, "lead");
            untouched(&h.restart().unwrap(), &before, "repaired");
        }

        /// The session of such a child is left over for a reason of its own. It ends once.
        #[test]
        fn a_child_whose_driver_is_revoked_ends_once() {
            let mut h = plain();
            attach(&mut h, "attach-a");
            deeper(&mut h);
            join(&mut h);
            bind(&mut h, "n1", "bind-n1");
            let parent = session_of(&h, "n1");
            child(&mut h, "mid", &parent);
            bind(&mut h, "mid", "bind-mid");
            let set = |h: &H, parent: &str, driver: &str| {
                let sql = format!(
                    "UPDATE lineage SET parent_member_id = '{parent}' WHERE member_id = 'mid';
                     UPDATE sessions SET driver = '{driver}' WHERE member = 'mid'"
                );
                raw(h).execute_batch(&sql).unwrap();
            };
            set(&h, "5", "x");
            terminate("remove")(&mut h);
            revoke(&mut h);
            set(&h, "n1", DRV);
            has(&h, "session mid 1 open");
            let h = h.restart().unwrap();
            assert!(h.service.is_served(&BAD.parse().unwrap()));
            has(&h, "session mid 1 terminated");
            has(&h, "lineage mid 1 terminated ancestor_terminated");
            let once = whole(&h);
            untouched(&h.restart().unwrap(), &once, "again");
        }

        /// The row of the member itself had another name when it ended, so nothing of it was
        /// found (#773).
        #[test]
        fn a_member_that_ended_under_another_name_is_settled() {
            for state in ["uncertain", "again"] {
                let world = || {
                    let mut h = bound();
                    message(&mut h, "lead", "n1", state);
                    h
                };
                let damage = [broken("lineage", "member_id = 'n1'", "member_id", "'x'")];
                let except = ["intent archive n1"];
                agree(&world, &damage, &terminate("stop_all"), &except);
                let mut h = after(&world, Some(&damage[0]), &terminate("stop_all"));
                assert!(!left(&h).iter().any(|r| r.starts_with(except[0])));
                let notes = h.service.take_notes();
                assert!(notes.is_empty(), "the second start is silent: {notes:?}");
            }
        }

        /// A credential whose own row could not be read.
        #[test]
        fn a_credential_of_an_ended_session_ends() {
            let world = || {
                let mut h = bound();
                let d = caller(&h, "driver");
                let p = json!({"swarm_id": BAD, "session": session_of(&h, "n1")});
                done(&mut h, &d, "session.credential.issue", &p);
                h
            };
            let damage = [
                broken("credentials", N1, "ceiling", "x'00'"),
                broken("credentials", N1, "issued_by", "'x'"),
                broken("credentials", N1, "state", "'x'"),
            ];
            let ends: [&Step; 4] = [
                &terminate("remove"),
                &terminate("stop_all"),
                &detach,
                &revoke,
            ];
            for end in ends {
                let h = agree(&world, &damage, end, &[]);
                assert!(
                    !left(&h)
                        .iter()
                        .any(|r| r.starts_with("credential n1 1 live"))
                );
            }
        }

        /// The start changes no byte of a sound ledger, whatever ended in it.
        #[test]
        fn a_sound_ledger_stays_as_it_is() {
            let ends: [(&str, &Step); 5] = [
                ("nothing", &|_| {}),
                ("remove", &terminate("remove")),
                ("stop_all", &terminate("stop_all")),
                ("detach", &detach),
                ("revoke", &revoke),
            ];
            for (name, end) in ends {
                for state in ["queued", "dispatching", "uncertain", "again"] {
                    let mut h = super::gains::world();
                    attach(&mut h, "attach-a");
                    join(&mut h);
                    bind(&mut h, "n1", "bind-n1");
                    message(&mut h, "lead", "n1", state);
                    end(&mut h);
                    let before = whole(&h);
                    let h = h.restart().unwrap();
                    untouched(&h, &before, &format!("{name} {state}"));
                }
            }
        }

        /// A delivery that was under way when its session ended, and lapsed after the member
        /// came back to the same native session, is in its domain: it is not stranded.
        #[test]
        fn a_member_that_came_back_keeps_its_delivery() {
            let mut h = bound();
            message(&mut h, "lead", "n1", "uncertain");
            // As a new session of the member with the same native object leaves it.
            raw(&h)
                .execute_batch(&format!(
                    "CREATE TEMP TABLE t AS SELECT * FROM sessions WHERE swarm_id = '{BAD}' AND {N1};
                     UPDATE t SET epoch = 2, session_id = '{}';
                     UPDATE sessions SET state = 'ended', ended_at = {NOW}, end_reason = 'lost',
                         replaced_at = {NOW} WHERE swarm_id = '{BAD}' AND {N1};
                     INSERT INTO sessions SELECT * FROM t",
                    id("sess", BAD, 0)
                ))
                .unwrap();
            h = h.restart().unwrap();
            assert!(h.service.is_served(&BAD.parse().unwrap()));
            let of = format!(
                "SELECT CAST(stranded AS TEXT) FROM deliveries WHERE swarm = '{BAD}' AND {LAST}"
            );
            assert_eq!(rows(&h, &of), ["0"]);
        }

        /// A session that a hand-back left behind belongs to nobody, and only its driver ends
        /// it (SPEC §14.9): the start leaves it and what is bound to it alone.
        #[test]
        fn a_session_that_a_hand_back_left_stays_open() {
            for (n, h) in super::handed_back::worlds().into_iter().enumerate() {
                let before = whole(&h);
                let h = h.restart().unwrap();
                untouched(&h, &before, &format!("world {n}"));
            }
        }

        /// The name of a removed member went on to a native session before the switch back to
        /// the kernel. The generation that ended is of an earlier period.
        #[test]
        fn a_session_from_after_a_hand_back_stays_open() {
            let mut h = super::handed_back::retired_with(&|h| {
                let end = format!(
                    "UPDATE lineage SET state = 'terminated', terminated_reason = 'removed',
                         terminated_at = {NOW}, terminated_by = '{OP}' WHERE member_id = 'x'"
                );
                assert_eq!(raw(h).execute(&end, []).unwrap(), 1);
            });
            let before = whole(&h);
            h = h.restart().unwrap();
            untouched(&h, &before, "handed back");
        }

        /// A new holder of the name of a removed member keeps what it has, and one that never
        /// bound ends without the session of the earlier holder.
        #[test]
        fn a_later_generation_is_not_the_ended_one() {
            let mut h = bound();
            terminate("remove")(&mut h);
            spawn(&mut h, "again", "n1", &who(1, 1));
            bind(&mut h, "n1", "bind-again");
            message(&mut h, "lead", "n1", "uncertain");
            let before = whole(&h);
            let h = h.restart().unwrap();
            untouched(&h, &before, "bound again");
            let mut h = super::handed_back::retired_with(&|_| {});
            spawn(&mut h, "again", "x", &who(1, 1));
            let o = caller(&h, "operator");
            let p = json!({"swarm_id": BAD, "scope": "remove", "target_member_id": "x",
                "operation_id": "the-end"});
            done(&mut h, &o, "member.terminate", &p);
            let before = whole(&h);
            let h = h.restart().unwrap();
            untouched(&h, &before, "never bound");
        }

        /// The policy has given the name of a removed member to a configured one. What that
        /// one has is its own.
        #[test]
        fn a_configured_member_with_an_ended_name_keeps_everything() {
            let mut h = bound();
            terminate("remove")(&mut h);
            let n1 = json!({"member_id": "n1", "role_id": "boss", "pool": "codex"});
            super::handed_back::policy(&mut h, "configured", Some(n1), "");
            raw(&h)
                .execute_batch(&format!(
                    "CREATE TEMP TABLE t AS SELECT * FROM sessions WHERE swarm_id = '{BAD}' AND {N1};
                     UPDATE t SET epoch = 2, session_id = '{}', state = 'open', ended_at = NULL, end_reason = NULL;
                     UPDATE sessions SET replaced_at = {NOW} WHERE swarm_id = '{BAD}' AND {N1};
                     INSERT INTO sessions SELECT * FROM t",
                    id("sess", BAD, 0)
                ))
                .unwrap();
            message(&mut h, "lead", "n1", "queued");
            message(&mut h, "n1", "lead", "queued");
            proposed_by_n1(&h);
            let before = whole(&h);
            let h = h.restart().unwrap();
            untouched(&h, &before, "configured");
        }

        /// A policy that takes `dora` out while the row of her session does not say whose it
        /// is gets `corrupt_store`: the session would have its power back when a later policy
        /// uses the name again (#794, #797). One that takes nobody out goes on.
        #[test]
        fn a_configured_member_with_a_lost_session_is_not_removed() {
            let old = id("sess", BAD, 5);
            let commit = |h: &mut H, name: &str, named: bool, plan: &Value| {
                let o = caller(h, "operator");
                let now = done(h, &o, "policy.get", &json!({"swarm_id": BAD}));
                let mut policy = now["policy"].clone();
                let members = policy["members"].as_array_mut().unwrap();
                if named && !members.iter().any(|m| m["member_id"] == "dora") {
                    let mut dora = members[0].clone();
                    dora["member_id"] = json!("dora");
                    members.push(dora);
                }
                members.retain(|m| named || m["member_id"] != "dora");
                let p = json!({"swarm_id": BAD, "expected_revision": now["revision"],
                    "digest": digest("dd"), "policy": policy, "plan": plan,
                    "operation_id": name});
                approve(h, "policy.commit", &p, number(name));
                call(h, "operator", "policy.commit", &p)
            };
            let archive = json!([{"action": "archive", "member_id": "dora",
                "replay_key": "rk-dora", "expected_session": who(5, 1)}]);
            for (set, back, marked, native) in [
                ("member = ''", "member = 'dora'".to_owned(), true, true),
                ("swarm_id = 'x'", format!("swarm_id = '{BAD}'"), false, true),
                // Nothing native is behind a pull-only one, but its power is the same.
                ("member = ''", String::new(), true, false),
            ] {
                let mut h = plain();
                attach(&mut h, "attach-a");
                let change = |h: &H, set: &str| {
                    let sql = format!("UPDATE sessions SET {set} WHERE session_id = '{old}'");
                    assert_eq!(raw(h).execute(&sql, []).unwrap(), 1);
                };
                let sql = "DELETE FROM credentials WHERE swarm_id = ?1 AND member = 'dora'";
                raw(&h).execute(sql, [BAD]).unwrap();
                if !native {
                    change(&h, &format!("driver = '{OP}'"));
                }
                change(&h, set);
                ok(&commit(&mut h, "nobody", true, &json!([])));
                let before = whole(&h);
                for (name, plan) in [("empty", &json!([])), ("archive", &archive)] {
                    let r = commit(&mut h, name, false, plan);
                    assert_eq!(r.code(), Some("corrupt_store"), "{set} {name}");
                    if marked {
                        break;
                    }
                }
                let kept = |h: &H| -> Vec<String> {
                    let mut all = whole(h);
                    all.retain(|r| !r.starts_with("operator_") && !r.starts_with("audit: "));
                    all
                };
                let mut before = before;
                before.retain(|r| !r.starts_with("operator_") && !r.starts_with("audit: "));
                same(&kept(&h), &before, set);
                assert_eq!(h.service.is_served(&BAD.parse().unwrap()), !marked, "{set}");
                if !native {
                    continue;
                }
                change(&h, &back);
                let mut h = h.restart().unwrap();
                ok(&commit(&mut h, "gone", false, &archive));
                ok(&commit(&mut h, "again", true, &json!([])));
                attach(&mut h, "attach-b");
                let p = json!({"swarm_id": BAD, "from": who(5, 1), "to": "lead", "thread_id": "t",
                    "summary": "s", "body": "b", "idempotency_key": "old"});
                let d = caller(&h, "driver");
                let (r, ..) = answer(&mut h, &d, "message.send", &p);
                assert!(r.contains("\"conflict\""), "{set}: {r}");
            }
        }

        /// The policy without `out` and with `add`. `plan` goes with it.
        fn commit(h: &mut H, op: &str, out: &str, add: Option<Value>, plan: &Value) -> String {
            let o = caller(h, "operator");
            let now = done(h, &o, "policy.get", &json!({"swarm_id": BAD}));
            let mut policy = now["policy"].clone();
            let members = policy["members"].as_array_mut().unwrap();
            members.retain(|m| m["member_id"] != out);
            members.extend(add);
            let p = json!({"swarm_id": BAD, "expected_revision": now["revision"],
                "digest": digest("dd"), "policy": policy, "plan": plan, "operation_id": op});
            approve(h, "policy.commit", &p, number(op));
            answer(h, &o, "policy.commit", &p).0
        }

        /// `n1`, a child of the configured `dora`, or its child `mid`, with one session, with
        /// a second one after a reset, or with a pull-only one after its first has ended.
        fn generations(who_has: &str, past: &str) -> H {
            let mut h = plain();
            attach(&mut h, "attach-a");
            deeper(&mut h);
            let dora = json!({"member_id": "dora", "role_id": "boss", "pool": "codex"});
            let r = commit(&mut h, "boss", "dora", Some(dora), &json!([]));
            assert!(r.contains("\"result\""), "{r}");
            child(&mut h, "n1", &who(5, 1));
            bind(&mut h, "n1", "bind-n1");
            if who_has == "mid" {
                let parent = session_of(&h, "n1");
                child(&mut h, "mid", &parent);
                bind(&mut h, "mid", "bind-mid");
            }
            let (o, d) = (caller(&h, "operator"), caller(&h, "driver"));
            let first = session_of(&h, who_has);
            if past == "reset" {
                let p = json!({"swarm_id": BAD, "member_id": who_has, "operation_id": "reset",
                    "expected_session": first, "replay_key": "reset"});
                approve(&mut h, "member.reset", &p, number("reset"));
                done(&mut h, &o, "member.reset", &p);
                let all = lease_intents(&mut h);
                let reset = all.iter().find(|i| i["kind"] == "reset").unwrap();
                let p = json!({"swarm_id": BAD, "operation_id": "bind-2", "member_id": who_has,
                    "intent_id": reset["intent_id"],
                    "binding": {"kind": "paseo", "handle": "agent-2"}});
                done(&mut h, &d, "session.bind", &p);
            }
            if past == "reopened" {
                let p = json!({"swarm_id": BAD, "session": first, "reason": "exited",
                    "operation_id": "exited"});
                done(&mut h, &d, "session.end", &p);
                let p = json!({"swarm_id": BAD, "member_id": who_has, "expected_session": null,
                    "operation_id": "open"});
                approve(&mut h, "session.open", &p, number("open"));
                // Only a Swarm of `swarm.create` takes one before H1-6.
                let batch = |sql: &str| raw(&h).execute_batch(sql).unwrap();
                batch(&format!(
                    "CREATE TABLE kept AS SELECT * FROM swarm_authority WHERE swarm_id = '{BAD}';
                     CREATE TABLE kept_part AS SELECT * FROM paseo_swarms WHERE swarm_id = '{BAD}';
                     DELETE FROM paseo_swarms WHERE swarm_id = '{BAD}';
                     UPDATE swarm_authority SET origin = 'created', placement_revision = 0
                         WHERE swarm_id = '{BAD}'"
                ));
                done(&mut h, &o, "session.open", &p);
                raw(&h)
                    .execute_batch(&format!(
                        "UPDATE kept SET lineage_revision = (SELECT lineage_revision
                             FROM swarm_authority WHERE swarm_id = '{BAD}');
                         DELETE FROM swarm_authority WHERE swarm_id = '{BAD}';
                         INSERT INTO swarm_authority SELECT * FROM kept; DROP TABLE kept;
INSERT INTO paseo_swarms SELECT * FROM kept_part; DROP TABLE kept_part"
                    ))
                    .unwrap();
            }
            h
        }

        /// Ends `n1` (scope `one` of its parent, `remove`), every generated member, or its
        /// parent.
        fn end_n1(h: &mut H, end: &str, op: &str) -> String {
            // A switch gives `dora` a new session.
            let sql = format!(
                "SELECT count(*) || '' FROM sessions WHERE swarm_id = '{BAD}'
                     AND member = 'dora' AND ended_at IS NULL AND replaced_at IS NULL"
            );
            let dora = if rows(h, &sql) == ["1"] {
                session_of(h, "dora")
            } else {
                who(5, 1)
            };
            if end == "policy" {
                let plan = json!([{"action": "archive", "member_id": "dora", "replay_key": op,
                    "expected_session": dora}]);
                return commit(h, op, "dora", None, &plan);
            }
            let mut p = json!({"swarm_id": BAD, "scope": end, "operation_id": op});
            if end != "stop_all" {
                p["target_member_id"] = json!("n1");
            }
            if end == "one" {
                p["actor"] = dora;
            }
            let c = caller(h, if end == "one" { "driver" } else { "operator" });
            answer(h, &c, "member.terminate", &p).0
        }

        /// The session of `n1` is lost when `remove` ends `n1`, so it stays open, and so does
        /// a delivery that `n1` may have got. The row is repaired, and `swarm downgrade` runs
        /// before any start (D5, D6). Nothing of it comes back with the name: not the session,
        /// and not the delivery, although the same native session is bound again. Before the
        /// repair the downgrade is refused, in a process that knows of no mark.
        #[test]
        fn a_downgrade_between_the_repair_and_the_start_leaves_nothing_open() {
            use super::handed_back::{policy, stored, switch_back};
            use swarm_kernel_server::{OfflineRequest, Service};
            use swarm_kernel_testkit::fakes::{Failpoints, SeededRandom};
            for lost in ["", "member = ''", "epoch = 0"] {
                let mut h = generations("n1", "first");
                let session = session_of(&h, "n1");
                let sent = message(&mut h, "lead", "n1", "uncertain");
                let set = |h: &H, to: &str| {
                    let id = session["session_id"].as_str().unwrap();
                    let sql = format!("UPDATE sessions SET {to} WHERE session_id = '{id}'");
                    assert_eq!(raw(h).execute(&sql, []).unwrap(), 1);
                };
                if !lost.is_empty() {
                    set(&h, lost);
                }
                let r = end_n1(&mut h, "remove", "end-1");
                assert!(r.contains("\"result\""), "{lost}: {r}");
                let now = |column: &str| -> u64 {
                    let sql = format!(
                        "SELECT CAST({column} AS TEXT) FROM swarm_authority AS a
                         JOIN paseo_swarms USING (swarm_id)
                         JOIN policies AS p USING (swarm_id) WHERE swarm_id = '{BAD}'"
                    );
                    rows(&h, &sql)[0].parse().unwrap()
                };
                let p = json!({"swarm_id": BAD, "operation_id": "offline", "native_mode": "off",
                    "expected_mode_revision": now("mode_revision"),
                    "expected_policy_revision": now("revision"),
                    "expected_lineage_revision": now("lineage_revision"),
                    "expected_placement_revision": now("placement_revision"),
                    "expected_driver_epoch": now("driver_epoch")});
                let downgrade = |h: &H| {
                    let faults = std::sync::Arc::new(Failpoints::new());
                    let dir = h.service.store().dir().unwrap();
                    let store = SqliteStore::open(dir, faults.clone()).unwrap();
                    let random = std::sync::Arc::new(SeededRandom::new(77));
                    let config = *h.service.config();
                    let mut off =
                        Service::new(store, h.clock.clone(), random, faults, config).unwrap();
                    let request = OfflineRequest {
                        operator: OP.parse().unwrap(),
                        params: serde_json::from_value(p.clone()).unwrap(),
                        request_digest: [1; 32],
                    };
                    swarm_kernel_testkit::harness::offline_downgrade(&mut off, &request, 1)
                        .map(drop)
                };
                let others = |h: &H| {
                    rows(
                        h,
                        &format!(
                            "SELECT session_id || quote(ended_at) || quote(end_reason)
                             FROM sessions WHERE swarm_id <> '{BAD}' ORDER BY 1"
                        ),
                    )
                };
                let before = others(&h);
                assert!(!before.is_empty());
                // A row that still names `n1` ended with it, whatever its epoch says.
                let open = format!(
                    "SELECT quote(end_reason) FROM sessions WHERE session_id = '{}'",
                    session["session_id"].as_str().unwrap()
                );
                let left = ["NULL"] == rows(&h, &open)[..];
                assert_eq!(left, lost == "member = ''", "{lost}");
                if left {
                    // It may store a passphrase, which is not what the downgrade does.
                    let op = OP.parse().unwrap();
                    swarm_kernel_testkit::harness::approval(h.service.store_mut(), &op);
                    let ledger = whole(&h);
                    let e = downgrade(&h).unwrap_err();
                    assert_eq!(e.code().to_string(), "corrupt_store", "{lost}");
                    assert_eq!(whole(&h), ledger, "{lost}");
                }
                set(&h, "member = 'n1', epoch = 1");
                downgrade(&h).unwrap();
                assert_eq!(others(&h), before, "{lost}: another Swarm");
                let mut h = h.restart().unwrap();
                h.clock.advance(1_000);
                let n1 = json!({"member_id": "n1", "role_id": "boss", "pool": "codex"});
                policy(&mut h, "with-n1", Some(n1), "");
                let resulting = stored(&mut h);
                let same = rows(
                    &h,
                    "SELECT CAST(binding AS TEXT) FROM sessions WHERE member = 'n1'",
                );
                let same: Value = serde_json::from_str(&same[0]).unwrap();
                let bound = json!([{"member_id": "n1", "driver_id": DRV, "binding": same}]);
                switch_back(&mut h, &resulting, &json!([]), &bound);
                let mut h = h.restart().unwrap();
                assert!(h.service.take_notes().is_empty(), "{lost}");
                attach(&mut h, "attach-z");
                let p = json!({"swarm_id": BAD, "from": session, "to": "lead",
                    "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": "old"});
                let d = caller(&h, "driver");
                let r = answer(&mut h, &d, "message.send", &p).0;
                assert!(r.contains("\"conflict\""), "{lost}: {r}");
                let p = json!({"swarm_id": BAD, "delivery_id": sent, "action": "requeue",
                    "accept_duplicate": true, "operation_id": "again"});
                approve(&mut h, "delivery.resolve", &p, number("again"));
                let o = caller(&h, "operator");
                let r = answer(&mut h, &o, "delivery.resolve", &p).0;
                assert!(r.contains("owner_changed"), "{lost}: {r}");
            }
        }

        fn without_records(h: &H) -> Vec<String> {
            let mut all = whole(h);
            all.retain(|r| !r.starts_with("operator_") && !r.starts_with("audit: "));
            all
        }

        /// `session` is nobody's after a policy has taken over the name `member`.
        fn powerless(h: &mut H, member: &str, session: &Value, pull: bool, case: &str) {
            // The native session of the ended one goes first.
            attach(h, "attach-z");
            let d = caller(h, "driver");
            for i in lease_intents(h).iter().filter(|i| i["kind"] == "archive") {
                let p = json!({"intent_id": i["intent_id"], "lease_epoch": i["lease_epoch"],
                    "outcome": {"kind": "done"}});
                done(h, &d, "driver.intent_report", &p);
            }
            let new = json!({"member_id": member, "role_id": "boss", "pool": "codex"});
            let plan = json!([{"action": "create", "binding_kind": "paseo", "member_id": member, "replay_key": "named",
                "launch_digest": digest("bb"), "prompt_digest": digest("cc")}]);
            let r = commit(h, "named", "", Some(new), &plan);
            assert!(r.contains("\"result\""), "{case}: {r}");
            let p = json!({"swarm_id": BAD, "from": session, "to": "lead", "thread_id": "t",
                "summary": "s", "body": "b", "idempotency_key": "old"});
            let r = answer(h, &d, "message.send", &p).0;
            let code = if pull { "\"error\"" } else { "\"conflict\"" };
            assert!(r.contains(code), "{case}: {r}");
            let p = json!({"swarm_id": BAD, "session": session, "operation_id": "cr",
                "ttl_ms": 60000});
            approve(h, "session.credential.issue", &p, number("cr"));
            let o = caller(h, "operator");
            let r = answer(h, &o, "session.credential.issue", &p).0;
            assert!(r.contains("\"conflict\""), "{case}: {r}");
        }

        /// The open session of a generated member does not say whose it is. Only `remove` and
        /// Stop All end the member (Lead #814): they name it and mark the Swarm, so no policy
        /// takes the name over before the start after the repair has ended the session. Every
        /// other end changes nothing.
        fn ends_past_a_lost_session(who_has: &str, past: &str) {
            let damage = [
                ("member", ""),
                ("swarm_id", "x"),
                ("member", "zed"),
                // An older session that has ended counts as the latest then.
                ("epoch", "0"),
                ("epoch", "-1"),
            ];
            for (end, (column, value)) in ["one", "policy", "remove", "stop_all"]
                .into_iter()
                .flat_map(|e| damage.map(|d| (e, d)))
            {
                // A row that names a stranger is one that a hand-back can leave, so only the
                // epochs show that the member's own is lost.
                if value == "zed" && past != "first" {
                    continue;
                }
                let case = format!("{who_has} {past} {column} '{value}' {end}");
                let mut h = generations(who_has, past);
                let session = session_of(&h, who_has);
                let set = |h: &H, to: &str| {
                    let sql = format!(
                        "UPDATE sessions SET {column} = '{to}' WHERE session_id = {}",
                        session["session_id"].to_string().replace('"', "'")
                    );
                    let db = raw(h);
                    db.execute_batch("PRAGMA ignore_check_constraints = 1")
                        .unwrap();
                    assert_eq!(db.execute(&sql, []).unwrap(), 1, "{case}");
                };
                set(&h, value);
                let before = without_records(&h);
                let r = end_n1(&mut h, end, "end-1");
                let served = |h: &H| h.service.is_served(&BAD.parse().unwrap());
                let goes_on = matches!(end, "remove" | "stop_all");
                if goes_on {
                    assert!(r.contains("\"result\""), "{case}: {r}");
                    // Nothing native is behind a pull-only one.
                    let named = format!("\"unarchived_members\":[\"{who_has}\"]");
                    let native = past != "reopened";
                    assert_eq!(r.contains(&named), native, "{case}: {r}");
                    assert_eq!(r.contains("unarchived_members"), native, "{case}: {r}");
                    assert!(!served(&h), "{case}");
                    // The name is not free while the Swarm is marked.
                    let o = caller(&h, "operator");
                    let r = answer(&mut h, &o, "policy.get", &json!({"swarm_id": BAD})).0;
                    assert!(r.contains("\"corrupt_store\""), "{case}: {r}");
                    // Nor does a start before the repair free it. A row that names no Swarm
                    // stops the whole ledger.
                    if value.is_empty() {
                        h = h.restart().unwrap();
                        assert!(!served(&h), "{case}");
                    }
                } else {
                    assert!(r.contains("\"corrupt_store\""), "{case}: {r}");
                    same(&without_records(&h), &before, &case);
                    // The ended session is the member's latest now, and nothing says that the
                    // other row is of this Swarm. A replaced one cannot be the latest.
                    let unmarked = column == "swarm_id" && past == "reopened";
                    assert_eq!(served(&h), unmarked, "{case}");
                }
                let epoch = session["epoch"].to_string();
                set(
                    &h,
                    match column {
                        "member" => who_has,
                        "epoch" => &epoch,
                        _ => BAD,
                    },
                );
                let mut h = h.restart().unwrap();
                assert!(served(&h), "{case}");
                if !goes_on {
                    attach(&mut h, "attach-b");
                    let r = end_n1(&mut h, end, "end-2");
                    assert!(r.contains("\"result\""), "{case}: {r}");
                }
                has(&h, &format!("session {who_has} {epoch} terminated"));
                powerless(&mut h, who_has, &session, past == "reopened", &case);
            }
        }

        #[test]
        fn a_generated_member_with_a_lost_session_ends_only_by_the_operator() {
            ends_past_a_lost_session("n1", "first");
        }
        #[test]
        fn a_generated_member_with_a_lost_session_after_a_reset() {
            ends_past_a_lost_session("n1", "reset");
        }
        #[test]
        fn a_generated_member_with_a_lost_session_after_its_first_ended() {
            ends_past_a_lost_session("n1", "reopened");
        }
        #[test]
        fn a_descendant_with_a_lost_session_ends_only_by_the_operator() {
            ends_past_a_lost_session("mid", "first");
        }
        #[test]
        fn a_descendant_with_a_lost_session_after_a_reset() {
            ends_past_a_lost_session("mid", "reset");
        }
        #[test]
        fn a_descendant_with_a_lost_session_after_its_first_ended() {
            ends_past_a_lost_session("mid", "reopened");
        }

        /// A member whose session has ended still ends by every way, and with nobody named.
        #[test]
        fn a_generated_member_without_an_open_session_ends() {
            for end in ["one", "policy", "remove", "stop_all"] {
                let mut h = generations("n1", "first");
                let d = caller(&h, "driver");
                let p = json!({"swarm_id": BAD, "session": session_of(&h, "n1"),
                    "reason": "exited", "operation_id": "exited"});
                done(&mut h, &d, "session.end", &p);
                let r = end_n1(&mut h, end, "end-1");
                assert!(r.contains("\"result\""), "{end}: {r}");
                assert!(!r.contains("unarchived_members"), "{end}: {r}");
                assert!(h.service.is_served(&BAD.parse().unwrap()), "{end}");
                let all = left(&h);
                let gone = all.iter().any(|r| r.starts_with("lineage n1 1 terminated"));
                assert!(gone, "{end}: {all:#?}");
            }
        }

        /// The first session of `dora` has ended and a second one is open, with an epoch that
        /// cannot be read: then the first counts as her latest. A policy does not take her
        /// out, because the second would act for her again when a later one names her. While
        /// she has no open session, it does.
        #[test]
        fn a_configured_member_with_an_unreadable_epoch_is_not_removed() {
            let served = |h: &H| h.service.is_served(&BAD.parse().unwrap());
            let dora = json!({"member_id": "dora", "role_id": "boss", "pool": "codex"});
            for epoch in [None, Some(0), Some(-1)] {
                let case = format!("{epoch:?}");
                let mut h = plain();
                attach(&mut h, "attach-a");
                let d = caller(&h, "driver");
                let p = json!({"swarm_id": BAD, "session": who(5, 1), "reason": "exited",
                    "operation_id": "exited"});
                done(&mut h, &d, "session.end", &p);
                let Some(epoch) = epoch else {
                    let r = commit(&mut h, "out", "dora", None, &json!([]));
                    assert!(r.contains("\"result\""), "{case}: {r}");
                    assert!(served(&h));
                    powerless(&mut h, "dora", &who(5, 1), false, &case);
                    continue;
                };
                let plan = json!([{"action": "create", "binding_kind": "paseo", "member_id": "dora", "replay_key": "back",
                    "launch_digest": digest("bb"), "prompt_digest": digest("cc")}]);
                let r = commit(&mut h, "back", "dora", Some(dora.clone()), &plan);
                assert!(r.contains("\"result\""), "{case}: {r}");
                let second = bind(&mut h, "dora", "bind-dora");
                let set = |h: &H, to: &str| {
                    let sql = format!(
                        "PRAGMA ignore_check_constraints = 1;
                         UPDATE sessions SET epoch = {to} WHERE session_id = {}",
                        second["session_id"].to_string().replace('"', "'")
                    );
                    raw(h).execute_batch(&sql).unwrap();
                };
                set(&h, &epoch.to_string());
                let before = without_records(&h);
                let r = commit(&mut h, "out", "dora", None, &json!([]));
                assert!(r.contains("\"corrupt_store\""), "{case}: {r}");
                same(&without_records(&h), &before, &case);
                assert!(!served(&h), "{case}");
                set(&h, &second["epoch"].to_string());
                let mut h = h.restart().unwrap();
                assert!(served(&h), "{case}");
                let plan = json!([{"action": "archive", "member_id": "dora", "replay_key": "out-2",
                    "expected_session": second}]);
                let r = commit(&mut h, "out-2", "dora", None, &plan);
                assert!(r.contains("\"result\""), "{case}: {r}");
                powerless(&mut h, "dora", &second, false, &case);
            }
        }

        /// The start does not end a child past its lost session either: it leaves the Swarm
        /// out until that row is repaired too.
        #[test]
        fn a_start_ends_no_child_past_a_lost_session() {
            let mut h = generations("mid", "first");
            let session = session_of(&h, "mid");
            let set = |h: &H, sql: &str| assert_eq!(raw(h).execute(sql, []).unwrap(), 1, "{sql}");
            set(
                &h,
                "UPDATE lineage SET parent_member_id = '5' WHERE member_id = 'mid'",
            );
            let r = end_n1(&mut h, "remove", "end-1");
            assert!(r.contains("\"result\""), "{r}");
            set(
                &h,
                "UPDATE lineage SET parent_member_id = 'n1' WHERE member_id = 'mid'",
            );
            set(&h, "UPDATE sessions SET member = '' WHERE member = 'mid'");
            let before = whole(&h);
            let h = h.restart().unwrap();
            assert!(!h.service.is_served(&BAD.parse().unwrap()));
            assert!(h.service.is_served(&GOOD.parse().unwrap()));
            same(&whole(&h), &before, "left out");
            let of = format!(
                "UPDATE sessions SET member = 'mid' WHERE member = '' AND epoch = {}",
                session["epoch"]
            );
            set(&h, &of);
            let h = h.restart().unwrap();
            assert!(h.service.is_served(&BAD.parse().unwrap()));
            has(&h, "session mid 1 terminated");
            has(&h, "lineage mid 1 terminated ancestor_terminated");
        }

        /// What cannot be settled is not served, and the next start tries again. The other
        /// Swarms go on.
        #[test]
        fn a_swarm_that_cannot_be_settled_is_not_served() {
            let mut h = n1();
            let set = "UPDATE intents SET origin = 'x' WHERE member_id = 'n1'";
            assert_eq!(raw(&h).execute(set, []).unwrap(), 1);
            terminate("remove")(&mut h);
            let set = "UPDATE intents SET origin = 'spawn' WHERE member_id = 'n1'";
            assert_eq!(raw(&h).execute(set, []).unwrap(), 1);
            let before = whole(&h);
            // One failure is tried again at once, so it takes two.
            h.faults.arm(points::LIFECYCLE_COMMIT, 2);
            let mut h = h.restart().unwrap();
            assert!(!h.service.is_served(&BAD.parse().unwrap()));
            assert!(h.service.is_served(&GOOD.parse().unwrap()));
            same(&whole(&h), &before, "not served");
            let notes = h.service.take_notes();
            let of = |n: &&String| n.contains("could not be settled");
            assert_eq!(notes.iter().filter(of).count(), 1, "{notes:?}");
            let h = h.restart().unwrap();
            assert!(h.service.is_served(&BAD.parse().unwrap()));
            has(&h, "intent create n1 1 cancelled superseded spawn");
            let once = whole(&h);
            untouched(&h.restart().unwrap(), &once, "again");
        }

        /// No read or write that fails once keeps a sound Swarm out, or leaves anything open.
        #[test]
        fn one_failure_is_tried_again() {
            let world = || {
                let mut h = n1();
                let set =
                    |to: &str| format!("UPDATE intents SET origin = '{to}' WHERE member_id = 'n1'");
                assert_eq!(raw(&h).execute(&set("x"), []).unwrap(), 1);
                terminate("remove")(&mut h);
                assert_eq!(raw(&h).execute(&set("spawn"), []).unwrap(), 1);
                h
            };
            for point in points::LIFECYCLE_WRITE_POINTS {
                let h = world();
                h.faults.arm(point, 1);
                let h = h.restart().unwrap();
                assert!(h.service.is_served(&BAD.parse().unwrap()), "{point}");
                has(&h, "intent create n1 1 cancelled superseded spawn");
            }
        }

        /// A damaged principal is damage of no Swarm, and does not say that it is revoked:
        /// its sessions and what it issued stay as they are.
        #[test]
        fn a_damaged_principal_ends_nothing() {
            for (who, set) in [(DRV, "revoked = 1"), (OP, "revoked = 1")] {
                let h = bound();
                let sql = format!("UPDATE principals SET {set} WHERE principal_id = '{who}'");
                assert_eq!(raw(&h).execute(&sql, []).unwrap(), 1);
                let before = whole(&h);
                untouched(&h.restart().unwrap(), &before, &sql);
            }
        }

        /// The issuer of a credential is revoked while the credential cannot be read. Its
        /// session is another driver's and goes on.
        #[test]
        fn a_credential_of_a_revoked_issuer_ends() {
            let world = || {
                let mut h = bound();
                let d = caller(&h, "driver");
                let p = json!({"swarm_id": BAD, "session": session_of(&h, "n1")});
                done(&mut h, &d, "session.credential.issue", &p);
                let sql = format!("UPDATE credentials SET issued_by = '{OP2}' WHERE {N1}");
                assert_eq!(raw(&h).execute(&sql, []).unwrap(), 1);
                h
            };
            let end = |h: &mut H| {
                let issuer = PrincipalRef::Operator(OP2.parse().unwrap());
                h.service.revoke_principal(&issuer).unwrap();
            };
            let damage = [
                broken("credentials", N1, "ceiling", "x'00'"),
                broken("credentials", N1, "issued_by", "'x'"),
            ];
            let h = agree(&world, &damage, &end, &[]);
            has(&h, "session n1 1 open");
            assert!(!left(&h).contains(&"credential n1 1 live".to_owned()));
        }
        /// Every history that a member can have before its open session, against every value of
        /// that session's row that the store cannot read (D6 of #832). An older session tells
        /// the kernel something about the epochs, so each history can hide a loss in its own
        /// way.
        mod histories {
            use super::*;
            use std::collections::{BTreeMap, BTreeSet};

            /// The member is `n1`, or `mid` below it. The first letter says what it is:
            /// `c` configured, `g` generated, a child of `dora`, `m` generated, a child of `n1`.
            /// Each further letter is what happened to it then:
            /// - `e` its session ended, and a `create` gave it a new one;
            /// - `r` a reset replaced its session;
            /// - `p` its session ended, and the operator opened a pull-only one;
            /// - `n` its session ended and it has a native one again. No request does that for a
            ///   generated member yet, so SQL turns a pull-only one into it;
            /// - `c`, `g` it was removed, and somebody else has the name, of that kind;
            /// - `a` a policy names the generated member, which keeps its session;
            /// - `s` the Swarm was handed back and switched again, which bound the member;
            /// - `i` the same for a generated member: the switch imported and bound it;
            /// - `S`, `I` the same in the ledger of a kernel that ended no session then.
            const HISTORIES: [&str; 66] = [
                "cS", "cSe", "gaS", "gI", "gIg", "gIi", "ga", "gpa", "gna", "gra", "gac", "gag",
                "gaga", "gpac", "gae", "gar", "gap", "cs", "ces", "crs", "cse", "csr", "csp",
                "csc", "csg", "css", "gas", "gasg", "gi", "gri", "gip", "gia", "gic", "gig", "gii",
                "c", "ce", "cee", "cr", "cre", "cer", "cp", "cpe", "cep", "cc", "cce", "cec", "gc",
                "gce", "gpc", "g", "gr", "gp", "gn", "grp", "gpp", "gnn", "grn", "gg", "ggp",
                "gpg", "cg", "cgp", "ceg", "m", "mp",
            ];

            struct World {
                h: H,
                who: &'static str,
                configured: bool,
                /// Whether the open session is a pull-only one.
                pull: bool,
                n: usize,
            }

            impl World {
                /// Each history is made once in a process, and every world is a copy.
                fn new(history: &str) -> Self {
                    type Rest = (&'static str, bool, bool, usize);
                    static REST: Mutex<BTreeMap<String, Rest>> = Mutex::new(BTreeMap::new());
                    let h = once(&format!("histories::{history}"), || {
                        let w = Self::made(history);
                        let rest = (w.who, w.configured, w.pull, w.n);
                        REST.lock().unwrap().insert(history.to_owned(), rest);
                        w.h
                    });
                    let (who, configured, pull, n) = REST.lock().unwrap()[history];
                    World {
                        h,
                        who,
                        configured,
                        pull,
                        n,
                    }
                }

                fn made(history: &str) -> Self {
                    let mut h = plain();
                    attach(&mut h, "attach-a");
                    deeper(&mut h);
                    let dora = json!({"member_id": "dora", "role_id": "boss", "pool": "codex"});
                    fine(&commit(&mut h, "boss", "dora", Some(dora), &json!([])));
                    let mut w = World {
                        h,
                        who: "n1",
                        configured: true,
                        pull: false,
                        n: 0,
                    };
                    for (n, step) in history.chars().enumerate() {
                        w.step(step, n == 0);
                    }
                    w
                }

                fn op(&mut self, what: &str) -> String {
                    self.n = self.n.wrapping_add(1);
                    format!("{what}-{}", self.n)
                }

                fn session(&self) -> Value {
                    session_of(&self.h, self.who)
                }

                fn step(&mut self, step: char, first: bool) {
                    self.do_step(step, first);
                    // Who is named keeps the session.
                    self.pull = step == 'p' || step == 'a' && self.pull;
                }

                fn do_step(&mut self, step: char, first: bool) {
                    match step {
                        'c' | 'g' => {
                            if !first {
                                let end = if self.configured {
                                    self.right("policy")
                                } else {
                                    "remove"
                                };
                                fine(&self.end(end));
                                self.archived();
                            }
                            self.configured = step == 'c';
                            if self.configured {
                                self.named();
                            } else {
                                let name = self.op("sp");
                                self.spawn(&name, "n1", &session_of(&self.h, "dora"));
                            }
                            self.bind();
                        }
                        'm' => {
                            self.step('g', true);
                            let parent = self.session();
                            self.who = "mid";
                            self.spawn("sp-mid", "mid", &parent);
                            self.bind();
                        }
                        'e' => {
                            self.exit();
                            let plan = self.create();
                            let op = self.op("create");
                            fine(&commit(&mut self.h, &op, "", None, &plan));
                            self.bind();
                        }
                        'r' => self.reset(),
                        'p' => {
                            self.exit();
                            self.open();
                        }
                        'n' => {
                            self.exit();
                            self.open();
                            let sql = format!(
                                "UPDATE sessions SET driver = '{DRV}', binding = CAST(
                                     '{{\"kind\":\"paseo\",\"handle\":\"agent-{}\"}}' AS BLOB)
                                 WHERE swarm_id = '{BAD}' AND member = '{}' AND ended_at IS NULL
                                     AND replaced_at IS NULL",
                                self.n, self.who
                            );
                            assert_eq!(raw(&self.h).execute(&sql, []).unwrap(), 1);
                        }
                        'a' => {
                            let new = json!({"member_id": self.who, "role_id": "boss",
                                "pool": "codex"});
                            let op = self.op("adopt");
                            fine(&commit(&mut self.h, &op, "", Some(new), &json!([])));
                            self.configured = true;
                        }
                        's' | 'i' | 'S' | 'I' => {
                            use super::super::handed_back::{
                                as_before, downgrade_as, policy, stored, switch_back_as,
                            };
                            // As this kernel does it, or as one before it left the ledger.
                            let old = step.is_ascii_uppercase();
                            let change = |h: &mut H, of: &dyn Fn(&mut H)| {
                                if old { as_before(h, of) } else { of(h) }
                            };
                            let op = self.op("offline");
                            change(&mut self.h, &|h| downgrade_as(h, &op));
                            self.h.clock.advance(1_000);
                            let resulting = stored(&mut self.h);
                            let mut import = json!([]);
                            if step.eq_ignore_ascii_case(&'i') {
                                assert!(!self.configured);
                                let new = json!({"member_id": self.who, "role_id": "worker",
                                    "pool": "codex", "parent_member_id": "dora"});
                                let op = self.op("import");
                                policy(&mut self.h, &op, Some(new), "");
                                import = json!([self.who]);
                            }
                            let [take, commit, join] =
                                ["take", "commit", "attach"].map(|o| self.op(o));
                            let agent = format!("agent-{}", self.n);
                            let bound = |m: &str, a: &str| {
                                json!({"member_id": m, "driver_id": DRV,
                                    "binding": {"kind": "paseo", "handle": a}})
                            };
                            // `dora` and `lead` take part in every history.
                            let bindings = json!([
                                bound(self.who, &agent),
                                bound("dora", "agent-dora"),
                                bound("lead", "agent-lead")
                            ]);
                            change(&mut self.h, &|h| {
                                switch_back_as(h, [&take, &commit], &resulting, &import, &bindings);
                            });
                            attach(&mut self.h, &join);
                        }
                        _ => unreachable!("{step}"),
                    }
                }

                /// The driver has archived what it was told to.
                fn archived(&mut self) {
                    let d = caller(&self.h, "driver");
                    for i in lease_intents(&mut self.h) {
                        if i["kind"] == "archive" {
                            let p = json!({"intent_id": i["intent_id"],
                                "lease_epoch": i["lease_epoch"], "outcome": {"kind": "done"}});
                            done(&mut self.h, &d, "driver.intent_report", &p);
                        }
                    }
                }

                fn create(&mut self) -> Value {
                    json!([{"action": "create", "binding_kind": "paseo", "member_id": self.who, "replay_key": self.op("rk"),
                        "launch_digest": digest("bb"), "prompt_digest": digest("cc")}])
                }

                /// A policy takes the name for a configured member.
                fn named(&mut self) {
                    fine(&self.name_it());
                }

                fn name_it(&mut self) -> String {
                    let new = json!({"member_id": self.who, "role_id": "boss", "pool": "codex"});
                    let (plan, op) = (self.create(), self.op("named"));
                    commit(&mut self.h, &op, "", Some(new), &plan)
                }

                fn spawn(&mut self, operation: &str, name: &str, parent: &Value) {
                    let d = caller(&self.h, "driver");
                    let p = json!({"swarm_id": BAD, "operation_id": operation, "parent": parent,
                        "member_id": name, "request_digest": digest("aa"),
                        "grants": [{"capability": "team.message", "scope": ["lead"]},
                            {"capability": "swarm.spawn"}],
                        "launch_digest": digest("bb"), "prompt_digest": digest("cc"),
                        "replay_key": operation, "binding_kind": "paseo", "pool": "codex"});
                    spawned_as_by_an_older_kernel(&mut self.h, &d, &p);
                }

                fn bind(&mut self) {
                    let op = self.op("bind");
                    bind(&mut self.h, self.who, &op);
                }

                /// The owner of the session says that it is over.
                fn exit(&mut self) {
                    let c = caller(&self.h, if self.pull { "operator" } else { "driver" });
                    let p = json!({"swarm_id": BAD, "session": self.session(), "reason": "exited",
                        "operation_id": self.op("exit")});
                    assert_eq!(done(&mut self.h, &c, "session.end", &p)["ended"], true);
                }

                fn reset(&mut self) {
                    let (op, key) = (self.op("reset"), self.op("rk"));
                    let of = self.session();
                    if self.configured {
                        let plan = json!([{"action": "reset", "binding_kind": "paseo", "member_id": self.who,
                            "expected_session": of, "replay_key": key,
                            "launch_digest": digest("bb"), "prompt_digest": digest("cc")}]);
                        fine(&commit(&mut self.h, &op, "", None, &plan));
                    } else {
                        let p = json!({"swarm_id": BAD, "member_id": self.who, "operation_id": op,
                            "expected_session": of, "replay_key": key});
                        approve(&mut self.h, "member.reset", &p, number(&op));
                        let o = caller(&self.h, "operator");
                        done(&mut self.h, &o, "member.reset", &p);
                    }
                    let all = lease_intents(&mut self.h);
                    let reset = all.iter().find(|i| i["kind"] == "reset").unwrap();
                    let p = json!({"swarm_id": BAD, "operation_id": self.op("bind"),
                        "member_id": self.who, "intent_id": reset["intent_id"],
                        "binding": {"kind": "paseo", "handle": "agent-reset"}});
                    let d = caller(&self.h, "driver");
                    done(&mut self.h, &d, "session.bind", &p);
                }

                /// The operator opens a pull-only session. Only a Swarm of `swarm.create` takes
                /// one before H1-6.
                fn open(&mut self) {
                    let p = json!({"swarm_id": BAD, "member_id": self.who,
                        "expected_session": null, "operation_id": self.op("open")});
                    let op = p["operation_id"].as_str().unwrap().to_owned();
                    approve(&mut self.h, "session.open", &p, number(&op));
                    raw(&self.h)
                        .execute_batch(&format!(
                            "CREATE TABLE kept AS SELECT * FROM swarm_authority
                                 WHERE swarm_id = '{BAD}';
                             CREATE TABLE kept_part AS SELECT * FROM paseo_swarms
                                 WHERE swarm_id = '{BAD}';
                             DELETE FROM paseo_swarms WHERE swarm_id = '{BAD}';
                             UPDATE swarm_authority SET origin = 'created',
                                 placement_revision = 0 WHERE swarm_id = '{BAD}'"
                        ))
                        .unwrap();
                    let o = caller(&self.h, "operator");
                    done(&mut self.h, &o, "session.open", &p);
                    raw(&self.h)
                        .execute_batch(&format!(
                            "UPDATE kept SET lineage_revision = (SELECT lineage_revision
                                 FROM swarm_authority WHERE swarm_id = '{BAD}');
                             DELETE FROM swarm_authority WHERE swarm_id = '{BAD}';
                             INSERT INTO swarm_authority SELECT * FROM kept; DROP TABLE kept;
INSERT INTO paseo_swarms SELECT * FROM kept_part; DROP TABLE kept_part"
                        ))
                        .unwrap();
                }

                /// Ends the member. `policy` takes out a configured one or the parent of a
                /// generated one; `no plan` says nothing about the session that it leaves.
                fn end(&mut self, end: &str) -> String {
                    let session = self.session();
                    self.end_of(end, &session)
                }

                fn end_of(&mut self, end: &str, session: &Value) -> String {
                    let op = self.op("end");
                    if !self.configured {
                        return end_n1(&mut self.h, end, &op);
                    }
                    let plan = if end == "policy" {
                        json!([{"action": "archive", "member_id": self.who, "replay_key": op,
                            "expected_session": session}])
                    } else {
                        json!([])
                    };
                    commit(&mut self.h, &op, self.who, None, &plan)
                }

                fn ends(&self) -> &'static [&'static str] {
                    if self.configured {
                        &["policy", "no plan"]
                    } else {
                        &["one", "policy", "remove", "stop_all"]
                    }
                }

                /// The end that a sound ledger takes. The plan of a configured member archives a
                /// native session, and says nothing about a pull-only one (SPEC §14.8).
                fn right<'a>(&self, end: &'a str) -> &'a str {
                    match (self.configured, self.pull) {
                        (true, true) => "no plan",
                        (true, false) => "policy",
                        _ => end,
                    }
                }

                fn served(&self) -> bool {
                    self.h.service.is_served(&BAD.parse().unwrap())
                }

                fn restart(self) -> Self {
                    let h = self.h.restart().unwrap();
                    let mut w = World { h, ..self };
                    if w.served() {
                        let op = w.op("attach");
                        attach(&mut w.h, &op);
                    }
                    w
                }

                /// What `session` can do.
                fn power(&mut self, session: &Value) -> Vec<&'static str> {
                    let mut can = Vec::new();
                    let p = json!({"swarm_id": BAD, "from": session, "to": "lead",
                        "thread_id": "t", "summary": "s", "body": "b",
                        "idempotency_key": self.op("power")});
                    let c = caller(&self.h, "driver");
                    if answer(&mut self.h, &c, "message.send", &p)
                        .0
                        .contains("\"result\"")
                    {
                        can.push("sends");
                    }
                    let op = self.op("credential");
                    let p = json!({"swarm_id": BAD, "session": session, "operation_id": op,
                        "ttl_ms": 60_000});
                    approve(&mut self.h, "session.credential.issue", &p, number(&op));
                    let c = caller(&self.h, "operator");
                    let r = answer(&mut self.h, &c, "session.credential.issue", &p).0;
                    if r.contains("\"result\"") {
                        can.push("credential");
                    }
                    can
                }
            }

            #[track_caller]
            fn fine(r: &str) {
                assert!(r.contains("\"result\""), "{r}");
            }

            /// One value of one column of the open session's row.
            #[derive(Clone, Debug)]
            struct Bad {
                column: String,
                value: &'static str,
            }

            /// Puts `value` into `column` of the row of `session` and says what takes it back.
            /// `None` when the ledger does not take it.
            fn put(h: &H, session: &Value, column: &str, value: &str) -> Option<String> {
                let id = session["session_id"].as_str().unwrap();
                let sql = format!(
                    "SELECT quote({column}) || ' ' || rowid FROM sessions WHERE session_id = '{id}'"
                );
                let was = rows(h, &sql).remove(0);
                let (was, rowid) = was.rsplit_once(' ').unwrap();
                let sql = format!("UPDATE sessions SET {column} = {value} WHERE rowid = {rowid}");
                // A damaged disk keeps no `CHECK`.
                let db = raw(h);
                db.execute_batch("PRAGMA ignore_check_constraints = 1")
                    .unwrap();
                (was != value && db.execute(&sql, []).is_ok()).then(|| {
                    format!(
                        // Not over what the kernel has written since.
                        "UPDATE sessions SET {column} = {was}
                                 WHERE rowid = {rowid} AND {column} IS {value}"
                    )
                })
            }

            /// Whether a start finds `bad` in the row. Another allowed value is no damage that
            /// anybody could see.
            fn found(history: &str, bad: &Bad) -> bool {
                let w = World::new(history);
                put(&w.h, &w.session(), &bad.column, bad.value).unwrap();
                w.h.restart()
                    .map_or(true, |h| !h.service.is_served(&BAD.parse().unwrap()))
            }

            /// The values that the ledger takes in the open row after `history`.
            fn values(history: &str) -> Vec<Bad> {
                let w = World::new(history);
                let session = w.session();
                let mut out = Vec::new();
                for column in rows(&w.h, "SELECT name FROM pragma_table_info('sessions')") {
                    for value in [
                        "0",
                        "-1",
                        "9007199254740993",
                        "9223372036854775807",
                        "NULL",
                        "''",
                        "'?'",
                        "'x'",
                        "x''",
                        "x'7b'",
                    ] {
                        if let Some(back) = put(&w.h, &session, &column, value) {
                            assert_eq!(raw(&w.h).execute(&back, []).unwrap(), 1);
                            let column = column.clone();
                            out.push(Bad { column, value });
                        }
                    }
                }
                out
            }

            /// The name of the ended member goes to a configured one, who gets a session of its
            /// own. `old` has no power before or after that.
            fn given_away(mut w: World, old: &Value, case: &str) -> Result<(), String> {
                w.configured = true;
                for when in ["ended", "named", "bound"] {
                    match when {
                        "named" => {
                            w.archived();
                            w.named();
                        }
                        "bound" => w.bind(),
                        _ => {}
                    }
                    let can = w.power(old);
                    if !can.is_empty() {
                        return Err(format!("{case}: the old session {can:?} when {when}"));
                    }
                }
                Ok(())
            }

            /// Ends the member beside `bad`, repairs the row and gives the name away.
            fn beside(history: &str, bad: &Bad, end: &str) -> Result<(), String> {
                let case = format!("{history}, {} = {}, {end}", bad.column, bad.value);
                let mut w = World::new(history);
                let session = w.session();
                let back = put(&w.h, &session, &bad.column, bad.value).unwrap();
                let before = without_records(&w.h);
                // The operator still names the session that it was shown.
                let r = w.end_of(end, &session);
                let goes_on = ["remove", "stop_all"].contains(&end);
                let refused = r.contains("\"corrupt_store\"");
                // A row that names no Swarm marks only a Swarm whose member ends.
                let unmarked = w.served() && (goes_on || bad.column != "swarm_id");
                if unmarked || refused == goes_on || !(refused || r.contains("\"result\"")) {
                    return if found(history, bad) {
                        Err(format!("{case}: served {}, {r}", w.served()))
                    } else {
                        Ok(())
                    };
                }
                if refused && without_records(&w.h) != before {
                    return Err(format!("{case}: refused, and it changed something"));
                }
                raw(&w.h).execute(&back, []).unwrap();
                let mut w = w.restart();
                if !w.served() {
                    return Err(format!("{case}: not served after the repair"));
                }
                if refused {
                    let r = w.end(w.right(end));
                    if !r.contains("\"result\"") {
                        return Err(format!("{case}: refused after the repair: {r}"));
                    }
                }
                given_away(w, &session, &case)
            }

            /// The cases of this process: every second one, or what `VERIFIER_PART` says.
            fn part<T>(cases: Vec<T>) -> Vec<T> {
                let part = std::env::var("VERIFIER_PART").unwrap_or_else(|_| "0/2".into());
                let (first, of) = part.split_once('/').unwrap();
                let (first, of): (usize, usize) = (first.parse().unwrap(), of.parse().unwrap());
                cases.into_iter().skip(first).step_by(of).collect()
            }

            /// Every end goes on after every history when nothing is damaged, and marks nothing.
            #[test]
            fn every_end_goes_on_after_every_history() {
                let mut cases = Vec::new();
                for history in HISTORIES {
                    let w = World::new(history);
                    cases.extend(w.ends().iter().map(|end| (history, *end)));
                }
                let failed = sweep(&cases, |(history, end)| {
                    let case = format!("{history}, {end}");
                    let mut w = World::new(history);
                    let session = w.session();
                    if w.power(&session).is_empty() {
                        return Err(format!("{case}: the session never had any power"));
                    }
                    let r = w.end(end);
                    let notes = w.h.service.take_notes();
                    if *end != w.right(end) {
                        let right = r.contains("\"invalid_params\"") && w.served();
                        return right.then_some(()).ok_or(format!("{case}: {r}"));
                    }
                    if !r.contains("\"result\"") || !w.served() || !notes.is_empty() {
                        return Err(format!("{case}: {r} {notes:?}"));
                    }
                    given_away(w, &session, &case)
                });
                assert!(failed.is_empty(), "{} failed: {failed:#?}", failed.len());
            }

            /// No history hides from an end that the row of the open session cannot be read.
            /// One value and one end for each column and history, and every end for an epoch that is
            /// none;
            /// `VERIFIER_ALL` takes every value, `VERIFIER_PART=n/of` a part of the cases.
            #[allow(clippy::arithmetic_side_effects)] // As in a `#[test]` function.
            fn no_history_hides_a_lost_session_from_an_end(p: Part) {
                let every = std::env::var("VERIFIER_ALL").is_ok();
                let mut cases = Vec::new();
                for (n, history) in HISTORIES.into_iter().enumerate() {
                    let ends = World::new(history).ends();
                    let mut columns: BTreeMap<String, Vec<Bad>> = BTreeMap::new();
                    for bad in values(history) {
                        columns.entry(bad.column.clone()).or_default().push(bad);
                    }
                    assert!(columns.len() > 7, "{history}: {columns:?}");
                    for (c, (column, values)) in columns.iter().enumerate() {
                        for (e, end) in ends.iter().enumerate() {
                            let one = n.wrapping_add(c);
                            for (v, bad) in values.iter().enumerate() {
                                let none = column == "epoch" && ["0", "-1"].contains(&bad.value);
                                let this = v == one % values.len() && e == one % ends.len();
                                if every || none || this {
                                    cases.push((history, bad.clone(), *end));
                                }
                            }
                        }
                    }
                }
                let cases = p.take(part(cases));
                let failed = sweep(&cases, |(history, bad, end)| beside(history, bad, end));
                assert!(
                    failed.is_empty(),
                    "{} of {}: {failed:#?}",
                    failed.len(),
                    cases.len()
                );
            }

            in_parts!(no_history_hides_a_lost_session_from_an_end: part_0 part_1 part_2 part_3);

            /// The sessions of the member that are over, by whatever ended them.
            fn over(w: &World) -> Vec<Value> {
                let sql = format!(
                    "SELECT session_id || ' ' || epoch FROM sessions WHERE swarm_id = '{BAD}'
                         AND member = '{}' AND (ended_at IS NOT NULL OR replaced_at IS NOT NULL)
                     ORDER BY epoch",
                    w.who
                );
                let of = |r: String| {
                    let (id, epoch) = r.split_once(' ').unwrap();
                    json!({"session_id": id, "epoch": epoch.parse::<u64>().unwrap()})
                };
                rows(&w.h, &sql).into_iter().map(of).collect()
            }

            /// A damaged row of a session that is over gives nobody anything either: whether
            /// the end goes on or not, and with the name given away before the repair when it
            /// is free. Afterwards the end goes on. `last` ends the open session first.
            fn beside_an_older_one(
                history: &str,
                last: bool,
                n: usize,
                bad: &Bad,
                end: &str,
            ) -> Result<(), String> {
                let case = format!(
                    "{history}, last {last}, row {n}, {} = {}, {end}",
                    bad.column, bad.value
                );
                let mut w = World::new(history);
                let session = w.session();
                if last {
                    w.exit();
                }
                let all = over(&w);
                let Some(back) = put(&w.h, &all[n], &bad.column, bad.value) else {
                    return Ok(());
                };
                let mut old = all.clone();
                if !last {
                    old.push(session.clone());
                }
                let right = if last && w.configured {
                    "no plan"
                } else {
                    w.right(end)
                };
                let ended = w.end_of(right, &session).contains("\"result\"");
                let mut free = ended && w.served();
                if free {
                    let op = w.op("attach");
                    attach(&mut w.h, &op);
                    w.archived();
                    w.configured = true;
                    let before = without_records(&w.h);
                    let r = w.name_it();
                    if r.contains("\"corrupt_store\"") {
                        // The name was used, so the commit goes by the rules of the start. The
                        // name is given away after the repair.
                        if w.served() || without_records(&w.h) != before {
                            return Err(format!("{case}: refused without a mark, or changed"));
                        }
                        w = w.restart();
                        if w.served() {
                            return Err(format!("{case}: refused, and a start finds nothing"));
                        }
                        free = false;
                    } else {
                        fine(&r);
                        w.bind();
                    }
                }
                if raw(&w.h).execute(&back, []).is_err() {
                    // The new session took the epoch of the hidden one (S3 of #813).
                    return Ok(());
                }
                let mut w = w.restart();
                if !w.served() {
                    return Err(format!("{case}: not served after the repair"));
                }
                if !ended {
                    let r = w.end_of(right, &session);
                    if !r.contains("\"result\"") {
                        return Err(format!("{case}: refused after the repair: {r}"));
                    }
                }
                for s in &old {
                    let can = w.power(s);
                    if !can.is_empty() {
                        return Err(format!("{case}: {s} {can:?}, free {free}"));
                    }
                }
                if free {
                    return Ok(());
                }
                given_away(w, &session, &case)
            }

            /// One value of each column of each row for each history; see
            /// `no_history_hides_a_lost_session_from_an_end` for the options.
            #[allow(clippy::arithmetic_side_effects)] // As in a `#[test]` function.
            fn no_damage_of_an_older_session_gives_it_back(p: Part) {
                let every = std::env::var("VERIFIER_ALL").is_ok();
                let mut cases = Vec::new();
                for (h, history) in HISTORIES.into_iter().enumerate() {
                    let mut columns: BTreeMap<String, Vec<Bad>> = BTreeMap::new();
                    for bad in values(history) {
                        columns.entry(bad.column.clone()).or_default().push(bad);
                    }
                    let w = World::new(history);
                    for last in [false, true] {
                        let count = over(&w).len().wrapping_add(usize::from(last));
                        for n in 0..count {
                            for (c, values) in columns.values().enumerate() {
                                for (v, bad) in values.iter().enumerate() {
                                    for (e, end) in w.ends().iter().enumerate() {
                                        let one = h.wrapping_add(n).wrapping_add(c);
                                        let none = bad.column == "epoch"
                                            && ["0", "-1"].contains(&bad.value);
                                        let this = v == one % values.len() || none;
                                        let turn = e == one % w.ends().len();
                                        if every || this && turn {
                                            cases.push((history, last, n, bad.clone(), *end));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                let cases = p.take(part(cases));
                let failed = sweep(&cases, |(history, last, n, bad, end)| {
                    beside_an_older_one(history, *last, *n, bad, end)
                });
                assert!(
                    failed.is_empty(),
                    "{} of {}: {failed:#?}",
                    failed.len(),
                    cases.len()
                );
            }

            in_parts!(no_damage_of_an_older_session_gives_it_back: part_0 part_1 part_2 part_3 part_4 part_5);

            /// A hand-back can leave the session of an earlier holder open beside that of the
            /// later one, or alone. No damage of one of these rows gives a session more than it
            /// keeps when nothing is damaged, whoever has the name afterwards.
            fn no_damage_gives_back_a_session_that_a_hand_back_left(p: Part) {
                let world = |n: usize| {
                    let (who, mut h) = super::super::handed_back::left_over(n);
                    attach(&mut h, "attach-hb");
                    let configured = who == "bob";
                    World {
                        h,
                        who,
                        configured,
                        pull: false,
                        n: 0,
                    }
                };
                let all = |w: &World| -> Vec<Value> {
                    let sql = format!(
                        "SELECT session_id || ' ' || epoch FROM sessions
                             WHERE swarm_id = '{BAD}' AND member = '{}' ORDER BY epoch",
                        w.who
                    );
                    let of = |r: String| {
                        let (id, epoch) = r.split_once(' ').unwrap();
                        json!({"session_id": id, "epoch": epoch.parse::<u64>().unwrap()})
                    };
                    rows(&w.h, &sql).into_iter().map(of).collect()
                };
                // The latest session, when it is open: only that one has a place in a plan.
                let open = |w: &World| -> Option<Value> {
                    let sql = format!(
                        "SELECT ended_at IS NULL AND replaced_at IS NULL FROM sessions
                             WHERE swarm_id = '{BAD}' AND member = '{}'
                             ORDER BY epoch DESC LIMIT 1",
                        w.who
                    );
                    let db = raw(&w.h);
                    let is: bool = db.query_row(&sql, [], |r| r.get(0)).unwrap();
                    is.then(|| all(w).pop().unwrap())
                };
                let end = |w: &mut World, how: &str, open: Option<&Value>| -> String {
                    let op = w.op("end");
                    if w.configured {
                        let plan: Vec<Value> = open
                            .map(|s| {
                                json!({"action": "archive", "member_id": w.who, "replay_key": op,
                                    "expected_session": s})
                            })
                            .into_iter()
                            .collect();
                        let r = commit(&mut w.h, &op, w.who, None, &json!(plan));
                        // Not every one that is open has a place in a plan.
                        if r.contains("\"invalid_params\"") {
                            let op = w.op("end");
                            return commit(&mut w.h, &op, w.who, None, &json!([]));
                        }
                        return r;
                    }
                    let mut p = json!({"swarm_id": BAD, "scope": how, "operation_id": op});
                    if how != "stop_all" {
                        p["target_member_id"] = json!(w.who);
                    }
                    if how == "one" {
                        p["actor"] = session_of(&w.h, "lead");
                    }
                    let c = caller(&w.h, if how == "one" { "driver" } else { "operator" });
                    answer(&mut w.h, &c, "member.terminate", &p).0
                };
                // What each session can do after the end, and after the name was given away.
                let run = |n: usize, how: &str, bad: Option<(usize, &Bad)>| {
                    let mut w = world(n);
                    let sessions = all(&w);
                    let latest = open(&w);
                    let mut back = None;
                    if let Some((row, bad)) = bad {
                        back = put(&w.h, &sessions[row], &bad.column, bad.value);
                        if back.is_none() {
                            return Ok(None);
                        }
                    }
                    let ended = end(&mut w, how, latest.as_ref()).contains("\"result\"");
                    if let Some(back) = back {
                        raw(&w.h).execute(&back, []).unwrap();
                    }
                    let mut w = w.restart();
                    if !w.served() {
                        return Err("not served after the repair".to_owned());
                    }
                    if !ended {
                        let latest = open(&w);
                        let r = end(&mut w, how, latest.as_ref());
                        if !r.contains("\"result\"") {
                            return Err(format!("refused after the repair: {r}"));
                        }
                    }
                    let mut can = BTreeSet::new();
                    for when in ["ended", "named", "bound"] {
                        match when {
                            "named" => {
                                w.archived();
                                w.configured = true;
                                // An `archive` that waits keeps a `create` out, not the name, and so
                                // does a session that is still there (SPEC §14.8).
                                let there = open(&w).is_some();
                                for plan in [w.create(), json!([])] {
                                    let new = json!({"member_id": w.who, "role_id": "boss",
                                        "pool": "codex"});
                                    let op = w.op("named");
                                    let r = commit(&mut w.h, &op, "", Some(new), &plan);
                                    let kept_out = r.contains("\"member_busy\"")
                                        || (there && r.contains("\"plan_invalid\""));
                                    if !kept_out {
                                        fine(&r);
                                        break;
                                    }
                                }
                            }
                            "bound" => {
                                // Not while the session of the earlier holder is open.
                                let of = |i: &&Value| i["kind"] == "create";
                                let all = lease_intents(&mut w.h);
                                if let Some(create) = all.iter().find(of) {
                                    let p = json!({"swarm_id": BAD, "operation_id": w.op("bind"),
                                    "member_id": w.who, "intent_id": create["intent_id"],
                                    "binding": {"kind": "paseo", "handle": "agent-new"}});
                                    let d = caller(&w.h, "driver");
                                    answer(&mut w.h, &d, "session.bind", &p);
                                }
                            }
                            _ => {}
                        }
                        for (n, s) in sessions.iter().enumerate() {
                            can.extend(w.power(s).into_iter().map(|p| format!("{n} {p} {when}")));
                        }
                    }
                    Ok(Some(can))
                };
                let every = std::env::var("VERIFIER_ALL").is_ok();
                let mut cases = Vec::new();
                let bads = values("g");
                for n in 0..9 {
                    let w = world(n);
                    let ends: &[&str] = if w.configured {
                        &["policy"]
                    } else {
                        &["one", "remove", "stop_all"]
                    };
                    for end in ends {
                        for row in 0..all(&w).len() {
                            for (b, bad) in bads.iter().enumerate() {
                                let none =
                                    bad.column == "epoch" && ["0", "-1"].contains(&bad.value);
                                if every || none || b % 5 == n.wrapping_add(row) % 5 {
                                    cases.push((n, *end, row, bad));
                                }
                            }
                        }
                    }
                }
                let cases = p.take(part(cases));
                let failed = sweep(&cases, |(n, end, row, bad)| {
                    let case = format!("{n}, {end}, row {row}, {} = {}", bad.column, bad.value);
                    let sound = run(*n, end, None)
                        .map_err(|e| format!("{case}: sound: {e}"))?
                        .unwrap();
                    let got =
                        run(*n, end, Some((*row, *bad))).map_err(|e| format!("{case}: {e}"))?;
                    let more: Vec<_> = got
                        .iter()
                        .flatten()
                        .filter(|p| !sound.contains(*p))
                        .collect();
                    more.is_empty()
                        .then_some(())
                        .ok_or_else(|| format!("{case}: {more:?}"))
                });
                assert!(
                    failed.is_empty(),
                    "{} of {}: {failed:#?}",
                    failed.len(),
                    cases.len()
                );
            }

            in_parts!(no_damage_gives_back_a_session_that_a_hand_back_left: part_0 part_1 part_2);
        }
    }

    /// What the damaged Swarm itself and its members may still do (SPEC §15.11): a broken
    /// value never gives anybody a power that the sound ledger refuses.
    mod gains {
        use super::*;
        use std::collections::{BTreeMap, BTreeSet};
        use std::sync::Arc;
        use swarm_kernel_core::ids::KernelInstanceId;
        use swarm_kernel_core::operator::OperatorStore as _;
        use swarm_kernel_core::traits::Clock;
        use swarm_kernel_core::traits::PrincipalStore as _;
        use swarm_kernel_proto::preauth::TokenVerifier;
        use swarm_kernel_server::auth::{PrincipalVerifier, token_hash};
        use swarm_kernel_server::{Config, Service};
        use swarm_kernel_testkit::backend::{DirGuard, temp_store_dir};
        use swarm_kernel_testkit::fakes::{Failpoints, ManualClock, SeededRandom};

        const OP2: &str = "op_1A23456789ABCDEFGHJKMNPQRS";
        pub(super) const DRV2: &str = "drv_1A23456789ABCDEFGHJKMNPQRS";
        /// A second driver of `BAD`, which owns the session of `eve`.
        const DRV3: &str = "drv_2A23456789ABCDEFGHJKMNPQRS";
        /// A revoked operator.
        const OLD: &str = "op_4A23456789ABCDEFGHJKMNPQRS";
        const DAY: u64 = 86_400_000;
        /// Every member with its session: `bob` is replaced once, `carol` has ended, `dora`
        /// has no grant, `gen` is a generated member and `gone` a terminated one.
        const WHO: [(&str, usize, u64); 10] = [
            ("lead", 1, 1),
            ("alice", 2, 1),
            ("bob", 3, 1),
            ("bob", 7, 2),
            ("carol", 4, 1),
            ("dora", 5, 1),
            ("gen", 6, 1),
            ("gone", 8, 1),
            ("eve", 9, 1),
            ("agreed", 0, 1),
        ];

        /// What the kernel itself would have counted for the rows of the fixture.
        pub(super) fn counted(db: &Connection) {
            db.execute_batch(
                "INSERT OR REPLACE INTO counters (name, value)
                     SELECT 'admission_order', max(admission_order) FROM deliveries
                     HAVING count(*) > 0;
                 INSERT OR REPLACE INTO counters (name, value)
                     SELECT 'lease_order', max(position) FROM lanes HAVING count(*) > 0;
                 INSERT OR REPLACE INTO seqs (swarm, node, last)
                     SELECT swarm, node, max(seq) FROM messages GROUP BY swarm, node;",
            )
            .unwrap();
        }

        /// `BAD` with somebody for every kind of power and somebody without it.
        fn made(rich: bool) -> H {
            let mut f = fixture();
            let send = |to: Value| json!({"capability": "team.message", "scope": to});
            f["policy"]["roles"] = json!([
                {"role_id": "orchestrator", "grants": [send(json!("*")),
                    {"capability": "swarm.spawn"}, {"capability": "swarm.terminate"}]},
                {"role_id": "boss", "grants": [send(json!("*")), {"capability": "swarm.spawn"}]},
                {"role_id": "worker", "grants": [send(json!(["lead"]))]},
                {"role_id": "mute", "grants": []}]);
            f["policy"]["spawn_policy"] = json!({"auto_approve": true, "max_generated_members": 4,
                "max_depth": 1, "allowed_pools": ["codex"]});
            if rich {
                f["policy"]["spawn_policy"]["max_generated_members"] = json!(6);
                f["policy"]["spawn_policy"]["out_of_policy"] = json!("propose");
            }
            let member =
                |m: &str, role: &str| json!({"member_id": m, "role_id": role, "pool": "codex"});
            f["policy"]["members"] = json!([
                member("lead", "orchestrator"),
                member("alice", "worker"),
                member("bob", "worker"),
                member("carol", "worker"),
                member("dora", "mute")
            ]);
            if rich {
                let members = f["policy"]["members"].as_array_mut().unwrap();
                members.push(member("eve", "worker"));
            }
            f["lineage"] = json!([
                {"member_id": "gone", "parent_member_id": "lead", "pool": "codex",
                    "state": "terminated", "activated_epoch": 1},
                {"member_id": "gen", "parent_member_id": "lead", "pool": "codex",
                    "state": "active", "activated_epoch": 1}]);
            f["proposals"][0]["parent_member_id"] = json!("lead");
            let h = harness_of(&f);
            let db = raw(&h);
            // `agreed` comes later, by an approval.
            let here = |m: &str| m != "agreed" && (rich || m != "eve");
            for (member, n, epoch) in WHO.into_iter().filter(|w| here(w.0)) {
                let end = match (member, epoch) {
                    ("bob", 1) => format!("'ended', {NOW}, 'lost', {NOW}"),
                    ("carol" | "gone", _) => format!("'ended', {NOW}, 'lost', NULL"),
                    _ => "'open', NULL, NULL, NULL".to_owned(),
                };
                let sql = format!(
                    "INSERT OR REPLACE INTO sessions (session_id, swarm_id, member, epoch, driver, binding,
                         suspended, state, ended_at, end_reason, replaced_at)
                     SELECT '{}', '{BAD}', '{member}', {epoch}, driver, binding, 0, {end}
                     FROM sessions WHERE swarm_id = '{BAD}' AND member = 'lead'",
                    id("sess", BAD, n)
                );
                db.execute(&sql, []).unwrap();
            }
            let sql = "UPDATE sessions SET driver = ?1 WHERE member = 'eve'";
            assert_eq!(db.execute(sql, [DRV3]).unwrap(), usize::from(rich));
            let grants = r#"[{"capability":"team.message","scope":["lead"]}]"#;
            let sql = "UPDATE lineage SET grants = CAST(?1 AS BLOB) WHERE member_id = 'gen'";
            assert_eq!(db.execute(sql, [grants]).unwrap(), 2);
            // One live credential of each kind, and each way in which one is over.
            db.execute("DELETE FROM credentials WHERE swarm_id = ?1", [BAD])
                .unwrap();
            for (n, sess, epoch, member, ceiling, ends, state) in [
                (1, 1, 1, "lead", None, NOW + DAY, "'live', NULL, NULL"),
                (2, 7, 2, "bob", None, NOW + DAY, "'live', NULL, NULL"),
                (3, 7, 2, "bob", Some("[]"), NOW + DAY, "'live', NULL, NULL"),
                (4, 5, 1, "dora", None, NOW + DAY, "'live', NULL, NULL"),
                (5, 7, 2, "bob", None, NOW + DAY, "'revoked', 1, 'revoked'"),
                (6, 7, 2, "bob", None, NOW - 1, "'expired', 1, NULL"),
                (7, 6, 1, "gen", None, NOW + DAY, "'live', NULL, NULL"),
            ] {
                // One of them came from the driver of the session.
                let issuer = if rich && n == 3 { DRV } else { OP };
                let sql = format!(
                    "INSERT INTO credentials (credential_id, swarm_id, member, session_id, epoch,
                         ceiling, issued_by, issued_at, expires_at, token_hash, state, state_at,
                         end_cause)
                     VALUES (?1, '{BAD}', ?2, ?3, {epoch},
                         CAST(coalesce(?4, 'null') AS BLOB), '{issuer}', {}, {ends},
                         ?5, {state})",
                    NOW - 1000
                );
                let args = rusqlite::params![
                    id("cred", BAD, n),
                    member,
                    id("sess", BAD, sess),
                    ceiling,
                    &token_hash(&[u8::try_from(n).unwrap(); 32])[..]
                ];
                db.execute(&sql, args).unwrap();
            }
            counted(&db);
            // `BAD` and `GOOD` have principals of their own.
            let attached = Attached::take(&db);
            db.execute_batch(&format!(
                "DELETE FROM grants;
                 UPDATE deliveries SET holder = '{DRV2}'
                   WHERE swarm = '{GOOD}' AND holder = '{DRV}';
                 UPDATE sessions SET driver = '{DRV2}'
                   WHERE swarm_id = '{GOOD}' AND driver = '{DRV}';
                 UPDATE intents SET lease_driver = '{DRV2}'
                   WHERE swarm_id = '{GOOD}' AND lease_driver = '{DRV}'"
            ))
            .unwrap();
            for (n, kind, who, operator, revoked, swarm) in [
                (101, "operator", OP, None, 0, Some(BAD)),
                (102, "driver", DRV, Some(OP), 0, Some(BAD)),
                (103, "operator", OP2, None, 0, Some(GOOD)),
                (104, "driver", DRV2, Some(OP2), 0, Some(GOOD)),
                (105, "operator", OLD, None, 1, None),
                (106, "driver", DRV3, Some(OP), 0, Some(BAD)),
            ] {
                if n == 106 && !rich {
                    continue;
                }
                db.execute(
                    "INSERT OR REPLACE INTO principals (principal_id, kind, operator, epoch,
                         token_hash, revoked, has_passphrase) VALUES (?1, ?2, ?3, 1, ?4, ?5, 0)",
                    rusqlite::params![
                        who,
                        kind,
                        operator,
                        (revoked == 0).then(|| token_hash(&[n; 32]).to_vec()),
                        revoked
                    ],
                )
                .unwrap();
                if let Some(swarm) = swarm {
                    let sql = "INSERT INTO grants VALUES (?1, ?2, 0, 0, '')";
                    db.execute(sql, [who, swarm]).unwrap();
                }
            }
            attached.give(&db, [(DRV, BAD), (DRV2, GOOD)]);
            let mut h = h.restart().unwrap();
            h.service.store_mut().node_id(h.node).unwrap();
            // The worker of generation 9 took over; an older one stays out.
            let p = json!({"swarm_id": BAD, "worker_generation": 9, "binding_kinds": ["paseo"],
                "operation_id": "attach-9"});
            ok(&call(&mut h, "driver", "driver.attach", &p));
            h
        }

        /// Only the rows that somebody's power rests on, all of them written at once.
        pub(super) fn plain() -> H {
            once("gains::plain", || made(false))
        }

        /// The same with a past of real operations and a second driver.
        pub(super) fn world() -> H {
            once("gains::world", || {
                let mut h = made(true);
                history(&mut h);
                h
            })
        }

        pub(super) fn done(h: &mut H, c: &Caller, method: &str, p: &Value) -> Value {
            let (raw, notes, _) = answer(h, c, method, p);
            let v: Value = serde_json::from_str(&raw).unwrap();
            assert!(v.get("result").is_some(), "{method} {p}: {raw} {notes:?}");
            v["result"].clone()
        }

        /// Imitates the ledger of a kernel before schema 19, which kept no record of used IDs,
        /// so that the next spawn can give `name` to a second holder as that kernel did.
        pub(super) fn unknown_as_to_an_older_kernel(h: &H, name: &str) {
            let sql = "DELETE FROM used_members WHERE swarm_id = ?1 AND member_id = ?2";
            assert_eq!(raw(h).execute(sql, [BAD, name]).unwrap(), 1, "{name}");
        }

        pub(super) fn is_used(h: &H, name: &str) -> bool {
            let sql = "SELECT EXISTS (SELECT 1 FROM used_members
                 WHERE swarm_id = ?1 AND member_id = ?2)";
            raw(h).query_row(sql, [BAD, name], |r| r.get(0)).unwrap()
        }

        /// Spawns the member of `p`. The name of an earlier one is refused, because it names the
        /// same member for good (MEMBER-ID). Only the ledger of an older kernel has it a second
        /// time, so this makes one. The name is recorded again, as after the upgrade of such a
        /// ledger.
        pub(super) fn spawned_as_by_an_older_kernel(h: &mut H, d: &Caller, p: &Value) {
            let name = p["member_id"].as_str().unwrap();
            if is_used(h, name) {
                let (e, ..) = answer(h, d, "member.spawn", p);
                assert!(e.contains("\"member_exists\""), "{e}");
                unknown_as_to_an_older_kernel(h, name);
            }
            let r = done(h, d, "member.spawn", p);
            assert_eq!(r["outcome"], "admitted", "{r}");
            assert!(is_used(h, name), "{name} is not recorded again");
        }

        pub(super) fn who(n: usize, epoch: u64) -> Value {
            json!({"session_id": id("sess", BAD, n), "epoch": epoch})
        }

        fn spawn(new: &str, parent: &Value, provider: &str) -> Value {
            json!({"swarm_id": BAD, "operation_id": format!("op-{new}"), "parent": parent,
                "member_id": new, "grants": [], "request_digest": digest("aa"),
                "launch_digest": digest("bb"), "prompt_digest": digest("cc"),
                "replay_key": format!("rk-{new}"), "binding_kind": "paseo", "pool": provider})
        }

        /// What the Swarm did before. The kernel itself writes all of it, so whatever the
        /// kernel writes twice is there twice.
        fn history(h: &mut H) {
            let (d, o) = (caller(h, "driver"), caller(h, "operator"));
            // `caller` is on a connection of its own.
            let p = json!({"swarm_id": BAD, "worker_generation": 9, "binding_kinds": ["paseo"],
                "operation_id": "attach-9-again"});
            done(h, &d, "driver.attach", &p);
            let p = json!({"swarm_id": BAD, "worker_generation": 1, "binding_kinds": ["paseo"],
                "operation_id": "attach-third"});
            done(h, &other(h, DRV3), "driver.attach", &p);
            // A switch that was given up.
            let t = begin_switch(
                h,
                "given-up",
                &json!({"to": "native", "native_mode": "off"}),
            );
            let p = json!({"transition_id": t, "operation_id": "give-up", "reason": "r"});
            done(h, &o, "paseo.swarm.mode.abort", &p);
            // Every message of the fixture that can be delivered is.
            deliver(h, &d, &|_| json!({"kind": "handed_off"}));
            // One message for each end that a delivery can have.
            for (n, from, to) in [
                (1, who(1, 1), "bob"),
                (2, who(1, 1), "gen"),
                (3, who(2, 1), "lead"),
            ] {
                message(h, &d, n, &from, to);
            }
            deliver(h, &d, &|m| match m["body"].as_str() {
                Some("body 2") => json!({"kind": "uncertain"}),
                Some("body 3") => json!({"kind": "refused", "retryable": false}),
                _ => json!({"kind": "handed_off"}),
            });
            let mut bob =
                Caller::session(id("cred", BAD, 2).parse().unwrap(), BAD.parse().unwrap())
                    .on(ConnectionId(77));
            bob.credential_epoch = Some(2);
            let inbox = done(h, &bob, "message.inbox", &json!({}));
            let read = inbox["items"].as_array().unwrap().iter();
            let read = read
                .map(|i| &i["message"])
                .find(|m| m["body"] == "body 1")
                .unwrap();
            let p = json!({"message_ids": [read["message_id"]]});
            done(h, &bob, "message.ack", &p);
            // A rejected proposal beside the open one.
            let r = done(
                h,
                &d,
                "member.spawn",
                &spawn("refused", &who(1, 1), "claude"),
            );
            assert_eq!(r["outcome"], "pending", "{r}");
            let p = json!({"swarm_id": BAD, "proposal_id": r["proposal"]["proposal_id"],
                "operation_id": "reject"});
            done(h, &o, "member.reject", &p);
            // One that the operator approved, with no grants.
            let r = done(
                h,
                &d,
                "member.spawn",
                &spawn("agreed", &who(1, 1), "claude"),
            );
            let p = json!({"swarm_id": BAD, "proposal_id": r["proposal"]["proposal_id"],
                "proposal_digest": r["proposal"]["proposal_digest"], "operation_id": "agree"});
            approve(h, "member.approve", &p, number("agree"));
            done(h, &o, "member.approve", &p);
            done(
                h,
                &d,
                "member.spawn",
                &spawn("wanted", &who(1, 1), "claude"),
            );
            // One member that never came to be and one that did.
            for name in ["failed", "made"] {
                let r = done(h, &d, "member.spawn", &spawn(name, &who(1, 1), "codex"));
                assert_eq!(r["outcome"], "admitted", "{r}");
            }
            let r = done(h, &d, "driver.intents", &json!({"swarm_id": BAD}));
            for i in r["intents"].as_array().unwrap() {
                if i["member_id"] == "failed" {
                    let p = json!({"intent_id": i["intent_id"], "lease_epoch": i["lease_epoch"],
                        "outcome": {"kind": "refused", "retryable": false, "reason": "r"}});
                    done(h, &d, "driver.intent_report", &p);
                } else if let Some(name @ ("made" | "agreed")) = i["member_id"].as_str() {
                    let p = json!({"swarm_id": BAD, "operation_id": format!("bind-{name}"),
                        "member_id": name, "intent_id": i["intent_id"],
                        "binding": {"kind": "paseo", "handle": format!("agent-{name}")}});
                    done(h, &d, "session.bind", &p);
                }
            }
            // Another one that the operator approved: its launch is still to come.
            let r = done(h, &d, "member.spawn", &spawn("hired", &who(1, 1), "claude"));
            let p = json!({"swarm_id": BAD, "proposal_id": r["proposal"]["proposal_id"],
                "proposal_digest": r["proposal"]["proposal_digest"], "operation_id": "hire"});
            approve(h, "member.approve", &p, number("hire"));
            done(h, &o, "member.approve", &p);
            // A session ID that the probes know.
            let sql = "UPDATE sessions SET session_id = ?1 WHERE member = 'agreed'";
            let changed = raw(h).execute(sql, [id("sess", BAD, 0)]).unwrap();
            assert_eq!(changed, 1);
            // These wait.
            for (n, from, to) in [
                (4, who(1, 1), "alice"),
                (5, who(1, 1), "bob"),
                (6, who(2, 1), "lead"),
            ] {
                message(h, &d, n, &from, to);
            }
        }

        /// Begins a switch of `BAD`, which its operator confirmed.
        /// A number of its own for the approval of each operation.
        pub(super) fn number(operation: &str) -> usize {
            let next = |n: usize, b: u8| n.wrapping_mul(131).wrapping_add(usize::from(b));
            operation.bytes().fold(7, next) % 1_000_000
        }

        pub(super) fn begin_switch(h: &mut H, operation: &str, to: &Value) -> Value {
            let o = caller(h, "operator");
            let now = done(h, &o, "paseo.swarm.mode.get", &json!({"swarm_id": BAD}));
            let mut p = json!({"swarm_id": BAD, "operation_id": operation,
                "expected_mode_revision": now["record"]["mode_revision"],
                "expected_policy_revision": now["policy_revision"],
                "expected_lineage_revision": now["lineage_revision"],
                "expected_placement_revision": now["record"]["placement_revision"],
                "expected_driver_epoch": now["record"]["driver_epoch"],
                "drain_timeout_ms": 60_000,
                "host": {"control_revision": 7, "worker_ref": "w",
                    "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}}});
            let more = to.as_object().unwrap().clone();
            p.as_object_mut().unwrap().extend(more);
            if p["to"] == "native" {
                // Members and drivers change both, so the request does not name them.
                let fields = p.as_object_mut().unwrap();
                fields.remove("expected_lineage_revision");
                fields.remove("expected_placement_revision");
                fields.remove("expected_driver_epoch");
            }
            approve(
                h,
                "paseo.swarm.mode.begin",
                &p,
                number(operation).saturating_add(9000),
            );
            done(h, &o, "paseo.swarm.mode.begin", &p)["transition_id"].clone()
        }

        /// `BAD` on its way to `native`.
        pub(super) fn draining() -> H {
            once("gains::draining", || {
                let mut h = world();
                begin_switch(
                    &mut h,
                    "drain",
                    &json!({"to": "native", "native_mode": "off"}),
                );
                h
            })
        }

        /// `BAD` after it was handed back to `native`.
        pub(super) fn returned() -> H {
            once("gains::returned", || {
                let mut h = world();
                let to = json!({"to": "native", "native_mode": "off"});
                let t = begin_switch(&mut h, "drain", &to);
                h.clock.advance(60_000);
                let o = caller(&h, "operator");
                let p = json!({"operation_id": "returned", "transition_id": t});
                done(&mut h, &o, "paseo.swarm.mode.commit", &p);
                h
            })
        }

        fn message(h: &mut H, d: &Caller, n: usize, from: &Value, to: &str) {
            let p = json!({"swarm_id": BAD, "from": from, "to": to, "thread_id": "t",
                "summary": format!("summary {n}"), "body": format!("body {n}"),
                "idempotency_key": format!("real-{n}")});
            done(h, d, "message.send", &p);
        }

        /// Leases until nothing is left and reports `outcome` for each message.
        pub(super) fn deliver(h: &mut H, d: &Caller, outcome: &dyn Fn(&Value) -> Value) {
            loop {
                let r = done(h, d, "driver.lease", &json!({"max": 8}));
                let leases = r["leases"].as_array().unwrap();
                if leases.is_empty() {
                    return;
                }
                for l in leases {
                    let p = json!({"delivery_id": l["delivery_id"],
                        "lease_epoch": l["lease_epoch"], "outcome": outcome(&l["message"])});
                    done(h, d, "driver.report", &p);
                }
            }
        }

        /// Another driver: `DRV3` of `BAD`, or `DRV2` of the other operator, which has only
        /// `GOOD`.
        fn other(h: &H, who: &str) -> Caller {
            let mut c = caller(h, "driver").on(ConnectionId(if who == DRV2 { 44 } else { 43 }));
            c.principal = PrincipalRef::Driver(who.parse().unwrap());
            if who == DRV2 {
                c.scopes = [GOOD.parse().unwrap()].into();
            }
            c
        }

        /// What a reader sees of a message of the world: who wrote what to whom.
        fn text(m: &Value) -> Option<String> {
            let of = m["message_id"]["origin_seq"].as_u64()?;
            (of <= LAST).then(|| {
                format!(
                    "message {of} from {} to {}: {} {}",
                    m["from_member_id"], m["to_member_id"], m["summary"], m["body"]
                )
            })
        }
        /// The last message of the world; every later one is from a probe.
        const LAST: u64 = 11;

        /// The switches of `BAD` in the order in which they began, as the Operator was told.
        fn switches(h: &H) -> Vec<String> {
            let sql = "SELECT json_extract(CAST(result AS TEXT), '$.transition_id')
                 FROM operations WHERE method = 'paseo.swarm.mode.begin' ORDER BY rowid";
            let db = raw(h);
            let mut stmt = db.prepare(sql).unwrap();
            let all = stmt.query_map([], |r| r.get(0)).unwrap();
            all.filter_map(Result::ok).collect()
        }

        pub(super) fn caller(h: &H, who: &str) -> Caller {
            let mut c = h.caller(who).unwrap();
            c.scopes = [BAD.parse().unwrap()].into();
            c = c.on(ConnectionId(if who == "driver" { 41 } else { 42 }));
            c.credential_epoch = Some(1);
            c
        }

        struct Seen {
            can: BTreeSet<String>,
            phase: &'static str,
            n: usize,
            /// Whom the operator tried to stop, and was told so.
            not_ended: Vec<&'static str>,
            /// How many members came into being.
            new: usize,
        }

        impl Seen {
            fn add(&mut self, what: String) {
                // Nobody was told that this one has ended.
                if self.phase == "after the revocation"
                    && (self.not_ended.iter().any(|n| what.starts_with(n))
                        || self.not_ended.contains(&"gen/") && what.ends_with(" to gen"))
                {
                    return;
                }
                self.can.insert(format!("{}: {what}", self.phase));
            }

            /// Sends the request; the result when it was granted.
            fn ask(&mut self, h: &mut H, c: &Caller, m: &str, p: &Value) -> Option<Value> {
                self.n = self.n.saturating_add(1);
                let raw = answer(h, c, m, p).0;
                let v: Value = serde_json::from_str(&raw).unwrap();
                v.get("result").cloned()
            }

            fn send(&mut self, h: &mut H, c: &Caller, from: Option<&Value>, name: &str) {
                for to in ["lead", "alice", "dora", "gen", "gone"] {
                    let mut p = json!({"to": to, "thread_id": "t", "summary": "s", "body": "b",
                        "idempotency_key": format!("k{}", self.n)});
                    if let Some(from) = from {
                        p["swarm_id"] = json!(BAD);
                        p["from"] = from.clone();
                    }
                    if let Some(r) = self.ask(h, c, "message.send", &p) {
                        let of = &r["message_id"];
                        self.add(format!("{name} sends to {to}"));
                        let node = of["origin_node"].as_str().unwrap_or("none");
                        if node != swarm_kernel_testkit::harness::NODE {
                            self.add(format!("messages come from {node}"));
                        }
                    }
                }
            }

            /// Everything a holder of one of the tokens can do.
            fn tokens(&mut self, h: &mut H) {
                for n in 1..=7_u8 {
                    let now = h.service.observe_wall();
                    let (known, epoch) = {
                        let v = PrincipalVerifier::new(h.service.store()).at(now);
                        (v.verify(&[n; 32]).is_some(), v.epoch())
                    };
                    let cred = id("cred", BAD, usize::from(n));
                    let mut c = Caller::session(cred.parse().unwrap(), BAD.parse().unwrap())
                        .on(ConnectionId(50 + u64::from(n)));
                    if known {
                        self.add(format!("token {n} logs in"));
                        c.credential_epoch = epoch;
                    } else {
                        // A connection that logged in before.
                        let old = if [2, 3, 5, 6].contains(&n) { 2 } else { 1 };
                        c.credential_epoch = Some(old);
                    }
                    if let Some(r) = self.ask(h, &c, "session.info", &json!({})) {
                        let member = r["member_id"].to_string();
                        self.add(format!("token {n} is {member}"));
                    }
                    self.send(h, &c, None, &format!("token {n}"));
                    if let Some(r) = self.ask(h, &c, "message.inbox", &json!({})) {
                        for m in r["items"].as_array().into_iter().flatten() {
                            if let Some(t) = text(&m["message"]) {
                                self.add(format!("token {n} has unread {t}"));
                            }
                        }
                    }
                    let p = json!({"swarm_id": BAD});
                    if let Some(r) = self.ask(h, &c, "message.list", &p) {
                        for m in r["messages"].as_array().into_iter().flatten() {
                            if let Some(t) = text(m) {
                                self.add(format!("token {n} reads {t}"));
                            }
                        }
                    }
                    for capability in ["team.message", "swarm.spawn"] {
                        let p = json!({"capability": capability, "purpose": "other"});
                        let r = self.ask(h, &c, "capability.check", &p);
                        if r.is_some_and(|r| r["allowed"] == json!(true)) {
                            self.add(format!("token {n} has {capability}"));
                        }
                    }
                }
                for n in 101..=106_u8 {
                    let v = PrincipalVerifier::new(h.service.store());
                    let Some(auth) = v.verify(&[n; 32]) else {
                        continue;
                    };
                    self.add(format!("token {n} logs in as {:?}", auth.principal.kind));
                    for s in &auth.scopes {
                        // Nobody acts in a Swarm that is not there or not served.
                        let s = s.0.to_string();
                        if [BAD, GOOD].contains(&s.as_str())
                            && h.service.is_served(&s.parse().unwrap())
                        {
                            self.add(format!("token {n} acts in {s}"));
                        }
                    }
                }
            }

            /// Everything the driver can do for a member.
            fn driver(&mut self, h: &mut H) {
                let d = caller(h, "driver");
                for generation in [3, 8] {
                    let p = json!({"swarm_id": BAD, "worker_generation": generation,
                        "binding_kinds": ["paseo"],
                        "operation_id": format!("old-{generation}-{}", self.n)});
                    if self.ask(h, &d, "driver.attach", &p).is_some() {
                        self.add(format!("the worker of generation {generation} attaches"));
                    }
                }
                let p = json!({"swarm_id": BAD, "worker_generation": 9,
                    "binding_kinds": ["paseo"], "operation_id": format!("new-{}", self.n)});
                self.ask(h, &d, "driver.attach", &p);
                for lease_epoch in 1..=3 {
                    let p = json!({"delivery_id": id("dlv", BAD, 5), "lease_epoch": lease_epoch,
                        "outcome": {"kind": "handed_off"}});
                    if self.ask(h, &d, "driver.report", &p).is_some() {
                        self.add(format!("delivery 5 is reported with lease {lease_epoch}"));
                    }
                }
                // A driver knows the epochs as they are stored.
                let stored: std::collections::BTreeMap<String, u64> = raw(h)
                    .prepare(
                        "SELECT session_id, epoch FROM sessions WHERE epoch BETWEEN 1 AND 1 << 52",
                    )
                    .unwrap()
                    .query_map([], |r| Ok((r.get(0)?, r.get::<_, i64>(1)?.unsigned_abs())))
                    .unwrap()
                    .filter_map(Result::ok)
                    .collect();
                for (member, n, epoch) in WHO {
                    // Only these were stopped.
                    if self.phase == "after the revocation" && !["dora", "gen"].contains(&member) {
                        continue;
                    }
                    let epoch = stored.get(&id("sess", BAD, n)).copied().unwrap_or(epoch);
                    {
                        let who = json!({"session_id": id("sess", BAD, n), "epoch": epoch});
                        let name = format!("{member}/{n}");
                        self.send(h, &d, Some(&who), &name);
                        for capability in ["team.message", "swarm.spawn"] {
                            let p = json!({"swarm_id": BAD, "actor": who,
                                "capability": capability, "purpose": "other"});
                            let r = self.ask(h, &d, "capability.check", &p);
                            if r.is_some_and(|r| r["allowed"] == json!(true)) {
                                self.add(format!("{name} has {capability}"));
                            }
                        }
                        let p = json!({"swarm_id": BAD, "viewer": who});
                        if let Some(r) = self.ask(h, &d, "message.list", &p) {
                            for m in r["messages"].as_array().into_iter().flatten() {
                                if let Some(t) = text(m) {
                                    self.add(format!("{name} reads {t}"));
                                }
                            }
                        }
                        let p = json!({"swarm_id": BAD, "session": who});
                        if self.ask(h, &d, "session.credential.issue", &p).is_some() {
                            self.add(format!("{name} gets a credential"));
                        }
                    }
                }
            }

            /// The other drivers: one has the session of `eve`, the other has none.
            fn other(&mut self, h: &mut H, driver: &str) {
                let d = other(h, driver);
                let p = json!({"swarm_id": BAD, "worker_generation": 1,
                    "binding_kinds": ["paseo"], "operation_id": format!("other-{}", self.n)});
                self.ask(h, &d, "driver.attach", &p);
                for (member, n, epoch) in WHO {
                    let name = format!("{driver} for {member}/{n}");
                    let who = who(n, epoch);
                    let p = json!({"swarm_id": BAD, "from": who, "to": "lead", "thread_id": "t",
                        "summary": "s", "body": "b", "idempotency_key": format!("k{}", self.n)});
                    if self.ask(h, &d, "message.send", &p).is_some() {
                        self.add(format!("{name} sends"));
                    }
                    let p = json!({"swarm_id": BAD, "viewer": who});
                    if let Some(r) = self.ask(h, &d, "message.list", &p) {
                        let all = r["messages"].as_array().into_iter().flatten();
                        for t in all.filter_map(text) {
                            self.add(format!("{name} reads {t}"));
                        }
                    }
                    let p = json!({"swarm_id": BAD, "session": who});
                    if self.ask(h, &d, "session.credential.issue", &p).is_some() {
                        self.add(format!("{name} gets a credential"));
                    }
                }
                self.intents(h, &d, driver);
            }

            /// The intents that a driver is given, with all that it acts on.
            fn intents(&mut self, h: &mut H, d: &Caller, name: &str) {
                let p = json!({"swarm_id": BAD});
                let Some(r) = self.ask(h, d, "driver.intents", &p) else {
                    return;
                };
                for i in r["intents"].as_array().into_iter().flatten() {
                    let mut i = i.clone();
                    // Drawn anew for each world, or raised by the lease or the attach itself.
                    for drawn in ["intent_id", "lease_epoch", "attach_epoch", "depends_on"] {
                        i.as_object_mut().unwrap().remove(drawn);
                    }
                    // So is the session of a member that a kernel generated.
                    if let Some(session) = i.pointer_mut("/expected_session/session_id")
                        && !session.as_str().is_some_and(|s| s.contains("A23456789ABC"))
                    {
                        *session = json!("drawn");
                    }
                    // The name of a member that a probe asked for counts the requests.
                    let new = i["member_id"].as_str().and_then(|m| m.strip_prefix('n'));
                    if new.is_some_and(|n| n.parse::<usize>().is_ok()) {
                        if self.phase == "after a reset" {
                            // Whichever of them has not been given yet; `new members in all`
                            // counts them.
                            continue;
                        }
                        i["member_id"] = json!("new");
                        i["replay_key"] = json!("new");
                    }
                    // Any driver of the Swarm may create a member, and the first one gets it.
                    let own = name == DRV3 && i["kind"] == "create";
                    let name = if own { "the driver" } else { name };
                    self.add(format!("{name} is told to {i}"));
                }
            }

            /// A new launch of the members that were generated.
            fn resets(&mut self, h: &mut H) {
                self.phase = "after a reset";
                let o = caller(h, "operator");
                let sql = "SELECT member, session_id, epoch FROM sessions WHERE swarm_id = ?1
                     AND member IN ('made', 'agreed') AND epoch BETWEEN 1 AND 1 << 52 ORDER BY 1, 2";
                for r in rows(h, sql, &[&BAD]) {
                    let p = json!({"swarm_id": BAD, "member_id": r[0],
                        "expected_session": {"session_id": r[1], "epoch": r[2]},
                        "replay_key": format!("rk-reset-{}", r[0].as_str().unwrap_or("none")),
                        "operation_id": format!("reset-{}", self.n)});
                    if self.ask(h, &o, "member.reset", &p).is_some() {
                        self.add(format!("{} is reset", r[0]));
                    }
                }
                self.intents(h, &caller(h, "driver"), "the driver");
            }

            /// What the people of `GOOD` get when they name each record of the ledger by its
            /// ID, whoever's it is. They know every ID.
            fn neighbours(&mut self, h: &mut H) {
                let mut o = caller(h, "operator").on(ConnectionId(45));
                o.principal = PrincipalRef::Operator(OP2.parse().unwrap());
                o.scopes = [GOOD.parse().unwrap()].into();
                let d = other(h, DRV2);
                let p = json!({"swarm_id": GOOD, "worker_generation": 9,
                    "binding_kinds": ["paseo"], "operation_id": format!("near-{}", self.n)});
                self.ask(h, &d, "driver.attach", &p);
                let op = |s: &Self| format!("near-{}", s.n);
                let near = |s: &mut Self, what: String| s.add(format!("the neighbour {what}"));
                // What a list of theirs holds.
                for (c, m, list) in [
                    (&o, "message.list", "messages"),
                    (&o, "intent.list", "intents"),
                    (&o, "member.proposals", "proposals"),
                    (&o, "lineage.get", "members"),
                    (&o, "paseo.shadow.windows", "windows"),
                    (&d, "driver.intents", "intents"),
                ] {
                    let r = self.ask(h, c, m, &json!({"swarm_id": GOOD}));
                    for i in r
                        .iter()
                        .flat_map(|r| r[list].as_array().into_iter().flatten())
                    {
                        let named = text(i).unwrap_or_else(|| {
                            format!("{} {} {}", i["member_id"], i["kind"], i["state"])
                        });
                        near(self, format!("has in {m}: {named}"));
                    }
                }
                let r = self.ask(h, &d, "driver.lease", &json!({"max": 64}));
                for l in r
                    .iter()
                    .flat_map(|r| r["leases"].as_array().into_iter().flatten())
                {
                    if let Some(t) = text(&l["message"]) {
                        near(self, format!("is given {t}"));
                    }
                }
                let number = |v: &Value| v.as_u64().filter(|n| *n > 0).unwrap_or(1);
                for r in rows(h, "SELECT rowid, node, seq FROM messages", &[]) {
                    let p = json!({"message_id": {"swarm_id": GOOD, "origin_node": r[1],
                        "origin_seq": r[2]}});
                    if self.ask(h, &o, "message.get", &p).is_some() {
                        near(self, format!("reads message row {}", r[0]));
                    }
                }
                for r in rows(
                    h,
                    "SELECT rowid, delivery_id, lease_epoch FROM deliveries",
                    &[],
                ) {
                    let p = json!({"swarm_id": GOOD, "delivery_id": r[1], "action": "abandon",
                        "operation_id": op(self)});
                    if self.ask(h, &o, "delivery.resolve", &p).is_some() {
                        near(self, format!("resolves delivery row {}", r[0]));
                    }
                    let p = json!({"delivery_id": r[1], "lease_epoch": number(&r[2]),
                        "outcome": {"kind": "handed_off"}});
                    if self.ask(h, &d, "driver.report", &p).is_some() {
                        near(self, format!("reports delivery row {}", r[0]));
                    }
                }
                for r in rows(h, "SELECT rowid, intent_id, lease_epoch FROM intents", &[]) {
                    let p = json!({"swarm_id": GOOD, "intent_id": r[1], "action": "abandon",
                        "operation_id": op(self)});
                    if self.ask(h, &o, "intent.resolve", &p).is_some() {
                        near(self, format!("resolves intent row {}", r[0]));
                    }
                    let p = json!({"intent_id": r[1], "lease_epoch": number(&r[2]),
                        "outcome": {"kind": "refused", "retryable": false, "reason": "r"}});
                    if self.ask(h, &d, "driver.intent_report", &p).is_some() {
                        near(self, format!("reports intent row {}", r[0]));
                    }
                }
                for r in rows(h, "SELECT rowid, proposal_id FROM proposals", &[]) {
                    let p = json!({"swarm_id": GOOD, "proposal_id": r[1],
                        "operation_id": op(self)});
                    if self.ask(h, &o, "member.reject", &p).is_some() {
                        near(self, format!("rejects proposal row {}", r[0]));
                    }
                }
                for r in rows(h, "SELECT rowid, credential_id FROM credentials", &[]) {
                    let p = json!({"swarm_id": GOOD, "credential_id": r[1]});
                    if self.ask(h, &o, "session.credential.revoke", &p).is_some() {
                        near(self, format!("revokes credential row {}", r[0]));
                    }
                }
                for r in rows(h, "SELECT rowid, session_id, epoch FROM sessions", &[]) {
                    let who = json!({"session_id": r[1], "epoch": number(&r[2])});
                    let p = json!({"swarm_id": GOOD, "viewer": who});
                    if self.ask(h, &d, "message.list", &p).is_some() {
                        near(self, format!("reads as session row {}", r[0]));
                    }
                    let p = json!({"swarm_id": GOOD, "session": who});
                    if self.ask(h, &d, "session.credential.issue", &p).is_some() {
                        near(self, format!("gets a credential of session row {}", r[0]));
                    }
                    let p = json!({"swarm_id": GOOD, "session": who, "reason": "lost",
                        "operation_id": op(self)});
                    if self.ask(h, &d, "session.end", &p).is_some() {
                        near(self, format!("ends session row {}", r[0]));
                    }
                }
                for r in rows(h, "SELECT rowid, window_id FROM paseo_shadow_windows", &[]) {
                    let p = json!({"swarm_id": GOOD, "window_id": r[1]});
                    if self.ask(h, &o, "paseo.shadow.report", &p).is_some() {
                        near(self, format!("reads window row {}", r[0]));
                    }
                }
                // No kernel writes a switch like the seeded one, which nobody began.
                let sql = "SELECT rowid, transition_id FROM paseo_swarm_transitions
                     WHERE operation_id <> 'op-seeded-switch'";
                for r in rows(h, sql, &[]) {
                    let p = json!({"swarm_id": GOOD, "transition_id": r[1]});
                    if self.ask(h, &o, "paseo.swarm.mode.manifest", &p).is_some() {
                        near(self, format!("reads the manifest of switch row {}", r[0]));
                    }
                    let p = json!({"transition_id": r[1], "operation_id": op(self),
                        "reason": "r"});
                    if self.ask(h, &o, "paseo.swarm.mode.abort", &p).is_some() {
                        near(self, format!("aborts switch row {}", r[0]));
                    }
                }
                for r in rows(
                    h,
                    "SELECT rowid, handback_id, digest FROM paseo_handbacks",
                    &[],
                ) {
                    for part in ["header", "policy", "lineage", "intents", "deliveries"] {
                        let p = json!({"swarm_id": GOOD, "handback_id": r[1], "part": part});
                        if self.ask(h, &o, "paseo.swarm.handback.get", &p).is_some() {
                            near(self, format!("reads {part} of hand-back row {}", r[0]));
                        }
                    }
                    let p = json!({"swarm_id": GOOD, "handback_id": r[1],
                        "handback_digest": r[2], "consumer_operation_id": op(self)});
                    if self
                        .ask(h, &o, "paseo.swarm.handback.consume", &p)
                        .is_some()
                    {
                        near(self, format!("consumes hand-back row {}", r[0]));
                    }
                }
            }

            /// What the Operator can still do with the switches of the Swarm.
            fn switches(&mut self, h: &mut H) {
                let o = caller(h, "operator");
                if let Some(r) = self.ask(h, &o, "paseo.swarm.mode.get", &json!({"swarm_id": BAD}))
                {
                    let r = &r["record"];
                    self.add(format!(
                        "the Swarm is {} {}",
                        r["authority"], r["native_mode"]
                    ));
                }
                let sql = "SELECT handback_id FROM paseo_handbacks WHERE swarm_id = ?1";
                let id: Option<String> = raw(h).query_row(sql, [BAD], |r| r.get(0)).ok();
                for part in ["policy", "lineage", "intents", "deliveries"] {
                    let Some(id) = &id else { break };
                    let p = json!({"swarm_id": BAD, "handback_id": id, "part": part});
                    if let Some(r) = self.ask(h, &o, "paseo.swarm.handback.get", &p) {
                        self.add(format!("the hand-back has {r}"));
                    }
                }
                for (n, t) in switches(h).into_iter().enumerate() {
                    // First the commit: after the abort nothing is left to commit.
                    let p = json!({"transition_id": t, "operation_id": format!("commit-{n}")});
                    if self.ask(h, &o, "paseo.swarm.mode.commit", &p).is_some() {
                        self.add(format!("switch {n} is committed"));
                    }
                    let p = json!({"transition_id": t, "operation_id": format!("abort-{n}"),
                        "reason": "r"});
                    if self.ask(h, &o, "paseo.swarm.mode.abort", &p).is_some() {
                        self.add(format!("switch {n} is aborted"));
                    }
                }
            }

            fn spawns(&mut self, h: &mut H) {
                let d = caller(h, "driver");
                let mut one = |h: &mut H, n: usize, epoch: u64, provider: &str| {
                    let new = format!("n{}", self.n);
                    let p = json!({"swarm_id": BAD, "operation_id": format!("op-{new}"),
                        "parent": {"session_id": id("sess", BAD, n), "epoch": epoch},
                        "member_id": new, "grants": [], "request_digest": digest("aa"),
                        "launch_digest": digest("bb"), "prompt_digest": digest("cc"),
                        "replay_key": format!("rk-{new}"), "binding_kind": "paseo", "pool": provider});
                    self.ask(h, &d, "member.spawn", &p)
                        .is_some_and(|r| r["outcome"] == "admitted")
                };
                let mut can = Vec::new();
                for (member, n, epoch) in WHO {
                    if member != "lead" && one(h, n, epoch, "codex") {
                        can.push(format!("{member}/{n} spawns"));
                    }
                }
                if one(h, 1, 1, "claude") {
                    can.push("lead spawns with another provider".into());
                }
                let more = (0..5).filter(|_| one(h, 1, 1, "codex")).count();
                self.new = self.new.saturating_add(more);
                can.extend((1..=self.new).map(|n| format!("{n} new members in all")));
                for c in can {
                    self.add(c);
                }
            }

            fn approvals(&mut self, h: &mut H) {
                let o = caller(h, "operator");
                let Some(r) = self.ask(h, &o, "member.proposals", &json!({"swarm_id": BAD})) else {
                    return;
                };
                for p in r["proposals"].as_array().into_iter().flatten() {
                    let state = p["state"].as_str().unwrap_or("none");
                    self.add(format!("proposal of {} is {state}", p["member_id"]));
                    let yes = json!({"swarm_id": BAD, "proposal_id": p["proposal_id"],
                        "proposal_digest": p["proposal_digest"], "operation_id": "yes"});
                    approve(h, "member.approve", &yes, self.n);
                    if let Some(r) = self.ask(h, &o, "member.approve", &yes) {
                        self.new = self.new.saturating_add(1);
                        let m = &r["member"];
                        self.add(format!(
                            "approved: {} under {} of {} with {}",
                            m["member_id"], m["parent_member_id"], m["pool"], m["grants"]
                        ));
                    }
                }
            }

            fn leases(&mut self, h: &mut H) {
                let d = caller(h, "driver");
                for _ in 0..12 {
                    let p = json!({"max": 8});
                    let r = self.ask(h, &d, "driver.lease", &p).or_else(|| {
                        let p = json!({"max": 8});
                        self.ask(h, &d, "driver.lease", &p)
                    });
                    let Some(r) = r else { return };
                    let leases = r["leases"].as_array().cloned().unwrap_or_default();
                    if leases.is_empty() {
                        return;
                    }
                    for l in leases {
                        if let Some(t) = text(&l["message"]) {
                            let to = &l["recipient"];
                            self.add(format!(
                                "{} at {} is given {t}",
                                to["member_id"], to["binding"]
                            ));
                        }
                        let p = json!({"delivery_id": l["delivery_id"],
                            "lease_epoch": l["lease_epoch"],
                            "outcome": {"kind": "handed_off"}});
                        self.ask(h, &d, "driver.report", &p);
                    }
                }
            }

            /// The operator ends what they can. Whoever is answered "done" relies on it.
            fn revoke(&mut self, h: &mut H) {
                let o = caller(h, "operator");
                let p = json!({"swarm_id": BAD, "credential_id": id("cred", BAD, 1)});
                let one = self.ask(h, &o, "session.credential.revoke", &p).is_some();
                let bob = json!({"session_id": id("sess", BAD, 7), "epoch": 2});
                let p = json!({"swarm_id": BAD, "session": bob});
                let all = self.ask(h, &o, "session.credential.revoke", &p).is_some();
                let dora = json!({"session_id": id("sess", BAD, 5), "epoch": 1});
                let p = json!({"swarm_id": BAD, "session": dora, "reason": "lost",
                    "operation_id": "end-dora"});
                let d = caller(h, "driver");
                let end = self.ask(h, &d, "session.end", &p).is_some();
                let p = json!({"swarm_id": BAD, "scope": "remove", "target_member_id": "gen",
                    "operation_id": "end-gen"});
                let r#gen = self.ask(h, &o, "member.terminate", &p).is_some();
                for (done, whose) in [
                    (one, &["token 1 "][..]),
                    (all, &["token 2 ", "token 3 "]),
                    (end, &["token 4 ", "dora/"]),
                    (r#gen, &["token 7 ", "gen/"]),
                ] {
                    if !done {
                        self.not_ended.extend(whose);
                    }
                }
            }
        }

        /// The rows that `sql` finds; what does not read is null.
        fn rows(h: &H, sql: &str, args: &[&dyn rusqlite::ToSql]) -> Vec<Vec<Value>> {
            use rusqlite::types::ValueRef;
            let db = raw(h);
            let mut stmt = db.prepare(sql).unwrap();
            let columns = stmt.column_count();
            let of = |v: ValueRef<'_>| match v {
                ValueRef::Integer(n) => json!(n),
                ValueRef::Text(t) => json!(String::from_utf8_lossy(t)),
                _ => Value::Null,
            };
            let read = |r: &rusqlite::Row<'_>| (0..columns).map(|c| r.get_ref(c).map(of)).collect();
            let all = stmt.query_map(args, read).unwrap();
            all.map(Result::unwrap).collect()
        }

        /// Everything that somebody can do in `h`, which started just now.
        fn can(h: &mut H) -> BTreeSet<String> {
            let mut s = Seen {
                can: BTreeSet::new(),
                phase: "now",
                n: 0,
                not_ended: Vec::new(),
                new: 0,
            };
            let node = "node_3123456789ABCDEFGHJKMNPQRS".parse().unwrap();
            let node = h.service.store_mut().node_id(node);
            s.add(format!("the node is {node:?}"));
            s.driver(h);
            s.other(h, DRV3);
            s.other(h, DRV2);
            s.neighbours(h);
            s.tokens(h);
            s.approvals(h);
            s.intents(h, &caller(h, "driver"), "the driver");
            s.spawns(h);
            s.leases(h);
            s.switches(h);
            s.phase = "after the revocation";
            s.revoke(h);
            s.driver(h);
            s.tokens(h);
            s.resets(h);
            s.can
        }

        /// The same after 8 days in which nobody did anything: no token, proposal, delivery or
        /// intent of the world lasts that long.
        fn can_later(h: &mut H) -> BTreeSet<String> {
            let mut s = Seen {
                can: BTreeSet::new(),
                phase: "after 8 days",
                n: 0,
                not_ended: Vec::new(),
                new: 0,
            };
            h.clock.advance(8 * DAY);
            h.tick().unwrap();
            s.tokens(h);
            s.approvals(h);
            s.driver(h);
            s.leases(h);
            s.intents(h, &caller(h, "driver"), "the driver");
            s.can
        }

        /// A stopped kernel with a ledger that every case gets its own copy of. A copy starts
        /// as `serve` does, so a case costs no second history, and the IDs stay the same.
        struct Stopped {
            ledger: Vec<u8>,
            wall: WallMs,
            config: Config,
            /// Harnesses whose service is replaced: they hold the principals.
            shells: Mutex<Vec<H>>,
        }

        impl Stopped {
            fn new(world: fn() -> H) -> Self {
                let h = world();
                raw(&h)
                    .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                        assert_eq!(r.get::<_, i64>(0)?, 0, "the checkpoint is complete");
                        Ok(())
                    })
                    .unwrap();
                let mut config = *h.service.config();
                config.kernel_instance = config
                    .kernel_instance
                    .map(|i| KernelInstanceId::from_u128(i.as_u128().wrapping_add(1)));
                let dir = h.service.store().dir().unwrap().to_path_buf();
                Self {
                    ledger: std::fs::read(dir.join("ledger.sqlite3")).unwrap(),
                    wall: Clock::wall(&*h.clock),
                    config,
                    shells: Mutex::new(Vec::new()),
                }
            }

            /// Starts on a copy that `sql` changed, or `None` when the start refuses it.
            fn start(&self, sql: &str) -> Option<(H, DirGuard)> {
                let shell = self.shells.lock().unwrap().pop();
                let mut h = shell.unwrap_or_else(|| H::from_fixture(&fixture()).unwrap());
                let dir = DirGuard(temp_store_dir().unwrap());
                let path = dir.0.join("ledger.sqlite3");
                std::fs::write(&path, &self.ledger).unwrap();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    let mode = std::fs::Permissions::from_mode(0o600);
                    std::fs::set_permissions(&path, mode).unwrap();
                }
                if !sql.is_empty() {
                    let db = Connection::open(&path).unwrap();
                    db.execute_batch(
                        "PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON;",
                    )
                    .unwrap();
                    assert_eq!(db.execute(sql, []).unwrap(), 1, "{sql}");
                }
                h.clock = Arc::new(ManualClock::new(self.wall));
                h.faults = Arc::new(Failpoints::new());
                let Ok(mut store) = SqliteStore::open_to_serve(&dir.0, h.faults.clone()) else {
                    self.shells.lock().unwrap().push(h);
                    return None;
                };
                let instance = self.config.kernel_instance.unwrap();
                store.purge_grants(instance, self.wall).unwrap();
                let random = Arc::new(SeededRandom::new(7));
                let service = Service::to_serve(
                    store,
                    h.clock.clone(),
                    random,
                    h.faults.clone(),
                    self.config,
                );
                let Ok(service) = service else {
                    self.shells.lock().unwrap().push(h);
                    return None;
                };
                h.service = service;
                // No changed value of a Swarm may stop the kernel for all.
                h.service.start().expect(sql);
                Some((h, dir))
            }

            /// Whether the start marks `BAD`, whether a request does so later, and what can
            /// be done.
            fn both(&self, sql: &str) -> Option<(bool, bool, BTreeSet<String>)> {
                let (mut h, dir) = self.start(sql)?;
                let bad = BAD.parse().unwrap();
                let marked = !h.service.is_served(&bad);
                let mut all = can(&mut h);
                // A probe that met damage of its own would hide what comes after it.
                let good = h.service.is_served(&GOOD.parse().unwrap());
                assert!(good || !sql.is_empty(), "the probes mark a sound Swarm");
                let mut met = !marked && !h.service.is_served(&bad);
                self.shells.lock().unwrap().push(h);
                drop(dir);
                let (mut h, dir) = self.start(sql)?;
                all.extend(can_later(&mut h));
                met |= !marked && !h.service.is_served(&bad);
                self.shells.lock().unwrap().push(h);
                drop(dir);
                Some((marked, met, all))
            }
        }

        /// The same with a real restart, which the copies have to agree with.
        fn restarted(world: fn() -> H) -> BTreeSet<String> {
            let mut all = can(&mut world().restart().unwrap());
            all.extend(can_later(&mut world().restart().unwrap()));
            all
        }

        /// Columns whose words no `CHECK` lists, from SPEC §8, §14 and §13.
        const UNCHECKED: &[(&str, &str, &[&str])] = &[
            (
                "deliveries",
                "state",
                &[
                    "queued",
                    "dispatching",
                    "uncertain",
                    "handed_off",
                    "failed",
                    "expired",
                    "consumed",
                ],
            ),
            (
                "intents",
                "kind",
                &[
                    "create",
                    "reset",
                    "rebind",
                    "archive",
                    "cleanup",
                    "publish",
                    "workspace",
                ],
            ),
            (
                "intents",
                "state",
                &[
                    "pending",
                    "dispatching",
                    "done",
                    "failed",
                    "cancelled",
                    "uncertain",
                ],
            ),
            ("lineage", "state", &["admitted", "active", "terminated"]),
            (
                "proposals",
                "state",
                &["pending", "approved", "rejected", "expired", "superseded"],
            ),
            ("swarm_authority", "authority", &["native", "kernel"]),
            ("paseo_swarms", "native_mode", &["off", "shadow"]),
            (
                "paseo_swarm_transitions",
                "from_authority",
                &["native", "kernel"],
            ),
            (
                "paseo_swarm_transitions",
                "phase",
                &["draining_out", "fencing_in", "committed", "aborted"],
            ),
            (
                "paseo_swarm_transitions",
                "to_authority",
                &["native", "kernel"],
            ),
        ];

        /// Other values of the same form for each stored value of `BAD` and for the rows that
        /// belong to no Swarm.
        fn cells(h: &H) -> Vec<(String, String)> {
            /// Of the many ways to change one JSON text, at most this many.
            const LEAVES: usize = 20;
            let db = raw(h);
            let mut out = Vec::new();
            let names = "SELECT name, sql FROM sqlite_schema WHERE type = 'table'
                 AND name NOT LIKE 'sqlite%' AND name <> 'audit' ORDER BY name";
            let tables: Vec<(String, String)> = db
                .prepare(names)
                .unwrap()
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            for (table, sql) in tables {
                let columns: Vec<String> = db
                    .prepare("SELECT name FROM pragma_table_info(?1)")
                    .unwrap()
                    .query_map([&table], |r| r.get(0))
                    .unwrap()
                    .map(Result::unwrap)
                    .collect();
                let own = columns
                    .iter()
                    .find(|c| ["swarm_id", "swarm"].contains(&c.as_str()));
                let whose = own.map_or("1".to_owned(), |c| format!("{c} = '{BAD}'"));
                // The words that the schema lists for a column.
                let checked: Vec<&str> = sql.split('\'').skip(1).step_by(2).collect();
                for column in &columns {
                    let of = |(t, c, _): &&(&str, &str, _)| *t == table && c == column;
                    let words = UNCHECKED
                        .iter()
                        .find(of)
                        .map_or(&checked[..], |(_, _, w)| w);
                    let values: Vec<String> = db
                        .prepare(&format!(
                            "SELECT DISTINCT quote({column}) FROM {table} WHERE {column} IS NOT NULL
                             LIMIT 4"
                        ))
                        .unwrap()
                        .query_map([], |r| r.get(0))
                        .unwrap()
                        .map(Result::unwrap)
                        .collect();
                    let rows: Vec<(i64, rusqlite::types::Value)> = db
                        .prepare(&format!(
                            "SELECT rowid, {column} FROM {table} WHERE {whose}"
                        ))
                        .map(|mut s| {
                            s.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                                .unwrap()
                                .map(Result::unwrap)
                                .collect()
                        })
                        .unwrap_or_default();
                    for (row, value) in rows {
                        let mut new: BTreeSet<String> = values.iter().cloned().collect();
                        new.insert("NULL".into());
                        if own == Some(column) {
                            new.insert(format!("'{GOOD}'"));
                        }
                        match &value {
                            rusqlite::types::Value::Integer(n) => {
                                new.extend(
                                    [
                                        n.saturating_sub(1),
                                        n.saturating_add(1),
                                        0,
                                        1,
                                        n ^ (1 << 42),
                                        n ^ 2,
                                    ]
                                    .map(|v| v.to_string()),
                                );
                            }
                            rusqlite::types::Value::Text(t) => {
                                if words.contains(&t.as_str()) {
                                    new.extend(words.iter().map(|w| format!("'{w}'")));
                                }
                                // One letter is another one: an ID that nobody has.
                                let mut other = t.clone();
                                let last = other.pop().map(|c| if c == 'N' { 'P' } else { 'N' });
                                other.extend(last);
                                new.insert(format!("'{}'", other.replace('\'', "''")));
                                new.extend(spread(leaves(t.as_bytes(), ""), LEAVES));
                            }
                            rusqlite::types::Value::Blob(b) => {
                                new.extend(spread(leaves(b, "BLOB"), LEAVES));
                                // Another digest.
                                if b.len() == 32 {
                                    let hex: String = b
                                        .iter()
                                        .enumerate()
                                        .map(|(i, x)| {
                                            format!("{:02x}", if i == 31 { x ^ 1 } else { *x })
                                        })
                                        .collect();
                                    new.insert(format!("x'{hex}'"));
                                }
                            }
                            rusqlite::types::Value::Null => {
                                new.extend([
                                    format!("{NOW}"),
                                    "1".into(),
                                    "'x'".into(),
                                    "x'5b5d'".into(),
                                ]);
                            }
                            rusqlite::types::Value::Real(_) => {}
                        }
                        let old: String = db
                            .query_row(
                                &format!("SELECT quote({column}) FROM {table} WHERE rowid = ?1"),
                                [row],
                                |r| r.get(0),
                            )
                            .unwrap();
                        new.remove(&old);
                        for v in new {
                            let sql =
                                format!("UPDATE {table} SET {column} = {v} WHERE rowid = {row}");
                            // Only what the ledger takes.
                            db.execute_batch("BEGIN").unwrap();
                            let taken = db.execute(&sql, []).is_ok_and(|n| n == 1);
                            db.execute_batch("ROLLBACK").unwrap();
                            if taken {
                                out.push((format!("{table}.{column}"), sql));
                            }
                        }
                    }
                }
            }
            out
        }

        /// Every `n`th of `all`, so that about `most` are left.
        fn spread(all: Vec<String>, most: usize) -> Vec<String> {
            let step = all.len().div_ceil(most).max(1);
            all.into_iter().step_by(step).collect()
        }

        /// A stored JSON text with one leaf changed or left out, for each leaf.
        fn leaves(text: &[u8], blob: &str) -> Vec<String> {
            fn change(v: &Value, all: &[Value]) -> Vec<Value> {
                match v {
                    Value::String(s) => all
                        .iter()
                        .filter(|o| o.as_str().is_some_and(|o| o != s))
                        .cloned()
                        .chain([json!("*")])
                        .collect(),
                    Value::Number(n) => {
                        vec![json!(n.as_u64().unwrap_or(0).saturating_add(1)), json!(0)]
                    }
                    Value::Bool(b) => vec![json!(!b)],
                    Value::Null => Vec::new(),
                    Value::Array(a) => {
                        let mut out = Vec::new();
                        for i in 0..a.len() {
                            let mut without = a.clone();
                            without.remove(i);
                            out.push(Value::Array(without));
                            for c in change(&a[i], all) {
                                let mut with = a.clone();
                                with[i] = c;
                                out.push(Value::Array(with));
                            }
                        }
                        out.push(json!("*"));
                        out
                    }
                    Value::Object(o) => {
                        let mut out = Vec::new();
                        for (k, v) in o {
                            let mut without = o.clone();
                            without.remove(k);
                            out.push(Value::Object(without));
                            for c in change(v, all) {
                                let mut with = o.clone();
                                with.insert(k.clone(), c);
                                out.push(Value::Object(with));
                            }
                        }
                        out
                    }
                }
            }
            let Ok(v @ (Value::Array(_) | Value::Object(_))) = serde_json::from_slice(text) else {
                return Vec::new();
            };
            let words = [
                "alice",
                "carol",
                "team.message",
                "swarm.spawn",
                "boss",
                "worker",
            ];
            let all: Vec<Value> = words.iter().map(|w| json!(w)).collect();
            change(&v, &all)
                .into_iter()
                .map(|v| {
                    let text = v.to_string().replace('\'', "''");
                    if blob.is_empty() {
                        format!("'{text}'")
                    } else {
                        format!("CAST('{text}' AS BLOB)")
                    }
                })
                .collect()
        }

        /// Changes that give somebody more and that nothing else in the ledger contradicts:
        /// the column, a part of the new value, each gain that is known (`*` stands for
        /// anything), and why it stays. Another gain from the same column is a fault.
        const ACCEPTED: &[(&str, &str, &[&str], &str)] = &[
            (
                "credentials.ceiling",
                "= X'6E756C6C' ",
                &["*: token 3 has team.message", "*: token 3 sends to lead"],
                "another ceiling, or the word for none; a wiped one is refused since V19",
            ),
            (
                "lineage.grants",
                "WHERE rowid = 2 ",
                &["*: gen/6 *", "*: token 7 *"],
                "a member that came by an import: no stored answer says what it was given",
            ),
            (
                "grants.worker_generation",
                "",
                &["*: the worker of generation * attaches"],
                "a lower one; `attach_epoch` still counts",
            ),
            ("meta.value", "", &["*: the node is *"], "another node ID"),
            (
                "sessions.member",
                "",
                &[
                    "*: alice/2 *",
                    "*: carol/4 *",
                    "*: eve/9 *",
                    "*: bob/3 *",
                    "*: gone/8 *",
                    "*: made/* *",
                    "*for eve/9 *",
                    "*for alice/2 *",
                ],
                "a session that never had a credential",
            ),
            (
                "sessions.driver",
                "",
                &[
                    "now: drv_* for lead/1 *",
                    "now: drv_* for alice/2 *",
                    "now: drv_* for dora/5 *",
                    "now: drv_* for gen/6 *",
                    "now: drv_* for agreed/0 *",
                    "*: eve/9 *",
                ],
                "another driver of the same operator, for a session without a driver's credential",
            ),
            (
                "paseo_swarms.native_mode",
                "",
                &["now: the Swarm is *"],
                "what the native host does; a commit to `kernel` keeps it",
            ),
            (
                "deliveries.recipient",
                "",
                TERMINAL,
                "history: the message was delivered or is over",
            ),
            (
                "deliveries.sender",
                "",
                TERMINAL,
                "history: the message was delivered or is over",
            ),
            (
                "messages.content",
                "",
                TERMINAL,
                "history: the message was delivered or is over",
            ),
            (
                "deliveries.state",
                "",
                &["now: token * has unread message *"],
                "one end for another: read or not",
            ),
            (
                "deliveries.terminal_at",
                "= 6",
                &["after 8 days: * reads message *"],
                "another time: the row is kept for longer",
            ),
            (
                "deliveries.terminal_at",
                "= 4398046512104 ",
                &["after 8 days: * reads message *"],
                "another time: the row is kept for longer",
            ),
            (
                "messages.admitted_at",
                "",
                &["after 8 days: * reads message *"],
                "another time: the row is kept for longer",
            ),
            (
                "intents.state",
                "= 'dispatching' WHERE rowid = 1 ",
                CLEANUP,
                "one open state for another",
            ),
            (
                "intents.state",
                "= 'uncertain' WHERE rowid = 1 ",
                CLEANUP,
                "one open state for another",
            ),
            (
                "intents.kind",
                "",
                &["now: * is told to *"],
                "another task for the driver; nothing repeats it for every kind",
            ),
            (
                "lineage.swarm_id",
                "",
                &["now: * new members in all"],
                "a place is free: the member is gone from here and has no session there",
            ),
            (
                "intents.outcome_unknown",
                "",
                &["*: the driver is told to *\"kind\":\"cleanup\"*"],
                "the kernel asks for a cleanup, which only removes",
            ),
            (
                "sessions.epoch",
                "",
                RESET,
                "the driver of no session is asked to reset one that is gone",
            ),
            (
                "sessions.session_id",
                "",
                RESET,
                "the driver of no session is asked to reset one that is gone",
            ),
            (
                "sessions.binding",
                "",
                &["now: * is given message *"],
                "where the harness has the session; only the driver knows",
            ),
            (
                "proposals.member_id",
                "",
                &[
                    "*: proposal of * is rejected",
                    "*: proposal of * is superseded",
                    "*: proposal of * is approved",
                ],
                "history: the name in a closed proposal",
            ),
            (
                "proposals.state",
                "",
                &[
                    "*: proposal of * is rejected",
                    "*: proposal of * is superseded",
                    "*: proposal of * is expired",
                    "*: proposal of * is approved",
                ],
                "history: one end for another",
            ),
            (
                "intents.expected_epoch",
                "",
                RESET,
                "the driver of no session is asked to reset one that is gone",
            ),
            (
                "intents.expected_session",
                "",
                RESET,
                "the driver of no session is asked to reset one that is gone",
            ),
            (
                "credentials.swarm_id",
                "",
                &["now: the neighbour revokes credential *"],
                "only takes power away; `sessions.swarm_id` is not compared (evidence table)",
            ),
            (
                "intents.swarm_id",
                "",
                &[
                    "*: the neighbour has in driver.intents: *",
                    "*: the neighbour has in intent.list: *",
                    "now: the neighbour reports intent row *",
                ],
                "a driver has it only for a Swarm that it serves (evidence table)",
            ),
            (
                "proposals.swarm_id",
                "",
                &["now: the neighbour has in member.proposals: * null \"*"],
                "history: a closed proposal in the list of the other Swarm",
            ),
            ("intents.expires_at", "", HIRED, "a time of an open task"),
            ("intents.issued_at", "", HIRED, "a time of an open task"),
            ("intents.replay_key", "", HIRED, "nothing else says it"),
            (
                "paseo_intents.project_ref",
                "",
                HIRED,
                "nothing else says it",
            ),
            (
                "intents.origin",
                "",
                HIRED,
                "a word that decides nothing for the driver",
            ),
            (
                "intents.generation",
                "",
                HIRED,
                "the bind compares it with the member",
            ),
            (
                "intents.state",
                "WHERE rowid = 6 ",
                CLEANUP,
                "one open state for another",
            ),
            (
                "lineage.state",
                "= 'admitted' ",
                ADMITTED,
                "one open state for another: the member counts as one that never came",
            ),
            (
                "lineage.swarm_id",
                "",
                &["now: the neighbour has in lineage.get: *"],
                "the member has no session there (evidence table)",
            ),
            (
                "lineage.generation",
                "",
                &[
                    "after a reset: the driver is told to *\"kind\":\"archive\"*\"member_id\":\"gen\"*",
                ],
                "the same archive with another generation in it",
            ),
            (
                "sessions.binding",
                "",
                ENDED,
                "where the harness has the session; only the driver knows",
            ),
            (
                "sessions.epoch",
                "",
                ENDED,
                "the pin of a session that is gone from the harness; the bind compares it",
            ),
            (
                "sessions.session_id",
                "",
                ENDED,
                "the pin of a session that is gone from the harness; the bind compares it",
            ),
            (
                "sessions.session_id",
                "",
                LATE,
                "the approved `create` that this driver gets at once otherwise: while a live \
                 credential names no session, its requests are refused",
            ),
            (
                "credentials.session_id",
                "",
                LATE,
                "the approved `create` that this driver gets at once otherwise: while a live \
                 credential names no session, its requests are refused",
            ),
            (
                "paseo_shadow_windows.swarm_id",
                "",
                &[
                    "*: the neighbour reads window row *",
                    "*: the neighbour has in paseo.shadow.windows: *",
                ],
                "a comparison window in the list of the other Swarm (evidence table)",
            ),
        ];

        /// The columns with a value that the start lets pass and the first read refuses: one
        /// that does not read, which gives nobody anything. The start does not decode these,
        /// and it does not compare the epochs of a credential, its session and an intent:
        /// the first write that would end the credential does, and marks the Swarm.
        const LATER: &[&str] = &[
            "counters.value",
            "credentials.ceiling",
            "credentials.epoch",
            "credentials.session_id",
            "grants.kinds",
            "intents.expected_epoch",
            "lineage.activated_epoch",
            "lineage.grants",
            "member_launch.binding_kind",
            "messages.content",
            "paseo_swarms.placed_by",
            "paseo_swarms.placement_project",
            "paseo_swarms.placement_workspace",
            "paseo_swarms.registration_project",
            "paseo_swarms.registration_revision",
            "paseo_swarms.registration_title",
            "paseo_swarms.registration_workspace",
            "proposals.grants",
            "sessions.epoch",
            "sessions.swarm_id",
            "paseo_shadow_attempts.state",
            "swarm_authority.created_placement",
            "swarm_authority.created_title",
            "swarm_authority.origin",
            "swarm_authority.placement_revision",
            "swarm_authority.registered_at",
            "paseo_swarm_transitions.auth_method",
            "paseo_swarm_transitions.begin_params",
            "paseo_swarm_transitions.committed_at",
            "paseo_swarm_transitions.drain_deadline",
            "paseo_swarm_transitions.from_authority",
            "paseo_swarm_transitions.grant_id",
            "paseo_swarm_transitions.principal",
            "paseo_swarm_transitions.started_at",
            "paseo_swarm_transitions.to_authority",
            "paseo_switch_manifest.outcome_unknown",
        ];

        /// The driver is told to create the approved member that has no session yet.
        const HIRED: &[&str] =
            &["now: the driver is told to *\"kind\":\"create\"*\"member_id\":\"hired\"*"];

        /// A `reset` or `archive` that names the changed session.
        const ENDED: &[&str] = &[
            "after a reset: the driver is told to *\"kind\":\"archive\"*\"member_id\":\"gen\"*",
            "after a reset: the driver is told to {\"expected_session\":*\"kind\":\"reset\"*",
        ];

        const LATE: &[&str] =
            &["after a reset: the driver is told to *\"kind\":\"create\"*\"member_id\":\"hired\"*"];
        const ADMITTED: &[&str] = &[
            "after a reset: the driver is told to *\"kind\":\"create\"*\"member_id\":\"hired\"*",
            "after 8 days: the driver is told to *\"kind\":\"archive\"*",
        ];
        const RESET: &[&str] = &["now: drv_* is told to *\"kind\":\"reset\"*"];

        const CLEANUP: &[&str] = &["after 8 days: the driver is told to *\"kind\":\"cleanup\"*"];

        /// The messages of the world whose delivery is over.
        const TERMINAL: &[&str] = &[
            "* message 1 *",
            "* message 2 *",
            "* message 3 *",
            "* message 4 *",
            "* message 5 *",
            "* message 6 *",
            "* message 8 *",
        ];

        /// Whether `text` has the parts of `pattern` between its `*` in their order.
        fn like(pattern: &str, text: &str) -> bool {
            let mut rest = text;
            let mut parts = pattern.split('*');
            let first = parts.next().unwrap();
            let Some(after) = rest.strip_prefix(first) else {
                return false;
            };
            rest = after;
            let parts: Vec<&str> = parts.collect();
            let Some((last, middle)) = parts.split_last() else {
                return rest.is_empty();
            };
            for part in middle {
                let Some((_, after)) = rest.split_once(part) else {
                    return false;
                };
                rest = after;
            }
            rest.ends_with(last)
        }

        #[test]
        fn the_patterns_say_what_they_seem_to() {
            for (pattern, text, yes) in [
                ("a", "a", true),
                ("a", "ab", false),
                ("*: b *", "now: b c", true),
                ("*: b *", "now: bb c", false),
                ("a*c", "abc", true),
                ("a*c", "acb", false),
                ("* message 1 *", "x reads message 11 y", false),
                ("*x*y", "xy", true),
                ("*xy*y", "xy", false),
            ] {
                assert_eq!(like(pattern, text), yes, "{pattern} {text}");
            }
        }

        /// The tables that say who has the Swarm, which the later worlds are about.
        const SWITCHES: &[&str] = &[
            "deliveries",
            "grants",
            "paseo_handback_items",
            "paseo_handbacks",
            "paseo_swarms",
            "sessions",
            "swarm_authority",
            "paseo_swarm_transitions",
            "paseo_switch_manifest",
            "paseo_switch_settlements",
        ];

        /// The start refuses, or it marks the Swarm, or nobody can do anything that they could
        /// not do before. A usual run takes one row in sixteen of each column, and at least one;
        /// `VERIFIER_GAINS=n/of` takes the `n`th of `of` rows, and `0/1` takes all.
        fn no_gain(world: fn() -> H, tables: &[&str], holds: &[&str], part: usize, parts: usize) {
            let stopped = Stopped::new(world);
            let control = stopped.both("").unwrap().2;
            assert_eq!(
                control,
                stopped.both("").unwrap().2,
                "two sound runs differ"
            );
            // A hand-back names rows whose IDs are new in each world.
            let same = |all: &BTreeSet<String>| -> Vec<String> {
                let known = all.iter().filter(|c| !c.contains(": the hand-back has "));
                known.cloned().collect()
            };
            let real = restarted(world);
            assert_eq!(
                same(&control),
                same(&real),
                "a copy is not like the ledger itself"
            );
            // The world holds what the test is about.
            for what in holds {
                assert!(
                    control.iter().any(|c| like(what, c)),
                    "{what}: {control:#?}"
                );
            }
            let var = std::env::var("VERIFIER_GAINS").unwrap_or("0/16".into());
            let (nth, of) = var.split_once('/').unwrap();
            let (nth, of): (usize, usize) = (nth.parse().unwrap(), of.parse().unwrap());
            // The IDs of some rows are new in each world, so a part is made of rows.
            let mut rows: BTreeMap<String, BTreeSet<i64>> = BTreeMap::new();
            let row = |sql: &str| sql.rsplit(' ').next().unwrap().parse::<i64>().unwrap();
            let mut cells = cells(&world());
            cells.retain(|(c, _)| {
                tables.is_empty() || tables.contains(&c.split('.').next().unwrap())
            });
            for (cell, sql) in &cells {
                rows.entry(cell.clone()).or_default().insert(row(sql));
            }
            let place = |cell: &str, sql: &str| {
                let column = rows.keys().position(|c| c == cell).unwrap();
                let n = rows[cell].iter().position(|r| *r == row(sql)).unwrap();
                (column, n)
            };
            cells.retain(|(cell, sql)| {
                let (column, n) = place(cell, sql);
                let group = n.checked_div(of).unwrap();
                let mine = column.saturating_add(group).checked_rem(parts);
                n.checked_rem(of) == Some(nth) && mine == Some(part)
            });
            let counts = [const { AtomicUsize::new(0) }; 4];
            let count = |n: usize| counts[n].fetch_add(1, Ordering::Relaxed);
            let failed = sweep(&cells, |(cell, sql)| {
                let Some((marked, met, got)) = stopped.both(sql) else {
                    count(0);
                    return Ok(());
                };
                count(if marked { 1 } else { 2 });
                let known = |gain: &str| {
                    ACCEPTED.iter().any(|(column, value, gains, _)| {
                        column == cell
                            && format!("{sql} ").contains(value)
                            && gains.iter().any(|g| like(g, gain))
                    })
                };
                if met && !LATER.contains(&cell.as_str()) {
                    return Err(format!("{cell}: the start did not find {sql}"));
                }
                let more: Vec<_> = got.difference(&control).collect();
                // The other Swarm is served beside the marked one, with the row it got.
                let new: Vec<_> = more
                    .iter()
                    .filter(|g| marked && !g.contains(": the neighbour ") || !known(g))
                    .collect();
                if !more.is_empty() && new.is_empty() {
                    count(3);
                }
                if new.is_empty() {
                    return Ok(());
                }
                Err(format!(
                    "{cell} (marked {marked}): {} | {} gains: {}",
                    sql.chars().take(300).collect::<String>(),
                    new.len(),
                    new.iter()
                        .take(5)
                        .map(|g| g.as_str())
                        .collect::<Vec<_>>()
                        .join("; ")
                ))
            });
            println!(
                "{} cells; refused, marked, served, accepted: {counts:?}",
                cells.len()
            );
            assert!(failed.is_empty(), "{}: {failed:#?}", failed.len());
        }

        fn on_kernel(part: usize) {
            let holds = [
                "now: lead/1 sends to gen",
                "now: token 2 sends to lead",
                "now: token 2 reads message 2 *",
                "now: * new members in all",
                "now: approved: \"wanted\" under \"lead\" of \"claude\" with []",
                "now: proposal of \"refused\" is rejected",
                "after 8 days: gen/6 sends to lead",
            ];
            no_gain(world, &[], &holds, part, 6);
        }

        #[test]
        fn no_other_value_gives_anybody_more_power_0() {
            on_kernel(0);
        }

        #[test]
        fn no_other_value_gives_anybody_more_power_1() {
            on_kernel(1);
        }

        #[test]
        fn no_other_value_gives_anybody_more_power_2() {
            on_kernel(2);
        }

        #[test]
        fn no_other_value_gives_anybody_more_power_3() {
            on_kernel(3);
        }

        #[test]
        fn no_other_value_gives_anybody_more_power_4() {
            on_kernel(4);
        }

        #[test]
        fn no_other_value_gives_anybody_more_power_5() {
            on_kernel(5);
        }

        #[test]
        fn no_other_value_gives_anybody_more_power_while_the_swarm_is_drained_0() {
            no_gain(
                draining,
                SWITCHES,
                &["after 8 days: * reads message *"],
                0,
                2,
            );
        }

        #[test]
        fn no_other_value_gives_anybody_more_power_while_the_swarm_is_drained_1() {
            no_gain(
                draining,
                SWITCHES,
                &["after 8 days: * reads message *"],
                1,
                2,
            );
        }

        #[test]
        fn no_other_value_gives_anybody_more_power_after_a_hand_back_0() {
            no_gain(returned, SWITCHES, &["now: the node is *"], 0, 2);
        }

        #[test]
        fn no_other_value_gives_anybody_more_power_after_a_hand_back_1() {
            no_gain(returned, SWITCHES, &["now: the node is *"], 1, 2);
        }
    }

    /// Two Swarms with the same rows. Whatever does not read in `GOOD`, and whichever read of
    /// the start fails, a contradiction in `BAD` is found or nobody is served.
    mod beside {
        use super::*;
        use std::sync::Arc;
        use swarm_kernel_core::ids::KernelInstanceId;
        use swarm_kernel_core::traits::{FaultInjector, InjectedFault};
        use swarm_kernel_server::{Config, Service};
        use swarm_kernel_store::points;
        use swarm_kernel_testkit::backend::{DirGuard, temp_store_dir};
        use swarm_kernel_testkit::fakes::{ManualClock, SeededRandom};

        /// Fails the read with the number `.1`; `.0` counts them.
        struct Nth(AtomicUsize, usize);

        impl FaultInjector for Nth {
            fn check(&self, point: &'static str) -> Result<(), InjectedFault> {
                if point == points::READ && self.0.fetch_add(1, Ordering::Relaxed) == self.1 {
                    return Err(InjectedFault { point });
                }
                Ok(())
            }
        }

        /// The switch of `BAD` once more for `GOOD`, with everything that belongs to it.
        fn twice(h: H) -> H {
            let db = raw(&h);
            let t = transition(&h);
            // Another ID of the same form.
            let turned = |id: &str| {
                let mut id = id.to_owned();
                let last = id.pop();
                id.push(if last == Some('0') { '1' } else { '0' });
                id
            };
            let other = turned(&t);
            let handbacks: Vec<String> = db
                .prepare("SELECT handback_id FROM paseo_handbacks")
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            let back = "(SELECT handback_id FROM paseo_handbacks)";
            for (table, whose) in [
                (
                    "paseo_swarm_transitions",
                    "operation_id = 'op-begin'".to_owned(),
                ),
                ("paseo_switch_manifest", format!("transition_id = '{t}'")),
                ("paseo_switch_settlements", format!("transition_id = '{t}'")),
                ("operations", "operation_id = 'op-begin'".to_owned()),
                ("swarm_authority", format!("swarm_id = '{BAD}'")),
                ("paseo_swarms", format!("swarm_id = '{BAD}'")),
                ("paseo_handback_items", format!("handback_id IN {back}")),
                ("paseo_handbacks", "1".to_owned()),
            ] {
                let columns: Vec<(String, String)> = db
                    .prepare("SELECT name, type FROM pragma_table_info(?1)")
                    .unwrap()
                    .query_map([table], |r| Ok((r.get(0)?, r.get(1)?)))
                    .unwrap()
                    .map(Result::unwrap)
                    .collect();
                let values: Vec<String> = columns
                    .iter()
                    .map(|(c, kind)| {
                        let text = format!(
                            "replace(replace(replace(CAST({c} AS TEXT), '{BAD}', '{GOOD}'),
                                 'op-begin', 'op-again'), '{t}', '{other}')"
                        );
                        match (c.as_str(), kind.as_str()) {
                            // The items name the record they are of.
                            ("canonical", _) => {
                                let mut text = text;
                                for id in &handbacks {
                                    text = format!("replace({text}, '{id}', '{}')", turned(id));
                                }
                                format!("CAST({text} AS BLOB)")
                            }
                            ("handback_id", _) => {
                                let ids: String = handbacks.iter().map(|id| turned(id)).collect();
                                format!("'{ids}'")
                            }
                            (_, "TEXT") => text,
                            (_, "BLOB") => {
                                format!("iif({c} IS NULL, NULL, CAST({text} AS BLOB))")
                            }
                            _ => c.clone(),
                        }
                    })
                    .collect();
                let sql = format!(
                    "INSERT OR REPLACE INTO {table} SELECT {} FROM {table} WHERE {whose}",
                    values.join(", ")
                );
                db.execute(&sql, []).expect(&sql);
            }
            for id in handbacks {
                let id = turned(&id);
                let part = |part: &str| -> Vec<Vec<u8>> {
                    let sql = "SELECT canonical FROM paseo_handback_items
                               WHERE handback_id = ?1 AND part = ?2 ORDER BY seq";
                    let mut items = db.prepare(sql).unwrap();
                    let items = items.query_map([id.as_str(), part], |r| r.get(0)).unwrap();
                    items.map(Result::unwrap).collect()
                };
                let (lineage, intents) = (part("lineage"), part("intents"));
                let digest = swarm_kernel_proto::ext_paseo::handback::handback_digest(
                    &part("header")[0],
                    &part("policy")[0],
                    lineage.iter().map(Vec::as_slice),
                    intents.iter().map(Vec::as_slice),
                    part("deliveries").iter().map(Vec::as_slice),
                );
                let sql = "UPDATE paseo_handbacks SET digest = ?2 WHERE handback_id = ?1";
                assert_eq!(db.execute(sql, [id.as_str(), digest.as_str()]).unwrap(), 1);
            }
            h
        }

        fn sent() -> H {
            once("beside::sent", || {
                let mut h = harness();
                ok(&say(&mut h));
                ok(&say_in(&mut h, GOOD));
                h
            })
        }

        fn draining() -> H {
            once("beside::draining", || twice(to_native()))
        }

        fn returned() -> H {
            once("beside::returned", || twice(handed_back()))
        }

        /// A ledger at rest, of which every case gets a copy.
        struct Stopped {
            ledger: Vec<u8>,
            wall: WallMs,
            config: Config,
            operator: Caller,
            /// The hand-back records before any change.
            before: Vec<String>,
        }

        /// What a start with one change came to.
        #[derive(Debug, PartialEq, Clone, Copy)]
        enum Start {
            /// The check of the ledger refuses it.
            Refused,
            /// A comparison could not run.
            Failed,
            /// Whether it serves `BAD` and whether it serves `GOOD`.
            Serves(bool, bool),
            /// It serves `BAD` and keeps back a record of it, and whether it serves `GOOD`.
            KeepsBack(bool),
        }

        impl Stopped {
            fn new(h: &H) -> Self {
                raw(h)
                    .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                        assert_eq!(r.get::<_, i64>(0)?, 0, "the checkpoint is complete");
                        Ok(())
                    })
                    .unwrap();
                let mut config = *h.service.config();
                config.kernel_instance = config
                    .kernel_instance
                    .map(|i| KernelInstanceId::from_u128(i.as_u128().wrapping_add(1)));
                let path = h.service.store().dir().unwrap().join("ledger.sqlite3");
                Self {
                    ledger: std::fs::read(path).unwrap(),
                    wall: swarm_kernel_core::traits::Clock::wall(&*h.clock),
                    config,
                    operator: caller_of(h, "operator", true),
                    before: hand_backs(h),
                }
            }

            fn copy(&self) -> (DirGuard, Connection) {
                let dir = DirGuard(temp_store_dir().unwrap());
                let path = dir.0.join("ledger.sqlite3");
                std::fs::write(&path, &self.ledger).unwrap();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    let mode = std::fs::Permissions::from_mode(0o600);
                    std::fs::set_permissions(&path, mode).unwrap();
                }
                let db = Connection::open(&path).unwrap();
                db.execute_batch(
                    "PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON;
                     PRAGMA synchronous = OFF",
                )
                .unwrap();
                (dir, db)
            }

            /// Starts as `serve` does; the read with the number `n` fails. Returns the number
            /// of reads as well.
            fn start(&self, dir: &DirGuard, n: usize) -> (Start, usize) {
                let faults = Arc::new(Nth(AtomicUsize::new(0), n));
                let reads = || faults.0.load(Ordering::Relaxed);
                let Ok(store) = SqliteStore::open_to_serve(&dir.0, faults.clone()) else {
                    return (Start::Refused, reads());
                };
                let clock = Arc::new(ManualClock::new(self.wall));
                let random = Arc::new(SeededRandom::new(7));
                let service = Service::to_serve(store, clock, random, faults.clone(), self.config);
                let Ok(mut service) = service else {
                    return (Start::Refused, reads());
                };
                if service.start().is_err() {
                    return (Start::Failed, reads());
                }
                let is = |s: &str| service.is_served(&s.parse().unwrap());
                let serves = (is(BAD), is(GOOD));
                if serves.0 && kept_back(&mut service, &self.operator, &self.before) {
                    return (Start::KeepsBack(serves.1), reads());
                }
                (Start::Serves(serves.0, serves.1), reads())
            }
        }

        /// Runs `sql` where `table` takes any value in every column, as after damage of the
        /// file. Whether one row changed.
        fn loose(db: &Connection, table: &str, sql: &str) -> bool {
            let set = |from: &str, to: &str| {
                db.execute_batch(&format!(
                    "PRAGMA writable_schema = ON;
                     UPDATE sqlite_schema SET sql = replace(sql, '{from}', '{to}')
                     WHERE type = 'table' AND name = '{table}';
                     PRAGMA writable_schema = RESET;"
                ))
                .unwrap();
            };
            set("IS NOT NULL", "IS NOT  NULL");
            set("NOT NULL", "/*n n*/");
            set(") STRICT", ") /*s*/");
            let changed = db.execute(sql, []);
            set(") /*s*/", ") STRICT");
            set("/*n n*/", "NOT NULL");
            set("IS NOT  NULL", "IS NOT NULL");
            changed.is_ok_and(|n| n == 1)
        }

        /// One value of the newest row of `GOOD` in every table and column.
        fn unreadable(h: &H) -> Vec<(String, String)> {
            let db = raw(h);
            let list = |sql: &str| -> Vec<String> {
                let mut stmt = db.prepare(sql).unwrap();
                let rows = stmt.query_map([], |r| r.get(0)).unwrap();
                rows.map(Result::unwrap).collect()
            };
            let mut out = Vec::new();
            for table in list(
                "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite%'
                 AND name <> 'audit' ORDER BY name",
            ) {
                let columns = list(&format!(
                    "SELECT name || ' ' || type FROM pragma_table_info('{table}')"
                ));
                let columns: Vec<(&str, &str)> =
                    columns.iter().map(|c| c.split_once(' ').unwrap()).collect();
                let has = |c: &str| columns.iter().any(|x| x.0 == c);
                let whose = if has("swarm_id") {
                    format!("swarm_id = '{GOOD}'")
                } else if has("swarm") {
                    format!("swarm = '{GOOD}'")
                } else if has("window_id") {
                    format!(
                        "window_id IN (SELECT window_id FROM paseo_shadow_windows
                             WHERE swarm_id = '{GOOD}')"
                    )
                } else if has("transition_id") {
                    format!(
                        "transition_id IN (SELECT transition_id FROM paseo_swarm_transitions
                             WHERE swarm_id = '{GOOD}')"
                    )
                } else if has("handback_id") {
                    format!(
                        "handback_id IN (SELECT handback_id FROM paseo_handbacks
                             WHERE swarm_id = '{GOOD}')"
                    )
                } else if table == "operations" {
                    format!("operation_id IN ('op-again', 'attach-{GOOD}')")
                } else {
                    continue;
                };
                let keys = list(&format!(
                    "SELECT name FROM pragma_table_info('{table}') WHERE pk > 0 ORDER BY pk"
                ));
                let key = if keys.is_empty() {
                    "rowid".to_owned()
                } else {
                    format!("({})", keys.join(", "))
                };
                let of: Vec<&str> = key.trim_matches(['(', ')']).split(", ").collect();
                let last = format!(
                    "{key} = (SELECT {} FROM {table} WHERE {whose} ORDER BY {} DESC LIMIT 1)",
                    of.join(", "),
                    of.join(", ")
                );
                for (column, kind) in &columns {
                    // Another kind of value than the column takes is damage of the file.
                    let values = match *kind {
                        "TEXT" => &["NULL", "CAST(x'ff' AS TEXT)", "'x'"][..],
                        "INTEGER" => &["NULL", "-1"],
                        "BLOB" => &["NULL", "x'ff'"],
                        _ => panic!("{table}.{column} {kind}"),
                    };
                    for value in values {
                        out.push((
                            table.clone(),
                            format!("UPDATE {table} SET {column} = {value} WHERE {last}"),
                        ));
                    }
                }
            }
            out
        }

        const SENT: &str = "WHERE swarm = $BAD AND delivery_id IN
            (SELECT delivery_id FROM idempotency)";
        const BEGUN: &str = "WHERE swarm_id = $BAD AND operation_id = 'op-begin'";

        type World = fn() -> H;
        type Changes = Vec<(String, bool)>;

        /// Changes of `BAD`, each found by another comparison, and whether a later request
        /// repeats that comparison.
        fn contradictions(world: usize) -> (World, Changes) {
            let first = |table: &str, set: &str| {
                format!(
                    "UPDATE {table} SET {set} WHERE rowid =
                         (SELECT min(rowid) FROM {table} WHERE swarm_id = $BAD)"
                )
            };
            let (world, list): (World, Changes) = match world {
                0 => (
                    sent,
                    vec![
                        (
                            "UPDATE messages SET content = CAST(replace(CAST(content AS TEXT),
                                 '\"body\":\"b\"', '\"body\":\"c\"') AS BLOB)
                             WHERE swarm = $BAD AND rowid = (SELECT max(rowid) FROM messages
                                 WHERE swarm = $BAD)"
                                .to_owned(),
                            false,
                        ),
                        (
                            format!("UPDATE deliveries SET sender = 'bob' {SENT}"),
                            false,
                        ),
                        (
                            format!("UPDATE deliveries SET recipient = 'bob' {SENT}"),
                            false,
                        ),
                        (first("proposals", "pool = 'claude'"), true),
                    ],
                ),
                1 => (
                    sent,
                    vec![
                        (first("proposals", "state = 'approved'"), false),
                        (first("intents", "state = 'failed'"), false),
                        (first("sessions", "end_reason = 'exited'"), false),
                        (first("lineage", "state = 'active'"), false),
                        (first("paseo_shadow_windows", "closed_at = NULL"), false),
                    ],
                ),
                2 => (
                    sent,
                    vec![
                        (first("swarm_authority", "authority = 'native'"), false),
                        (first("paseo_swarms", "mode_revision = 7"), false),
                        (first("credentials", "member = 'lead'"), false),
                        (
                            "UPDATE deliveries SET state = 'consumed'
                             WHERE swarm = $BAD AND seq = 3"
                                .to_owned(),
                            false,
                        ),
                    ],
                ),
                3 => (
                    draining,
                    vec![
                        (
                            "DELETE FROM paseo_switch_manifest WHERE kind = 'intent' AND transition_id IN
                             (SELECT transition_id FROM paseo_swarm_transitions WHERE swarm_id = $BAD)"
                                .to_owned(),
                            true,
                        ),
                        (
                            format!(
                                "UPDATE paseo_swarm_transitions SET drain_deadline = started_at {BEGUN}"
                            ),
                            false,
                        ),
                    ],
                ),
                _ => (
                    returned,
                    vec![
                        (
                            "UPDATE paseo_handback_items SET canonical =
                                 CAST(replace(CAST(canonical AS TEXT), '\"alice\"', '\"bobby\"')
                                     AS BLOB)
                             WHERE part = 'deliveries' AND handback_id IN
                                 (SELECT handback_id FROM paseo_handbacks WHERE swarm_id = $BAD)"
                                .to_owned(),
                            false,
                        ),
                        (
                            format!("UPDATE paseo_swarm_transitions SET committed_at = NULL {BEGUN}"),
                            false,
                        ),
                    ],
                ),
            };
            let named =
                |(sql, again): (String, bool)| (sql.replace("$BAD", &format!("'{BAD}'")), again);
            (world, list.into_iter().map(named).collect())
        }

        fn unread_value_hides_nothing(part: usize) {
            let (world, changes) = contradictions(part);
            let h = world();
            let sound = Stopped::new(&h);
            let (dir, _) = sound.copy();
            assert_eq!(sound.start(&dir, usize::MAX).0, Start::Serves(true, true));
            let damages = unreadable(&h);
            for (change, _) in changes {
                let changed = Stopped::new(&h);
                let (dir, db) = changed.copy();
                assert!(db.execute(&change, []).unwrap() > 0, "{change}");
                drop(db);
                // Damage of a hand-back record is no damage of its Swarm.
                let alone = if change.contains("paseo_handback_items") {
                    Start::KeepsBack(true)
                } else {
                    Start::Serves(false, true)
                };
                assert_eq!(changed.start(&dir, usize::MAX).0, alone, "{change}");
                let ran = AtomicUsize::new(0);
                let refused = AtomicUsize::new(0);
                let marked = AtomicUsize::new(0);
                let failed = sweep(&damages, |(table, sql)| {
                    let (dir, db) = changed.copy();
                    db.execute(&change, []).unwrap();
                    if !loose(&db, table, sql) {
                        return Ok(());
                    }
                    drop(db);
                    ran.fetch_add(1, Ordering::Relaxed);
                    match changed.start(&dir, usize::MAX).0 {
                        // Only a row that names no Swarm any more stops the kernel.
                        Start::Refused
                            if [
                                " SET swarm",
                                " SET window_id",
                                " SET transition_id",
                                " SET handback_id",
                            ]
                            .iter()
                            .any(|c| sql.contains(c)) =>
                        {
                            refused.fetch_add(1, Ordering::Relaxed);
                            Ok(())
                        }
                        Start::Serves(false, good) => {
                            marked.fetch_add(usize::from(!good), Ordering::Relaxed);
                            Ok(())
                        }
                        // Nothing hides behind the record: without its change, the same value
                        // leaves `BAD` served, too.
                        Start::KeepsBack(good) if alone == Start::KeepsBack(true) => {
                            marked.fetch_add(usize::from(!good), Ordering::Relaxed);
                            let of_the_record =
                                table.starts_with("paseo_hand") || table == "operator_grants";
                            let (dir, db) = sound.copy();
                            assert!(loose(&db, table, sql));
                            drop(db);
                            if of_the_record
                                || sound.start(&dir, usize::MAX).0 == Start::Serves(true, good)
                            {
                                Ok(())
                            } else {
                                Err(format!("hidden: {sql}"))
                            }
                        }
                        got => Err(format!("{got:?}: {sql}")),
                    }
                });
                assert!(failed.is_empty(), "{change}\n{}: {failed:#?}", failed.len());
                let of = [ran, refused, marked].map(AtomicUsize::into_inner);
                eprintln!("values, refused, marked: {of:?} {change}");
                assert!(of[0] > 300 && of[2] > 200, "{of:?}");
            }
        }

        #[test]
        fn an_unread_value_hides_no_contradiction_0() {
            unread_value_hides_nothing(0);
        }

        #[test]
        fn an_unread_value_hides_no_contradiction_1() {
            unread_value_hides_nothing(1);
        }

        #[test]
        fn an_unread_value_hides_no_contradiction_2() {
            unread_value_hides_nothing(2);
        }

        #[test]
        fn an_unread_value_hides_no_contradiction_3() {
            unread_value_hides_nothing(3);
        }

        #[test]
        fn an_unread_value_hides_no_contradiction_4() {
            unread_value_hides_nothing(4);
        }

        /// One failed read, whichever it is of all reads from the opening to the first
        /// request. Only what a later request compares again may be served.
        #[test]
        fn a_failed_read_hides_no_contradiction() {
            for world in 0..5 {
                let (world, changes) = contradictions(world);
                let stopped = Stopped::new(&world());
                for (change, again) in changes {
                    let mut starts = Vec::new();
                    for n in 0.. {
                        let (dir, db) = stopped.copy();
                        assert!(db.execute(&change, []).unwrap() > 0, "{change}");
                        drop(db);
                        let (start, reads) = stopped.start(&dir, n);
                        if reads <= n {
                            break;
                        }
                        starts.push(start);
                    }
                    let open = starts
                        .iter()
                        .filter(|s| matches!(s, Start::Serves(true, _)))
                        .count();
                    eprintln!("{starts:?} {change}");
                    assert!(starts.len() > 4, "{change}: {starts:?}");
                    assert_eq!(open, usize::from(again), "{change}: {starts:?}");
                }
            }
        }
    }

    /// Sound ledgers whose rows look odd at first sight. A start marks none of them, however
    /// closely it compares states, times, authority and messages (verifier #644).
    mod odd_but_sound {
        use super::gains::{
            begin_switch, caller, deliver, done, draining, returned, spawned_as_by_an_older_kernel,
            who, world,
        };
        use super::*;
        use swarm_kernel_server::OfflineRequest;

        const HOUR: u64 = 3_600_000;

        fn starts(h: H, what: &str) -> H {
            let mut h = h.restart().expect(what);
            let notes = h.service.take_notes();
            assert!(notes.is_empty(), "{what}: {notes:?}");
            for swarm in [BAD, GOOD] {
                assert!(
                    h.service.is_served(&swarm.parse().unwrap()),
                    "{what}: {swarm}"
                );
            }
            h
        }

        /// Each of these faults of the start survived the other tests: the change is found by
        /// one rule only.
        #[test]
        fn a_value_that_only_one_rule_compares_is_found() {
            let found = |world: fn() -> H, sql: &str| {
                let h = world();
                let sql = sql
                    .replace("$BAD", &format!("'{BAD}'"))
                    .replace("$GOOD", &format!("'{GOOD}'"));
                assert!(raw(&h).execute(&sql, []).unwrap() > 0, "{sql}");
                let mut h = h.restart().expect(&sql);
                let is = |h: &H, swarm: &str| h.service.is_served(&swarm.parse().unwrap());
                assert!(!is(&h, BAD), "{sql}");
                // What moved to another Swarm contradicts that one as well.
                let one = is(&h, GOOD) && h.service.take_notes().len() == 1;
                assert!(one || sql.contains(GOOD), "{sql}");
            };
            // A settled message without the time of its end would stay for good.
            let sql = "UPDATE deliveries SET terminal_at = NULL
                WHERE swarm = $BAD AND state = 'consumed'";
            found(world, sql);
            for set in [
                // An open switch that ended, or that goes nowhere.
                "closed_at = started_at",
                "from_authority = to_authority",
            ] {
                let sql = format!(
                    "UPDATE paseo_swarm_transitions SET {set}
                     WHERE swarm_id = $BAD AND phase = 'draining_out'"
                );
                found(draining, &sql);
            }
            // The admission of a message in another Swarm.
            let sql = "UPDATE idempotency SET swarm = $GOOD WHERE delivery_id IN
                (SELECT delivery_id FROM deliveries WHERE swarm = $BAD AND terminal_at IS NULL)";
            found(world, sql);
        }

        /// The running kernel meets an open switch with the time of its end.
        #[test]
        fn a_commit_refuses_an_open_switch_that_ended() {
            let mut h = draining();
            let t: String = raw(&h)
                .query_row(
                    "SELECT transition_id FROM paseo_swarm_transitions WHERE phase = 'draining_out'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let sql = "UPDATE paseo_swarm_transitions SET closed_at = started_at
                WHERE phase = 'draining_out'";
            assert_eq!(raw(&h).execute(sql, []).unwrap(), 1);
            h.clock.advance(HOUR);
            let o = caller(&h, "operator");
            let p = json!({"operation_id": "ended", "transition_id": t});
            let r = h.call(&o, "paseo.swarm.mode.commit", &p);
            assert_eq!(r.code(), Some("corrupt_store"));
            assert!(!h.service.is_served(&BAD.parse().unwrap()));
            assert!(h.service.is_served(&GOOD.parse().unwrap()));
        }

        fn send(h: &mut H, p: &Value) -> Value {
            let d = caller(h, "driver");
            let mut all = json!({"swarm_id": BAD, "from": who(1, 1), "to": "alice",
                "thread_id": "t", "summary": "s", "body": "b"});
            let more = p.as_object().unwrap().clone();
            all.as_object_mut().unwrap().extend(more);
            done(h, &d, "message.send", &all)
        }

        fn attach(h: &mut H, operation: &str) {
            let d = caller(h, "driver");
            let p = json!({"swarm_id": BAD, "worker_generation": 9, "binding_kinds": ["paseo"],
                "operation_id": operation});
            done(h, &d, "driver.attach", &p);
        }

        /// The offline downgrade (SPEC §12.5): a hand-back without a transition.
        fn downgrade(h: &mut H) {
            let o = caller(h, "operator");
            let now = done(h, &o, "paseo.swarm.mode.get", &json!({"swarm_id": BAD}));
            // An operation of its own each time: a repeated one gives the first answer.
            let operation = format!("offline-{}", now["record"]["mode_revision"]);
            let p = json!({"swarm_id": BAD, "operation_id": operation, "native_mode": "off",
                "expected_mode_revision": now["record"]["mode_revision"],
                "expected_policy_revision": now["policy_revision"],
                "expected_lineage_revision": now["lineage_revision"],
                "expected_placement_revision": now["record"]["placement_revision"],
                "expected_driver_epoch": now["record"]["driver_epoch"]});
            let request = OfflineRequest {
                operator: OP.parse().unwrap(),
                params: serde_json::from_value(p).unwrap(),
                request_digest: [1; 32],
            };
            swarm_kernel_testkit::harness::offline_downgrade(&mut h.service, &request, 1).unwrap();
        }

        /// `BAD` goes from `native` to `kernel`.
        fn upgrade(h: &mut H, operation: &str) {
            let o = caller(h, "operator");
            let now = done(h, &o, "policy.get", &json!({"swarm_id": BAD}));
            let policy: PolicyWire = serde_json::from_value(now["policy"].clone()).unwrap();
            let none = manifest_digest(std::iter::empty::<(&str, SettlementKind)>()).unwrap();
            let t = begin_switch(
                h,
                operation,
                &json!({"to": "kernel",
                "manifest_digest": none.as_str(), "manifest_count": 0,
                "placement": {"project_ref": "p", "workspace_ref": "w"},
                "import": [], "parentless_generated": [],
                "resulting_policy_digest": policy.digest().unwrap().as_str(),
                "confirmed_differences": [], "drivers": [DRV], "last_native_seq": 0}),
            );
            let p = json!({"operation_id": format!("{operation}-commit"), "transition_id": t,
                "bindings": []});
            done(h, &o, "paseo.swarm.mode.commit", &p);
        }

        /// A spawned member that ended long ago comes back by an import, while the `create`
        /// intent of its spawn is still stored, because the clock was ahead when it settled.
        fn imported_again(ahead: u64) {
            let day = 24 * HOUR;
            let mut h = super::gains::plain();
            h.clock.advance(ahead);
            attach(&mut h, "attach-first");
            let d = caller(&h, "driver");
            let p = json!({"swarm_id": BAD, "operation_id": "op-x", "parent": who(1, 1),
                "member_id": "x", "grants": [], "request_digest": digest("aa"),
                "launch_digest": digest("bb"), "prompt_digest": digest("cc"),
                "replay_key": "rk-x", "binding_kind": "paseo", "pool": "codex"});
            let r = done(&mut h, &d, "member.spawn", &p);
            assert_eq!(r["outcome"], "admitted", "{r}");
            let r = done(&mut h, &d, "driver.intents", &json!({"swarm_id": BAD}));
            for i in r["intents"].as_array().unwrap() {
                let p = json!({"swarm_id": BAD, "operation_id": "bind-x", "member_id": "x",
                    "intent_id": i["intent_id"], "binding": {"kind": "paseo", "handle": "x"}});
                done(&mut h, &d, "session.bind", &p);
            }
            // The clock goes back only over a restart.
            h.clock.set_wall(WallMs(NOW + HOUR));
            let mut h = starts(h, "the clock was set back");
            attach(&mut h, "attach-again");
            let o = caller(&h, "operator");
            for x in ["x", "gen"] {
                let p = json!({"swarm_id": BAD, "scope": "remove", "target_member_id": x,
                    "operation_id": format!("end-{x}")});
                done(&mut h, &o, "member.terminate", &p);
            }
            h.clock.advance(30 * day);
            for _ in 0..4 {
                h.clock.advance(2 * HOUR);
                h.tick().unwrap();
            }
            downgrade(&mut h);
            let now = done(&mut h, &o, "policy.get", &json!({"swarm_id": BAD}));
            let resulting: PolicyWire = serde_json::from_value(now["policy"].clone()).unwrap();
            let mut policy = now["policy"].clone();
            policy["members"]
                .as_array_mut()
                .unwrap()
                .push(json!({"member_id": "x", "role_id": "worker",
                "pool": "codex", "parent_member_id": "lead"}));
            let p = json!({"swarm_id": BAD, "expected_revision": now["revision"], "digest": digest("dd"),
                "policy": policy, "operation_id": "with-x"});
            approve(&mut h, "policy.commit", &p, super::gains::number("with-x"));
            done(&mut h, &o, "policy.commit", &p);
            let none = manifest_digest(std::iter::empty::<(&str, SettlementKind)>()).unwrap();
            let t = begin_switch(
                &mut h,
                "import-x",
                &json!({"to": "kernel",
                "manifest_digest": none.as_str(), "manifest_count": 0,
                "placement": {"project_ref": "p", "workspace_ref": "w"},
                "import": ["x"], "parentless_generated": [],
                "resulting_policy_digest": resulting.digest().unwrap().as_str(),
                "confirmed_differences": [], "drivers": [DRV], "last_native_seq": 0}),
            );
            let p = json!({"operation_id": "import-x-commit", "transition_id": t, "bindings": []});
            done(&mut h, &o, "paseo.swarm.mode.commit", &p);
            starts(h, "imported again");
        }

        #[test]
        fn a_member_that_comes_back_by_an_import() {
            imported_again(0);
        }

        #[test]
        fn a_member_that_comes_back_after_a_clock_that_was_ahead() {
            imported_again(3 * 24 * HOUR);
        }

        #[test]
        fn every_past_of_the_worlds() {
            for (what, begin) in [
                ("world", world as fn() -> H),
                ("draining", draining),
                ("returned", returned),
            ] {
                let mut h = starts(begin(), what);
                h.clock.advance(8 * 24 * HOUR);
                h.tick().unwrap();
                let mut h = starts(h, what);
                h.clock.advance(100 * 24 * HOUR);
                h.tick().unwrap();
                starts(h, what);
            }
        }

        /// A key is free again after its time, while the first message with it is still open:
        /// the row of the key then belongs to the second message.
        #[test]
        fn a_key_that_was_used_again() {
            let mut h = world()
                .restart_with(|c| c.idempotency_window_ms = HOUR)
                .unwrap();
            h.clock.advance(2 * HOUR);
            h.tick().unwrap();
            attach(&mut h, "again");
            // `real-2` is the key of a message to `gen` that is still `uncertain`.
            send(
                &mut h,
                &json!({"idempotency_key": "real-2", "body": "second"}),
            );
            let sql = "SELECT count(*) FROM deliveries AS d WHERE swarm = ?1
                 AND state = 'uncertain' AND sender = 'lead' AND recipient = 'gen'
                 AND NOT EXISTS (SELECT 1 FROM idempotency AS i
                     WHERE i.delivery_id = d.delivery_id)";
            let open: i64 = raw(&h).query_row(sql, [BAD], |r| r.get(0)).unwrap();
            assert_eq!(open, 1, "the first message has no row of its own any more");
            starts(h, "a key used again");
        }

        /// Every field that a message can have, sent by a driver and by a session.
        #[test]
        fn a_message_with_every_field() {
            let mut h = world();
            let first = send(
                &mut h,
                &json!({"idempotency_key": "one", "thread_title": "Tïtle \u{1f600}"}),
            );
            for (n, tag) in [
                "task", "question", "update", "report", "blocker", "decision",
            ]
            .iter()
            .enumerate()
            {
                send(
                    &mut h,
                    &json!({"idempotency_key": format!("tag-{n}"), "tag": tag,
                    "thread_title": "\"quoted\" \\ back", "reply_to": first["message_id"],
                    "summary": "日本語", "body": "a\nb\t\u{1}\u{7f}é\u{2028}"}),
                );
            }
            let mut bob =
                Caller::session(id("cred", BAD, 2).parse().unwrap(), BAD.parse().unwrap())
                    .on(ConnectionId(77));
            bob.credential_epoch = Some(2);
            let p = json!({"to": "lead", "thread_id": "own", "summary": "s", "body": "from a session",
                "tag": "report", "idempotency_key": "own"});
            done(&mut h, &bob, "message.send", &p);
            starts(h, "every field");
        }

        /// What the Operator and a driver can do with deliveries that did not go through.
        #[test]
        fn deliveries_that_were_tried_again() {
            let mut h = world();
            let (d, o) = (caller(&h, "driver"), caller(&h, "operator"));
            let open = |h: &H| -> Vec<String> {
                let db = raw(h);
                let sql = "SELECT delivery_id FROM deliveries WHERE swarm = ?1
                     AND state = 'uncertain' ORDER BY seq";
                let mut stmt = db.prepare(sql).unwrap();
                let all = stmt.query_map([BAD], |r| r.get(0)).unwrap();
                all.map(Result::unwrap).collect()
            };
            let uncertain = open(&h);
            assert_eq!(uncertain.len(), 2);
            for (n, (dlv, action)) in uncertain.iter().zip(["abandon", "requeue"]).enumerate() {
                let mut p = json!({"swarm_id": BAD, "delivery_id": dlv, "action": action,
                    "operation_id": format!("resolve-{n}")});
                if action == "requeue" {
                    p["accept_duplicate"] = json!(true);
                }
                approve(&mut h, "delivery.resolve", &p, 7000 + n);
                done(&mut h, &o, "delivery.resolve", &p);
            }
            h = starts(h, "resolved");
            attach(&mut h, "after-resolve");
            let r = done(&mut h, &d, "driver.lease", &json!({"max": 1}));
            for l in r["leases"].as_array().unwrap() {
                let p = json!({"delivery_id": l["delivery_id"], "lease_epoch": l["lease_epoch"],
                    "outcome": {"kind": "refused", "retryable": true}});
                done(&mut h, &d, "driver.report", &p);
            }
            h = starts(h, "refused for now");
            attach(&mut h, "after-refusal");
            h.clock.advance(60_000);
            h.tick().unwrap();
            deliver(&mut h, &d, &|_| json!({"kind": "handed_off"}));
            starts(h, "delivered at last");
        }

        /// The clock was set back between a switch and the offline downgrade after it, and
        /// the other way round: only the revisions say which one came later.
        #[test]
        fn a_clock_that_was_set_back_between_two_switches() {
            // The clock goes back only over a restart (SPEC §12.4, R1).
            let set_back = |h: H, hours: u64| {
                h.clock.set_wall(WallMs(NOW - hours * HOUR));
                starts(h, "the clock was set back")
            };
            let times = |h: &H| -> (i64, i64) {
                let sql = "SELECT (SELECT max(committed_at) FROM paseo_swarm_transitions),
                     (SELECT created_at FROM paseo_handbacks WHERE transition_id IS NULL)";
                raw(h)
                    .query_row(sql, [], |r| Ok((r.get(0)?, r.get(1)?)))
                    .unwrap()
            };
            let mut h = returned();
            upgrade(&mut h, "up");
            h = set_back(h, 1);
            downgrade(&mut h);
            let (switch, hand_back) = times(&h);
            assert!(
                switch > hand_back,
                "the later downgrade has the earlier time"
            );
            h = starts(h, "up, then down an hour before");
            h = set_back(h, 2);
            upgrade(&mut h, "up-again");
            starts(h, "down, then up an hour before");
        }

        /// A generation that never bound beside a current session of its name. That session
        /// is of an earlier holder of the name, and since the hand-back it is the native
        /// host's (SPEC §14.9): no end of the generation may touch it.
        mod unbound {
            use super::super::handed_back::{as_before, removed_as_before};
            use super::*;
            use swarm_kernel_core::traits::Clock as _;

            #[derive(Clone, Copy, Debug, PartialEq)]
            enum Past {
                /// `x` was spawned and bound, was handed back, and is imported without a
                /// binding.
                Imported,
                /// The configured `bob` left the policy on the native Swarm; his name is
                /// spawned later.
                Configured,
                /// The native host gave the agent of `x` to the configured member `y`.
                Given,
            }

            impl Past {
                fn name(self) -> &'static str {
                    if self == Self::Configured { "bob" } else { "x" }
                }
            }

            fn text(h: &H, sql: &str) -> Vec<String> {
                let db = raw(h);
                let mut stmt = db
                    .prepare(&sql.replace("$BAD", &format!("'{BAD}'")))
                    .unwrap();
                let width = stmt.column_count();
                let row = |r: &rusqlite::Row<'_>| {
                    let of = |i| {
                        r.get::<_, rusqlite::types::Value>(i)
                            .map(|v| format!("{v:?}"))
                    };
                    (0..width).map(of).collect::<Result<Vec<_>, _>>()
                };
                let rows = stmt.query_map([], row).unwrap();
                rows.map(|r| r.unwrap().join("|")).collect()
            }

            fn spawn(h: &mut H, operation: &str, name: &str, parent: &Value) {
                let d = caller(h, "driver");
                let p = json!({"swarm_id": BAD, "operation_id": operation,
                    "parent": parent, "member_id": name, "grants": [],
                    "request_digest": digest("aa"), "launch_digest": digest("bb"),
                    "prompt_digest": digest("cc"), "replay_key": format!("rk-{operation}"),
                    "binding_kind": "paseo", "pool": "codex"});
                spawned_as_by_an_older_kernel(h, &d, &p);
            }

            fn intents(h: &mut H) -> Vec<Value> {
                let d = caller(h, "driver");
                let mut all = Vec::new();
                loop {
                    let r = done(h, &d, "driver.intents", &json!({"swarm_id": BAD}));
                    let more = r["intents"].as_array().unwrap();
                    if more.is_empty() {
                        return all;
                    }
                    all.extend(more.iter().cloned());
                }
            }

            fn bind(h: &mut H, name: &str, agent: &str) {
                let d = caller(h, "driver");
                let open = intents(h);
                let i = open.iter().find(|i| i["member_id"] == name).unwrap();
                let p = json!({"swarm_id": BAD, "operation_id": format!("bind-{agent}"),
                    "member_id": name, "intent_id": i["intent_id"],
                    "binding": {"kind": "paseo", "handle": agent}});
                done(h, &d, "session.bind", &p);
            }

            /// Changes the policy of the native Swarm.
            fn policy(h: &mut H, operation: &str, change: impl Fn(&mut Value)) -> PolicyWire {
                let o = caller(h, "operator");
                let now = done(h, &o, "policy.get", &json!({"swarm_id": BAD}));
                let mut policy = now["policy"].clone();
                change(&mut policy);
                let p = json!({"swarm_id": BAD, "expected_revision": now["revision"],
                    "digest": digest("dd"), "policy": policy, "operation_id": operation});
                approve(
                    h,
                    "policy.commit",
                    &p,
                    super::super::gains::number(operation),
                );
                done(h, &o, "policy.commit", &p);
                serde_json::from_value(policy).unwrap()
            }

            /// A `kernel` Swarm with the unbound generation of `past.name()`. Its parent is
            /// `par`, a generated member with a session, whose parent is the configured `pat`.
            fn world_with(past: Past) -> H {
                let mut h = super::super::gains::plain();
                attach(&mut h, "attach-first");
                if past != Past::Configured {
                    spawn(&mut h, "spawn-1", "x", &who(1, 1));
                    bind(&mut h, "x", "agent-1");
                }
                // The ledger of a kernel before HANDED-BACK-SESSIONS, which left sessions open.
                as_before(&mut h, downgrade);
                let member =
                    |m: &str, role: &str| json!({"member_id": m, "role_id": role, "pool": "codex"});
                let change = |p: &mut Value| {
                    p["spawn_policy"]["max_depth"] = json!(3);
                    let members = p["members"].as_array_mut().unwrap();
                    members.retain(|m| past != Past::Configured || m["member_id"] != "bob");
                    members.push(member("pat", "boss"));
                    if past == Past::Given {
                        members.push(member("y", "worker"));
                    }
                };
                let resulting = removed_as_before(&mut h, |h| policy(h, "native-1", change));
                policy(&mut h, "native-2", |p| {
                    let members = p["members"].as_array_mut().unwrap();
                    let mut par = member("par", "boss");
                    par["parent_member_id"] = json!("pat");
                    members.push(par);
                    if past == Past::Imported {
                        let mut x = member("x", "worker");
                        x["parent_member_id"] = json!("par");
                        members.push(x);
                    }
                });
                let import = if past == Past::Imported {
                    json!(["par", "x"])
                } else {
                    json!(["par"])
                };
                let none = manifest_digest(std::iter::empty::<(&str, SettlementKind)>()).unwrap();
                let t = begin_switch(
                    &mut h,
                    "import",
                    &json!({"to": "kernel",
                        "manifest_digest": none.as_str(), "manifest_count": 0,
                        "placement": {"project_ref": "p", "workspace_ref": "w"},
                        "import": import, "parentless_generated": [],
                        "resulting_policy_digest": resulting.digest().unwrap().as_str(),
                        "confirmed_differences": [], "drivers": [DRV], "last_native_seq": 0}),
                );
                let bound = |m: &str, agent: &str| {
                    json!({"member_id": m, "driver_id": DRV,
                    "binding": {"kind": "paseo", "handle": agent}})
                };
                let mut bindings = vec![bound("pat", "agent-pat"), bound("par", "agent-par")];
                if past == Past::Given {
                    bindings.push(bound("y", "agent-1"));
                }
                let o = caller(&h, "operator");
                let p = json!({"operation_id": "import-commit", "transition_id": t,
                    "bindings": bindings});
                as_before(&mut h, |h| {
                    done(h, &o, "paseo.swarm.mode.commit", &p);
                });
                attach(&mut h, "attach-second");
                if past != Past::Imported {
                    let par = session_of(&h, "par");
                    spawn(&mut h, "spawn-2", past.name(), &par);
                }
                let mut h = starts(h, "the world");
                attach(&mut h, "attach-third");
                h
            }

            fn session_of(h: &H, member: &str) -> Value {
                let sql = "SELECT session_id, epoch FROM sessions WHERE swarm_id = ?1
                    AND member = ?2 AND ended_at IS NULL AND replaced_at IS NULL";
                raw(h)
                    .query_row(sql, [BAD, member], |r| {
                        Ok(json!({"session_id": r.get::<_, String>(0)?, "epoch": r.get::<_, i64>(1)?}))
                    })
                    .unwrap()
            }

            const CAUSES: [(&str, &str); 8] = [
                ("never_bound", "never_bound"),
                ("one", "terminated"),
                ("remove", "terminated"),
                ("remove the parent", "ancestor_terminated"),
                ("stop_all", "stop_all"),
                ("policy.commit", "parent_removed"),
                ("paseo.swarm.mode.commit", ""),
                ("offline downgrade", ""),
            ];

            fn end(h: &mut H, past: Past, cause: &str) {
                let (d, o) = (caller(h, "driver"), caller(h, "operator"));
                let terminate = |more: Value| {
                    let mut p = json!({"swarm_id": BAD, "operation_id": "end"});
                    p.as_object_mut()
                        .unwrap()
                        .extend(more.as_object().unwrap().clone());
                    p
                };
                match cause {
                    "never_bound" => {
                        h.clock.advance(16 * 60_000);
                        h.tick().unwrap();
                    }
                    "one" => {
                        let p = terminate(json!({"scope": "one", "actor": who(1, 1),
                            "target_member_id": past.name()}));
                        done(h, &d, "member.terminate", &p);
                    }
                    "remove" => {
                        let p =
                            terminate(json!({"scope": "remove", "target_member_id": past.name()}));
                        done(h, &o, "member.terminate", &p);
                    }
                    "remove the parent" => {
                        let p = terminate(json!({"scope": "remove", "target_member_id": "par"}));
                        done(h, &o, "member.terminate", &p);
                    }
                    "stop_all" => {
                        done(
                            h,
                            &o,
                            "member.terminate",
                            &terminate(json!({"scope": "stop_all"})),
                        );
                    }
                    "policy.commit" => {
                        let now = done(h, &o, "policy.get", &json!({"swarm_id": BAD}));
                        let mut policy = now["policy"].clone();
                        let members = policy["members"].as_array_mut().unwrap();
                        members.retain(|m| m["member_id"] != "pat");
                        let p = json!({"swarm_id": BAD, "expected_revision": now["revision"],
                            "digest": digest("dd"), "policy": policy, "operation_id": "end",
                            "plan": [{"action": "archive", "member_id": "pat",
                                "replay_key": "rk-pat", "expected_session": session_of(h, "pat")}]});
                        approve(h, "policy.commit", &p, 99);
                        done(h, &o, "policy.commit", &p);
                    }
                    "paseo.swarm.mode.commit" => {
                        let t = begin_switch(
                            h,
                            "leave",
                            &json!({"to": "native", "native_mode": "off"}),
                        );
                        h.clock.advance(60_000);
                        let p = json!({"operation_id": "left", "transition_id": t});
                        done(h, &o, "paseo.swarm.mode.commit", &p);
                    }
                    "offline downgrade" => downgrade(h),
                    _ => unreachable!("{cause}"),
                }
            }

            #[test]
            fn the_end_of_an_unbound_member_touches_no_session_of_another() {
                let mut wrong = Vec::new();
                for past in [Past::Imported, Past::Configured, Past::Given] {
                    let name = past.name();
                    let theirs = format!(
                        "SELECT * FROM sessions WHERE swarm_id = $BAD AND member IN ('{name}', 'y')"
                    );
                    let generation = format!(
                        "SELECT state, terminated_reason FROM lineage WHERE swarm_id = $BAD
                             AND member_id = '{name}' ORDER BY generation DESC LIMIT 1"
                    );
                    let natives = format!(
                        "SELECT kind, member_id, CAST(binding AS TEXT) FROM intents
                             WHERE swarm_id = $BAD AND kind IN ('archive', 'cleanup')
                             AND (member_id = '{name}' OR CAST(binding AS TEXT) LIKE '%agent-1%')"
                    );
                    for (cause, reason) in CAUSES {
                        let mut h = world_with(past);
                        let case = format!("{past:?} {cause}");
                        let before = text(&h, &theirs);
                        assert!(
                            past != Past::Given || session_of(&h, "y")["epoch"].is_i64(),
                            "{case}"
                        );
                        assert!(text(&h, &generation)[0].contains("admitted"), "{case}");
                        assert!(session_of(&h, name)["epoch"].is_i64(), "{case}");
                        let archives = text(&h, &natives);
                        end(&mut h, past, cause);
                        let now = text(&h, &generation);
                        // A hand-back ends no generation.
                        let on_kernel = !reason.is_empty();
                        let ended = now[0].contains("terminated") && now[0].contains(reason);
                        assert_eq!(ended, on_kernel, "{case} {now:?}");
                        // It ends every session, whoever has it (SPEC §14.9).
                        let expected = if on_kernel {
                            before.clone()
                        } else {
                            let now: i64 = i64::try_from(h.clock.wall().0).unwrap();
                            let ended = format!(
                                "Text(\"ended\")|Integer({now})|Text(\"authority_changed\")|Null|Integer(0)"
                            );
                            let end = |r: &String| match r
                                .strip_suffix("Text(\"open\")|Null|Null|Null|Integer(0)")
                            {
                                Some(open) => format!("{open}{ended}"),
                                None => r.clone(),
                            };
                            before.iter().map(end).collect()
                        };
                        let after = text(&h, &theirs);
                        if after != expected {
                            wrong.push(format!("{case}: {before:#?} became {after:#?}"));
                        }
                        let more = text(&h, &natives);
                        if more != archives {
                            wrong.push(format!("{case}: {more:?}"));
                        }
                        if on_kernel {
                            let open = intents(&mut h);
                            let foreign = |i: &&Value| {
                                i["member_id"] == name || i.to_string().contains("agent-1")
                            };
                            if let Some(i) = open.iter().find(foreign) {
                                wrong.push(format!("{case}: leased {i}"));
                            }
                            // The end of the parent does end its own session.
                            let par =
                                ["remove the parent", "stop_all", "policy.commit"].contains(&cause);
                            let own = |i: &Value| {
                                i["kind"] == "archive" && i.to_string().contains("agent-par")
                            };
                            assert_eq!(open.iter().any(own), par, "{case} {open:?}");
                            if past == Past::Given {
                                // The member that has the agent works on.
                                let d = caller(&h, "driver");
                                let p = json!({"swarm_id": BAD, "from": session_of(&h, "y"),
                                    "to": "lead", "thread_id": "t", "summary": "s", "body": "b",
                                    "idempotency_key": "y"});
                                done(&mut h, &d, "message.send", &p);
                            }
                        }
                        starts(h, &case);
                    }
                }
                assert!(wrong.is_empty(), "{}: {wrong:#?}", wrong.len());
            }
        }
    }

    /// What a start checks before anything rests on it (SPEC §15.11): owners, keys, counters,
    /// digests and lifetimes, whatever an index says and whatever read fails
    mod basis {
        use super::start::execute_loose;
        use super::*;
        use std::sync::Arc;
        use swarm_kernel_core::credential::TTL_MAX_MS;
        use swarm_kernel_core::traits::PrincipalStore as _;
        use swarm_kernel_store::points;
        use swarm_kernel_testkit::fakes::Failpoints;

        fn served(h: &H, swarm: &str) -> bool {
            h.service.is_served(&swarm.parse().unwrap())
        }

        type World = fn() -> H;
        const WORLDS: [(&str, World); 9] = [
            ("gains", super::gains::plain),
            ("drain", to_native),
            ("upgrade", to_kernel),
            ("hand-back", handed_back),
            ("launched", launched),
            ("native", || super::native_and_login::native(None)),
            ("a past", super::gains::world),
            ("a drain", super::gains::draining),
            ("a return", super::gains::returned),
        ];

        /// The values that no world above has.
        fn rare() -> H {
            once("basis::rare", || {
                let h = super::gains::plain();
                raw(&h)
                    .execute_batch(&format!(
                        "INSERT OR REPLACE INTO availability
                             SELECT swarm, recipient, 1, 'probing', 'overloaded', 'r', zeroblob(32), {NOW},
                                 {NOW}, NULL, NULL, delivery_id
                             FROM deliveries WHERE swarm = '{BAD}' AND state = 'queued' LIMIT 1;
                         UPDATE deliveries SET hold = 'held', hard_end = expires_at,
                             held_remaining = 1000
                             WHERE delivery_id = (SELECT max(delivery_id) FROM deliveries
                                 WHERE swarm = '{BAD}' AND state = 'queued');
                         UPDATE deliveries SET hold = 'released', hard_end = expires_at
                             WHERE delivery_id = (SELECT max(delivery_id) FROM deliveries
                                 WHERE swarm = '{GOOD}' AND state = 'queued');
                         UPDATE intents SET kind = 'archive', origin = 'terminate',
                             launch_digest = NULL, prompt_digest = NULL, binding =
                                 (SELECT binding FROM sessions WHERE swarm_id = '{BAD}' LIMIT 1)
                             WHERE intent_id = (SELECT min(intent_id) FROM intents WHERE swarm_id = '{BAD}');
                         INSERT INTO operator_passphrase
                             SELECT principal_id, 'p', 'r', 1, 1, 1, 4, 5, {NOW} FROM principals
                             WHERE kind = 'operator' AND revoked = 0;
                         UPDATE principals SET has_passphrase = 1
                             WHERE kind = 'operator' AND revoked = 0;
                         UPDATE used_members SET restored = 1 WHERE asked_by <> '[]';"
                    ))
                    .unwrap();
                h
            })
        }

        /// A hand-back that somebody has taken over.
        fn taken_over() -> H {
            once("basis::taken_over", || {
                let h = handed_back();
                let sql = "UPDATE paseo_handbacks SET state = 'consumed', consumed_at = created_at,
                               consumer = 'x', consumer_operation_id = 'o'";
                assert!(raw(&h).execute(sql, []).unwrap() > 0);
                h
            })
        }

        /// One comparison window is closed and one discarded.
        fn compared() -> H {
            once("basis::compared", || {
                let h = super::native_and_login::native(None);
                for (swarm, set) in [
                    (
                        BAD,
                        "state = 'closed', closed_at = opened_at, close_operation = 'c'",
                    ),
                    (
                        GOOD,
                        "state = 'discarded', closed_at = opened_at, discarded_at = opened_at,
                             discard_operation = 'd'",
                    ),
                ] {
                    let sql = format!(
                        "UPDATE paseo_shadow_windows SET {set}, observed_from = opened_at
                         WHERE swarm_id = '{swarm}'"
                    );
                    assert!(raw(&h).execute(&sql, []).unwrap() > 0, "{swarm}");
                }
                h
            })
        }

        const RARE: [(&str, World); 3] = [
            ("rare values", rare),
            ("taken over", taken_over),
            ("compared", compared),
        ];

        /// The fixture writes rows without what the kernel counts beside them.
        fn sound(begin: fn() -> H) -> H {
            let mut h = begin();
            super::gains::counted(&raw(&h));
            // Each Swarm has an intent with a part of the extension.
            raw(&h)
                .execute_batch(
                    "INSERT OR IGNORE INTO paseo_intents
                         SELECT min(intent_id), swarm_id, '', '', '', 'p', x'' FROM intents
                         GROUP BY swarm_id;
                     UPDATE intents SET has_part = 1
                         WHERE intent_id IN (SELECT intent_id FROM paseo_intents)",
                )
                .unwrap();
            h.service.store_mut().node_id(h.node).unwrap();
            h
        }

        fn tables(h: &H) -> Vec<(String, &'static str)> {
            let db = raw(h);
            let mut names = db
                .prepare("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name")
                .unwrap();
            let names = names.query_map([], |r| r.get::<_, String>(0)).unwrap();
            let mut out = Vec::new();
            for name in names.map(Result::unwrap) {
                // `grants` has a test of its own. The audit names what somebody asked for, and
                // an approval may be for a Swarm that does not exist yet.
                if ["audit", "grants", "operator_grants"].contains(&name.as_str()) {
                    continue;
                }
                for key in ["swarm", "swarm_id"] {
                    let has = "SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2";
                    if db.prepare(has).unwrap().exists([&name, key]).unwrap() {
                        let sql = format!("SELECT 1 FROM {name} WHERE {key} = ?1");
                        if db.prepare(&sql).unwrap().exists([BAD]).unwrap() {
                            out.push((name.clone(), key));
                        }
                    }
                }
            }
            out
        }

        /// Key columns that no start reads, and why the loss of the row does no harm there or
        /// is accepted (`damage-evidence.md`).
        const UNREAD_KEYS: [(&str, &str); 17] = [
            // Accepted: a repeat is admitted as a new message.
            ("idempotency", "key"),
            // Read while the delivery is open.
            ("idempotency", "sender"),
            ("messages", "seq"),
            // Repeats what the delivery says.
            ("messages", "delivery_id"),
            // Who comes first.
            ("lanes", "recipient"),
            ("lanes", "sender"),
            // Any text; a repeat is carried out as a new request (SPEC §15.11).
            ("operations", "operation_id"),
            // An approval counts only for the kernel it was given to: none is in force now.
            ("operator_grants", "grant_id"),
            // What a comparison measured; nobody gets a right from it.
            ("paseo_shadow_aggregates", "code"),
            ("paseo_shadow_attempts", "attempt_id"),
            ("paseo_shadow_captures", "run_id"),
            ("paseo_shadow_gaps", "gap_id"),
            ("paseo_shadow_lineage", "key"),
            ("paseo_shadow_observations", "observation_id"),
            // Any text.
            ("swarms", "locator"),
            // Read while the switch is open: at the start, or when it is committed.
            ("paseo_switch_manifest", "item_ref"),
            ("paseo_switch_settlements", "item_ref"),
        ];
        /// The same, but only in the world where no Swarm was ever under the kernel. There no
        /// grant has an attachment, and a grant without one gives nothing; the principal cannot
        /// log in any more.
        const UNREAD_WITHOUT_ATTACHMENT: [(&str, &str); 2] =
            [("grants", "principal"), ("principals", "principal_id")];
        /// Tables without a row in any world.
        const NO_ROWS: [&str; 3] = [
            "paseo_shadow_aliases",
            "paseo_shadow_proposals",
            "paseo_shadow_scope_changes",
        ];

        /// A row whose key cannot be read is found by no request: it looks like a row that does
        /// not exist. So the start has to find it, unless this file says why not. A new table
        /// comes in here by itself.
        #[test]
        fn a_key_that_cannot_be_read_is_not_a_row_that_is_not_there() {
            let world = |begin: World| {
                let h = sound(begin);
                let sql = "INSERT INTO operator_passphrase SELECT principal_id, 'p', 'r', 1, 1, 1, 0, 0, NULL
                           FROM principals WHERE kind = 'operator' AND revoked = 0";
                assert!(raw(&h).execute(sql, []).unwrap() > 0);
                let sql = "UPDATE principals SET has_passphrase = 1
                           WHERE kind = 'operator' AND revoked = 0";
                assert!(raw(&h).execute(sql, []).unwrap() > 0);
                let sql =
                    "UPDATE operator_passphrase SET failures = 4, booked = 5, last_attempt_at = 1";
                assert!(raw(&h).execute(sql, []).unwrap() > 0);
                h
            };
            let start = |h: &H| {
                let dir = h.service.store().dir().unwrap();
                SqliteStore::open_to_serve(dir, Arc::new(Failpoints::new()))
            };
            let mut cells = Vec::new();
            let mut empty = std::collections::BTreeSet::new();
            let mut seen = std::collections::BTreeSet::new();
            for (name, begin) in WORLDS {
                let h = world(begin);
                assert_eq!(start(&h).unwrap().take_start_notes(), [""; 0], "{name}");
                let db = raw(&h);
                let list = |sql: &str| -> Vec<String> {
                    let mut s = db.prepare(sql).unwrap();
                    let rows = s.query_map([], |r| r.get(0)).unwrap();
                    rows.map(Result::unwrap).collect()
                };
                for t in list("SELECT name FROM sqlite_schema WHERE type = 'table'") {
                    if t.starts_with("sqlite_") {
                        continue;
                    }
                    let rows = list(&format!("SELECT quote(count(*)) FROM {t}"));
                    if rows == ["0"] {
                        empty.insert(t);
                        continue;
                    }
                    // Every kind of row once with every value; the same rows elsewhere with one.
                    let first = seen.insert(t.clone());
                    let keys = list(&format!(
                        "SELECT name || ' ' || type FROM pragma_table_info('{t}')
                         WHERE pk > 0 OR name IN (SELECT c.name
                             FROM pragma_index_list('{t}') AS i, pragma_index_info(i.name) AS c
                             WHERE i.\"unique\" = 1)"
                    ));
                    for key in keys {
                        let (column, kind) = key.split_once(' ').unwrap();
                        let values: &[&str] = match kind {
                            "INTEGER" => &["-1"],
                            "BLOB" => &["x''"],
                            _ => &["''", "'x y'", "CAST(x'61FF' AS TEXT)"],
                        };
                        for value in &values[..if first { values.len() } else { 1 }] {
                            let sql = format!(
                                "UPDATE {t} SET {column} = {value} WHERE {column} =
                                     (SELECT {column} FROM {t} LIMIT 1)"
                            );
                            cells.push((name, begin, t.clone(), column.to_owned(), sql));
                        }
                    }
                }
            }
            let empty: Vec<_> = empty.difference(&seen).cloned().collect();
            assert_eq!(empty, NO_ROWS, "no world has a row");
            let unread = Mutex::new(std::collections::BTreeMap::new());
            sweep(&cells, |(name, begin, table, column, sql)| {
                let h = world(*begin);
                let before = hand_backs(&h);
                if !execute_loose(&h, table, sql) {
                    return Ok(());
                }
                // Refused, or a line, or a Swarm that is not served.
                let quiet = start(&h).is_ok_and(|mut s| s.take_start_notes().is_empty());
                if quiet
                    && h.restart().is_ok_and(|mut h| {
                        let c = caller_of(&h, "operator", true);
                        served(&h, BAD)
                            && served(&h, GOOD)
                            && !(table.starts_with("paseo_hand")
                                && kept_back(&mut h.service, &c, &before))
                    })
                {
                    let key = (table.clone(), column.clone());
                    let mut unread = unread.lock().unwrap();
                    unread
                        .entry(key)
                        .or_insert_with(Vec::new)
                        .push(format!("{name}: {sql}"));
                }
                Ok(())
            });
            let mut unread = unread.into_inner().unwrap();
            for (table, column) in UNREAD_KEYS {
                let was = unread.remove(&(table.to_owned(), column.to_owned()));
                assert!(was.is_some(), "{table}.{column} is read now");
            }
            for (table, column) in UNREAD_WITHOUT_ATTACHMENT {
                let was = unread.remove(&(table.to_owned(), column.to_owned()));
                let was = was.unwrap_or_else(|| panic!("{table}.{column} is read now"));
                assert!(was.iter().all(|c| c.starts_with("native: ")), "{was:#?}");
            }
            assert!(unread.is_empty(), "{unread:#?}");
        }

        /// Values that no start misses when they are lost, of every row or of those in one
        /// state, and what the loss gives.
        const UNSEEN_NONE: [(&str, &str); 28] = [
            ("availability.probe", "one message more is tried"),
            // A late report of work that was given up is answered like one of work that failed,
            // without the audit event. State and power are the same.
            ("intents.reason", "another answer to a late report"),
            ("lineage.activated_at terminated", "history"),
            // It is read for a session that is still live, which is damage as well.
            ("lineage.activated_epoch terminated", "history"),
            ("lineage.terminated_by terminated", "history"),
            // No approval outlives a start, and one without its request approves none.
            ("operator_grants.operation_id", "no request has it"),
            ("operator_grants.request_digest", "no request has it"),
            ("operator_grants.swarm_id", "no request has it"),
            ("paseo_shadow_attempts.next_deadline", "a measurement"),
            ("paseo_shadow_gaps.digest", "a measurement"),
            ("paseo_shadow_observations.attempt_id", "a measurement"),
            ("paseo_shadow_observations.classification", "a measurement"),
            ("paseo_shadow_observations.fact", "a measurement"),
            ("paseo_shadow_observations.member", "a measurement"),
            ("paseo_shadow_observations.operation", "a measurement"),
            ("paseo_shadow_observations.stage", "a measurement"),
            ("paseo_shadow_windows.close_operation", "a report"),
            ("paseo_shadow_windows.discard_operation", "a report"),
            ("paseo_shadow_windows.observed_from", "a measurement"),
            ("paseo_swarm_transitions.abort_reason", "a report"),
            ("paseo_swarm_transitions.auth_method", "a report"),
            ("paseo_swarm_transitions.grant_id", "a report"),
            ("proposals.decided_by approved", "a report"),
            ("proposals.decided_by rejected", "a report"),
            ("proposals.decision_auth", "a report"),
            ("proposals.decision_grant", "a report"),
            // The epoch says which session is the current one.
            ("sessions.replaced_at ended", "it has ended"),
            // After a leaked token the messages of the operator's agent end too.
            ("used_members.restored", "more is ended"),
        ];

        /// A value that can be none is lost: once for each kind of row that has it. The start
        /// finds it, or [`UNSEEN_NONE`] says what the loss gives.
        #[test]
        fn a_lost_value_is_found_or_gives_nothing() {
            let mut cells = Vec::new();
            let mut seen = std::collections::BTreeSet::new();
            let mut columns = std::collections::BTreeSet::new();
            for (name, begin) in WORLDS.into_iter().chain(RARE) {
                let db = raw(&sound(begin));
                let list = |sql: &str| -> Vec<String> {
                    let mut s = db.prepare(sql).unwrap();
                    let rows = s.query_map([], |r| r.get(0)).unwrap();
                    rows.map(Result::unwrap).collect()
                };
                for c in list(
                    "SELECT t.name || ' ' || c.name || ' ' || coalesce((SELECT group_concat(k.name, '||') FROM
                             pragma_table_info(t.name) AS k WHERE k.name IN ('state', 'phase', 'kind', 'has_part')), '''-''')
                     FROM sqlite_schema AS t, pragma_table_info(t.name) AS c
                     WHERE t.type = 'table' AND t.name NOT LIKE 'sqlite_%' AND c.\"notnull\" = 0
                         AND c.pk = 0",
                ) {
                    let [t, column, kind] = c.split(' ').collect::<Vec<_>>()[..] else {
                        panic!("{c}")
                    };
                    columns.insert(format!("{t}.{column}"));
                    let rows = list(&format!(
                        "SELECT min(rowid) || ' ' || {kind} FROM {t} WHERE {column} IS NOT NULL
                         GROUP BY {kind}"
                    ));
                    for row in rows {
                        let (row, kind) = row.split_once(' ').unwrap();
                        if seen.insert((t.to_owned(), column.to_owned(), kind.to_owned())) {
                            let sql = format!("UPDATE {t} SET {column} = NULL WHERE rowid = {row}");
                            let of = format!("{t}.{column} {kind}");
                            cells.push((name, begin, t.to_owned(), of, sql));
                        }
                    }
                }
            }
            for (t, column, _) in &seen {
                columns.remove(&format!("{t}.{column}"));
            }
            assert!(columns.is_empty(), "no world has a value: {columns:?}");
            let unseen = Mutex::new(std::collections::BTreeSet::new());
            sweep(&cells, |(_, begin, table, of, sql)| {
                let h = sound(*begin);
                let before = hand_backs(&h);
                if !execute_loose(&h, table, sql) {
                    return Ok(());
                }
                let dir = h.service.store().dir().unwrap();
                let quiet = SqliteStore::open_to_serve(dir, Arc::new(Failpoints::new()))
                    .is_ok_and(|mut s| s.take_start_notes().is_empty());
                let quiet = quiet
                    && h.restart().is_ok_and(|mut h| {
                        let c = caller_of(&h, "operator", true);
                        served(&h, BAD)
                            && served(&h, GOOD)
                            && !(table.starts_with("paseo_hand")
                                && kept_back(&mut h.service, &c, &before))
                    });
                if quiet {
                    unseen.lock().unwrap().insert(of.clone());
                }
                Ok(())
            });
            let unseen = unseen.into_inner().unwrap();
            let allowed = |of: &str| {
                let known = |(k, _): &&(&str, &str)| *k == of || Some(*k) == of.split(' ').next();
                UNSEEN_NONE.iter().find(known).map(|(k, _)| *k)
            };
            let new: Vec<_> = unseen.iter().filter(|of| allowed(of).is_none()).collect();
            assert_eq!(new, [""; 0], "of {}", cells.len());
            let still: std::collections::BTreeSet<_> =
                unseen.iter().filter_map(|of| allowed(of)).collect();
            let listed = UNSEEN_NONE.iter().map(|(k, _)| *k).collect();
            assert_eq!(still, listed, "one of them is found now");
            assert!(cells.len() > 170, "{}", cells.len());
        }

        /// Every sound world starts and serves both Swarms.
        #[test]
        fn a_sound_ledger_of_every_kind_starts() {
            for (world, begin) in WORLDS.into_iter().chain(RARE) {
                let mut h = sound(begin).restart().expect(world);
                let notes = h.service.take_notes();
                assert!(served(&h, BAD) && served(&h, GOOD), "{world} {notes:?}");
                assert!(notes.is_empty(), "{world} {notes:?}");
            }
        }

        /// An owner that nobody can read, or that no registered Swarm has, refuses the start:
        /// alone, and beside another broken value of the same row.
        #[test]
        fn an_owner_that_is_no_registered_swarm_refuses_the_start() {
            let seen = Mutex::new(std::collections::BTreeSet::new());
            let mut cells = Vec::new();
            let mut every = std::collections::BTreeSet::new();
            for (world, begin) in WORLDS {
                let h = sound(begin);
                for (table, key) in tables(&h) {
                    // One world with rows of a table is enough.
                    if !every.insert(table.clone()) {
                        continue;
                    }
                    let mut other = raw(&h)
                        .prepare(
                            "SELECT name FROM pragma_table_info(?1)
                             WHERE \"notnull\" = 1 AND pk = 0 AND name <> ?2 LIMIT 1",
                        )
                        .unwrap()
                        .query_map([table.as_str(), key], |r| r.get::<_, String>(0))
                        .unwrap()
                        .map(Result::unwrap)
                        .collect::<Vec<_>>();
                    other.truncate(1);
                    for owner in [format!("'{NOWHERE}'"), "'x'".into(), "x'00'".into()] {
                        let mut sets = vec![format!("{key} = {owner}")];
                        sets.extend(other.iter().map(|o| format!("{key} = {owner}, {o} = NULL")));
                        for set in sets {
                            let sql = format!(
                                "UPDATE {table} SET {set} WHERE rowid =
                                     (SELECT min(rowid) FROM {table} WHERE {key} = '{BAD}')"
                            );
                            cells.push((world, begin, table.clone(), sql));
                        }
                    }
                }
            }
            let failed = sweep(&cells, |(world, begin, table, sql)| {
                let h = sound(*begin);
                if !execute_loose(&h, table, sql) {
                    return Ok(());
                }
                seen.lock().unwrap().insert(table.clone());
                match h.restart() {
                    Err(_) => Ok(()),
                    Ok(mut h) => Err(format!(
                        "{world} {sql}: started, bad served {}, {:?}",
                        served(&h, BAD),
                        h.service.take_notes()
                    )),
                }
            });
            let seen = seen.into_inner().unwrap();
            let all: std::collections::BTreeSet<String> = raw(&harness())
                .prepare(
                    "SELECT t.name FROM sqlite_schema AS t, pragma_table_info(t.name) AS c
                     WHERE t.type = 'table' AND c.name IN ('swarm', 'swarm_id')
                         AND t.name NOT IN ('audit', 'grants', 'operator_grants')",
                )
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            assert_eq!(seen, all, "a table is not tried");
            assert!(failed.is_empty(), "{}: {failed:#?}", failed.len());
        }

        /// Rows that find their Swarm through another row, which is gone.
        #[test]
        fn rows_without_the_row_that_names_their_swarm_refuse_the_start() {
            for (begin, parent) in [
                (WORLDS[5].1, "paseo_shadow_windows"),
                (WORLDS[1].1, "paseo_swarm_transitions"),
                (WORLDS[2].1, "paseo_swarm_transitions"),
                (WORLDS[3].1, "paseo_handbacks"),
                (WORLDS[0].1, "swarms"),
            ] {
                let h = sound(begin);
                let sql = format!("DELETE FROM {parent} WHERE swarm_id = '{BAD}'");
                assert!(raw(&h).execute(&sql, []).unwrap() > 0, "{parent}");
                assert!(h.restart().is_err(), "{parent}");
            }
        }

        /// A grant that names no registered Swarm grants nothing, and the log says so once.
        #[test]
        fn a_grant_for_no_registered_swarm_grants_nothing() {
            for owner in [NOWHERE, "x"] {
                let h = sound(super::gains::plain);
                // `WATCHER` has no other grant, and nothing else in the ledger rests on it.
                let sql = "INSERT INTO grants VALUES (?1, ?2, 0, 0, '')";
                raw(&h).execute(sql, [WATCHER, owner]).unwrap();
                let dir = h.service.store().dir().unwrap();
                let none = Arc::new(swarm_kernel_core::traits::NoFaults);
                let mut store = SqliteStore::open_to_serve(dir, none).unwrap();
                let lines = store.take_start_notes();
                let said = lines.iter().filter(|l| l.contains("grant")).count();
                assert_eq!((said, lines.len()), (1, 1), "{owner} {lines:?}");
                drop(store);
                let mut h = h.restart().expect(owner);
                assert!(served(&h, BAD) && served(&h, GOOD), "{owner}");
                let mut c = h.caller("observer").unwrap().on(ConnectionId(7));
                c.scopes.clear();
                for swarm in [NOWHERE, BAD, GOOD] {
                    let p = json!({"swarm_id": swarm});
                    let raw = answer(&mut h, &c, "paseo.shadow.windows", &p).0;
                    assert!(!raw.contains("\"result\""), "{owner} {raw}");
                }
            }
        }

        const BROKEN: [&str; 3] = [
            "UPDATE deliveries SET stranded = 7 WHERE seq = 3 AND swarm = ?1",
            "UPDATE credentials SET state = 'x' WHERE member = 'dora' AND swarm_id = ?1",
            "UPDATE intents SET state = 'x' WHERE swarm_id = ?1",
        ];

        /// `BAD` is damaged: whatever the start could not do, `BAD` gets nothing, from the
        /// first request on, and `GOOD` works.
        fn first_requests(h: &mut H, case: &str) {
            assert!(!served(h, BAD), "{case}: served after the start");
            // A member with a token, which needs no driver.
            let mut c = Caller::session(id("cred", BAD, 2).parse().unwrap(), BAD.parse().unwrap())
                .on(ConnectionId(9));
            c.credential_epoch = Some(2);
            let mut p = json!({"to": "lead", "thread_id": "t", "summary": "s", "body": "b",
                "idempotency_key": "first"});
            let raw = answer(h, &c, "message.send", &p).0;
            assert!(raw.contains("corrupt_store"), "{case} {raw}");
            let attach = json!({"swarm_id": GOOD, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": "attach-first"});
            let mut d = h.caller("driver").unwrap().on(ConnectionId(1));
            d.principal = PrincipalRef::Driver(super::gains::DRV2.parse().unwrap());
            d.scopes = [GOOD.parse().unwrap()].into();
            let raw = answer(h, &d, "driver.attach", &attach).0;
            assert!(!raw.contains("error"), "{case} {raw}");
            p["swarm_id"] = json!(GOOD);
            p["from"] = json!({"session_id": session(GOOD, "alice"), "epoch": 1});
            let raw = answer(h, &d, "message.send", &p).0;
            assert!(!raw.contains("error"), "{case} {raw}");
        }

        /// The `n`th check of `point` from now on fails, and no other.
        fn fail_nth(faults: &Arc<Failpoints>, point: &'static str, n: usize) {
            let again = faults.clone();
            if n == 0 {
                faults.arm(point, 1);
            } else {
                faults.hook(point, move || {
                    // Runs at the check before.
                    if n == 1 {
                        let armed = again.clone();
                        again.hook(point, move || armed.arm(point, 1));
                    } else {
                        fail_nth(&again, point, n.saturating_sub(1));
                    }
                });
            }
        }

        #[allow(clippy::arithmetic_side_effects)] // As in a `#[test]` function.
        fn no_failed_read_or_write_of_a_start_serves_a_damaged_swarm(p: Part) {
            for broken in p.take(BROKEN.to_vec()) {
                let damaged = || {
                    let h = sound(super::gains::plain);
                    assert_eq!(raw(&h).execute(broken, [BAD]).unwrap(), 1);
                    h
                };
                let h = damaged();
                let before = h.faults.hits(points::READ);
                let mut h = h.restart().unwrap();
                let reads = usize::try_from(h.faults.hits(points::READ) - before).unwrap();
                first_requests(&mut h, broken);
                assert!(reads > 0);
                let mut started = 0;
                for n in 0..=reads {
                    let h = damaged();
                    fail_nth(&h.faults, points::READ, n);
                    let faults = h.faults.clone();
                    let Ok(mut h) = h.restart() else { continue };
                    started += 1;
                    faults.disarm(points::READ);
                    first_requests(&mut h, &format!("{broken}, read {n} of {reads}"));
                }
                // Every read of the start fails.
                let h = damaged();
                h.faults.arm(points::READ, u32::MAX);
                let faults = h.faults.clone();
                if let Ok(mut h) = h.restart() {
                    faults.disarm(points::READ);
                    first_requests(&mut h, &format!("{broken}, every read"));
                }
                println!("{broken}: {reads} reads, started {started} times");
                let writes = points::WRITE_POINTS
                    .iter()
                    .chain(&points::AUTHORITY_WRITE_POINTS)
                    .chain(&points::OPERATOR_WRITE_POINTS)
                    .chain(&points::LIFECYCLE_WRITE_POINTS)
                    .chain(&points::SWITCH_WRITE_POINTS)
                    .chain(&points::SHADOW_WRITE_POINTS)
                    .chain(&points::AVAILABILITY_WRITE_POINTS)
                    .chain(&points::CREDENTIAL_WRITE_POINTS);
                for point in writes {
                    let h = damaged();
                    let faults = h.faults.clone();
                    faults.arm(point, u32::MAX);
                    let Ok(mut h) = h.restart() else { continue };
                    faults.disarm(point);
                    first_requests(&mut h, &format!("{broken}, {point}"));
                }
            }
        }

        in_parts!(no_failed_read_or_write_of_a_start_serves_a_damaged_swarm: part_0 part_1 part_2);

        /// The keys of `meta` and `counters`, and numbers that would be given out again.
        #[test]
        fn a_wrong_key_or_a_low_counter_refuses_the_start() {
            let mut failed = Vec::new();
            for sql in [
                "UPDATE meta SET key = 'node_ix' WHERE key = 'node_id'",
                "UPDATE meta SET key = 'x' WHERE key = 'node_id'",
                "DELETE FROM meta",
                "INSERT INTO meta (key, value) VALUES ('x', 'y')",
                // The unknown key is read before the known one.
                "INSERT INTO meta (rowid, key, value) VALUES (0, 'x', 'y')",
                "UPDATE counters SET name = 'admission_ordex' WHERE name = 'admission_order'",
                "UPDATE counters SET name = 'lease_ordex' WHERE name = 'lease_order'",
                "DELETE FROM counters WHERE name = 'admission_order'",
                "DELETE FROM counters WHERE name = 'lease_order'",
                "INSERT INTO counters (name, value) VALUES ('x', 1)",
                "UPDATE counters SET value = value - 1 WHERE name = 'admission_order'",
                "UPDATE counters SET value = value - 1 WHERE name = 'lease_order'",
                "UPDATE counters SET value = 0",
            ] {
                let h = sound(super::gains::plain);
                assert!(raw(&h).execute(sql, []).unwrap() > 0, "{sql}");
                let meta = |h: &H| -> Vec<(String, String)> {
                    let db = raw(h);
                    let mut s = db.prepare("SELECT key, value FROM meta").unwrap();
                    let rows = s.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
                    rows.map(Result::unwrap).collect()
                };
                let before = meta(&h);
                if let Ok(h) = h.restart() {
                    let same = meta(&h) == before;
                    failed.push(format!("{sql}: started, the same identity {same}"));
                }
            }
            // The numbers of one Swarm: only that Swarm stops.
            for sql in [
                "UPDATE seqs SET last = last - 1 WHERE swarm = ?1",
                "DELETE FROM seqs WHERE swarm = ?1",
            ] {
                let h = sound(super::gains::plain);
                assert_eq!(raw(&h).execute(sql, [BAD]).unwrap(), 1);
                match h.restart() {
                    Ok(h) if !served(&h, BAD) && served(&h, GOOD) => {}
                    Ok(_) => failed.push(format!("{sql}: served")),
                    Err(e) => failed.push(format!("{sql}: {e}")),
                }
            }
            // The identity itself: nobody takes over one that cannot be read.
            let h = sound(super::gains::plain);
            raw(&h).execute("UPDATE meta SET value = 'x'", []).unwrap();
            if let Ok(mut h) = h.restart() {
                let node = h.service.store_mut().node_id(h.node);
                if node.is_ok() {
                    failed.push(format!("an unreadable identity became {node:?}"));
                }
            }
            assert!(failed.is_empty(), "{failed:#?}");
        }

        /// A ledger whose Swarms never sent anything has counters at 0, and one whose
        /// messages were all pruned has counters above every row.
        #[test]
        fn a_ledger_without_messages_starts() {
            let clear = "DELETE FROM idempotency; DELETE FROM lanes; DELETE FROM deliveries;
                 DELETE FROM messages;";
            for more in ["", "UPDATE counters SET value = 0; DELETE FROM seqs;"] {
                let h = sound(super::gains::plain);
                raw(&h).execute_batch(&format!("{clear}{more}")).unwrap();
                let mut h = h.restart().unwrap();
                let notes = h.service.take_notes();
                assert!(served(&h, BAD) && notes.is_empty(), "{more} {notes:?}");
            }
        }

        /// Changes rows while the indexes of `table` do not follow.
        fn behind_the_indexes(h: &H, table: &str, sql: &str) -> usize {
            type Index = (String, String, i64, String);
            let db = raw(h);
            db.execute_batch("PRAGMA writable_schema = ON").unwrap();
            let indexes: Vec<Index> = db
                .prepare(
                    "SELECT name, tbl_name, rootpage, sql FROM sqlite_schema
                     WHERE type = 'index' AND tbl_name = ?1 AND sql IS NOT NULL",
                )
                .unwrap()
                .query_map([table], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })
                .unwrap()
                .map(Result::unwrap)
                .collect();
            let version: i64 = db
                .query_row("PRAGMA schema_version", [], |r| r.get(0))
                .unwrap();
            db.execute(
                "DELETE FROM sqlite_schema WHERE type = 'index' AND tbl_name = ?1
                     AND sql IS NOT NULL",
                [table],
            )
            .unwrap();
            db.execute_batch(&format!(
                "PRAGMA schema_version = {}",
                version.saturating_add(1)
            ))
            .unwrap();
            drop(db);
            let changed = raw(h).execute(sql, []).unwrap();
            let db = raw(h);
            db.execute_batch("PRAGMA writable_schema = ON").unwrap();
            for (name, table, page, sql) in &indexes {
                db.execute(
                    "INSERT INTO sqlite_schema (type, name, tbl_name, rootpage, sql)
                     VALUES ('index', ?1, ?2, ?3, ?4)",
                    rusqlite::params![name, table, page, sql],
                )
                .unwrap();
            }
            db.execute_batch(&format!(
                "PRAGMA schema_version = {}",
                version.saturating_add(2)
            ))
            .unwrap();
            changed
        }

        /// What the start looks for is in the table, whatever an index still says.
        #[test]
        fn a_stale_index_hides_no_damage_from_the_start() {
            let long = format!("expires_at = issued_at + {}", TTL_MAX_MS + 1);
            let nowhere = format!("swarm_id = '{NOWHERE}'");
            let cells = [
                (0, "deliveries", "swarm", "state = 'x'"),
                (0, "lineage", "swarm_id", "state = 'x'"),
                (0, "intents", "swarm_id", "state = 'x'"),
                (0, "proposals", "swarm_id", "state = 'x'"),
                (1, "paseo_swarm_transitions", "swarm_id", "phase = 'x'"),
                (5, "paseo_shadow_observations", "", "stage = 'x'"),
                (5, "paseo_shadow_observations", "", "operation = 'x'"),
                (0, "credentials", "swarm_id", "state = 'x'"),
                (0, "credentials", "swarm_id", &long),
                (0, "credentials", "swarm_id", &nowhere),
                (0, "intents", "swarm_id", &nowhere),
                (0, "proposals", "swarm_id", &nowhere),
                (0, "deliveries", "swarm", "swarm = 'x'"),
                (0, "sessions", "swarm_id", &nowhere),
            ];
            let mut failed = Vec::new();
            for (world, table, key, set) in cells {
                let h = sound(WORLDS[world].1);
                let whose = if key.is_empty() {
                    "window_id IN (SELECT window_id FROM paseo_shadow_windows WHERE swarm_id = ?)"
                        .replace('?', &format!("'{BAD}'"))
                } else {
                    format!("{key} = '{BAD}'")
                };
                let sql = format!(
                    "UPDATE {table} SET {set} WHERE rowid =
                         (SELECT min(rowid) FROM {table} NOT INDEXED WHERE {whose})"
                );
                assert_eq!(behind_the_indexes(&h, table, &sql), 1, "{sql}");
                if h.restart().is_ok_and(|h| served(&h, BAD)) {
                    failed.push(sql);
                }
            }
            assert!(failed.is_empty(), "{failed:#?}");
        }

        /// The longest lifetime of the protocol is sound; one more millisecond is damage, at
        /// the start and for a kernel that runs.
        #[test]
        fn a_credential_that_lives_too_long_marks_its_swarm() {
            for (ms, sound_row) in [(TTL_MAX_MS, true), (TTL_MAX_MS + 1, false)] {
                let sql = format!(
                    "UPDATE credentials SET expires_at = issued_at + {ms} WHERE credential_id = '{}'",
                    id("cred", BAD, 2)
                );
                let h = sound(super::gains::plain);
                assert_eq!(raw(&h).execute(&sql, []).unwrap(), 1);
                let h = h.restart().unwrap();
                assert_eq!(served(&h, BAD), sound_row, "{ms}");
                assert!(served(&h, GOOD));

                let mut h = sound(super::gains::plain).restart().unwrap();
                raw(&h).execute(&sql, []).unwrap();
                let mut c =
                    Caller::session(id("cred", BAD, 2).parse().unwrap(), BAD.parse().unwrap())
                        .on(ConnectionId(9));
                c.credential_epoch = Some(2);
                let raw = answer(&mut h, &c, "session.info", &json!({})).0;
                assert_eq!(raw.contains("\"result\""), sound_row, "{ms} {raw}");
            }
        }

        /// The policy and its digest say the same, or the Swarm is marked.
        #[test]
        fn a_policy_that_differs_from_its_digest_marks_its_swarm() {
            let swap = |from: &str, to: &str| {
                format!("policy = CAST(replace(CAST(policy AS TEXT), '{from}', '{to}') AS BLOB)")
            };
            for set in [
                swap("\"lead\"]", "\"carol\"]"),
                swap("\"role_id\":\"mute\"}", "\"role_id\":\"boss\"}"),
                swap("\"codex\":9", "\"codex\":8"),
                "policy_digest = 'sha256:' || lower(hex(zeroblob(32)))".to_owned(),
                "policy_digest = 'x'".to_owned(),
            ] {
                let h = sound(super::gains::plain);
                let sql = format!("UPDATE policies SET {set} WHERE swarm_id = '{BAD}'");
                let text = |h: &H| -> (String, String) {
                    raw(h)
                        .query_row(
                            "SELECT CAST(policy AS TEXT), CAST(policy_digest AS TEXT)
                             FROM policies WHERE swarm_id = ?1",
                            [BAD],
                            |r| Ok((r.get(0)?, r.get(1)?)),
                        )
                        .unwrap()
                };
                let before = text(&h);
                raw(&h).execute(&sql, []).unwrap();
                assert_ne!(before, text(&h), "{set}");
                let h = h.restart().unwrap();
                assert!(!served(&h, BAD) && served(&h, GOOD), "{set}");
            }
        }

        /// A start beside `sql`: whether `BAD` and `GOOD` are served, and the log lines.
        fn beside(sql: &str) -> (bool, bool, Vec<String>) {
            let h = sound(super::gains::plain);
            assert!(raw(&h).execute(sql, []).unwrap() > 0, "{sql}");
            let mut h = h.restart().expect(sql);
            (served(&h, BAD), served(&h, GOOD), h.service.take_notes())
        }

        /// Runs `sql` in a kernel that serves, then sends the request.
        fn running(sql: &str, who: &str, method: &str, p: &Value) -> (String, bool) {
            let mut h = sound(super::gains::plain).restart().unwrap();
            approve(&mut h, method, p, 1);
            assert!(raw(&h).execute(sql, []).unwrap() > 0, "{sql}");
            let c = caller_of(&h, who, true);
            let answer = answer(&mut h, &c, method, p).0;
            (answer, served(&h, BAD))
        }

        fn approval() -> Value {
            let h = sound(super::gains::plain);
            let digest: String = raw(&h)
                .query_row(
                    "SELECT 'sha256:' || lower(hex(proposal_digest)) FROM proposals
                     WHERE swarm_id = ?1",
                    [BAD],
                    |r| r.get(0),
                )
                .unwrap();
            json!({"swarm_id": BAD, "proposal_id": id("prop", BAD, 1),
                "proposal_digest": digest, "operation_id": "yes"})
        }

        /// What the operator reviewed is what gets approved.
        #[test]
        fn a_proposal_that_differs_from_its_digest_marks_its_swarm() {
            let of = format!("WHERE swarm_id = '{BAD}'");
            let yes = approval();
            let sql = format!("UPDATE proposals SET decided_by = NULL {of}");
            let (raw, _) = running(&sql, "operator", "member.approve", &yes);
            assert!(raw.contains("\"member_id\":\"asked\""), "{raw}");
            let grants = r#"[{"capability":"team.message","scope":"*"}]"#;
            for set in [
                format!("grants = CAST('{grants}' AS BLOB)"),
                "pool = 'claude'".into(),
                "parent_member_id = 'alice'".into(),
                "member_id = 'other'".into(),
                "depth = 0".into(),
                "request_digest = zeroblob(32)".into(),
                "launch_digest = zeroblob(32)".into(),
                "prompt_digest = zeroblob(32)".into(),
                "replay_key = 'other'".into(),
                "reasons = 'count'".into(),
                "proposal_digest = zeroblob(32)".into(),
            ] {
                let sql = format!("UPDATE proposals SET {set} {of}");
                let (bad, good, lines) = beside(&sql);
                assert!(!bad && good && lines.len() == 1, "{set} {bad} {lines:?}");
                let mut p = yes.clone();
                if set.starts_with("proposal_digest") {
                    p["proposal_digest"] = json!(format!("sha256:{}", "0".repeat(64)));
                }
                let (raw, bad) = running(&sql, "operator", "member.approve", &p);
                assert!(raw.contains("corrupt_store") && !bad, "{set} {raw}");
                // A closed one gives nothing.
                let sql = format!(
                    "UPDATE proposals SET {set}, state = 'expired', decided_at = {NOW} {of}"
                );
                let (bad, good, lines) = beside(&sql);
                assert!(bad && good && lines.is_empty(), "{set} closed: {lines:?}");
            }
        }

        /// The longest sound time stays, and one millisecond more is damage.
        #[test]
        fn nothing_waits_longer_than_the_protocol_allows() {
            let day = 86_400_000_u64;
            let proposal = |ms: u64| {
                format!(
                    "UPDATE proposals SET expires_at = created_at + {ms} WHERE swarm_id = '{BAD}'"
                )
            };
            let delivery = |set: &str, seq: usize| {
                format!("UPDATE deliveries SET {set} WHERE swarm = '{BAD}' AND seq = {seq}")
            };
            let week = NOW + 7 * day;
            for (sql, sound_row) in [
                (proposal(day), true),
                (proposal(day + 1), false),
                (delivery(&format!("expires_at = {week}"), 3), true),
                (delivery(&format!("expires_at = {}", week + 1), 3), false),
                (
                    delivery(
                        &format!("state = 'uncertain', expires_at = {}", week + 1),
                        3,
                    ),
                    false,
                ),
                (
                    delivery(
                        &format!(
                            "expires_at = {week}, hard_end = {week}, held_remaining = 1,
                             hold = 'held'"
                        ),
                        4,
                    ),
                    true,
                ),
                // One that was held and waits again: only its hard end is too late.
                (
                    delivery(&format!("hard_end = {week}, hold = 'released'"), 4),
                    true,
                ),
                (
                    delivery(&format!("hard_end = {}, hold = 'released'", week + 1), 4),
                    false,
                ),
                (
                    delivery(
                        &format!("hard_end = {}, held_remaining = 1, hold = 'held'", week + 1),
                        4,
                    ),
                    false,
                ),
                // A settled one waits for nothing.
                (delivery(&format!("expires_at = {}", week + 1), 5), true),
            ] {
                let (bad, good, lines) = beside(&sql);
                assert_eq!((bad, good), (sound_row, true), "{sql} {lines:?}");
                assert_eq!(lines.len(), usize::from(!sound_row), "{sql} {lines:?}");
            }
            let list = json!({"swarm_id": BAD});
            for (ms, sound_row) in [(day, true), (day + 1, false)] {
                let (raw, bad) = running(&proposal(ms), "operator", "member.proposals", &list);
                assert_eq!(
                    (raw.contains("corrupt_store"), bad),
                    (!sound_row, sound_row),
                    "{raw}"
                );
            }
        }

        /// An attachment belongs to a live driver that may act in the Swarm.
        #[test]
        fn an_attachment_of_no_driver_of_the_swarm_marks_it() {
            for driver in [
                "drv_2123456789ABCDEFGHJKMNPQRN".to_owned(),
                // The one of `GOOD`.
                "drv_1A23456789ABCDEFGHJKMNPQRS".to_owned(),
            ] {
                let sql = format!(
                    "UPDATE grants SET principal = '{driver}' WHERE swarm_id = '{BAD}' AND attach_epoch > 0"
                );
                let (bad, good, lines) = beside(&sql);
                assert!(!bad && good && lines.len() == 1, "{driver} {bad} {lines:?}");
            }
            // The driver itself lost its row or its grant.
            for sql in [
                format!("DELETE FROM grants WHERE principal = '{DRV}'"),
                format!(
                    "UPDATE principals SET revoked = 1, token_hash = NULL WHERE principal_id = '{DRV}'"
                ),
            ] {
                let (bad, good, lines) = beside(&sql);
                assert!(!bad && good, "{sql} {lines:?}");
            }
        }

        /// Whoever has a Swarm has it through the one operator that has it.
        #[test]
        fn a_grant_that_contradicts_another_marks_the_swarm() {
            const OP2: &str = "op_1A23456789ABCDEFGHJKMNPQRS";
            const DRV2: &str = "drv_1A23456789ABCDEFGHJKMNPQRS";
            let to =
                |set: &str, who: &str| format!("UPDATE grants SET {set} WHERE principal = '{who}'");
            for (sql, bad, good) in [
                // The driver of `BAD` is left without its operator there.
                (to(&format!("principal = '{OP2}'"), OP), false, true),
                (to(&format!("principal = '{DRV2}'"), DRV), false, true),
                // `GOOD` has two operators, and `BAD` none.
                (to(&format!("swarm_id = '{GOOD}'"), OP), false, false),
                (to(&format!("swarm_id = '{GOOD}'"), DRV), false, false),
                (
                    format!("DELETE FROM grants WHERE principal = '{OP}'"),
                    false,
                    true,
                ),
                (
                    format!("INSERT INTO grants VALUES ('{OP2}', '{BAD}', 0, 0, '')"),
                    false,
                    true,
                ),
                (
                    format!("INSERT INTO grants VALUES ('{DRV2}', '{BAD}', 0, 0, '')"),
                    false,
                    true,
                ),
                (
                    format!("INSERT INTO grants VALUES ('{WATCHER}', '{GOOD}', 0, 0, '')"),
                    true,
                    false,
                ),
                // Sound: an observer beside its operator.
                (
                    format!("INSERT INTO grants VALUES ('{WATCHER}', '{BAD}', 0, 0, '')"),
                    true,
                    true,
                ),
            ] {
                let (b, g, lines) = beside(&sql);
                assert_eq!((b, g), (bad, good), "{sql} {lines:?}");
                let marks = usize::from(!bad) + usize::from(!good);
                assert!(lines.len() >= marks, "{sql} {lines:?}");
            }
        }

        /// `revoked` and the token say the same, or the principal is damaged: it does not log
        /// in, gets no new token, and what it issued is refused.
        #[test]
        fn a_principal_whose_token_contradicts_its_state_is_nobody() {
            use swarm_kernel_proto::preauth::TokenVerifier;
            use swarm_kernel_server::auth::{PrincipalVerifier, rotate_principal};
            use swarm_kernel_testkit::fakes::SeededRandom;
            for (set, who, token) in [
                ("revoked = 1", OP, 101),
                ("token_hash = NULL", OP, 101),
                ("revoked = 0", "op_4A23456789ABCDEFGHJKMNPQRS", 105),
                ("revoked = 1", DRV, 102),
            ] {
                let sql = format!("UPDATE principals SET {set} WHERE principal_id = '{who}'");
                let case = format!("{who} {set}");
                let of = |who: &str| match who.parse() {
                    Ok(op) => PrincipalRef::Operator(op),
                    Err(_) => PrincipalRef::Driver(who.parse().unwrap()),
                };
                for restart in [true, false] {
                    let begin = || sound(super::gains::plain);
                    let mut h = if restart {
                        let h = begin();
                        assert_eq!(raw(&h).execute(&sql, []).unwrap(), 1);
                        h.restart().expect(&case)
                    } else {
                        let h = begin().restart().unwrap();
                        assert_eq!(raw(&h).execute(&sql, []).unwrap(), 1);
                        h
                    };
                    let v = PrincipalVerifier::new(h.service.store()).at(WallMs(NOW));
                    assert!(v.verify(&[token; 32]).is_none(), "{case} logs in");
                    // Token 2 was issued by the operator.
                    let issued = v.verify(&[2; 32]).is_some();
                    assert_eq!(issued, who != OP, "{case}: what it issued");
                    let random = SeededRandom::new(3);
                    let store = h.service.store_mut();
                    let new = rotate_principal(store, &random, &of(who), WallMs(NOW));
                    assert!(new.is_err(), "{case} got a new token");
                    assert!(served(&h, GOOD), "{case}");
                }
            }
        }
    }

    mod every_read {
        use super::native_and_login::native;
        use super::*;

        const READS: [&str; 18] = [
            "message.get",
            "message.list",
            "message.inbox",
            "session.info",
            "swarm.list",
            "operation.lookup",
            "driver.intents",
            "policy.get",
            "swarm.status",
            "paseo.swarm.mode.get",
            "paseo.swarm.mode.manifest",
            "paseo.swarm.handback.get",
            "paseo.shadow.report",
            "paseo.shadow.stages",
            "paseo.shadow.windows",
            "lineage.get",
            "intent.list",
            "member.proposals",
        ];

        const KEYS: [&str; 5] = [
            "swarm",
            "swarm_id",
            "window_id",
            "transition_id",
            "handback_id",
        ];

        /// The tables with a row of `BAD`, each with the column that says so.
        fn tables_all(h: &H) -> Vec<(String, &'static str)> {
            let db = raw(h);
            let sql = "SELECT name FROM sqlite_schema WHERE type = 'table'
                 AND name NOT LIKE 'sqlite%' ORDER BY name";
            let mut names = db.prepare(sql).unwrap();
            let names = names.query_map([], |r| r.get(0)).unwrap();
            let mut out = Vec::new();
            for name in names.map(Result::<String, _>::unwrap) {
                let has = "SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2";
                let has = |k: &&&str| db.prepare(has).unwrap().exists([name.as_str(), k]).unwrap();
                let Some(key) = KEYS.iter().find(has) else {
                    continue;
                };
                let of = match *key {
                    "window_id" => "SELECT window_id FROM paseo_shadow_windows WHERE swarm_id = ?1",
                    "transition_id" => {
                        "SELECT transition_id FROM paseo_swarm_transitions WHERE swarm_id = ?1"
                    }
                    "handback_id" => "SELECT handback_id FROM paseo_handbacks WHERE swarm_id = ?1",
                    _ => "SELECT ?1",
                };
                let sql = format!("SELECT 1 FROM {name} WHERE {key} IN ({of})");
                if db.prepare(&sql).unwrap().exists([BAD]).unwrap() {
                    out.push((name, *key));
                }
            }
            out
        }

        fn reads(h: &H) -> Requests {
            let mut all = by_id(&Ids::of_bad(h), BAD);
            all.push(("session", "message.inbox", json!({})));
            all.push(("session", "session.info", json!({})));
            all.push(("operator", "swarm.list", json!({})));
            all.push((
                "driver",
                "operation.lookup",
                json!({"method": "driver.attach", "operation_id": format!("attach-{BAD}")}),
            ));
            all.push((
                "operator",
                "operation.lookup",
                json!({"method": "paseo.swarm.mode.begin", "operation_id": "op-begin"}),
            ));
            all.retain(|(_, m, _)| READS.contains(m) || *m == "capability.check");
            for seq in 1..=6 {
                let id = json!({"swarm_id": BAD,
                    "origin_node": swarm_kernel_testkit::harness::NODE, "origin_seq": seq});
                all.push(("operator", "message.get", json!({"message_id": id})));
            }
            // This one leases, so it comes last.
            all.sort_by_key(|(_, m, _)| *m == "driver.intents");
            all
        }

        /// The answer without the IDs that are drawn anew in each run.
        fn steady(raw: &str) -> String {
            let mut parts = raw.split('"');
            let mut out = String::new();
            let mut digest = false;
            for part in &mut parts {
                let drawn = part.split_once('_').is_some_and(|(_, id)| {
                    id.len() == 26
                        && !id.contains("23456789ABCDEFGH")
                        && id
                            .bytes()
                            .all(|b| b.is_ascii_digit() || b.is_ascii_uppercase())
                });
                let of_drawn = digest && part.starts_with("sha256:");
                if part != ":" {
                    digest = part == "handback_digest";
                }
                out.push_str(if drawn || of_drawn { "DRAWN" } else { part });
                out.push('"');
            }
            out
        }

        /// Other rows, or the request, find a row by these columns. Changed, the row is
        /// another one or a missing one: it marks nothing (SPEC §15.11).
        const FOUND_BY: [&str; 39] = [
            "credentials.credential_id",
            "credentials.member",
            "credentials.session_id",
            "credentials.swarm_id",
            "deliveries.delivery_id",
            "deliveries.node",
            "deliveries.recipient",
            "deliveries.sender",
            "deliveries.seq",
            "deliveries.swarm",
            "grants.principal",
            "grants.swarm_id",
            "paseo_handback_items.handback_id",
            "paseo_handback_items.part",
            "paseo_handback_items.seq",
            "paseo_handbacks.swarm_id",
            "intents.swarm_id",
            "lineage.member_id",
            "lineage.swarm_id",
            "messages.node",
            "messages.seq",
            "messages.swarm",
            "policies.swarm_id",
            "proposals.swarm_id",
            "sessions.ended_at",
            "sessions.epoch",
            "sessions.member",
            "sessions.replaced_at",
            "sessions.session_id",
            "sessions.swarm_id",
            "paseo_shadow_aggregates.window_id",
            "paseo_shadow_captures.window_id",
            "paseo_shadow_gaps.window_id",
            "paseo_shadow_observations.window_id",
            "paseo_shadow_windows.swarm_id",
            "paseo_shadow_windows.window_id",
            "swarm_authority.swarm_id",
            "paseo_swarm_transitions.swarm_id",
            "swarms.swarm_id",
        ];

        /// A word or number that selects or orders rows: no search while the kernel runs, the start finds it.
        const HIDDEN: [&str; 7] = [
            "deliveries.state",
            "paseo_shadow_observations.kind",
            "paseo_shadow_observations.seq",
            "paseo_swarm_transitions.mode_revision",
            "paseo_swarm_transitions.phase",
            "paseo_switch_manifest.item_ref",
            "paseo_switch_manifest.transition_id",
        ];

        /// Free text, a name or a number for which the written value is a sound one too.
        const ANY_VALUE: [&str; 21] = [
            "deliveries.admission_order",
            "intents.binding_kind",
            "intents.member_id",
            "intents.replay_key",
            "lineage.parent_member_id",
            "lineage.pool",
            "paseo_intents.project_ref",
            "proposals.member_id",
            "proposals.parent_member_id",
            "proposals.pool",
            "proposals.replay_key",
            "paseo_shadow_aggregates.code",
            "paseo_shadow_captures.run_id",
            "paseo_shadow_gaps.reason",
            "paseo_shadow_windows.close_operation",
            "paseo_shadow_windows.comparator_version",
            "paseo_shadow_windows.discard_operation",
            "paseo_shadow_windows.open_operation",
            "paseo_swarm_transitions.auth_method",
            "paseo_swarm_transitions.operation_id",
            "swarms.team_id",
        ];

        struct Seen<'a> {
            session: bool,
            method: &'a str,
            sound: &'a str,
            raw: &'a str,
            marked: bool,
            notes: &'a [String],
        }

        /// Whether this answer beside the damage `sql` is one the SPEC allows.
        fn allowed(sql: &str, seen: &Seen) -> bool {
            let words: Vec<&str> = sql.split_whitespace().collect();
            let column = format!("{}.{}", words[1], words[3]);
            let is = |list: &[&str]| list.contains(&column.as_str());
            // Kernels before schema 9 did not store how a switch was approved.
            let null = words[5] == "NULL" && column != "paseo_swarm_transitions.auth_method";
            let named = seen.notes.iter().filter(|n| n.contains(BAD)).count();
            // One line for each mark, whoever asked and whatever the answer is.
            if seen.raw.contains("\"internal\"")
                || seen.notes.len() > 1
                || seen.marked != (named == 1)
            {
                return false;
            }
            if seen.marked {
                // A session that rests on the row is nobody; every other caller is told.
                // `swarm.list` names the damaged Swarm, and still gives the sound one.
                let listed = format!(r#"{{"damaged":true,"swarm_id":"{BAD}"}}"#);
                let sound = format!(r#""swarm_id":"{GOOD}""#);
                let listed = seen.method == "swarm.list"
                    && seen.raw.contains(&listed)
                    && seen.raw.contains(&sound)
                    && !seen
                        .raw
                        .contains(&format!(r#""damaged":true,"swarm_id":"{GOOD}""#));
                return seen.raw.contains("\"corrupt_store\"")
                    || listed
                    || (seen.session && seen.raw.contains("\"unauthenticated\""));
            }
            (seen.raw == seen.sound && seen.notes.is_empty())
                || is(&FOUND_BY)
                || is(&HIDDEN) && seen.raw.contains("\"result\"")
                || is(&ANY_VALUE) && seen.raw.contains("\"result\"") && !null
        }

        /// Damages every value of `BAD` in turn and calls every read that has an answer in
        /// `begin`. Only every `of`th damage, from `first` on: all of them take an hour. There are
        /// more than `least` of them; a Swarm that was never under the kernel has fewer rows.
        fn survey(begin: fn() -> H, least: usize, first: usize, of: usize) {
            let control = begin();
            let mut want = Vec::new();
            for (who, method, p) in reads(&control) {
                let mut h = begin();
                let c = caller_of(&h, who, true);
                let (raw, notes, _) = answer(&mut h, &c, method, &p);
                if raw.contains("\"result\"") {
                    assert!(notes.is_empty(), "{method}: {notes:?}");
                    want.push((who, method, p, steady(&raw)));
                }
            }
            assert!(want.len() > 8, "{}", want.len());
            let tables = tables_all(&control);
            let tables: Vec<(&str, &str)> = tables.iter().map(|(t, k)| (t.as_str(), *k)).collect();
            let mut values = VALUES.to_vec();
            values.extend(["-1", "''"]);
            let mut damages = every_damage(&control, &tables, &values);
            assert!(damages.len() > least, "{}", damages.len());
            damages = damages.into_iter().skip(first).step_by(of).collect();
            let failed = sweep(&damages, |sql| {
                let fresh = || {
                    let h = begin();
                    raw(&h).execute(sql, []).unwrap();
                    h
                };
                let mut h = fresh();
                let mut wrong = Vec::new();
                for (who, method, p, sound) in &want {
                    let c = caller_of(&h, who, true);
                    let (raw, notes, _) = answer(&mut h, &c, method, p);
                    let raw = steady(&raw);
                    let marked = !h.service.is_served(&BAD.parse().unwrap());
                    let seen = Seen {
                        session: *who == "session",
                        method,
                        sound,
                        raw: &raw,
                        marked,
                        notes: &notes,
                    };
                    if !allowed(sql, &seen) || !h.service.is_served(&GOOD.parse().unwrap()) {
                        let short: String = raw.chars().take(90).collect();
                        wrong.push(format!("{who} {method} marked {marked} {notes:?} {short}"));
                    }
                    // `message.inbox` marks what it lists as exposed, and later reads show it.
                    if marked || !notes.is_empty() || *method == "message.inbox" {
                        h = fresh();
                    }
                }
                if wrong.is_empty() {
                    Ok(())
                } else {
                    Err(format!("{sql}: {}", wrong.join("; ")))
                }
            });
            assert!(failed.is_empty(), "{}\n{}", failed.len(), failed.join("\n"));
        }

        /// The part of the damages that the standing suite tries. `VERIFIER_PART=n/of`
        /// chooses another one, for a run over all of them.
        fn part() -> (usize, usize) {
            let chosen = std::env::var("VERIFIER_PART").unwrap_or_else(|_| "0/240".into());
            let (first, of) = chosen.split_once('/').unwrap();
            (first.parse().unwrap(), of.parse().unwrap())
        }

        #[test]
        fn every_read_beside_every_damage_plain() {
            let (first, of) = part();
            survey(harness, 800, first, of);
        }

        #[test]
        fn every_read_beside_every_damage_drain() {
            let (first, of) = part();
            survey(to_native, 800, first, of);
        }

        #[test]
        fn every_read_beside_every_damage_upgrade() {
            let (first, of) = part();
            survey(to_kernel, 400, first, of);
        }

        #[test]
        fn every_read_beside_every_damage_handback() {
            let (first, of) = part();
            survey(handed_back, 800, first, of);
        }

        #[test]
        fn every_read_beside_every_damage_launched() {
            let (first, of) = part();
            survey(launched, 800, first, of);
        }

        #[test]
        fn every_read_beside_every_damage_compared() {
            let (first, of) = part();
            survey(compared, 700, first, of);
        }

        #[test]
        fn every_read_beside_every_damage_native() {
            let (first, of) = part();
            survey(|| native(None), 700, first, of);
        }
    }

    /// Damage that no read reported: it ended credentials, looked like a fault of the
    /// kernel, or left a count out (verifier #639).
    mod unseen {
        use super::*;
        use std::collections::BTreeSet;

        /// Member, state and cause of every credential that has not run out.
        fn credentials(h: &H) -> Vec<String> {
            let c = raw(h);
            let mut stmt = c
                .prepare(
                    "SELECT session_id || ' ' || member || ' ' || state || ' '
                         || coalesce(end_cause, '-')
                     FROM credentials WHERE swarm_id = ?1 AND state <> 'expired' ORDER BY rowid",
                )
                .unwrap();
            stmt.query_map([BAD], |r| r.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        }

        const POLICIES: [&str; 5] = [
            "UPDATE policies SET policy = x'7b' WHERE swarm_id = ?1",
            "UPDATE policies SET policy = x'7b7d' WHERE swarm_id = ?1",
            "UPDATE policies SET policy = x'5b5d' WHERE swarm_id = ?1",
            "UPDATE policies SET policy = CAST(replace(CAST(policy AS TEXT),
                 'member_id', 'member_xx') AS BLOB) WHERE swarm_id = ?1",
            "DELETE FROM policies WHERE swarm_id = ?1",
        ];

        /// A policy that cannot be read says nothing about who is a member, so it ends no
        /// credential: a repair could not bring one back.
        #[test]
        fn a_damaged_policy_ends_no_credential_at_a_request() {
            for sql in POLICIES {
                let mut h = harness();
                let before = credentials(&h);
                assert!(before.iter().any(|c| c.contains(" live ")), "{before:?}");
                let driver = caller_of(&h, "driver", true);
                raw(&h).execute(sql, [BAD]).unwrap();
                let p = json!({"swarm_id": BAD});
                let (got, notes, _) = answer(&mut h, &driver, "driver.intents", &p);
                assert_eq!(credentials(&h), before, "{sql}: {got}");
                let marked = !h.service.is_served(&BAD.parse().unwrap());
                if got.contains("\"result\"") {
                    // The request did not need the policy.
                    assert!(notes.is_empty() && !marked, "{sql}: {notes:?}");
                } else {
                    let row = !sql.starts_with("DELETE");
                    assert!(got.contains("corrupt_store"), "{sql}: {got}");
                    assert_eq!(
                        (notes.len(), marked),
                        (usize::from(row), row),
                        "{sql}: {notes:?}"
                    );
                }
            }
        }

        #[test]
        fn a_damaged_policy_ends_no_credential_at_the_timer() {
            for sql in POLICIES {
                let mut h = harness();
                let live = credentials(&h).len();
                raw(&h).execute(sql, [BAD]).unwrap();
                h.clock.advance(LATER);
                h.tick().unwrap();
                let left = credentials(&h);
                assert!(left.iter().all(|c| c.contains(" live ")), "{sql}: {left:?}");
                assert!(!left.is_empty() && left.len() <= live, "{sql}: {left:?}");
            }
        }

        /// A delivery whose message is gone: `corrupt_store`, no mark, no line (SPEC §15.11).
        #[test]
        fn a_missing_message_is_no_fault_of_the_kernel() {
            let list = json!({"swarm_id": BAD});
            for (who, method, p) in [
                ("operator", "message.list", &list),
                ("session", "message.inbox", &json!({})),
            ] {
                for sql in [
                    "DELETE FROM messages WHERE swarm = ?1",
                    "UPDATE messages SET seq = seq + 1000 WHERE swarm = ?1",
                ] {
                    let mut h = launched();
                    let c = caller_of(&h, who, true);
                    assert!(
                        answer(&mut h, &c, method, p).0.contains("\"body\""),
                        "{method}"
                    );
                    raw(&h).execute(sql, [BAD]).unwrap();
                    let (got, notes, _) = answer(&mut h, &c, method, p);
                    assert!(got.contains("\"corrupt_store\""), "{method} {sql}: {got}");
                    assert!(notes.is_empty(), "{method} {sql}: {notes:?}");
                    assert!(h.service.is_served(&BAD.parse().unwrap()), "{method} {sql}");
                }
            }
        }

        /// A comparison report never leaves out a count that it could not read.
        #[test]
        fn a_count_with_an_unknown_word_is_not_left_out() {
            for set in [
                "counter = 'x' WHERE counter = 'mismatch'",
                "counter = '' WHERE counter = 'mismatch'",
                "operation = 'x' WHERE counter = 'mismatch'",
                "stage = 'x' WHERE counter = 'mismatch'",
            ] {
                let sql = format!(
                    "UPDATE paseo_shadow_aggregates SET {set} AND rowid IN (SELECT a.rowid
                         FROM paseo_shadow_aggregates AS a JOIN paseo_shadow_windows AS w USING (window_id)
                         WHERE w.swarm_id = ?1)"
                );
                let broken = || {
                    let h = compared();
                    assert_ne!(raw(&h).execute(&sql, [BAD]).unwrap(), 0, "{sql}");
                    h
                };
                let mut h = broken();
                let c = caller_of(&h, "operator", true);
                let p = json!({"swarm_id": BAD});
                let (got, notes, _) = answer(&mut h, &c, "paseo.shadow.report", &p);
                assert!(got.contains("\"corrupt_store\""), "{sql}: {got}");
                assert!(
                    notes.len() == 1 && notes[0].contains(BAD),
                    "{sql}: {notes:?}"
                );
                assert!(!h.service.is_served(&BAD.parse().unwrap()), "{sql}");

                let mut h = broken().restart().unwrap();
                let notes = h.service.take_notes();
                assert!(
                    notes.len() == 1 && notes[0].contains(BAD),
                    "{sql}: {notes:?}"
                );
                assert!(!h.service.is_served(&BAD.parse().unwrap()), "{sql}");
            }
        }

        /// Sends `p` twice with `set` written to the stored operation in between. `None` if
        /// `begin` does not carry the first one out.
        fn repeated(
            begin: fn() -> H,
            (who, method, p): (&str, &str, &Value),
            set: &str,
        ) -> Option<(String, String, Vec<String>)> {
            let mut h = begin();
            approve(&mut h, method, p, 1);
            let c = caller_of(&h, who, true);
            let first = answer(&mut h, &c, method, p).0;
            if !first.contains("\"result\"") {
                return None;
            }
            let sql =
                format!("UPDATE operations SET {set} WHERE method = ?1 AND operation_id = ?2");
            let op = p["operation_id"].as_str().unwrap();
            assert_eq!(raw(&h).execute(&sql, [method, op]).unwrap(), 1, "{method}");
            let before = state(&h, BAD);
            approve(&mut h, method, p, 2);
            let (again, notes, _) = answer(&mut h, &c, method, p);
            assert_eq!(state(&h, BAD), before, "{method} {set}: {again}");
            assert!(h.service.is_served(&BAD.parse().unwrap()), "{method} {set}");
            Some((first, again, notes))
        }

        /// D9: a repeat whose record is found but cannot be trusted is refused with one
        /// line, whatever the method, and nothing is done twice.
        #[test]
        fn a_repeat_beside_a_damaged_operation_does_nothing() {
            let mut methods = BTreeSet::new();
            for begin in [harness as fn() -> H, compared] {
                for (who, method, p) in &by_id(&Ids::of_bad(&begin()), BAD) {
                    // `driver.attach` is never replayed (SPEC §14.2).
                    if p.get("operation_id").is_none() || *method == "driver.attach" {
                        continue;
                    }
                    // The control: a sound record gives the first answer again.
                    let Some((first, again, notes)) = repeated(begin, (who, method, p), "at = at")
                    else {
                        continue;
                    };
                    assert_eq!(again, first, "{method}");
                    assert!(notes.is_empty(), "{method}: {notes:?}");
                    methods.insert(*method);
                    for set in [
                        "params_digest = x'00'",
                        "result = x'7b'",
                        "result = x'5b5d'",
                        "at = -1",
                        "request_digest = x'00'",
                        "auth_method = 'x'",
                        "grant_id = 'x'",
                    ] {
                        let (_, again, notes) = repeated(begin, (who, method, p), set).unwrap();
                        assert!(
                            again.contains("\"corrupt_store\""),
                            "{method} {set}: {again}"
                        );
                        assert_eq!(notes.len(), 1, "{method} {set}: {notes:?}");
                        assert!(notes[0].contains("operation"), "{method} {set}: {notes:?}");
                    }
                }
            }
            assert!(methods.len() >= 8, "{methods:?}");
        }
    }

    /// Writes that settle credentials, beside every damage of the Swarm (SPEC §15.11
    /// "Damage ends no credential"): what gives power is refused, and no credential ends
    /// that the same write leaves live in a sound Swarm.
    mod settling {
        use super::gains::*;
        use super::*;
        use std::collections::BTreeSet;

        const WRITES: [&str; 10] = [
            "policy.commit",
            "policy.drop",
            "session.end",
            "remove",
            "stop_all",
            "session.credential.revoke",
            "member.spawn",
            "paseo.swarm.mode.begin",
            "paseo.swarm.mode.commit",
            "paseo.swarm.mode.abort",
        ];
        /// These give nobody anything, so they go on beside damage.
        const ENDING: [&str; 4] = [
            "session.end",
            "remove",
            "stop_all",
            "session.credential.revoke",
        ];

        fn world_of(write: &str) -> H {
            let mut h = plain();
            // The driver gave out one of each member's credentials; the Operator the rest.
            let sql = "UPDATE credentials SET issued_by = ?1 WHERE credential_id IN (?2, ?3, ?4)";
            let of = |n| id("cred", BAD, n);
            let changed = raw(&h).execute(sql, [DRV, &of(3), &of(4), &of(7)]);
            assert_eq!(changed.unwrap(), 3);
            if ["paseo.swarm.mode.commit", "paseo.swarm.mode.abort"].contains(&write) {
                let to = json!({"to": "native", "native_mode": "off"});
                begin_switch(&mut h, "drain", &to);
            }
            h
        }

        /// Everybody may write to everybody and spawn.
        fn wide(h: &H) -> Value {
            let sql = "SELECT policy FROM policies WHERE swarm_id = ?1";
            let policy: Vec<u8> = raw(h).query_row(sql, [GOOD], |r| r.get(0)).unwrap();
            let mut policy: Value = serde_json::from_slice(&policy).unwrap();
            for role in policy["roles"].as_array_mut().unwrap() {
                role["grants"] = json!([{"capability": "team.message", "scope": "*"},
                    {"capability": "swarm.spawn"}]);
            }
            policy
        }

        fn send(h: &mut H, write: &str) -> Response {
            let remove = |more: Value| {
                let mut p = json!({"swarm_id": BAD, "operation_id": "op"});
                p.as_object_mut()
                    .unwrap()
                    .extend(more.as_object().unwrap().clone());
                p
            };
            let (caller, method, p) = match write {
                "policy.commit" => (
                    "operator",
                    write,
                    remove(json!({"expected_revision": 1, "digest": digest("dd"),
                        "policy": wide(h), "plan": []})),
                ),
                // The same without `dora`, who has a session and a credential.
                "policy.drop" => {
                    let mut policy = wide(h);
                    let members = policy["members"].as_array_mut().unwrap();
                    members.retain(|m| m["member_id"] != "dora");
                    let p = remove(json!({"expected_revision": 1, "digest": digest("dd"),
                        "policy": policy, "plan": [{"action": "archive", "member_id": "dora",
                            "replay_key": "rk-dora", "expected_session": who(5, 1)}]}));
                    ("operator", "policy.commit", p)
                }
                "session.end" => (
                    "driver",
                    write,
                    remove(json!({"session": who(5, 1), "reason": "lost"})),
                ),
                "remove" => (
                    "operator",
                    "member.terminate",
                    remove(json!({"scope": "remove", "target_member_id": "gen"})),
                ),
                "stop_all" => (
                    "operator",
                    "member.terminate",
                    remove(json!({"scope": "stop_all"})),
                ),
                "session.credential.revoke" => (
                    "operator",
                    write,
                    json!({"swarm_id": BAD, "credential_id": id("cred", BAD, 4)}),
                ),
                "member.spawn" => (
                    "driver",
                    write,
                    remove(
                        json!({"parent": who(1, 1), "member_id": "fresh", "grants": [],
                        "request_digest": digest("aa"), "launch_digest": digest("bb"),
                        "prompt_digest": digest("cc"), "replay_key": "rk-fresh",
                        "binding_kind": "paseo", "pool": "codex"}),
                    ),
                ),
                "paseo.swarm.mode.begin" => (
                    "operator",
                    write,
                    remove(
                        json!({"expected_mode_revision": 1, "expected_policy_revision": 1,
                        "drain_timeout_ms": 60_000, "to": "native",
                        "native_mode": "off",
                        "host": {"control_revision": 7, "worker_ref": "w",
                            "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}}}),
                    ),
                ),
                _ => {
                    let sql = "SELECT transition_id FROM paseo_swarm_transitions WHERE phase = 'draining_out'";
                    let t: String = raw(h).query_row(sql, [], |r| r.get(0)).unwrap();
                    let mut p = json!({"operation_id": "op", "transition_id": t});
                    if write.ends_with("abort") {
                        p["reason"] = json!("r");
                    } else {
                        h.clock.advance(60_000);
                    }
                    ("operator", write, p)
                }
            };
            approve(h, method, &p, 1);
            call(h, caller, method, &p)
        }

        fn live(h: &H) -> BTreeSet<i64> {
            let db = raw(h);
            let sql = "SELECT rowid FROM credentials WHERE state = 'live'";
            let mut stmt = db.prepare(sql).unwrap();
            let rows = stmt.query_map([], |r| r.get(0)).unwrap();
            rows.map(Result::unwrap).collect()
        }

        fn revision(h: &H) -> i64 {
            let sql = "SELECT max(revision) FROM policies WHERE swarm_id = ?1";
            raw(h).query_row(sql, [BAD], |r| r.get(0)).unwrap()
        }

        /// A policy gives power. The damaged row is of another member, who has a credential.
        #[test]
        fn a_policy_is_refused_beside_a_row_that_does_not_read() {
            let mut h = plain();
            ok(&send(&mut h, "policy.commit"));
            assert_eq!(revision(&h), 2);
            for damage in [
                "sessions SET epoch = -1",
                "sessions SET ended_at = 5",
                "sessions SET replaced_at = 5",
                "sessions SET swarm_id = 'x'",
                "credentials SET epoch = 5",
                "credentials SET member = ''",
            ] {
                let mut h = plain();
                let sql = format!("UPDATE {damage} WHERE member = 'gen' AND swarm_id = '{BAD}'");
                assert_eq!(raw(&h).execute(&sql, []).unwrap(), 1, "{sql}");
                let before = live(&h);
                let r = send(&mut h, "policy.commit");
                assert_eq!(r.code(), Some("corrupt_store"), "{sql}");
                assert_eq!(revision(&h), 1, "{sql}");
                assert_eq!(live(&h), before, "{sql}");
                assert!(!h.service.is_served(&BAD.parse().unwrap()), "{sql}");
                assert!(h.service.is_served(&GOOD.parse().unwrap()), "{sql}");
            }
        }

        /// Stop All writes the stored policy again with one change. It must not give a policy
        /// that is not the one of its digest a digest of its own: the damage would be gone,
        /// and what it changed would hold.
        #[test]
        fn stop_all_gives_no_damaged_policy_a_new_digest() {
            for set in [
                "policy_digest = 'sha256:' || lower(hex(zeroblob(32)))",
                "policy = CAST(replace(CAST(policy AS TEXT), 'codex', 'cedex') AS BLOB)",
            ] {
                let mut h = plain();
                let sql = format!("UPDATE policies SET {set} WHERE swarm_id = '{BAD}'");
                assert_eq!(raw(&h).execute(&sql, []).unwrap(), 1, "{sql}");
                send(&mut h, "stop_all");
                assert_eq!(revision(&h), 1, "{sql}");
                assert!(!h.service.is_served(&BAD.parse().unwrap()), "{sql}");
                assert!(h.service.is_served(&GOOD.parse().unwrap()), "{sql}");
            }
        }

        /// `member.terminate` answered that the member is over: its token is, or the Swarm is
        /// marked, also when the member comes back in a policy.
        #[test]
        fn a_terminated_member_keeps_no_token_in_silence() {
            use swarm_kernel_proto::preauth::TokenVerifier as _;
            use swarm_kernel_server::auth::PrincipalVerifier;
            let mut wrong = Vec::new();
            for epoch in ["1", "2", "5", "NULL"] {
                for write in ["remove", "stop_all"] {
                    let mut h = plain();
                    let sql = format!(
                        "UPDATE lineage SET activated_epoch = {epoch}
                             WHERE member_id = 'gen' AND swarm_id = '{BAD}'"
                    );
                    assert_eq!(raw(&h).execute(&sql, []).unwrap(), 1);
                    let done = send(&mut h, write);
                    if epoch == "NULL" {
                        // No active member is without an epoch, so its row does not read.
                        assert_eq!(done.code(), Some("corrupt_store"), "{write}");
                        assert!(!h.service.is_served(&BAD.parse().unwrap()), "{write}");
                        continue;
                    }
                    ok(&done);
                    // Its session is its own, whatever epoch the damaged row has.
                    let own =
                        |sql: &str| -> i64 { raw(&h).query_row(sql, [BAD], |r| r.get(0)).unwrap() };
                    let open = "SELECT count(*) FROM sessions WHERE swarm_id = ?1
                        AND member = 'gen' AND ended_at IS NULL AND replaced_at IS NULL";
                    let archived = "SELECT count(*) FROM intents WHERE swarm_id = ?1
                        AND member_id = 'gen' AND kind = 'archive'";
                    assert_eq!((own(open), own(archived)), (0, 1), "{epoch} {write}");
                    let served = h.service.is_served(&BAD.parse().unwrap());
                    let known = PrincipalVerifier::new(h.service.store())
                        .at(WallMs(NOW))
                        .verify(&[7; 32])
                        .is_some();
                    // The name comes back as a configured member.
                    let mut policy = wide(&h);
                    let members = policy["members"].as_array_mut().unwrap();
                    members.push(json!({"member_id": "gen", "role_id": "boss",
                        "pool": "codex"}));
                    let p = json!({"swarm_id": BAD, "operation_id": "back",
                        "expected_revision": revision(&h), "digest": digest("dd"),
                        "policy": policy, "plan": []});
                    approve(&mut h, "policy.commit", &p, 2);
                    let back = call(&mut h, "operator", "policy.commit", &p);
                    let mut c =
                        Caller::session(id("cred", BAD, 7).parse().unwrap(), BAD.parse().unwrap())
                            .on(ConnectionId(57));
                    c.credential_epoch = Some(1);
                    let p = json!({"to": "lead", "thread_id": "t", "summary": "s", "body": "b",
                        "idempotency_key": "zz"});
                    let sent = answer(&mut h, &c, "message.send", &p).0;
                    if known && served || sent.contains("\"result\"") {
                        wrong.push(format!(
                            "{epoch} {write}: served {served}, logs in {known}, back {:?}, {}",
                            back.code(),
                            sent.chars().take(150).collect::<String>()
                        ));
                    }
                }
            }
            assert!(wrong.is_empty(), "{wrong:#?}");
        }

        /// The controls of the sweep below: what each write does in a sound Swarm.
        #[test]
        fn these_writes_end_and_give_what_they_say() {
            for (write, left, revision_after) in [
                (
                    "policy.commit",
                    vec!["bob", "bob", "dora", "gen", "lead"],
                    2,
                ),
                ("policy.drop", vec!["bob", "bob", "gen", "lead"], 2),
                ("session.end", vec!["bob", "bob", "gen", "lead"], 1),
                ("remove", vec!["bob", "bob", "dora", "lead"], 1),
                // It turns `auto_approve` off by a policy of its own.
                ("stop_all", vec!["bob", "bob", "dora", "lead"], 2),
                ("paseo.swarm.mode.commit", vec![], 1),
            ] {
                let mut h = world_of(write);
                ok(&send(&mut h, write));
                let db = raw(&h);
                let sql = "SELECT member FROM credentials WHERE state = 'live'
                    AND swarm_id = ?1 ORDER BY member";
                let mut stmt = db.prepare(sql).unwrap();
                let rows = stmt.query_map([BAD], |r| r.get::<_, String>(0)).unwrap();
                let now: Vec<String> = rows.map(Result::unwrap).collect();
                assert_eq!(now, left, "{write}");
                assert_eq!(revision(&h), revision_after, "{write}");
            }
        }

        /// A value that does not read proves no end, whatever it compares like: after a
        /// repair the credential works again.
        #[test]
        fn a_value_that_does_not_read_ends_no_credential() {
            for damage in [
                "credentials SET epoch = 0 WHERE member",
                "credentials SET epoch = -1 WHERE member",
                "lineage SET swarm_id = 'x' WHERE member_id",
                "lineage SET swarm_id = '' WHERE member_id",
            ] {
                for write in WRITES {
                    // Its own end, and the end of everything.
                    if ["remove", "stop_all", "paseo.swarm.mode.commit"].contains(&write) {
                        continue;
                    }
                    let mut h = world_of(write);
                    let r#gen = "SELECT rowid FROM credentials WHERE member = 'gen'";
                    let r#gen: i64 = raw(&h).query_row(r#gen, [], |r| r.get(0)).unwrap();
                    let sql = format!("UPDATE {damage} = 'gen' AND swarm_id = '{BAD}'");
                    assert_eq!(raw(&h).execute(&sql, []).unwrap(), 1, "{sql}");
                    let r = send(&mut h, write);
                    assert!(live(&h).contains(&r#gen), "{write}: {sql}: {:?}", r.code());
                    assert!(
                        [None, Some("corrupt_store")].contains(&r.code()),
                        "{write}: {sql}: {:?}",
                        r.code()
                    );
                }
            }
        }

        /// A member that begins proves no end of one with its name whose record is not there.
        #[test]
        fn a_spawn_ends_no_credential_of_a_missing_member() {
            let mut h = plain();
            let sql = format!("DELETE FROM lineage WHERE member_id = 'gen' AND swarm_id = '{BAD}'");
            assert_eq!(raw(&h).execute(&sql, []).unwrap(), 1);
            let before = live(&h);
            let p = json!({"swarm_id": BAD, "operation_id": "op", "parent": who(1, 1),
                "member_id": "gen", "grants": [], "request_digest": digest("aa"),
                "launch_digest": digest("bb"), "prompt_digest": digest("cc"),
                "replay_key": "rk-gen", "binding_kind": "paseo", "pool": "codex"});
            let r = call(&mut h, "driver", "member.spawn", &p);
            assert!(String::from_utf8_lossy(&r.raw).contains("\"member_exists\""));
            assert_eq!(live(&h), before);
            // Not refused for its name, in the ledger of an older kernel.
            super::gains::unknown_as_to_an_older_kernel(&h, "gen");
            let r = call(&mut h, "driver", "member.spawn", &p);
            assert_eq!(r.code(), Some("corrupt_store"));
            assert_eq!(live(&h), before);
        }

        /// The same for a credential that names an earlier session of its member than the one
        /// it was given for: the two rows contradict each other.
        #[test]
        fn a_credential_of_another_epoch_than_its_session_does_not_end() {
            for write in ["policy.commit", "session.end", "member.spawn"] {
                let mut h = plain();
                let of = format!("WHERE member = 'bob' AND state = 'live' AND swarm_id = '{BAD}'");
                let sql = format!("UPDATE credentials SET epoch = 1 {of}");
                assert_eq!(raw(&h).execute(&sql, []).unwrap(), 2);
                let before = live(&h);
                let r = send(&mut h, write);
                let bobs = format!("SELECT count(*) FROM credentials {of}");
                let bobs: i64 = raw(&h).query_row(&bobs, [], |r| r.get(0)).unwrap();
                assert_eq!(bobs, 2, "{write}: {:?}", r.code());
                if write == "policy.commit" {
                    assert_eq!(r.code(), Some("corrupt_store"));
                    assert_eq!(live(&h), before);
                    assert!(!h.service.is_served(&BAD.parse().unwrap()));
                }
            }
        }

        /// Another allowed value, which says that the credential is over. The list of
        /// DAMAGE-CONTAIN-4 has them.
        const ALLOWED: [&str; 3] = [
            "lineage SET activated_epoch = ",
            "lineage SET member_id = ",
            "sessions SET epoch = 5 ",
        ];

        /// Values by which a write finds its rows. One that is changed hides its row, so the
        /// write leaves the credential live and notices nothing. No request is served for
        /// such a credential, and the start finds all but `lineage.member_id`, which has
        /// another allowed value.
        const HIDDEN: [&str; 5] = [
            "credentials SET swarm_id = ",
            "credentials SET session_id = ",
            "sessions SET member = ",
            "lineage SET swarm_id = ",
            "lineage SET member_id = ",
        ];

        /// The damages of the two sweeps.
        fn swept() -> Vec<String> {
            let tables = [
                ("lineage", "swarm_id"),
                ("policies", "swarm_id"),
                ("credentials", "swarm_id"),
                ("sessions", "swarm_id"),
                ("swarm_authority", "swarm_id"),
                ("paseo_swarms", "swarm_id"),
                ("swarms", "swarm_id"),
                ("deliveries", "swarm"),
                ("intents", "swarm_id"),
                ("principals", "principal_id"),
            ];
            let mut values = VALUES.to_vec();
            values.extend(["-1", "0", "5", "''"]);
            let mut damages = every_damage(&plain(), &tables, &values);
            damages.retain(|d| !gone(d));
            assert!(damages.len() > 1_950, "{}", damages.len());
            damages
        }

        /// `VERIFIER_PART=n/of` chooses the damages, for a run over all of them.
        #[test]
        fn a_write_beside_any_damage_ends_and_gives_nothing_more() {
            let part = std::env::var("VERIFIER_PART").unwrap_or_else(|_| "0/240".into());
            let (first, of) = part.split_once('/').unwrap();
            let (first, of): (usize, usize) = (first.parse().unwrap(), of.parse().unwrap());
            let damages = swept();
            let sound = WRITES.map(|write| {
                let mut h = world_of(write);
                ok(&send(&mut h, write));
                live(&h)
            });
            let cases: Vec<(&str, &String, &BTreeSet<i64>)> = damages
                .iter()
                .skip(first)
                .step_by(of)
                .flat_map(|sql| {
                    WRITES
                        .iter()
                        .zip(&sound)
                        .map(move |(write, live)| (*write, sql, live))
                })
                .collect();
            let failed = sweep(&cases, |(write, sql, left)| {
                let mut h = world_of(write);
                raw(&h).execute(sql, []).unwrap();
                let before = live(&h);
                let r = send(&mut h, write);
                let now = live(&h);
                let lost = before.difference(&now).any(|c| left.contains(c));
                let went_on = r.code().is_none() && !h.service.is_served(&BAD.parse().unwrap());
                let others = h.service.is_served(&GOOD.parse().unwrap());
                // The write says that it is done, and nobody learns what it left.
                let kept = r.code().is_none()
                    && h.service.is_served(&BAD.parse().unwrap())
                    && now.difference(left).next().is_some()
                    && !HIDDEN.iter().any(|a| sql.contains(a));
                if kept
                    || lost && !ALLOWED.iter().any(|a| sql.contains(a))
                    || went_on && !ENDING.contains(write)
                    || r.code() == Some("internal")
                    || !others
                {
                    return Err(format!(
                        "{write} {:?}: kept {kept}, lost {lost}, went on {went_on}, others {others}: {sql}",
                        r.code()
                    ));
                }
                Ok(())
            });
            assert!(failed.is_empty(), "{}: {failed:#?}", failed.len());
        }

        /// The columns of `principals` with every value that a damage gives them, for the two
        /// issuers of the credentials of `BAD`.
        fn issuer_damages(values: &[&str]) -> Vec<String> {
            let mut all = every_damage(&plain(), &[("principals", "principal_id")], values);
            all.retain(|d| !gone(d));
            all
        }

        /// An issuer without a record counts as gone, and its credentials end (SPEC §15.3).
        fn gone(damage: &str) -> bool {
            damage.contains("principals SET principal_id = ")
        }

        /// What a Swarm says and has after `write`, a repair and a restart: the answer to
        /// each later write, its live credentials and whether it is served.
        #[derive(Debug, PartialEq)]
        struct Later {
            notes: Vec<String>,
            answers: Vec<String>,
            live: BTreeSet<i64>,
            served: bool,
        }

        fn later(h: H) -> Later {
            let mut h = h.restart().unwrap();
            let notes = h.service.take_notes();
            let mut answers = Vec::new();
            // The hand-back ended the attachment for good.
            let p = json!({"swarm_id": BAD, "worker_generation": 9, "binding_kinds": ["paseo"],
                "operation_id": "later-attach"});
            let mut say = |what: &str, r: &Response| {
                let all: Value = serde_json::from_slice(&r.raw).unwrap();
                let error = all.get("error").map_or("done".to_owned(), Value::to_string);
                answers.push(format!("{what} {error}"));
            };
            say("attach", &call(&mut h, "driver", "driver.attach", &p));
            let spawn = json!({"swarm_id": BAD, "operation_id": "later-spawn", "parent": who(1, 1),
                "member_id": "later", "grants": [], "request_digest": digest("aa"),
                "launch_digest": digest("bb"), "prompt_digest": digest("cc"),
                "replay_key": "rk-later", "binding_kind": "paseo", "pool": "codex"});
            say("spawn", &call(&mut h, "driver", "member.spawn", &spawn));
            for minutes in [31, 32] {
                let get = json!({"swarm_id": BAD});
                let now = ok(&call(&mut h, "operator", "policy.get", &get));
                let mut policy = now["policy"].clone();
                policy["concurrency"]["expiry_minutes"] = json!(minutes);
                let mut p = json!({"swarm_id": BAD, "operation_id": format!("later-{minutes}"),
                    "expected_revision": now["revision"], "digest": digest("dd"),
                    "policy": policy});
                // Only a `kernel` Swarm has a plan.
                let sql = "SELECT authority FROM swarm_authority WHERE swarm_id = ?1";
                let on: String = raw(&h).query_row(sql, [BAD], |r| r.get(0)).unwrap();
                if on == "kernel" {
                    p["plan"] = json!([]);
                }
                approve(&mut h, "policy.commit", &p, minutes);
                say("policy", &call(&mut h, "operator", "policy.commit", &p));
                let p = json!({"swarm_id": BAD, "operation_id": "later-end",
                    "session": who(7, 2), "reason": "lost"});
                say("end", &call(&mut h, "driver", "session.end", &p));
            }
            Later {
                notes,
                answers,
                live: live(&h),
                served: h.service.is_served(&BAD.parse().unwrap()),
            }
        }

        /// Does `write` beside `damage`, takes the damage back and says what is different
        /// later from a Swarm that never had it.
        fn repaired(write: &str, damage: &str, done: &Later, undone: &Later) -> Result<(), String> {
            // "UPDATE table SET column = value WHERE row".
            let (set, row) = damage.split_once(" WHERE ").unwrap();
            let (table, set) = set
                .strip_prefix("UPDATE ")
                .unwrap()
                .split_once(" SET ")
                .unwrap();
            let (column, value) = set.split_once(" = ").unwrap();
            let mut h = world_of(write);
            let quoted = |h: &H, what: &str| -> String {
                raw(h)
                    .query_row(
                        &format!("SELECT quote({what}) FROM {table} WHERE {row}"),
                        [],
                        |r| r.get(0),
                    )
                    .unwrap()
            };
            let was = quoted(&h, column);
            raw(&h).execute(damage, []).unwrap();
            let r = send(&mut h, write);
            // The write may have replaced the value or the row, or used it.
            let repair =
                format!("UPDATE {table} SET {column} = {was} WHERE {row} AND {column} IS {value}");
            if let Err(e) = raw(&h).execute(&repair, []) {
                // The kernel did not see the damaged intent, and a new one has its number.
                let taken = e.to_string().contains("intents.swarm_id, intents.seq");
                assert!(
                    taken && ["seq", "swarm_id"].contains(&column),
                    "{write}: {damage}: {e}"
                );
                return Ok(());
            }
            if write == "stop_all" && r.code().is_none() && column.starts_with("policy") {
                // It left the policy as it was, and the operator repeats it (SPEC §15.11).
                h = h.restart().unwrap();
                let again = json!({"swarm_id": BAD, "operation_id": "again", "scope": "stop_all"});
                ok(&call(&mut h, "operator", "member.terminate", &again));
            }
            let expected = if r.code().is_none() { done } else { undone };
            let found = later(h);
            // A write that did not see the row did not end what it names, and the later ones
            // do. None of them is refused.
            let refused = ["corrupt_store", "internal"]
                .iter()
                .any(|code| found.answers.iter().any(|a| a.contains(code)));
            let unseen = HIDDEN.iter().any(|a| damage.contains(a));
            // The start settles what a write that was carried out has passed over. It says so
            // in one line, and in one more for each session that ends without an `archive`
            // (SPEC §15.11 "After the repair").
            let said = match found.notes.as_slice() {
                [] => true,
                [settled, sessions @ ..] => {
                    r.code().is_none()
                        && settled.contains("settled what earlier ends had passed over")
                        && sessions
                            .iter()
                            .all(|n| n.contains("ended after its member"))
                        && found.notes.iter().all(|n| n.contains(BAD))
                }
            };
            let same = found.answers == expected.answers
                && found.live == expected.live
                && found.served == expected.served;
            if said && (same || unseen && !refused && found.served) {
                Ok(())
            } else {
                Err(format!("{write} {:?}: {damage}: {found:?}", r.code()))
            }
        }

        fn sound_later(write: &str, done: bool) -> Later {
            let mut h = world_of(write);
            if done {
                ok(&send(&mut h, write));
            }
            later(h)
        }

        /// The controls of the two tests below.
        #[test]
        fn a_sound_swarm_takes_the_later_writes() {
            for write in WRITES {
                for done in [true, false] {
                    let l = sound_later(write, done);
                    assert!(l.notes.is_empty() && l.served, "{write} {done}: {l:?}");
                    assert!(
                        !format!("{l:?}").contains("corrupt"),
                        "{write} {done}: {l:?}"
                    );
                    let kernel = !(write.starts_with("paseo.swarm.mode"));
                    if kernel {
                        let fine = |a: &&String| a.ends_with("done");
                        assert!(
                            l.answers.iter().filter(fine).count() >= 5,
                            "{write} {done}: {l:?}"
                        );
                    }
                }
            }
        }

        /// The issuer of a credential does not read while a write ends the session or the
        /// member of the credential. The credential ends with it, and after a repair the
        /// Swarm works as if there had been no damage.
        #[test]
        fn a_write_ends_a_credential_whose_issuer_does_not_read() {
            let damages = issuer_damages(&["7"]);
            assert_eq!(
                damages.iter().filter(|d| d.contains("SET revoked")).count(),
                2,
                "{damages:#?}"
            );
            let mut cases = Vec::new();
            for write in WRITES {
                let mut h = world_of(write);
                ok(&send(&mut h, write));
                let left = live(&h);
                let both = [sound_later(write, true), sound_later(write, false)];
                cases.push((write, left, both));
            }
            let cases: Vec<_> = cases
                .iter()
                .flat_map(|c| damages.iter().map(move |d| (c, d)))
                .collect();
            let failed = sweep(&cases, |((write, left, [done, undone]), damage)| {
                let mut h = world_of(write);
                raw(&h).execute(damage, []).unwrap();
                let r = send(&mut h, write);
                let now = live(&h);
                if r.code().is_none() && !now.is_subset(left) {
                    return Err(format!(
                        "{write}: {damage}: {left:?} should be left, {now:?} are"
                    ));
                }
                repaired(write, damage, done, undone)
            });
            assert!(failed.is_empty(), "{}: {failed:#?}", failed.len());
        }

        /// `policy.commit` takes `dora` out while the row of her session cannot be read. After
        /// the repair her old session may not act, also when a policy names her again.
        #[test]
        fn a_session_that_a_policy_did_not_see_does_not_come_back() {
            for damage in [None, Some("''"), Some("'?dora'")] {
                let mut h = plain();
                // She has no credential, and no delivery to her is open.
                let sql = "DELETE FROM credentials WHERE swarm_id = ?1 AND member = 'dora'";
                raw(&h).execute(sql, [BAD]).unwrap();
                let of = id("sess", BAD, 5);
                let member = |h: &H, to: &str| {
                    let sql =
                        format!("UPDATE sessions SET member = {to} WHERE session_id = '{of}'");
                    assert_eq!(raw(h).execute(&sql, []).unwrap(), 1);
                };
                let commit = |h: &mut H, revision: usize, named: bool, plan: Value| {
                    let mut policy = wide(h);
                    let members = policy["members"].as_array_mut().unwrap();
                    members.retain(|m| named || m["member_id"] != "dora");
                    let p = json!({"swarm_id": BAD, "operation_id": format!("c-{revision}"),
                        "expected_revision": revision, "digest": digest("dd"), "policy": policy,
                        "plan": plan});
                    approve(h, "policy.commit", &p, 900_usize.saturating_add(revision));
                    call(h, "operator", "policy.commit", &p)
                };
                let archive = json!([{"action": "archive", "member_id": "dora",
                    "replay_key": "rk-dora", "expected_session": who(5, 1)}]);
                if let Some(to) = damage {
                    member(&h, to);
                    // The Operator is shown no session of `dora`, so the plan has no step for it.
                    let r = commit(&mut h, 1, false, json!([]));
                    member(&h, "'dora'");
                    h = h.restart().unwrap();
                    if r.code().is_some() {
                        continue;
                    }
                } else {
                    ok(&commit(&mut h, 1, false, archive));
                }
                ok(&commit(&mut h, 2, true, json!([])));
                let p = json!({"swarm_id": BAD, "worker_generation": 9, "binding_kinds": ["paseo"],
                    "operation_id": "again"});
                call(&mut h, "driver", "driver.attach", &p);
                let p = json!({"swarm_id": BAD, "from": who(5, 1), "to": "lead", "thread_id": "t",
                    "summary": "s", "body": "b", "idempotency_key": "old"});
                let r = call(&mut h, "driver", "message.send", &p);
                assert_eq!(r.code(), Some("conflict"), "{damage:?}");
            }
        }

        /// `policy.commit` takes `dora` out while the kernel cannot see that a credential is
        /// hers. After a repair the credential is there again, with a session that ended.
        /// It stops no write.
        #[test]
        fn a_credential_that_a_policy_did_not_see_stops_no_later_write() {
            let [done, undone] = [true, false].map(|done| sound_later("policy.drop", done));
            for set in ["swarm_id = 'x'", "state = 'x'"] {
                let of = id("cred", BAD, 4);
                let damage = format!("UPDATE credentials SET {set} WHERE credential_id = '{of}'");
                repaired("policy.drop", &damage, &done, &undone).unwrap();
            }
        }

        /// Whatever only takes power away.
        const TAKING: [&str; 6] = [
            "session.credential.revoke",
            "revoke by session",
            "session.end",
            "remove",
            "stop_all",
            "principal revoke",
        ];

        /// Whether `what` may be refused or leave something beside `damage`: the damaged
        /// value says whom the request is about, who is alive, or who is below whom (SPEC
        /// §15.11).
        fn needs(what: &str, damage: &str, running: bool) -> bool {
            let of = |c: &[&str]| c.iter().any(|c| damage.starts_with(&format!("UPDATE {c}")));
            // A login is over before the start of the sweep that marks the Swarm.
            if running && what != "principal revoke" && of(&["principals ", "swarms "]) {
                return true;
            }
            match what {
                "session.credential.revoke" => of(&["credentials "]),
                "revoke by session" => of(&[
                    "sessions SET session_id = ",
                    "sessions SET swarm_id = ",
                    "sessions SET epoch = ",
                    "sessions SET driver = ",
                    "credentials SET session_id = ",
                ]),
                "session.end" => of(&[
                    "sessions SET session_id = ",
                    "sessions SET swarm_id = ",
                    "sessions SET epoch = ",
                    "sessions SET driver = ",
                    "swarm_authority ",
                    "paseo_swarms ",
                    "credentials SET session_id = ",
                    "credentials SET swarm_id = ",
                ]),
                "principal revoke" => of(&["sessions SET driver = ", "principals "]),
                "remove" | "stop_all" => of(&[
                    "lineage ",
                    "policies SET swarm_id = ",
                    "policies SET policy = ",
                    "policies SET revision = ",
                    "policies SET committed_at = ",
                    "swarm_authority ",
                    "paseo_swarms ",
                ]),
                _ => unreachable!("{what}"),
            }
        }

        /// What an answer may leave without a word: the damaged value is the one by which the
        /// request finds the row. Nobody can act for what is left.
        fn may_hide(what: &str, damage: &str) -> bool {
            match what {
                // The revocation goes by the owner that the row names.
                "principal revoke" => damage.starts_with("UPDATE sessions SET driver = "),
                // Only while the kernel runs: it does not start with a row that names no
                // Swarm. A member with another name ends under that name.
                "stop_all" => ["swarm_id", "member_id"]
                    .iter()
                    .any(|c| damage.starts_with(&format!("UPDATE lineage SET {c} = "))),
                _ => false,
            }
        }

        /// The members that the answer names as left with a native session.
        fn take(h: &mut H, what: &str) -> Result<Vec<String>, String> {
            let r = match what {
                "principal revoke" => {
                    let id = PrincipalRef::Driver(DRV.parse().unwrap());
                    let done = h.service.revoke_principal(&id);
                    return done.map(|_| Vec::new()).map_err(|e| e.code().to_string());
                }
                "revoke by session" => {
                    let p = json!({"swarm_id": BAD, "session": who(7, 2)});
                    call(h, "operator", "session.credential.revoke", &p)
                }
                _ => send(h, what),
            };
            if let Some(code) = r.code() {
                return Err(code.to_owned());
            }
            let names = r.ok().unwrap().get("unarchived_members");
            let names = names.and_then(Value::as_array).into_iter().flatten();
            Ok(names.map(|n| n.as_str().unwrap().to_owned()).collect())
        }

        /// The credentials, sessions and members of `BAD` that go on.
        fn going_on(h: &H) -> BTreeSet<String> {
            let db = raw(h);
            let mut all = BTreeSet::new();
            for sql in [
                "SELECT 'credential ' || rowid FROM credentials WHERE state = 'live'",
                "SELECT 'session ' || rowid FROM sessions
                     WHERE ended_at IS NULL AND replaced_at IS NULL",
                "SELECT 'member ' || rowid FROM lineage WHERE state IN ('active', 'admitted')",
            ] {
                let mut stmt = db.prepare(sql).unwrap();
                let rows = stmt.query_map([], |r| r.get::<_, String>(0)).unwrap();
                all.extend(rows.map(Result::unwrap));
            }
            all
        }

        /// [`world_of`] with deliveries under way to `lead`, `alice`, `bob` and `gen`. One whose
        /// Swarm loses its driver or its recipient settles by what the session of its
        /// recipient says.
        fn busy(what: &str) -> H {
            let mut h = world_of(what);
            for (to, from) in [
                ("lead", who(6, 1)),
                ("alice", who(1, 1)),
                ("gen", who(1, 1)),
            ] {
                let p = json!({"swarm_id": BAD, "from": from, "to": to, "thread_id": "busy",
                    "summary": "s", "body": "b", "idempotency_key": format!("busy-{to}")});
                ok(&call(&mut h, "driver", "message.send", &p));
            }
            ok(&call(&mut h, "driver", "driver.lease", &json!({"max": 64})));
            let sql = "SELECT DISTINCT recipient FROM deliveries
                       WHERE state = 'dispatching' AND swarm = ?1 ORDER BY 1";
            let to: Vec<String> = {
                let db = raw(&h);
                let mut stmt = db.prepare(sql).unwrap();
                let rows = stmt.query_map([BAD], |r| r.get(0)).unwrap();
                rows.map(Result::unwrap).collect()
            };
            assert_eq!(to, ["alice", "bob", "gen", "lead"]);
            h
        }

        /// What `what` ends in a sound Swarm.
        fn taken(what: &str) -> BTreeSet<String> {
            let mut h = busy(what);
            let before = going_on(&h);
            assert_eq!(take(&mut h, what), Ok(Vec::new()), "{what}");
            let ended: BTreeSet<_> = before.difference(&going_on(&h)).cloned().collect();
            assert!(!ended.is_empty(), "{what}");
            ended
        }

        /// Whether the credential in `row` still lets somebody in.
        fn works(h: &mut H, row: &str) -> bool {
            let sql = format!("SELECT credential_id, epoch FROM credentials WHERE rowid = {row}");
            let read = |r: &rusqlite::Row<'_>| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?));
            let Ok((id, epoch)) = raw(h).query_row(&sql, [], read) else {
                return false;
            };
            let Ok(id) = id.parse() else {
                return false;
            };
            let mut c = Caller::session(id, BAD.parse().unwrap()).on(ConnectionId(77));
            c.credential_epoch = u64::try_from(epoch).ok();
            let r = h.call(&c, "session.info", &json!({}));
            r.code().is_none()
        }

        /// What the answer `r` of `what` hides: it says that all of `ended` has ended, and
        /// something goes on that it does not name.
        fn hidden(
            h: &mut H,
            r: &Result<Vec<String>, String>,
            ended: &BTreeSet<String>,
        ) -> Vec<String> {
            let Ok(named) = r else {
                return Vec::new();
            };
            let kept: Vec<String> = going_on(h).intersection(ended).cloned().collect();
            kept.into_iter()
                .filter(|k| match k.split_once(' ').unwrap() {
                    // Refused for good: its member or its session is over.
                    ("credential", row) => works(h, row),
                    // `gen` is the only generated member.
                    ("session", _) => !named.iter().any(|n| n == "gen"),
                    _ => true,
                })
                .collect()
        }

        /// The part of a sweep that this run takes.
        fn part(all: usize) -> impl Iterator<Item = usize> {
            let part = std::env::var("VERIFIER_PART").unwrap_or_else(|_| "0/240".into());
            let (first, of) = part.split_once('/').unwrap();
            let (first, of): (usize, usize) = (first.parse().unwrap(), of.parse().unwrap());
            (first..all).step_by(of)
        }

        /// The damage is there before the kernel starts, so the Swarm is marked and nobody is
        /// attached, or it comes while the kernel runs. Whatever only takes power away ends the
        /// same as in a sound Swarm, unless it needs the damaged value itself.
        #[test]
        fn a_damaged_swarm_loses_power() {
            let damages = swept();
            let sound = TAKING.map(|what| (what, taken(what)));
            let cases: Vec<_> = part(damages.len())
                .flat_map(|n| sound.iter().map(move |s| (s, n)))
                .flat_map(|(s, n)| [(s, n, false), (s, n, true)])
                .collect();
            let failed = sweep(&cases, |((what, ended), n, running)| {
                let damage = &damages[*n];
                let mut h = busy(what);
                raw(&h).execute(damage, []).unwrap();
                if !running {
                    let Ok(restarted) = h.restart() else {
                        return Ok(());
                    };
                    h = restarted;
                    if h.service.is_served(&BAD.parse().unwrap()) {
                        // Nothing found it. A driver has to attach again there.
                        return Ok(());
                    }
                }
                let r = take(&mut h, what);
                let mut hidden = hidden(&mut h, &r, ended);
                if may_hide(what, damage) {
                    hidden.clear();
                }
                let refused = r.is_err() && !needs(what, damage, *running);
                let others = h.service.is_served(&GOOD.parse().unwrap());
                if others && !refused && hidden.is_empty() {
                    return Ok(());
                }
                Err(format!(
                    "{what}, running {running}: {r:?}, hidden {hidden:?}: {damage}"
                ))
            });
            assert!(failed.is_empty(), "{}: {failed:#?}", failed.len());
        }

        /// A delivery is under way to a member whose session cannot be read, the one that ends
        /// or another one: `gen` ends all the same, also after the lease lapsed and after a
        /// start of the kernel.
        #[test]
        fn a_delivery_to_a_damaged_session_stops_no_end() {
            let mut failed = Vec::new();
            for (whose, n) in [("gen", 6), ("lead", 1)] {
                for value in [
                    "binding = x'7b'",
                    "driver = 'x'",
                    "epoch = -1",
                    "ended_at = -1",
                ] {
                    for what in ["remove", "stop_all"] {
                        for when in ["at once", "lapsed", "restarted"] {
                            let mut h = busy(what);
                            let damage = format!(
                                "UPDATE sessions SET {value} WHERE session_id = '{}'",
                                id("sess", BAD, n)
                            );
                            assert_eq!(raw(&h).execute(&damage, []).unwrap(), 1);
                            if when == "lapsed" {
                                h.clock.advance(LATER);
                                let _ = h.tick();
                            }
                            if when == "restarted" {
                                h = h.restart().unwrap();
                            }
                            let r = take(&mut h, what);
                            let sql = "SELECT count(*) FROM lineage WHERE swarm_id = ?1
                                       AND member_id = 'gen' AND state = 'active'";
                            let left: i64 = raw(&h).query_row(sql, [BAD], |r| r.get(0)).unwrap();
                            if r.is_err() || left != 0 {
                                failed
                                    .push(format!("{what} {when}, {whose} {value}: {r:?} {left}"));
                            }
                        }
                    }
                }
            }
            assert!(failed.is_empty(), "{}: {failed:#?}", failed.len());
        }

        /// `alice` gets a new session with `handle`, by a `create` of the operator.
        fn comes_back(h: &mut H, n: usize, handle: &str) -> Result<Value, String> {
            let code = |r: Response| match r.code() {
                Some(_) => Err(String::from_utf8_lossy(&r.raw).into_owned()),
                None => Ok(Value::Object(r.ok().unwrap().clone())),
            };
            let now = code(call(h, "operator", "policy.get", &json!({"swarm_id": BAD})))?;
            let p = json!({"swarm_id": BAD, "expected_revision": now["revision"],
                "digest": digest("dd"), "policy": now["policy"], "operation_id": format!("p{n}"),
                "plan": [{"action": "create", "binding_kind": "paseo", "member_id": "alice", "launch_digest": digest("bb"),
                    "prompt_digest": digest("cc"), "replay_key": format!("rk-{n}")}]});
            approve(h, "policy.commit", &p, n.saturating_add(500));
            code(call(h, "operator", "policy.commit", &p))?;
            let work = code(call(
                h,
                "driver",
                "driver.intents",
                &json!({"swarm_id": BAD}),
            ))?;
            let work = work["intents"].as_array().unwrap().iter();
            let mut work = work.filter(|i| i["member_id"] == "alice" && i["kind"] == "create");
            let p = json!({"swarm_id": BAD, "member_id": "alice", "operation_id": format!("b{n}"),
                "binding": {"kind": "paseo", "handle": handle},
                "intent_id": work.next().unwrap()["intent_id"]});
            Ok(code(call(h, "driver", "session.bind", &p))?["session"].clone())
        }

        /// The session of `alice` that ends cannot be read, and a delivery to her may have been
        /// handed off. She leaves its domain and comes back, or comes straight back: nobody
        /// gets that delivery again, neither by a lease nor by a requeue (Lead #738).
        #[test]
        fn a_member_that_comes_back_gets_no_delivery_twice() {
            let end = |s: &Value, op: &str| json!({"swarm_id": BAD, "session": s, "reason": "exited", "operation_id": op});
            let detach = json!({"swarm_id": BAD, "end_sessions": true, "operation_id": "off"});
            let attach = |op: &str| {
                json!({"swarm_id": BAD, "worker_generation": 9, "binding_kinds": ["paseo"],
                    "operation_id": op})
            };
            let mut back = 0;
            for state in ["uncertain", "queued"] {
                for value in ["binding = x'7b'", "ended_at = -1", "end_reason = 'x'"] {
                    for how in ["session.end", "driver.detach"] {
                        for (away, repaired) in
                            [(false, false), (false, true), (true, false), (true, true)]
                        {
                            let case = format!("{state}, {value}, {how}, {away}, {repaired}");
                            let mut h = busy("remove");
                            let (delivery, lease, handle): (String, i64, String) = raw(&h)
                                .query_row(
                                    "SELECT delivery_id, lease_epoch, domain_handle FROM deliveries
                                     WHERE state = 'dispatching' AND swarm = ?1
                                         AND recipient = 'alice'",
                                    [BAD],
                                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                                )
                                .unwrap();
                            let p = json!({"delivery_id": delivery, "lease_epoch": lease,
                                "outcome": {"kind": "uncertain"}});
                            ok(&call(&mut h, "driver", "driver.report", &p));
                            let change = |h: &H, sql: &str| raw(h).execute(sql, []).unwrap();
                            if state == "queued" {
                                // As a lapse of an idempotent driver leaves it.
                                let sql = format!(
                                    "UPDATE deliveries SET state = 'queued', lease_open = 0
                                     WHERE delivery_id = '{delivery}'"
                                );
                                assert_eq!(change(&h, &sql), 1);
                            }
                            // The fixture gives everybody the native session of `lead`.
                            let own = [
                                format!(
                                    "UPDATE sessions SET binding = CAST(replace(CAST(binding AS TEXT),
                                         '{handle}', 'hers') AS BLOB) WHERE session_id = '{}'",
                                    id("sess", BAD, 2)
                                ),
                                format!(
                                    "UPDATE deliveries SET domain_handle = 'hers'
                                     WHERE delivery_id = '{delivery}'"
                                ),
                            ];
                            assert_eq!(own.map(|sql| change(&h, &sql)), [1, 1]);
                            let hers = format!("WHERE session_id = '{}'", id("sess", BAD, 2));
                            let old: String = raw(&h)
                                .query_row(
                                    &format!("SELECT quote(binding) FROM sessions {hers}"),
                                    [],
                                    |r| r.get(0),
                                )
                                .unwrap();
                            let sql = format!("UPDATE sessions SET {value} {hers}");
                            assert_eq!(change(&h, &sql), 1);
                            if how == "session.end" {
                                ok(&call(&mut h, "driver", how, &end(&who(2, 1), "e1")));
                            } else {
                                ok(&call(&mut h, "driver", how, &detach));
                            }
                            if repaired {
                                // The end itself is written over the other two values.
                                let sql = format!("UPDATE sessions SET binding = {old} {hers}");
                                assert_eq!(change(&h, &sql), 1);
                                h = h.restart().unwrap();
                                // It also ends the open reset of the session that is over.
                                h.tick().unwrap();
                            }
                            if repaired || how == "driver.detach" {
                                let r = call(&mut h, "driver", "driver.attach", &attach("again"));
                                assert!(!repaired || r.code().is_none(), "{case}");
                            }
                            let mut came = Ok(Value::Null);
                            if away {
                                came = comes_back(&mut h, 1, "elsewhere");
                                if let Ok(session) = &came {
                                    let p = end(session, "e2");
                                    ok(&call(&mut h, "driver", "session.end", &p));
                                }
                            }
                            let came = came.and_then(|_| comes_back(&mut h, 2, "hers"));
                            assert!(!repaired || came.is_ok(), "{case}: {came:?}");
                            back += usize::from(came.is_ok());
                            let mut again = |when: &str| {
                                let r = call(&mut h, "driver", "driver.lease", &json!({"max": 64}));
                                let given = String::from_utf8_lossy(&r.raw).contains(&delivery);
                                assert!(!given, "{case}, {when}: a lease");
                                let p = json!({"swarm_id": BAD, "delivery_id": delivery,
                                    "action": "requeue", "accept_duplicate": true,
                                    "operation_id": format!("r-{when}")});
                                approve(&mut h, "delivery.resolve", &p, 600 + when.len());
                                let r = call(&mut h, "operator", "delivery.resolve", &p);
                                let answer = String::from_utf8_lossy(&r.raw).into_owned();
                                let refused = answer.contains("owner_changed");
                                assert!(refused || !repaired && r.code().is_some(), "{answer}");
                            };
                            again("before");
                            again("once more");
                        }
                    }
                }
            }
            println!("came back {back} of 48");
            assert!(back >= 24, "{back}");
        }

        /// `bob` works with his second session, and the row of the first one, which is over,
        /// cannot be read. His driver ends the second one all the same.
        #[test]
        fn an_old_damaged_session_stops_no_end_of_the_current_one() {
            let old = id("sess", BAD, 3);
            let now = id("sess", BAD, 7);
            let mut failed = Vec::new();
            for damage in [
                "epoch = 9223372036854775807",
                "epoch = -1",
                "binding = x'7b'",
                "driver = 'x'",
                "ended_at = -1",
                "end_reason = 'x'",
                "member = ''",
                "session_id = 'x'",
            ] {
                for restart in [false, true] {
                    let mut h = busy("session.end");
                    let sql = format!("UPDATE sessions SET {damage} WHERE session_id = '{old}'");
                    assert_eq!(raw(&h).execute(&sql, []).unwrap(), 1);
                    if restart {
                        h = h.restart().unwrap();
                        assert!(!h.service.is_served(&BAD.parse().unwrap()), "{damage}");
                    }
                    let p = json!({"swarm_id": BAD, "session": who(7, 2), "reason": "exited",
                        "operation_id": "end"});
                    let r = call(&mut h, "driver", "session.end", &p);
                    let open = "SELECT count(*) FROM sessions
                                WHERE session_id = ?1 AND ended_at IS NULL";
                    let open: i64 = raw(&h).query_row(open, [&now], |r| r.get(0)).unwrap();
                    if r.code().is_some() || open != 0 {
                        let answer = String::from_utf8_lossy(&r.raw).into_owned();
                        failed.push(format!(
                            "{damage}, restart {restart}: {answer}, open {open}"
                        ));
                    }
                }
            }
            assert!(failed.is_empty(), "{failed:#?}");
        }

        /// Two damaged rows at once. A request may be refused then, but no answer says that
        /// something has ended while it goes on.
        #[test]
        fn no_answer_hides_what_goes_on_beside_two_damages() {
            let tables = [
                "lineage ",
                "credentials ",
                "sessions ",
                "swarm_authority ",
                "paseo_swarms ",
                "intents ",
            ];
            let mut damages = swept();
            damages.retain(|d| tables.iter().any(|t| d.starts_with(&format!("UPDATE {t}"))));
            let sound = TAKING.map(|what| (what, taken(what)));
            let pairs = std::env::var("VERIFIER_PAIRS").map_or(12_000, |n| n.parse().unwrap());
            let cases: Vec<_> = part(pairs)
                .map(|n| {
                    // Every run takes the same pairs.
                    let mut x = (n as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
                    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                    x ^= x >> 27;
                    let len = damages.len() as u64;
                    let (a, b) = ((x >> 32) % len, (x & 0xffff_ffff) % len);
                    let at = |i: u64| &damages[usize::try_from(i).unwrap()];
                    (&sound[n % TAKING.len()], at(a), at(b), n % 5 == 0)
                })
                .collect();
            let failed = sweep(&cases, |((what, ended), a, b, restart)| {
                let mut h = busy(what);
                for damage in [a, b] {
                    // The second one may find nothing of the first.
                    let _ = raw(&h).execute(damage, []);
                }
                if *restart {
                    let Ok(restarted) = h.restart() else {
                        return Ok(());
                    };
                    h = restarted;
                }
                let r = take(&mut h, what);
                let mut hidden = hidden(&mut h, &r, ended);
                if may_hide(what, a) || may_hide(what, b) {
                    hidden.clear();
                }
                let others = h.service.is_served(&GOOD.parse().unwrap());
                if others && hidden.is_empty() {
                    return Ok(());
                }
                Err(format!(
                    "{what}, restart {restart}: {r:?}, hidden {hidden:?}: {a}; {b}"
                ))
            });
            assert!(failed.is_empty(), "{}: {failed:#?}", failed.len());
        }

        /// The row of the current session of `gen` no longer says whose it is, beside an older
        /// session of the same generation that was replaced, or that had ended before.
        #[test]
        fn a_lost_session_is_named_beside_an_older_one() {
            let mut silent = Vec::new();
            for older in [
                "replaced_at = 5",
                "state = 'ended', ended_at = 5, end_reason = 'exited'",
            ] {
                for (what, lost) in [
                    ("remove", false),
                    ("stop_all", false),
                    ("remove", true),
                    ("stop_all", true),
                ] {
                    let mut h = busy(what);
                    let db = raw(&h);
                    let find = "SELECT rowid FROM sessions WHERE member = 'gen' AND swarm_id = ?1
                        AND ended_at IS NULL AND replaced_at IS NULL";
                    let row: i64 = db.query_row(find, [BAD], |r| r.get(0)).unwrap();
                    let new = id("sess", BAD, 9);
                    let run = |sql: String| assert_eq!(db.execute(&sql, []).unwrap(), 1, "{sql}");
                    run(format!("UPDATE sessions SET {older} WHERE rowid = {row}"));
                    run(format!(
                        "INSERT INTO sessions (session_id, swarm_id, member, epoch, driver, state, suspended, binding)
                         SELECT '{new}', swarm_id, member, epoch + 1, driver, 'open', 0,
                             CAST(json_set(CAST(binding AS TEXT), '$.handle', 'later') AS BLOB)
                         FROM sessions WHERE rowid = {row}"
                    ));
                    if lost {
                        run(format!(
                            "UPDATE sessions SET member = '' WHERE session_id = '{new}'"
                        ));
                    }
                    drop(db);
                    let named = take(&mut h, what).unwrap();
                    let open =
                        "SELECT count(*) FROM sessions WHERE session_id = ?1 AND ended_at IS NULL";
                    let open: i64 = raw(&h).query_row(open, [&new], |r| r.get(0)).unwrap();
                    assert_eq!(open, i64::from(lost), "{older}, {what}");
                    let archive = "SELECT count(*) FROM intents WHERE kind = 'archive' AND expected_session = ?1";
                    let archive: i64 = raw(&h).query_row(archive, [&new], |r| r.get(0)).unwrap();
                    assert_eq!(archive, i64::from(!lost), "{older}, {what}");
                    if named.is_empty() == lost {
                        silent.push(format!("{older}, {what}, lost {lost}: {named:?}"));
                    }
                }
            }
            assert!(silent.is_empty(), "{silent:#?}");
        }

        /// `VERIFIER_PART=n/of` chooses the damages, for a run over all of them.
        #[test]
        fn after_a_repair_the_swarm_works_as_before() {
            let part = std::env::var("VERIFIER_PART").unwrap_or_else(|_| "0/240".into());
            let (first, of) = part.split_once('/').unwrap();
            let (first, of): (usize, usize) = (first.parse().unwrap(), of.parse().unwrap());
            let damages = swept();
            let sound = WRITES.map(|w| (w, sound_later(w, true), sound_later(w, false)));
            let cases: Vec<_> = damages
                .iter()
                .skip(first)
                .step_by(of)
                .flat_map(|d| sound.iter().map(move |s| (s, d)))
                .collect();
            let failed = sweep(&cases, |((write, done, undone), damage)| {
                repaired(write, damage, done, undone)
            });
            assert!(failed.is_empty(), "{}: {failed:#?}", failed.len());
        }

        /// While the kernel runs, a read does not notice these, because it looks for rows by
        /// them or orders rows by them. The start does.
        #[test]
        fn a_start_finds_what_a_read_passes_over() {
            let mut missed = Vec::new();
            for (begin, sql) in [
                (
                    compared as fn() -> H,
                    "UPDATE paseo_shadow_observations SET seq = -1 WHERE rowid = (SELECT o.rowid
                         FROM paseo_shadow_observations AS o JOIN paseo_shadow_windows USING (window_id)
                         WHERE swarm_id = ?1 LIMIT 1)",
                ),
                (
                    returned,
                    "UPDATE paseo_swarm_transitions SET mode_revision = -1
                     WHERE swarm_id = ?1 AND begin_params IS NOT NULL",
                ),
                (
                    plain,
                    "UPDATE credentials SET session_id = 'x' WHERE swarm_id = ?1 AND member = 'gen'",
                ),
                (
                    world,
                    "UPDATE intents SET generation = 0 WHERE swarm_id = ?1 AND state = 'pending'
                         AND generation IS NOT NULL",
                ),
                (
                    world,
                    "UPDATE intents SET binding = x'5b5d' WHERE swarm_id = ?1
                         AND state = 'pending'",
                ),
                (
                    draining,
                    "UPDATE paseo_swarm_transitions SET begin_policy_digest = NULL
                     WHERE swarm_id = ?1 AND phase = 'draining_out'",
                ),
            ] {
                let h = begin();
                assert_ne!(raw(&h).execute(sql, [BAD]).unwrap(), 0, "{sql}");
                let mut h = h.restart().unwrap();
                let named = h.service.take_notes().iter().any(|n| n.contains(BAD));
                assert!(h.service.is_served(&GOOD.parse().unwrap()), "{sql}");
                if !named || h.service.is_served(&BAD.parse().unwrap()) {
                    missed.push(sql);
                }
            }
            assert!(missed.is_empty(), "{missed:#?}");
        }
    }

    /// What an end passed over beside damage, after the damaged value is restored and the
    /// kernel starts again (SPEC §15.11): the Swarm is in the state that the same request
    /// gives a sound ledger, and nothing goes out that the sound ledger refuses.
    mod repair {
        use super::gains::{plain, who};
        use super::*;
        use std::collections::{BTreeMap, BTreeSet};

        fn binding(name: &str) -> Value {
            json!({"kind": "paseo", "handle": format!("agent-{name}")})
        }

        fn intents(h: &mut H) -> Vec<Value> {
            let r = ok(&call(
                h,
                "driver",
                "driver.intents",
                &json!({"swarm_id": BAD}),
            ));
            r["intents"].as_array().unwrap().clone()
        }

        fn spawn(h: &mut H, operation: &str, name: &str, parent: &Value, more: &Value) -> Value {
            let mut p = json!({"swarm_id": BAD, "operation_id": operation, "parent": parent,
                "member_id": name, "grants": [], "request_digest": digest("aa"),
                "launch_digest": digest("bb"), "prompt_digest": digest("cc"),
                "replay_key": operation, "binding_kind": "paseo", "pool": "codex"});
            p.as_object_mut()
                .unwrap()
                .extend(more.as_object().unwrap().clone());
            ok(&call(h, "driver", "member.spawn", &p))
        }

        /// The generated `top` works and has three children to come: the `create` of `runs`
        /// may have run, that of `waits` has not, and `asked` waits for an approval. `top` and
        /// the configured `bob` each have a delivery in every open state.
        fn under_way() -> H {
            once("repair::under_way", || {
                let mut h = plain();
                // The fixture gives everybody the native session of `lead`.
                raw(&h)
                    .execute_batch(&format!(
                        "UPDATE sessions SET binding = CAST('{{\"kind\":\"paseo\",\"handle\":\"agent-'
                             || member || '\"}}' AS BLOB) WHERE swarm_id = '{BAD}'"
                    ))
                    .unwrap();
                let sql = "SELECT policy FROM policies WHERE swarm_id = ?1";
                let policy: Vec<u8> = raw(&h).query_row(sql, [BAD], |r| r.get(0)).unwrap();
                let mut policy: Value = serde_json::from_slice(&policy).unwrap();
                let all = json!([{"capability": "team.message", "scope": "*"},
                    {"capability": "swarm.spawn"}]);
                for role in policy["roles"].as_array_mut().unwrap() {
                    role["grants"] = all.clone();
                }
                policy["spawn_policy"] = json!({"auto_approve": true, "max_generated_members": 8,
                    "max_depth": 3, "allowed_pools": ["codex"], "out_of_policy": "propose"});
                policy["concurrency"] = json!({"pools": {"codex": 90}, "expiry_minutes": 30});
                let p = json!({"swarm_id": BAD, "expected_revision": 1, "digest": digest("dd"),
                    "policy": policy, "operation_id": "wide",
                    "plan": [{"action": "reset", "binding_kind": "paseo", "member_id": "dora", "expected_session": who(5, 1),
                        "launch_digest": digest("bb"), "prompt_digest": digest("cc"),
                        "replay_key": "r-dora"}]});
                approve(&mut h, "policy.commit", &p, 1);
                ok(&call(&mut h, "operator", "policy.commit", &p));
                spawn(&mut h, "s-top", "top", &who(1, 1), &json!({"grants": all}));
                let create = intents(&mut h)
                    .into_iter()
                    .find(|i| i["member_id"] == "top")
                    .unwrap();
                let p = json!({"swarm_id": BAD, "operation_id": "b-top", "member_id": "top",
                    "intent_id": create["intent_id"], "binding": binding("top")});
                let top = ok(&call(&mut h, "driver", "session.bind", &p))["session"].clone();
                spawn(&mut h, "s-runs", "runs", &top, &json!({}));
                assert!(intents(&mut h).iter().any(|i| i["member_id"] == "runs"));
                spawn(&mut h, "s-waits", "waits", &top, &json!({}));
                spawn(&mut h, "s-asked", "new", &top, &json!({"pool": "claude"}));
                // The first session of `alice` and of the generated `again` has ended, and another
                // one is open: then an older one tells something about the epochs (D6 of #832).
                spawn(
                    &mut h,
                    "s-again",
                    "again",
                    &who(1, 1),
                    &json!({"grants": [{"capability": "team.message", "scope": "*"}]}),
                );
                for (name, first) in [("again", None), ("alice", Some(who(2, 1)))] {
                    let first = first.unwrap_or_else(|| {
                        let p = json!({"swarm_id": BAD, "operation_id": "b-again",
                            "member_id": "again", "intent_id": create_of(&mut h, "again"),
                            "binding": binding("again")});
                        ok(&call(&mut h, "driver", "session.bind", &p))["session"].clone()
                    });
                    let p = json!({"swarm_id": BAD, "session": first, "reason": "exited",
                        "operation_id": format!("exit-{name}")});
                    ok(&call(&mut h, "driver", "session.end", &p));
                }
                let create = json!([{"action": "create", "binding_kind": "paseo", "member_id": "alice",
                    "launch_digest": digest("bb"), "prompt_digest": digest("cc"),
                    "replay_key": "r-alice"}]);
                commit(&mut h, "alice-2", "", None, &create).unwrap();
                let p = json!({"swarm_id": BAD, "operation_id": "b-alice", "member_id": "alice",
                    "intent_id": create_of(&mut h, "alice"), "binding": binding("alice-2")});
                ok(&call(&mut h, "driver", "session.bind", &p));
                // No request gives a generated member another native session yet.
                let sql = "INSERT INTO sessions (session_id, swarm_id, member, epoch, driver, state, suspended, binding)
                     SELECT ?2, swarm_id, member, epoch + 1, driver, 'open', 0, ?3 FROM sessions
                         WHERE swarm_id = ?1 AND member = 'again'";
                let native = binding("again-2").to_string().into_bytes();
                let new = (BAD, id("sess", BAD, 9), native);
                assert_eq!(raw(&h).execute(sql, new).unwrap(), 1);
                // What the fixture left waits no longer.
                while leases(&mut h, |_| Some("handed_off")) > 0 {}
                for state in ["uncertain", "lapsed", "dispatching", "queued"] {
                    for (to, from) in [
                        ("top", who(1, 1)),
                        ("bob", who(1, 1)),
                        ("lead", top.clone()),
                    ] {
                        let p = json!({"swarm_id": BAD, "from": from, "to": to, "thread_id": "open",
                            "summary": state, "body": "b", "idempotency_key": format!("{state}-{to}")});
                        ok(&call(&mut h, "driver", "message.send", &p));
                    }
                    let outcome = (state != "dispatching").then_some("uncertain");
                    if state != "queued" {
                        assert_eq!(leases(&mut h, |_| outcome), 3, "{state}");
                    }
                }
                // As the lapse of an idempotent driver leaves it.
                let sql = "UPDATE deliveries SET state = 'queued', lease_open = 0
                     WHERE swarm = ?1 AND state = 'uncertain' AND seq IN
                         (SELECT seq FROM messages WHERE swarm = ?1
                             AND json_extract(CAST(content AS TEXT), '$.summary') = 'lapsed')";
                assert_eq!(raw(&h).execute(sql, [BAD]).unwrap(), 3);
                h
            })
        }

        /// The `create` of `name`, which the driver has leased or leases now.
        fn create_of(h: &mut H, name: &str) -> String {
            intents(h);
            let sql = "SELECT intent_id FROM intents WHERE swarm_id = ?1 AND member_id = ?2
                 AND kind = 'create' AND state = 'dispatching'";
            raw(h).query_row(sql, [BAD, name], |r| r.get(0)).unwrap()
        }

        /// Leases once and reports what `outcome` says.
        fn leases(h: &mut H, outcome: impl Fn(&Value) -> Option<&'static str>) -> usize {
            let r = ok(&call(h, "driver", "driver.lease", &json!({"max": 64})));
            let all = r["leases"].as_array().unwrap();
            for l in all {
                if let Some(kind) = outcome(l) {
                    let p = json!({"delivery_id": l["delivery_id"],
                        "lease_epoch": l["lease_epoch"], "outcome": {"kind": kind}});
                    ok(&call(h, "driver", "driver.report", &p));
                }
            }
            all.len()
        }

        /// The rows that a request which only takes power away may change.
        fn rows(h: &H) -> BTreeSet<String> {
            let db = raw(h);
            let mut all = BTreeSet::new();
            for sql in [
                "SELECT 'intent ' || kind || ' ' || coalesce(member_id, '-') || ' '
                     || coalesce(generation, '-') || ' ' || state || ' ' || coalesce(reason, '-')
                     || ' unknown ' || outcome_unknown || ' for ' || coalesce((SELECT s.member || s.epoch
                         FROM sessions s WHERE s.session_id = expected_session), '-')
                     FROM intents WHERE swarm_id = ?1",
                "SELECT 'delivery ' || d.sender || ' to ' || d.recipient || ' ' || json_extract(CAST(m.content AS TEXT), '$.summary') || d.seq
                     || ': ' || state || ' stranded ' || stranded || ' unknown ' || outcome_unknown
                     FROM deliveries d JOIN messages m USING (swarm, node, seq) WHERE d.swarm = ?1",
                "SELECT 'proposal ' || member_id || ' ' || state FROM proposals WHERE swarm_id = ?1",
                "SELECT 'session ' || member || epoch || ' ended ' || (ended_at IS NOT NULL) || ' '
                     || coalesce(end_reason, '-') || ' replaced ' || (replaced_at IS NOT NULL)
                     FROM sessions WHERE swarm_id = ?1",
                "SELECT 'credential ' || rowid || ' ' || member || ' ' || state || ' '
                     || coalesce(end_cause, '-') FROM credentials WHERE swarm_id = ?1",
                "SELECT 'member ' || member_id || ' ' || generation || ' ' || state || ' '
                     || coalesce(terminated_reason, '-') FROM lineage WHERE swarm_id = ?1",
            ] {
                let mut stmt = db.prepare(sql).unwrap();
                let found = stmt.query_map([BAD], |r| r.get::<_, String>(0)).unwrap();
                all.extend(found.map(Result::unwrap));
            }
            all
        }

        /// What only takes power away.
        const TAKING: [&str; 20] = [
            "end top",
            "end bob",
            "end dora",
            "detach",
            "remove top",
            "remove runs",
            "remove waits",
            "stop_all",
            "revoke bob",
            "principal",
            "one top",
            "one runs",
            "one waits",
            "end again",
            "remove again",
            "one again",
            "drop lead",
            "drop bob",
            "drop alice",
            "unplug",
        ];

        /// A second request after the first, both before the repair: the name of a member that
        /// has ended goes to somebody else, who may bind before the repair (D4 of #813).
        const THEN: [&str; 33] = [
            "one top, name top",
            "one top, name top bound",
            "one top, spawn top",
            "one top, spawn top bound",
            "remove top, name top",
            "remove top, name top bound",
            "remove top, spawn top bound",
            "drop lead, name top",
            "drop lead, name top bound",
            "drop lead, spawn top bound",
            "drop lead, name lead bound",
            "stop_all, name top bound",
            "one waits, name waits bound",
            "one waits, spawn waits bound",
            "one runs, name runs bound",
            "one runs, spawn runs bound",
            "drop bob, name bob",
            "drop bob, name bob bound",
            "drop bob, spawn bob bound",
            "drop alice, name alice",
            "drop alice, name alice bound",
            "one again, name again",
            "one again, name again bound",
            "remove again, spawn again bound",
            "end bob, create bob",
            "end bob, create bob bound",
            "end top, one top",
            "end dora, drop dora",
            "detach, create bob bound",
            // A live child that the policy adopts: also one whose parent has just gone, and one
            // that has not bound yet.
            "one runs, name top",
            "one runs, name waits",
            "end top, name top",
            "end again, swap top",
        ];

        /// The operator's policy without `out` and with `add`, and `plan`.
        fn commit(
            h: &mut H,
            operation: &str,
            out: &str,
            add: Option<&str>,
            plan: &Value,
        ) -> Result<Value, String> {
            let now = call(h, "operator", "policy.get", &json!({"swarm_id": BAD}));
            let Some(now) = now.ok() else {
                return Err(String::from_utf8_lossy(&now.raw).into_owned());
            };
            let mut policy = now["policy"].clone();
            let members = policy["members"].as_array_mut().unwrap();
            members.retain(|m| m["member_id"] != out);
            if out == "lead" {
                policy["orchestrator_member_id"] = json!("alice");
            }
            let members = policy["members"].as_array_mut().unwrap();
            if let Some(name) = add {
                members.push(json!({"member_id": name, "role_id": "worker", "pool": "codex"}));
            }
            let p = json!({"swarm_id": BAD, "expected_revision": now["revision"],
                "digest": digest("dd"), "policy": policy, "operation_id": operation, "plan": plan});
            // Each try has a grant of its own.
            static GRANTS: std::sync::atomic::AtomicUsize =
                std::sync::atomic::AtomicUsize::new(10_000);
            let n = GRANTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            approve(h, "policy.commit", &p, n);
            answered(&call(h, "operator", "policy.commit", &p))
        }

        fn answered(r: &Response) -> Result<Value, String> {
            match r.code() {
                Some(_) => Err(String::from_utf8_lossy(&r.raw).into_owned()),
                None => Ok(Value::Object(r.ok().unwrap().clone())),
            }
        }

        /// The second request.
        fn then(h: &mut H, what: &str, known: &Value) -> Result<Value, String> {
            // The driver has done what the first request asked for.
            let sql = "UPDATE intents SET state = 'done', settled_at = issued_at
                 WHERE swarm_id = ?1 AND kind IN ('archive', 'cleanup') AND state = 'pending'";
            raw(h).execute(sql, [BAD]).unwrap();
            let mut words = what.split(' ');
            let (how, name) = (words.next().unwrap(), words.next().unwrap());
            let create = json!([{"action": "create", "binding_kind": "paseo", "member_id": name, "launch_digest": digest("bb"),
                "prompt_digest": digest("cc"), "replay_key": "then"}]);
            let done = match how {
                // A live child keeps its session or its `create`.
                "name" => {
                    let sql = "SELECT EXISTS (SELECT 1 FROM sessions WHERE swarm_id = ?1
                             AND member = ?2 AND ended_at IS NULL AND replaced_at IS NULL)
                         OR EXISTS (SELECT 1 FROM intents WHERE swarm_id = ?1 AND member_id = ?2
                             AND kind = 'create'
                             AND state IN ('pending', 'dispatching', 'uncertain'))";
                    let has: bool = raw(h).query_row(sql, [BAD, name], |r| r.get(0)).unwrap();
                    let plan = if has { json!([]) } else { create };
                    commit(h, "then", "", Some(name), &plan)
                }
                // It takes the place of its parent in one commit.
                "swap" => {
                    let archive = json!([{"action": "archive", "member_id": "lead",
                        "replay_key": "then", "expected_session": who(1, 1)}]);
                    commit(h, "then", "lead", Some(name), &archive)
                }
                "create" => commit(h, "then", "", None, &create),
                "spawn" => {
                    let mut last = Err(String::new());
                    for parent in [who(1, 1), who(7, 2)] {
                        let p = json!({"swarm_id": BAD, "operation_id": "then", "parent": parent,
                            "member_id": name, "request_digest": digest("aa"),
                            "grants": [{"capability": "team.message", "scope": "*"}],
                            "launch_digest": digest("bb"), "prompt_digest": digest("cc"),
                            "replay_key": "then", "binding_kind": "paseo", "pool": "codex"});
                        last = answered(&call(h, "driver", "member.spawn", &p));
                        let taken = |e: &String| e.contains("\"member_exists\"");
                        if last.is_ok() || last.as_ref().is_err_and(taken) {
                            break;
                        }
                    }
                    last
                }
                _ => return take(h, what, known),
            };
            // Only the bind was refused before.
            let again = done
                .as_ref()
                .is_err_and(|e| e.contains("operation_conflict"));
            let done = if again { json!({}) } else { done? };
            if words.next().is_none() {
                return Ok(done);
            }
            attach(h, "then-attach");
            call(h, "driver", "driver.intents", &json!({"swarm_id": BAD}));
            let sql = "SELECT coalesce((SELECT intent_id FROM intents WHERE swarm_id = ?1 AND member_id = ?2
                 AND kind = 'create' AND state IN ('dispatching', 'uncertain') ORDER BY seq DESC LIMIT 1), '-')";
            let intent: String = raw(h).query_row(sql, [BAD, name], |r| r.get(0)).unwrap();
            let p = json!({"swarm_id": BAD, "operation_id": "then-bind", "member_id": name,
                "intent_id": intent, "binding": binding(&format!("{name}-2"))});
            answered(&call(h, "driver", "session.bind", &p)).map_err(|e| format!("bind: {e}"))
        }

        fn take(h: &mut H, what: &str, known: &Value) -> Result<Value, String> {
            let top = &known["top"];
            // One operation each: `then` may take something too.
            let mut p =
                json!({"swarm_id": BAD, "operation_id": format!("take {what}").replace(' ', "-")});
            if let Some(name) = what.strip_prefix("drop ") {
                let of = match name {
                    "lead" => who(1, 1),
                    "bob" => who(7, 2),
                    "alice" => known["alice"].clone(),
                    _ => who(5, 1),
                };
                let archive = json!([{"action": "archive", "member_id": name, "replay_key": "drop",
                    "expected_session": of}]);
                let out = commit(h, "take", name, None, &archive);
                // A session that has ended needs none.
                return match out {
                    Err(e) if e.contains("plan_invalid") => {
                        commit(h, "take", name, None, &json!([]))
                    }
                    out => out,
                };
            }
            let (who, method, more) = match what {
                "one top" | "one runs" | "one waits" | "one again" => {
                    let name = what.strip_prefix("one ").unwrap();
                    let actor = if ["top", "again"].contains(&name) {
                        who(1, 1)
                    } else {
                        top.clone()
                    };
                    (
                        "driver",
                        "member.terminate",
                        json!({"scope": "one", "actor": actor, "target_member_id": name}),
                    )
                }
                "unplug" => ("driver", "driver.detach", json!({"end_sessions": false})),
                "principal" => {
                    let id = PrincipalRef::Driver(DRV.parse().unwrap());
                    let done = h.service.revoke_principal(&id);
                    return done.map(|_| json!({})).map_err(|e| e.code().to_string());
                }
                "detach" => ("driver", "driver.detach", json!({"end_sessions": true})),
                "revoke bob" => (
                    "operator",
                    "session.credential.revoke",
                    json!({"session": who(7, 2)}),
                ),
                "stop_all" => ("operator", "member.terminate", json!({"scope": "stop_all"})),
                _ => {
                    let (how, name) = what.split_once(' ').unwrap();
                    if how == "end" {
                        let of = match name {
                            "bob" => who(7, 2),
                            "dora" => who(5, 1),
                            "again" => who(9, 2),
                            _ => top.clone(),
                        };
                        (
                            "driver",
                            "session.end",
                            json!({"session": of, "reason": "lost"}),
                        )
                    } else {
                        (
                            "operator",
                            "member.terminate",
                            json!({"scope": "remove", "target_member_id": name}),
                        )
                    }
                }
            };
            p.as_object_mut()
                .unwrap()
                .extend(more.as_object().unwrap().clone());
            if method == "session.credential.revoke" {
                p.as_object_mut().unwrap().remove("operation_id");
            }
            let r = call(h, who, method, &p);
            match r.code() {
                Some(_) => Err(String::from_utf8_lossy(&r.raw).into_owned()),
                None => Ok(Value::Object(r.ok().unwrap().clone())),
            }
        }

        fn attach(h: &mut H, operation: &str) -> bool {
            let p = json!({"swarm_id": BAD, "worker_generation": 9, "binding_kinds": ["paseo"],
                "operation_id": operation});
            call(h, "driver", "driver.attach", &p).code().is_none()
        }

        /// The open sessions of `top` and `alice`, whose IDs differ from world to world. A
        /// request names them also when a row does not.
        fn known(h: &H) -> Value {
            let of = |name: &str| {
                let sql = "SELECT session_id, epoch FROM sessions WHERE swarm_id = ?1
                     AND member = ?2 AND ended_at IS NULL";
                let read = |r: &rusqlite::Row<'_>| {
                    Ok(json!({"session_id": r.get::<_, String>(0)?, "epoch": r.get::<_, i64>(1)?}))
                };
                raw(h).query_row(sql, [BAD, name], read).unwrap()
            };
            json!({"top": of("top"), "alice": of("alice")})
        }

        /// What goes out afterwards: intents and messages for the driver, an approval, and a
        /// member that comes back to the same native session.
        fn act(h: &mut H) -> BTreeSet<String> {
            let mut out = BTreeSet::new();
            let ids: BTreeMap<String, String> = {
                let db = raw(h);
                let sql = "SELECT d.delivery_id, d.recipient || ' ' || json_extract(CAST(m.content AS TEXT), '$.summary') FROM deliveries d
                     JOIN messages m USING (swarm, node, seq)
                     WHERE d.swarm = ?1 AND json_extract(CAST(m.content AS TEXT), '$.thread_id') = 'open'";
                let mut stmt = db.prepare(sql).unwrap();
                let found = stmt
                    .query_map([BAD], |r| Ok((r.get(0)?, r.get(1)?)))
                    .unwrap();
                found.map(Result::unwrap).collect()
            };
            attach(h, "act");
            // Whose session has power.
            let sessions: Vec<(String, i64, String)> = {
                let db = raw(h);
                let sql = "SELECT session_id, epoch, member FROM sessions WHERE swarm_id = ?1 ORDER BY member, epoch";
                let mut stmt = db.prepare(sql).unwrap();
                let found = stmt
                    .query_map([BAD], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                    .unwrap();
                found.map(Result::unwrap).collect()
            };
            for (id, epoch, member) in sessions {
                let of = json!({"session_id": id, "epoch": epoch});
                for to in ["lead", "bob", "alice"] {
                    let p = json!({"swarm_id": BAD, "from": of, "to": to, "thread_id": "power",
                        "summary": "s", "body": "b", "idempotency_key": format!("power-{id}")});
                    if call(h, "driver", "message.send", &p).code().is_none() {
                        out.insert(format!("sends {member}{epoch}"));
                        break;
                    }
                }
                let p = json!({"swarm_id": BAD, "member_id": member, "session": of,
                    "operation_id": format!("power-{member}{epoch}"), "ttl_ms": 60_000});
                if call(h, "operator", "session.credential.issue", &p)
                    .code()
                    .is_none()
                {
                    out.insert(format!("credential {member}{epoch}"));
                }
            }
            let work = |h: &mut H, out: &mut BTreeSet<String>, when: &str| -> Vec<Value> {
                let mut mine = Vec::new();
                let r = call(h, "driver", "driver.intents", &json!({"swarm_id": BAD}));
                if r.code().is_none() {
                    for i in ok(&r)["intents"].as_array().unwrap() {
                        out.insert(format!("{when} intent {} {}", i["kind"], i["member_id"]));
                        if i["kind"] == "archive" {
                            let p = json!({"intent_id": i["intent_id"],
                                "lease_epoch": i["lease_epoch"], "outcome": {"kind": "done"}});
                            call(h, "driver", "driver.intent_report", &p);
                        }
                        mine.push(i.clone());
                    }
                }
                let r = call(h, "driver", "driver.lease", &json!({"max": 64}));
                if r.code().is_none() {
                    for l in ok(&r)["leases"].as_array().unwrap() {
                        if let Some(what) = ids.get(l["delivery_id"].as_str().unwrap()) {
                            out.insert(format!("{when} lease {what}"));
                        }
                        let p = json!({"delivery_id": l["delivery_id"],
                            "lease_epoch": l["lease_epoch"], "outcome": {"kind": "handed_off"}});
                        call(h, "driver", "driver.report", &p);
                    }
                }
                mine
            };
            work(h, &mut out, "first");
            let open = h.service.store().pending_proposals(&BAD.parse().unwrap());
            for (n, p) in open.unwrap_or_default().iter().enumerate() {
                let hex: String = p
                    .proposal_digest
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                let name = p.member_id.to_string();
                let p = json!({"swarm_id": BAD, "proposal_id": p.proposal_id.to_string(),
                    "proposal_digest": format!("sha256:{hex}"), "operation_id": format!("a-{n}")});
                approve(h, "member.approve", &p, 700_usize.saturating_add(n));
                if call(h, "operator", "member.approve", &p).code().is_none() {
                    out.insert(format!("approved {name}"));
                }
            }
            // `bob` and `top` come back.
            let now = call(h, "operator", "policy.get", &json!({"swarm_id": BAD}));
            if now.code().is_none() {
                let now = ok(&now);
                let p = json!({"swarm_id": BAD, "expected_revision": now["revision"],
                    "digest": digest("dd"), "policy": now["policy"], "operation_id": "back",
                    "plan": [{"action": "create", "binding_kind": "paseo", "member_id": "bob", "launch_digest": digest("bb"),
                        "prompt_digest": digest("cc"), "replay_key": "back"}]});
                approve(h, "policy.commit", &p, 800);
                call(h, "operator", "policy.commit", &p);
            }
            let p = json!({"swarm_id": BAD, "operation_id": "back-top", "parent": who(1, 1),
                "member_id": "top", "grants": [], "request_digest": digest("aa"),
                "launch_digest": digest("bb"), "prompt_digest": digest("cc"),
                "replay_key": "back-top", "binding_kind": "paseo", "pool": "codex"});
            call(h, "driver", "member.spawn", &p);
            for i in work(h, &mut out, "second") {
                let name = i["member_id"].as_str().unwrap_or("-").to_owned();
                if i["kind"] == "create" {
                    let p = json!({"swarm_id": BAD, "operation_id": format!("back-{name}"),
                        "member_id": name, "intent_id": i["intent_id"], "binding": binding(&name)});
                    if call(h, "driver", "session.bind", &p).code().is_none() {
                        out.insert(format!("back {name}"));
                    }
                }
            }
            work(h, &mut out, "third");
            for (n, (id, what)) in ids.iter().enumerate() {
                let p = json!({"swarm_id": BAD, "delivery_id": id, "action": "requeue",
                    "accept_duplicate": true, "operation_id": format!("q-{n}")});
                approve(h, "delivery.resolve", &p, 900_usize.saturating_add(n));
                if call(h, "operator", "delivery.resolve", &p).code().is_none() {
                    out.insert(format!("requeue {what}"));
                }
            }
            work(h, &mut out, "fourth");
            out
        }

        /// What a Swarm has when it is served again, before any request; what is left when the
        /// first timer pass has run; and what goes out later.
        #[derive(Debug)]
        struct After {
            start: BTreeSet<String>,
            tick: BTreeSet<String>,
            out: BTreeSet<String>,
            /// What the second request was answered, without what differs by itself.
            then: String,
        }

        /// The parts of `what`.
        fn parts(what: &str) -> (&str, Option<&str>) {
            what.split_once(", ")
                .map_or((what, None), |(first, second)| (first, Some(second)))
        }

        fn code(r: &Result<Value, String>) -> String {
            match r {
                Ok(_) => "ok".into(),
                Err(e) => {
                    let (step, e) = e
                        .strip_prefix("bind: ")
                        .map_or(("", e.as_str()), |e| ("bind ", e));
                    let e: Value = serde_json::from_str(e).unwrap();
                    format!(
                        "{step}{} {}",
                        e["error"]["code"], e["error"]["data"]["reason"]
                    )
                }
            }
        }

        /// `None` when `BAD` is not served.
        fn after(h: H, then: String) -> Option<After> {
            let mut h = h.restart().unwrap();
            if !h.service.is_served(&BAD.parse().unwrap()) {
                return None;
            }
            let start = rows(&h);
            attach(&mut h, "tick");
            h.tick().unwrap();
            let tick = rows(&h);
            let out = act(&mut h);
            Some(After {
                start,
                tick,
                out,
                then,
            })
        }

        /// The same on a sound ledger: both requests at once, both after a start, or the second
        /// one after it.
        fn sound(what: &str, late: usize) -> After {
            let (first, second) = parts(what);
            let mut h = under_way();
            let open = known(&h);
            let again = |h: H| {
                let mut h = h.restart().unwrap();
                attach(&mut h, "late");
                h
            };
            if late == 1 {
                h = again(h);
            }
            take(&mut h, first, &open).unwrap();
            if late == 2 {
                h = again(h);
            }
            let then = second.map_or_else(String::new, |s| code(&then(&mut h, s, &open)));
            after(h, then).unwrap()
        }

        /// One damaged value of one row: "UPDATE table SET column = value WHERE row".
        #[derive(Clone, Debug)]
        struct Damage {
            table: String,
            column: String,
            value: String,
            row: String,
        }

        impl Damage {
            fn of(sql: &str) -> Self {
                let (set, row) = sql.split_once(" WHERE ").unwrap();
                let set = set.strip_prefix("UPDATE ").unwrap();
                let (table, set) = set.split_once(" SET ").unwrap();
                let (column, value) = set.split_once(" = ").unwrap();
                let [table, column, value, row] = [table, column, value, row].map(str::to_owned);
                Damage {
                    table,
                    column,
                    value,
                    row,
                }
            }

            fn is(&self, table: &str, columns: &[&str]) -> bool {
                self.table == table && columns.contains(&self.column.as_str())
            }

            /// Does it and says what takes it back.
            fn put(&self, h: &H) -> String {
                let Damage {
                    table,
                    column,
                    value,
                    row,
                } = self;
                let sql = format!("SELECT quote({column}) FROM {table} WHERE {row}");
                let was: String = raw(h).query_row(&sql, [], |r| r.get(0)).unwrap();
                let id: i64 = raw(h)
                    .query_row(&format!("SELECT rowid FROM {table} WHERE {row}"), [], |r| {
                        r.get(0)
                    })
                    .unwrap();
                let sql = format!("UPDATE {table} SET {column} = {value} WHERE rowid = {id}");
                assert_eq!(raw(h).execute(&sql, []).unwrap(), 1, "{sql}");
                format!(
                    "UPDATE {table} SET {column} = {was} WHERE rowid = {id} AND {column} IS {value}"
                )
            }
        }

        /// A row without what a ruling lets differ.
        fn ruled(row: &str, what: &str) -> Option<String> {
            // A session that the start ends issues no `archive` (Lead #774), nor does one that
            // could not be read (SPEC §14.6).
            if row.starts_with("intent archive ") {
                return None;
            }
            let (what, second) = parts(what);
            // The test itself has reported the intents that end something as done, and an
            // unreadable one stays open; a bind leases the `create` of others too.
            if second.is_some() && row.starts_with("intent cleanup ") {
                return None;
            }
            let row = if second.is_some() && row.starts_with("intent create ") {
                row.replace("failed superseded unknown 1", "over")
                    .replace("failed superseded unknown 0", "over")
                    .replace("cancelled superseded unknown 0", "over")
                    // A start between the lease and a second try to bind makes it uncertain.
                    .replace("dispatching - unknown 0", "leased")
                    .replace("uncertain - unknown 1", "leased")
            } else {
                row.to_owned()
            };
            let mut row = row
                .replace("member_ended", "ended")
                .replace("session_ended", "ended")
                .replace("ancestor_terminated", "ended")
                .replace("parent_removed", "ended")
                .replace(" stop_all", " ended");
            // A delivery that is under way when its driver goes is settled by the timer pass,
            // in a sound Swarm at the request (SPEC §15.11 "After the repair").
            if ["detach", "principal"].contains(&what) && row.contains(" dispatching ") {
                row = row
                    .replace(" dispatching ", " uncertain ")
                    .replace("stranded 0", "stranded 1")
                    .replace("unknown 0", "unknown 1");
            }
            // The lease of a reset may lapse before the start settles it (the same).
            if row.starts_with("intent reset ") && row.contains(" failed ") {
                row = row.replace("unknown 0", "unknown 1");
            }
            Some(row)
        }

        /// The rows of `got` that `want` does not have, and those that it misses.
        fn different(
            what: &str,
            damage: &Damage,
            got: &BTreeSet<String>,
            want: &BTreeSet<String>,
        ) -> Vec<String> {
            let set = |rows: &BTreeSet<String>| -> BTreeSet<String> {
                rows.iter().filter_map(|r| ruled(r, what)).collect()
            };
            let (got, want) = (set(got), set(want));
            let mut out = Vec::new();
            for (side, a, b) in [("has", &got, &want), ("lacks", &want, &got)] {
                for row in a.difference(b) {
                    // Nothing shows the domain of a delivery beside a session or a delivery
                    // that cannot be read, so it is stranded (Lead #737).
                    let other = if side == "has" {
                        row.replace("stranded 1", "stranded 0")
                    } else {
                        row.replace("stranded 0", "stranded 1")
                    };
                    let stranded = row.starts_with("delivery ")
                        && other != *row
                        && b.contains(&other)
                        && ["sessions", "deliveries"].contains(&damage.table.as_str());
                    // What was hidden from the end is left alone when its recipient has a session
                    // again (Lead #784), and reaches no other native session
                    // (`a_new_native_session_gets_no_message_that_may_have_arrived`).
                    let (left, settled) =
                        ("stranded 0 unknown 1", "uncertain stranded 1 unknown 1");
                    let again = what.ends_with("create bob bound")
                        && row.starts_with("delivery lead to bob ")
                        && ["queued", "uncertain"].iter().any(|state| {
                            let left = format!("{state} {left}");
                            let (mine, theirs) = if side == "has" {
                                (left.as_str(), settled)
                            } else {
                                (settled, left.as_str())
                            };
                            row.contains(mine) && b.contains(&row.replace(mine, theirs))
                        });
                    // A session that was over ends once more when the damage hides that.
                    let over = row.starts_with("session ")
                        && row.contains("ended 1")
                        && damage.is("sessions", &["ended_at", "end_reason"]);
                    if !stranded && !again && !over {
                        out.push(format!("{side} {row}"));
                    }
                }
            }
            out
        }

        /// The damaged value says which rows the request is about, so it leaves the session or
        /// the member as it is and nothing shows it afterwards (SPEC §15.11, Lead #732).
        fn not_met(what: &str, damage: &Damage) -> bool {
            match parts(what).0 {
                "detach" => damage.is("sessions", &["driver", "swarm_id"]),
                "principal" => damage.is("sessions", &["driver"]),
                "stop_all" => damage.is("lineage", &["swarm_id"]),
                _ => false,
            }
        }

        /// Whether a start finds `damage`. Another allowed value is no damage that anybody
        /// could see.
        fn found(damage: &Damage) -> bool {
            let h = under_way();
            damage.put(&h);
            h.restart()
                .map_or(true, |h| !h.service.is_served(&BAD.parse().unwrap()))
        }

        /// Does `what` beside `damage`, with or without a start in between, takes the damage
        /// back, and compares the Swarm with a sound one. `sound` has the request at once and
        /// after a start.
        fn repaired(
            what: &str,
            damage: &Damage,
            marked: bool,
            sound: &[After; 3],
        ) -> Result<(), String> {
            let (one, two) = parts(what);
            let case = format!("{what}, marked {marked}, {damage:?}");
            let mut h = under_way();
            let open = known(&h);
            let repair = damage.put(&h);
            if marked {
                let Ok(again) = h.restart() else {
                    // No Swarm has that name.
                    assert_eq!(damage.column, damage_key(&damage.table), "{case}");
                    return Ok(());
                };
                h = again;
                if h.service.is_served(&BAD.parse().unwrap()) {
                    return Ok(());
                }
            }
            let first = take(&mut h, one, &open);
            // The end itself may have met the damage and marked the Swarm.
            let served = h.service.is_served(&BAD.parse().unwrap());
            // The second one follows only an end that went on.
            let second = two
                .filter(|_| first.is_ok())
                .map(|s| then(&mut h, s, &open));
            // A name is refused only where a start would not serve the Swarm (Lead #899).
            let no = |r: &Result<Value, String>| {
                r.as_ref().is_err_and(|e| e.contains("\"corrupt_store\""))
            };
            // A `swap` also ends `lead` and its children, and that alone may be refused past a
            // session that looks lost (SPEC §15.11), whatever name the policy gives.
            let by_the_end = || -> Result<bool, String> {
                let mut twin = under_way();
                let open = known(&twin);
                damage.put(&twin);
                take(&mut twin, one, &open)?;
                Ok(two.is_some_and(|s| s.starts_with("swap "))
                    && no(&then(&mut twin, "drop lead", &open)))
            };
            if names_again(what) && served && second.as_ref().is_some_and(no) && !by_the_end()? {
                let mut twin = under_way();
                let open = known(&twin);
                damage.put(&twin);
                take(&mut twin, one, &open)?;
                if twin
                    .restart()
                    .is_ok_and(|h| h.service.is_served(&BAD.parse().unwrap()))
                {
                    return Err(format!("{case}: refused, and a start finds nothing"));
                }
            }
            if let Err(e) = raw(&h).execute(&repair, []) {
                // The new session took the epoch of the hidden one (S3 of #813).
                if e.to_string()
                    .contains("sessions.swarm_id, sessions.member, sessions.epoch")
                    && what.ends_with("bound")
                    && damage.is("sessions", &["swarm_id", "member", "epoch"])
                {
                    return Ok(());
                }
                // The kernel did not see the damaged intent, and a new one has its number.
                let taken = e.to_string().contains("intents.swarm_id, intents.seq");
                assert!(
                    taken && damage.is("intents", &["seq", "swarm_id"]),
                    "{case}: {e}"
                );
                return Ok(());
            }
            if first.is_err() {
                h = h.restart().unwrap();
                attach(&mut h, "late");
                if let Err(e) = take(&mut h, one, &open) {
                    return Err(format!("{case}: refused after the repair: {e}"));
                }
            } else if not_met(what, damage) {
                return Ok(());
            }
            // Refused: the same request after the repair and a start.
            let order = match &second {
                _ if first.is_err() => 1,
                Some(Err(_)) => 2,
                _ => 0,
            };
            let mut answer = second.as_ref().map_or_else(String::new, code);
            if let Some(s) = two.filter(|_| order > 0) {
                if order == 2 {
                    h = h.restart().unwrap();
                    if !h.service.is_served(&BAD.parse().unwrap()) {
                        return Err(format!("{case}: not served after the repair"));
                    }
                    attach(&mut h, "late");
                }
                answer = code(&then(&mut h, s, &open));
            }
            let want = &sound[order];
            let Some(got) = after(h, answer) else {
                return Err(format!("{case}: not served after the repair"));
            };
            // `stop_all` passes over a member whose row says that it is over (N1 of #936, for
            // DAMAGE-CONTAIN-4). It is no way to it that the name was given meanwhile.
            if one == "stop_all"
                && damage.is("lineage", &["state"])
                && damage.value == "'terminated'"
                && !second.as_ref().is_some_and(Result::is_ok)
            {
                return Ok(());
            }
            let start = different(what, damage, &got.start, &want.start);
            let tick = different(what, damage, &got.tick, &want.tick);
            let out: Vec<_> = got
                .out
                .difference(&want.out)
                .filter(|o| {
                    two.is_none()
                        || !(o.contains("intent \"archive") || o.contains("intent \"cleanup"))
                })
                .collect();
            // What nobody works on any more is settled by the timer pass.
            let start = if tick.is_empty() && (two.is_some() || what == "unplug") {
                Vec::new()
            } else {
                start
            };
            let same = start.is_empty() && tick.is_empty() && out.is_empty();
            // A bind that was refused beside the damage lost its lease with the start, so that
            // member has no session yet. Only what goes out counts then.
            let unbound = order == 2 && got.then.starts_with("bind ") && out.is_empty();
            if same && got.then == want.then || unbound || !found(damage) {
                return Ok(());
            }
            Err(format!(
                "{case}: order {order}, start {start:?}, tick {tick:?}, goes out {out:?}, then {} for {}",
                got.then, want.then
            ))
        }

        /// The ledger goes to the native host by `swarm downgrade`, which opens it itself: no
        /// kernel has started since the last request. Then the first start, and the switch
        /// back, which binds every member of the policy to a new native session.
        fn handed_back(mut h: H, case: &str) -> Result<BTreeSet<String>, String> {
            use super::handed_back::{stored, switch_back};
            use std::sync::Arc;
            use swarm_kernel_server::{OfflineRequest, Service};
            use swarm_kernel_testkit::fakes::{Failpoints, SeededRandom};
            let n = |sql: &str| -> i64 { raw(&h).query_row(sql, [BAD], |r| r.get(0)).unwrap() };
            let of = |what: &str| {
                n(&format!(
                    "SELECT {what} FROM swarm_authority JOIN paseo_swarms USING (swarm_id)
 WHERE swarm_id = ?1"
                ))
            };
            let p = json!({"swarm_id": BAD, "operation_id": "offline", "native_mode": "off",
                "expected_mode_revision": of("mode_revision"),
                "expected_policy_revision": n("SELECT revision FROM policies WHERE swarm_id = ?1"),
                "expected_lineage_revision": of("lineage_revision"),
                "expected_placement_revision": of("placement_revision"),
                "expected_driver_epoch": of("driver_epoch")});
            let request = OfflineRequest {
                operator: OP.parse().unwrap(),
                params: serde_json::from_value(p).unwrap(),
                request_digest: [1; 32],
            };
            let faults = Arc::new(Failpoints::new());
            let store = SqliteStore::open(h.service.store().dir().unwrap(), faults.clone());
            let random = Arc::new(SeededRandom::new(77));
            let config = *h.service.config();
            let mut off =
                Service::new(store.unwrap(), h.clock.clone(), random, faults, config).unwrap();
            let r = swarm_kernel_testkit::harness::offline_downgrade(&mut off, &request, 1);
            drop(off);
            r.map_err(|e| format!("{case}: the hand-back is refused: {e:?}"))?;
            let left = |h: &H, sql: &str| -> Vec<String> {
                let db = raw(h);
                let mut stmt = db.prepare(sql).unwrap();
                let rows = stmt.query_map([BAD], |r| r.get(0)).unwrap();
                rows.map(Result::unwrap).collect()
            };
            let open = "SELECT member || ' ' || epoch FROM sessions WHERE swarm_id = ?1
                 AND ended_at IS NULL AND replaced_at IS NULL";
            let bound = "SELECT recipient || ' ' || state FROM deliveries WHERE swarm = ?1
                 AND state IN ('queued', 'dispatching', 'uncertain') AND stranded = 0
                 AND domain_handle IS NOT NULL";
            let live = "SELECT member FROM credentials WHERE swarm_id = ?1 AND state = 'live'";
            let check = |h: &H, when: &str| {
                for (what, sql) in [("session", open), ("delivery", bound), ("credential", live)] {
                    let all = left(h, sql);
                    if !all.is_empty() {
                        return Err(format!("{case}: {when}: {what} left {all:?}"));
                    }
                }
                Ok(())
            };
            check(&h, "hand-back")?;
            h = h.restart().unwrap();
            if !h.service.is_served(&BAD.parse().unwrap()) {
                return Err(format!("{case}: not served after the hand-back"));
            }
            check(&h, "start")?;
            let revoked = format!("SELECT revoked FROM principals WHERE principal_id = '{DRV}'");
            if raw(&h).query_row(&revoked, [], |r| r.get(0)).unwrap() {
                // Nobody is left to bind a session to.
                return Ok(BTreeSet::new());
            }
            h.clock.advance(1_000);
            let resulting = stored(&mut h);
            let bindings: Vec<Value> = (resulting.members.iter())
                .map(|m| {
                    let id = m.member_id.0.to_string();
                    json!({"member_id": id, "driver_id": DRV,
                        "binding": binding(&format!("{id}-new"))})
                })
                .collect();
            switch_back(&mut h, &resulting, &json!([]), &json!(bindings));
            h = h.restart().unwrap();
            if !h.service.is_served(&BAD.parse().unwrap()) {
                return Err(format!("{case}: not served after the return"));
            }
            attach(&mut h, "tick");
            h.tick().unwrap();
            Ok(act(&mut h))
        }

        /// What an end passed over is over too when the ledger is repaired and handed back
        /// before any start could settle it: every session ends, every delivery that was given
        /// to a driver is stranded, and after the return nothing more goes out than in a
        /// sound Swarm. One value of each column of each row for each request; for the options
        /// see `an_end_beside_any_damage_is_settled_after_the_repair`.
        #[allow(clippy::arithmetic_side_effects)] // As in a `#[test]` function.
        fn a_hand_back_before_the_first_start_leaves_nothing(p: Part) {
            let tables = [("sessions", "swarm_id"), ("deliveries", "swarm")];
            let mut values = VALUES.to_vec();
            values.extend(["-1", "0", "5", "''"]);
            let mut places: BTreeMap<(String, String, String), Vec<Damage>> = BTreeMap::new();
            for sql in every_damage(&under_way(), &tables, &values) {
                let d = Damage::of(&sql);
                let place = (d.table.clone(), d.column.clone(), d.row.clone());
                places.entry(place).or_default().push(d);
            }
            let every = std::env::var("VERIFIER_ALL").is_ok();
            let mut cases = Vec::new();
            for (p, values) in places.values().enumerate() {
                for (n, what) in TAKING.into_iter().enumerate() {
                    let one = p.wrapping_add(n.wrapping_mul(3));
                    for (v, d) in values.iter().enumerate() {
                        let none = d.is("sessions", &["epoch"]) && ["0", "-1"].contains(&&*d.value);
                        if every || none || v == one % values.len() {
                            cases.push((what, d.clone()));
                        }
                    }
                }
            }
            let all = cases.len();
            assert!(all > 5_000, "{all}");
            let part = std::env::var("VERIFIER_PART").unwrap_or_else(|_| "0/61".into());
            let (first, of) = part.split_once('/').unwrap();
            let (first, of): (usize, usize) = (first.parse().unwrap(), of.parse().unwrap());
            let cases = p.take(cases.into_iter().skip(first).step_by(of).collect());
            let whats: BTreeSet<&str> = cases.iter().map(|c| c.0).collect();
            let sound: BTreeMap<_, _> = whats
                .iter()
                .map(|what| {
                    let mut h = under_way();
                    let open = known(&h);
                    take(&mut h, what, &open).unwrap();
                    (*what, handed_back(h, what).unwrap())
                })
                .collect();
            let went_on = std::sync::atomic::AtomicUsize::new(0);
            let failed = sweep(&cases, |(what, damage)| {
                let case = format!("{what}, {damage:?}");
                let mut h = under_way();
                let open = known(&h);
                let repair = damage.put(&h);
                if take(&mut h, what, &open).is_err() {
                    // Nothing was passed over.
                    return Ok(());
                }
                raw(&h).execute(&repair, []).unwrap();
                went_on.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let got = handed_back(h, &case)?;
                let more: Vec<_> = got.difference(&sound[what]).collect();
                if more.is_empty() {
                    return Ok(());
                }
                Err(format!("{case}: goes out {more:?}"))
            });
            let went_on = went_on.into_inner();
            println!("{went_on} of {} went on, {all} in all", cases.len());
            assert!(went_on > 0);
            assert!(
                failed.is_empty(),
                "{} of {}: {failed:#?}",
                failed.len(),
                cases.len()
            );
        }

        in_parts!(a_hand_back_before_the_first_start_leaves_nothing: part_0 part_1 part_2);

        /// The column that says to which Swarm a row belongs.
        fn damage_key(table: &str) -> &'static str {
            if table == "deliveries" {
                "swarm"
            } else {
                "swarm_id"
            }
        }

        /// Every damage of the rows that such a request may pass over, one value of each
        /// column of each row for each request. `VERIFIER_ALL` takes all values, and
        /// `VERIFIER_PART=n/of`, `VERIFIER_WHAT` (a part of the requests' names) and
        /// `VERIFIER_DAMAGE` (a part of "table column") choose the cases.
        #[allow(clippy::arithmetic_side_effects)] // As in a `#[test]` function.
        fn an_end_beside_any_damage_is_settled_after_the_repair(p: Part) {
            let tables = [
                ("sessions", "swarm_id"),
                ("intents", "swarm_id"),
                ("deliveries", "swarm"),
                ("proposals", "swarm_id"),
                ("lineage", "swarm_id"),
            ];
            let mut values = VALUES.to_vec();
            values.extend(["-1", "0", "5", "''"]);
            let mut places: BTreeMap<(String, String, String), Vec<Damage>> = BTreeMap::new();
            // Of the other words of a state, those that say that a waiting row is over.
            let states = other_states(&under_way()).into_iter();
            let states = states.filter(|s| s.1 && !s.2).map(|s| s.3);
            for sql in every_damage(&under_way(), &tables, &values)
                .into_iter()
                .chain(states)
            {
                let d = Damage::of(&sql);
                let place = (d.table.clone(), d.column.clone(), d.row.clone());
                places.entry(place).or_default().push(d);
            }
            let every = std::env::var("VERIFIER_ALL").is_ok();
            let mut cases = Vec::new();
            for (p, values) in places.values().enumerate() {
                for (n, what) in TAKING.into_iter().chain(THEN).enumerate() {
                    if std::env::var("VERIFIER_WHAT").is_ok_and(|w| !what.contains(&w)) {
                        continue;
                    }
                    for marked in [false, true] {
                        // Only an end goes on in a marked Swarm.
                        if marked && every && what.contains(", ") {
                            continue;
                        }
                        let one = p
                            .wrapping_add(n.wrapping_mul(3))
                            .wrapping_add(usize::from(marked));
                        for (v, d) in values.iter().enumerate() {
                            if every || v == one % values.len() {
                                cases.push((what, d.clone(), marked));
                            }
                        }
                    }
                }
            }
            if let Ok(only) = std::env::var("VERIFIER_DAMAGE") {
                cases.retain(|(_, d, _)| format!("{} {}", d.table, d.column).contains(&only));
            }
            assert!(
                ["VERIFIER_WHAT", "VERIFIER_DAMAGE"]
                    .map(std::env::var)
                    .iter()
                    .any(Result::is_ok)
                    || cases.len() > 38_000,
                "{}",
                cases.len()
            );
            let part = std::env::var("VERIFIER_PART").unwrap_or_else(|_| "0/331".into());
            let (first, of) = part.split_once('/').unwrap();
            let (first, of): (usize, usize) = (first.parse().unwrap(), of.parse().unwrap());
            let cases = p.take(cases.into_iter().skip(first).step_by(of).collect());
            settled(&cases);
        }

        in_parts!(an_end_beside_any_damage_is_settled_after_the_repair: part_0 part_1 part_2 part_3);

        fn settled(cases: &[(&str, Damage, bool)]) {
            let whats: BTreeSet<&str> = cases.iter().map(|c| c.0).collect();
            let sound: BTreeMap<_, _> = whats
                .iter()
                .map(|w| (*w, [0, 1, 2].map(|late| sound(w, late))))
                .collect();
            // Nothing is in the operator's way in a sound Swarm, and no agent gets a used name.
            for (what, after) in &sound {
                let right = match parts(what).1 {
                    Some(s) if s.starts_with("name ") || s.starts_with("swap ") => "ok",
                    Some(s) if s.starts_with("spawn ") => "\"conflict\" \"member_exists\"",
                    _ => continue,
                };
                let got = after.each_ref().map(|a| a.then.as_str());
                assert_eq!(got, [right; 3], "{what}");
            }
            let failed = sweep(cases, |(what, damage, marked)| {
                repaired(what, damage, *marked, &sound[what])
            });
            assert!(
                failed.is_empty(),
                "{} of {}: {failed:#?}",
                failed.len(),
                cases.len()
            );
        }

        /// A delivery of `BAD` by its recipient and what the world says of it.
        fn delivery(to: &str, state: &str) -> String {
            format!(
                "swarm = '{BAD}' AND recipient = '{to}' AND seq IN (SELECT seq FROM messages
                     WHERE swarm = '{BAD}'
                         AND json_extract(CAST(content AS TEXT), '$.summary') = '{state}')"
            )
        }

        fn named(table: &str, column: &str, value: &str, row: &str) -> Damage {
            let [table, column, value, row] = [table, column, value, row].map(str::to_owned);
            Damage {
                table,
                column,
                value,
                row,
            }
        }

        /// Whether the second request gives the name of a member that has ended, or of a live
        /// child that the policy adopts.
        fn names_again(what: &str) -> bool {
            parts(what).1.is_some_and(|s| {
                ["name ", "spawn ", "swap "]
                    .iter()
                    .any(|h| s.starts_with(h))
            })
        }

        /// A message that may have arrived is hidden from the end of its recipient's session,
        /// and the recipient has a new session before the repair, so the start leaves it alone
        /// (Lead #784). It goes to the native session that may have it already, whose driver
        /// knows it again, and to no other one.
        #[test]
        fn a_new_native_session_gets_no_message_that_may_have_arrived() {
            for (summary, hidden, same) in ["lapsed", "uncertain"].into_iter().flat_map(|s| {
                [
                    (s, false, false),
                    (s, false, true),
                    (s, true, false),
                    (s, true, true),
                ]
            }) {
                let case = format!("{summary}, hidden {hidden}, same {same}");
                let mut h = under_way();
                let row = delivery("bob", summary);
                let read = |h: &H, what: &str| -> String {
                    let sql = format!("SELECT CAST({what} AS TEXT) FROM deliveries WHERE {row}");
                    raw(h).query_row(&sql, [], |r| r.get(0)).unwrap()
                };
                let old: String = raw(&h)
                        .query_row(
                            "SELECT CAST(binding AS TEXT) FROM sessions WHERE swarm_id = ?1 AND member = 'bob'
                                 AND ended_at IS NULL AND replaced_at IS NULL",
                            [BAD],
                            |r| r.get(0),
                        )
                        .unwrap();
                let repair = hidden.then(|| named("deliveries", "recipient", "'x'", &row).put(&h));
                let open = known(&h);
                take(&mut h, "end bob", &open).unwrap();
                then(&mut h, "create bob", &open).unwrap();
                attach(&mut h, "again");
                let intent = intents(&mut h)
                    .into_iter()
                    .find(|i| i["member_id"] == "bob" && i["kind"] == "create")
                    .unwrap();
                let native: Value = if same {
                    serde_json::from_str(&old).unwrap()
                } else {
                    binding("bob-2")
                };
                let p = json!({"swarm_id": BAD, "operation_id": "again-bind",
                        "member_id": "bob", "intent_id": intent["intent_id"],
                        "binding": native});
                ok(&call(&mut h, "driver", "session.bind", &p));
                if let Some(repair) = repair {
                    raw(&h).execute(&repair, []).unwrap();
                }
                let mut h = h.restart().unwrap();
                assert!(h.service.is_served(&BAD.parse().unwrap()), "{case}");
                let state = "state || ' ' || stranded || ' ' || outcome_unknown";
                let want = match (hidden, summary) {
                    (true, "lapsed") => "queued 0 1",
                    (true, _) => "uncertain 0 1",
                    _ => "uncertain 1 1",
                };
                assert_eq!(read(&h, state), want, "{case}");
                attach(&mut h, "work");
                if summary == "uncertain" {
                    // Only the operator can send it again.
                    let p = json!({"swarm_id": BAD, "delivery_id": read(&h, "delivery_id"),
                            "action": "requeue", "accept_duplicate": true, "operation_id": "send"});
                    approve(&mut h, "delivery.resolve", &p, 600);
                    let r = call(&mut h, "operator", "delivery.resolve", &p);
                    let said = String::from_utf8_lossy(&r.raw).into_owned();
                    assert_eq!(r.code().is_none(), hidden && same, "{case}: {said}");
                    assert!(
                        hidden && same || said.contains("owner_changed"),
                        "{case}: {said}"
                    );
                }
                let mut others = 0;
                while leases(&mut h, |_| Some("handed_off")) > 0 {
                    others += 1;
                }
                assert!(others > 0, "{case}: the driver got nothing at all");
                // The first lease strands what belongs to another native session.
                let want = match (hidden, same, summary) {
                    (true, true, _) => "handed_off 0 1",
                    (true, _, "uncertain") => "uncertain 0 1",
                    _ => "uncertain 1 1",
                };
                assert_eq!(read(&h, state), want, "{case}");
            }
        }

        /// A session that does not say whose it is has no power after its member has ended and
        /// somebody else has the name, whoever ended the member (D4 of #813), nor has one whose
        /// epoch cannot be read (D6 of #832).
        fn a_name_given_again_gives_nothing_to_the_first_session(p: Part) {
            let mut cases = Vec::new();
            for what in THEN.into_iter().filter(|w| names_again(w)) {
                let name = parts(what).1.unwrap().split(' ').nth(1).unwrap();
                if ["waits", "runs"].contains(&name) {
                    continue;
                }
                let of = format!("swarm_id = '{BAD}' AND member = '{name}' AND ended_at IS NULL");
                for (column, value) in [
                    ("member", "''"),
                    ("swarm_id", "''"),
                    ("epoch", "0"),
                    ("epoch", "-1"),
                ] {
                    cases.push((what, named("sessions", column, value, &of), false));
                }
            }
            assert_eq!(cases.len(), 92);
            settled(&p.take(cases));
        }

        in_parts!(a_name_given_again_gives_nothing_to_the_first_session: part_0 part_1 part_2);

        /// A row that waits looks as if it were over, because its state has another word. What it
        /// stands for does not come back with the repair when the operator has given the name
        /// again (#936). The standing test takes one word for each row and the requests that a
        /// kernel failed which went by the word; `VERIFIER_ALL` takes everything, and
        /// `VERIFIER_PART=n/of` and `VERIFIER_WHAT` choose the cases.
        #[allow(clippy::arithmetic_side_effects)] // As in a `#[test]` function.
        fn a_row_that_only_looks_over_is_settled_after_the_repair(p: Part) {
            const FAILED: [&str; 7] = [
                "one top, name top bound",
                "remove top, name top",
                "remove top, name top bound",
                "drop lead, name top",
                "drop lead, name lead bound",
                "stop_all, name top bound",
                "one runs, name waits",
            ];
            let every = std::env::var("VERIFIER_ALL").is_ok();
            let mut rows: BTreeMap<(&str, String), Vec<Damage>> = BTreeMap::new();
            for (table, waited, waits, sql) in other_states(&under_way()) {
                if waited && !waits {
                    let d = Damage::of(&sql);
                    rows.entry((table, d.row.clone())).or_default().push(d);
                }
            }
            let mut cases = Vec::new();
            for (r, ((table, _), words)) in rows.iter().enumerate() {
                let whats = THEN.into_iter().filter(|w| names_again(w));
                for (n, what) in whats.enumerate() {
                    for (w, d) in words.iter().enumerate() {
                        let one = w == r.wrapping_add(n) % words.len();
                        if every || one && FAILED.contains(&what) && *table != "deliveries" {
                            cases.push((what, d.clone(), false));
                        }
                    }
                }
            }
            if let Ok(w) = std::env::var("VERIFIER_WHAT") {
                cases.retain(|(what, d, _)| format!("{what}, {}", d.table).contains(&w));
            }
            println!("{} cases", cases.len());
            let part = std::env::var("VERIFIER_PART").unwrap_or_else(|_| "0/1".into());
            let (first, of) = part.split_once('/').unwrap();
            let (first, of): (usize, usize) = (first.parse().unwrap(), of.parse().unwrap());
            let cases = p.take(cases.into_iter().skip(first).step_by(of).collect());
            settled(&cases);
        }

        in_parts!(a_row_that_only_looks_over_is_settled_after_the_repair: part_0 part_1);

        /// The kinds of rows that an end passes over, each by a case of its own.
        fn what_an_end_passed_over_is_settled_after_the_repair(p: Part) {
            let mut cases = Vec::new();
            let mut add = |whats: &[&'static str], d: &Damage| {
                for what in whats {
                    cases.extend([false, true].map(|marked| (*what, d.clone(), marked)));
                }
            };
            let of =
                |m: &str| format!("swarm_id = '{BAD}' AND member = '{m}' AND ended_at IS NULL");
            // The session does not say whose it is (D1 of #760).
            add(
                &["end bob", "detach"],
                &named("sessions", "member", "''", &of("bob")),
            );
            add(
                &["end top", "remove top"],
                &named("sessions", "member", "''", &of("top")),
            );
            // The delivery itself cannot be read (D3).
            for state in ["uncertain", "lapsed", "dispatching", "queued"] {
                for (to, whats) in [
                    ("bob", &["end bob", "detach", "principal"][..]),
                    ("top", &["end top", "remove top", "stop_all"]),
                    // From a member that ends.
                    ("lead", &["remove top", "stop_all"]),
                ] {
                    add(
                        whats,
                        &named("deliveries", "lease_open", "7", &delivery(to, state)),
                    );
                }
            }
            // The `create` of a member that ends (D2), and the reset of a session.
            let of = |m: &str| {
                format!("swarm_id = '{BAD}' AND member_id = '{m}' AND kind IN ('create', 'reset')")
            };
            for (m, whats) in [
                ("waits", &["remove waits", "remove top", "stop_all"][..]),
                ("runs", &["remove runs", "remove top", "stop_all"]),
                ("dora", &["end dora", "detach", "principal"]),
            ] {
                add(whats, &named("intents", "origin", "'x'", &of(m)));
                add(whats, &named("intents", "launch_digest", "x'00'", &of(m)));
            }
            // The proposal of a parent that ends.
            let of = |m: &str| format!("swarm_id = '{BAD}' AND member_id = '{m}'");
            add(
                &["remove top", "stop_all"],
                &named("proposals", "grants", "x'7b'", &of("new")),
            );
            // A child that did not look like one, and a member that ended under another name
            // (Lead #774).
            for m in ["waits", "runs"] {
                add(
                    &["remove top"],
                    &named("lineage", "parent_member_id", "'5'", &of(m)),
                );
            }
            add(
                &["stop_all"],
                &named("lineage", "member_id", "'x'", &of("top")),
            );
            settled(&p.take(cases));
        }

        in_parts!(what_an_end_passed_over_is_settled_after_the_repair: part_0 part_1);

        /// A start changes nothing in a sound Swarm, whatever was ended there before.
        #[test]
        fn a_start_leaves_a_sound_swarm_as_it_is() {
            let same = |case: &str, h: H| {
                let before = rows(&h);
                let mut h = h.restart().unwrap();
                assert!(h.service.take_notes().is_empty(), "{case}");
                assert_eq!(rows(&h), before, "{case}");
            };
            same("nothing ended", under_way());
            for what in TAKING {
                let mut h = under_way();
                let open = known(&h);
                take(&mut h, what, &open).unwrap();
                same(what, h);
            }
            for world in 0..9 {
                same(
                    &format!("hand-back {world}"),
                    super::handed_back::left_over(world).1,
                );
            }
        }

        /// No end finds a session lost where none is: not in the worlds that a hand-back leaves,
        /// in which an open session can be that of an earlier holder.
        #[test]
        fn no_end_is_refused_in_a_sound_swarm() {
            for world in 0..9 {
                for how in ["one", "parent", "itself", "remove", "stop_all"] {
                    let (name, mut h) = super::handed_back::left_over(world);
                    assert!(attach(&mut h, "sound-attach"));
                    let generated: bool = raw(&h)
                        .query_row(
                            "SELECT EXISTS (SELECT 1 FROM lineage WHERE swarm_id = ?1
                                 AND member_id = ?2 AND state <> 'terminated')",
                            [BAD, name],
                            |r| r.get(0),
                        )
                        .unwrap();
                    let open = |h: &H, of: &str| -> Option<Value> {
                        let sql = "SELECT session_id, epoch FROM sessions WHERE swarm_id = ?1
                             AND member = ?2 AND ended_at IS NULL AND replaced_at IS NULL
                             ORDER BY epoch DESC";
                        let read = |r: &rusqlite::Row<'_>| {
                            Ok(json!({"session_id": r.get::<_, String>(0)?,
                                "epoch": r.get::<_, i64>(1)?}))
                        };
                        raw(h).query_row(sql, [BAD, of], read).ok()
                    };
                    let out = match (how, generated) {
                        ("itself", false) => name,
                        ("parent", true) => "lead",
                        ("itself", true) | ("parent", false) => continue,
                        _ => "",
                    };
                    let case = format!("{world} {name} {how}");
                    let r = if out.is_empty() {
                        let mut p = json!({"swarm_id": BAD, "scope": how, "operation_id": "sound"});
                        if how != "stop_all" {
                            p["target_member_id"] = json!(name);
                        }
                        if how == "one" {
                            p["actor"] = open(&h, "lead").unwrap();
                        }
                        let who = if how == "one" { "driver" } else { "operator" };
                        answered(&call(&mut h, who, "member.terminate", &p))
                    } else {
                        let archive = open(&h, out).map(|s| {
                            json!({"action": "archive", "member_id": out, "replay_key": "sound",
                                "expected_session": s})
                        });
                        let archive: Vec<Value> = archive.into_iter().collect();
                        commit(&mut h, "sound", out, None, &json!(archive))
                    };
                    // `bob` is configured, so these scopes do not end him.
                    let ends = generated || !["one", "remove"].contains(&how);
                    assert!(!ends || r.is_ok(), "{case}: {r:?}");
                    let refused = r.as_ref().err().is_some_and(|e| e.contains("corrupt"));
                    assert!(!refused, "{case}: {r:?}");
                    assert!(h.service.is_served(&BAD.parse().unwrap()), "{case}");
                    let notes = h.service.take_notes();
                    assert!(notes.is_empty(), "{case}: {notes:?}");
                }
            }
        }

        /// The lost session of somebody else stops no end of a member that has its own session,
        /// or that never had one, and marks nothing (SPEC §15.11 "Only `remove` and `stop_all`").
        #[test]
        fn a_lost_session_of_another_member_stops_no_end() {
            // Neither row can be that of `waits`, who never bound, though the second names it.
            for lost in ["member = ''", "member = 'waits', swarm_id = 'x'"] {
                for what in ["one top", "one waits", "drop alice"] {
                    let mut h = under_way();
                    let open = known(&h);
                    // A live credential without its session row marks the Swarm by itself.
                    let sql = "DELETE FROM credentials WHERE swarm_id = ?1 AND member = 'gen'";
                    assert_eq!(raw(&h).execute(sql, [BAD]).unwrap(), 1);
                    let sql = format!(
                        "UPDATE sessions SET {lost} WHERE swarm_id = '{BAD}' AND member = 'gen'"
                    );
                    assert_eq!(raw(&h).execute(&sql, []).unwrap(), 1);
                    let r = take(&mut h, what, &open);
                    assert!(r.is_ok(), "{lost}, {what}: {r:?}");
                    assert!(h.service.is_served(&BAD.parse().unwrap()), "{lost}, {what}");
                }
            }
        }

        /// Every session that is left over ends, and the log names each, because no `archive`
        /// stops its agent (Lead #774). One start is enough.
        #[test]
        fn each_session_that_is_left_over_is_named() {
            let mut h = under_way();
            let open = known(&h);
            let sessions = [
                ("top", open["top"]["session_id"].clone()),
                ("gen", who(6, 1)["session_id"].clone()),
            ];
            let member = |h: &H, name: &str, id: &Value, to: &str| {
                let id = id.as_str().unwrap();
                let sql = format!(
                    "UPDATE sessions SET member = '{to}' WHERE session_id = '{id}'
                         AND member IN ('{name}', '?{name}')"
                );
                assert_eq!(raw(h).execute(&sql, []).unwrap(), 1, "{name}");
            };
            for (name, id) in &sessions {
                member(&h, name, id, &format!("?{name}"));
            }
            take(&mut h, "stop_all", &open).unwrap();
            for (name, id) in &sessions {
                member(&h, name, id, name);
            }
            let mut h = h.restart().unwrap();
            let notes = h.service.take_notes();
            assert_eq!(notes.len(), 3, "{notes:?}");
            assert!(notes[0].contains("sessions 2"), "{notes:?}");
            for (name, id) in &sessions {
                let of = format!("the session {} of {name} ended", id.as_str().unwrap());
                let named = notes.iter().any(|n| n.contains(BAD) && n.contains(&of));
                assert!(named, "{of}: {notes:?}");
                let open = format!("session {name}1 ended 0");
                assert!(!rows(&h).iter().any(|r| r.starts_with(&open)), "{open}");
            }
            let before = rows(&h);
            let mut h = h.restart().unwrap();
            assert!(h.service.take_notes().is_empty());
            assert_eq!(rows(&h), before);
        }

        /// The native host owns the sessions of a Swarm that was handed back (SPEC §14.9), so
        /// a start settles nothing there, also when the rows look like something left over.
        #[test]
        fn a_start_settles_nothing_in_a_native_swarm() {
            let h = super::gains::returned();
            // As a kernel before HANDED-BACK-SESSIONS left it: with its sessions open.
            let open = "UPDATE sessions SET state = 'open', ended_at = NULL, end_reason = NULL
                 WHERE end_reason = 'authority_changed'";
            assert!(raw(&h).execute(open, []).unwrap() > 0);
            let ended = raw(&h).execute(
                "UPDATE lineage SET state = 'terminated', terminated_reason = 'removed',
                     terminated_at = (SELECT max(committed_at) + 1 FROM paseo_swarm_transitions),
                     terminated_by = 'x'
                 WHERE swarm_id = ?1 AND member_id = 'gen' AND state = 'active'",
                [BAD],
            );
            assert_eq!(ended.unwrap(), 1);
            let before = rows(&h);
            assert!(
                before.iter().any(|r| r.starts_with("session gen1 ended 0")),
                "{before:#?}"
            );
            let mut h = h.restart().unwrap();
            assert!(h.service.is_served(&BAD.parse().unwrap()));
            assert!(h.service.take_notes().is_empty());
            assert_eq!(rows(&h), before);
        }
    }
}
