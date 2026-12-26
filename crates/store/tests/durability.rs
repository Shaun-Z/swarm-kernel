//! Durability of the SQLite store (P1-7, verification checklist P1-7-checklist.md):
//! opening rules, the crash-point matrix with a reopen after every injected failure,
//! loss of a response after commit, retention, and real SIGKILL runs.

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::sync::Arc;

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::lineage::{LifecycleStore as _, LifecycleWrite, LineageState};
    use swarm_kernel_core::traits::{
        AuthorityStore as _, FaultInjector, InjectedFault, LedgerStore, NoFaults, StoreError,
        WallMs,
    };
    use swarm_kernel_server::service::AFTER_COMMIT;
    use swarm_kernel_store::{DB_FILE, OpenError, SCHEMA_VERSION, SqliteStore, points};
    use swarm_kernel_testkit::backend::{DirGuard, FixtureStore, temp_store_dir};
    use swarm_kernel_testkit::fakes::Failpoints;
    use swarm_kernel_testkit::harness::{Harness, Response, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const NODE: &str = "node_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const D1: &str = "dlv_0123456789ABCDEFGHJKMNPQRS";
    const D2: &str = "dlv_1123456789ABCDEFGHJKMNPQRS";
    const D3: &str = "dlv_2123456789ABCDEFGHJKMNPQRS";

    fn policy() -> Value {
        json!({"format": 1, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "orchestrator"}, {"role_id": "worker"}],
            "members": [
                {"member_id": "lead", "role_id": "orchestrator", "provider": "claude"},
                {"member_id": "alice", "role_id": "worker", "provider": "codex"},
                {"member_id": "bob", "role_id": "worker", "provider": "codex"},
                {"member_id": "carol", "role_id": "worker", "provider": "codex"}],
            "concurrency": {"per_provider": {"codex": 8}, "expiry_minutes": 30}})
    }

    fn msg(seq: u64, from: &str, to: &str) -> Value {
        json!({"message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": seq},
            "from_member_id": from, "to_member_id": to, "thread_id": "t", "summary": "s",
            "body": "b", "admitted_at_utc_ms": NOW})
    }

    fn dlv(id: &str, seq: u64, state: &str, epoch: u64) -> Value {
        json!({"delivery_id": id, "message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": seq},
            "state": state, "outcome_unknown": false, "lease_epoch": epoch,
            "lease_open": epoch > 0 && state != "queued",
            "lease_holder": if epoch > 0 { json!("driver") } else { Value::Null },
            "expires_at_utc_ms": NOW + 1_800_000})
    }

    fn fixture() -> Value {
        json!({
            "attached": true, "policy": policy(), "policy_revision": 1,
            "principals": {
                "operator": {"kind": "operator", "id": "op_0123456789ABCDEFGHJKMNPQRS", "scopes": [SWARM], "capabilities": ["ext.paseo"]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "capabilities": ["ack", "lifecycle"]}},
            "sessions": [
                {"member_id": "alice", "session_id": "sess_0123456789ABCDEFGHJKMNPQRS", "epoch": 1, "driver_id": DRV},
                {"member_id": "bob", "session_id": "sess_1123456789ABCDEFGHJKMNPQRS", "epoch": 1, "driver_id": DRV},
                {"member_id": "carol", "session_id": "sess_2123456789ABCDEFGHJKMNPQRS", "epoch": 1, "driver_id": DRV}],
            "messages": [msg(1, "alice", "bob"), msg(2, "carol", "bob"), msg(3, "alice", "carol")],
            "deliveries": [dlv(D1, 1, "queued", 0), dlv(D2, 2, "queued", 0), dlv(D3, 3, "handed_off", 1)],
            "clock": {"now_utc_ms": NOW, "monotonic_ms": 0}
        })
    }

    fn harness() -> H {
        let mut h = H::from_fixture(&fixture()).unwrap();
        // A restart would add it, and the rows are compared across one.
        h.service.store_mut().seed_switches().unwrap();
        h
    }

    /// The host has this Swarm, so a policy needs no approval and an observer may watch.
    fn on_native() -> Value {
        let mut f = fixture();
        f["attached"] = json!(false);
        for of_the_kernel in ["sessions", "messages", "deliveries"] {
            f[of_the_kernel] = json!([]);
        }
        f
    }

    /// The driver leases the work to bind `lead`.
    fn to_bind(h: &mut H) {
        let digest = format!("sha256:{}", "a".repeat(64));
        let intent = json!({"intent_id": INTENT, "kind": "create", "member_id": "lead",
            "origin": "apply", "replay_key": "rk", "launch_digest": digest,
            "prompt_digest": digest});
        h.seed_intents(&json!({"intents": [intent]})).unwrap();
        let d = h.caller("driver").unwrap();
        let work = h.call(&d, "driver.intents", &json!({"swarm_id": SWARM}));
        assert_eq!(work.code(), None);
    }

    const INTENT: &str = "int_0123456789ABCDEFGHJKMNPQRS";

    fn send(h: &mut H, from: &str, to: &str, key: &str) -> Response {
        let params = json!({"swarm_id": SWARM, "from": h.session_of(from).unwrap(), "to": to,
            "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": key});
        let d = h.caller("driver").unwrap();
        h.call(&d, "message.send", &params)
    }

    // ------------------------------------------------------------ invariants

    /// Delivery state per id: (state, lease_epoch, outcome_unknown, lease_open).
    type States = BTreeMap<String, (String, i64, bool, bool)>;

    fn states(db: &Path) -> States {
        let c = Connection::open(db).unwrap();
        let mut stmt = c
            .prepare("SELECT delivery_id, state, lease_epoch, outcome_unknown, lease_open FROM deliveries")
            .unwrap();
        stmt.query_map([], |r| {
            Ok((r.get(0)?, (r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect()
    }

    /// Checklist invariants 1–3, 5–8 and 10 from a fresh reader connection; `before`
    /// is the state observed before the crash (state never regresses).
    fn check_invariants(db: &Path, before: Option<&States>) {
        let c = Connection::open(db).unwrap();
        let ok: String = c
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ok, "ok", "integrity");
        let scalar = |sql: &str| -> i64 { c.query_row(sql, [], |r| r.get(0)).unwrap() };
        // 3: messages and deliveries are 1:1.
        assert_eq!(
            scalar("SELECT COUNT(*) FROM messages"),
            scalar("SELECT COUNT(*) FROM deliveries")
        );
        assert_eq!(
            scalar(
                "SELECT COUNT(*) FROM messages m JOIN deliveries d ON m.delivery_id = d.delivery_id
                    AND m.swarm = d.swarm AND m.node = d.node AND m.seq = d.seq"
            ),
            scalar("SELECT COUNT(*) FROM messages")
        );
        // 5: the sequence counter covers every committed origin_seq.
        assert_eq!(
            scalar(
                "SELECT COUNT(*) FROM messages m LEFT JOIN seqs s ON m.swarm = s.swarm
                    AND m.node = s.node WHERE s.last IS NULL OR s.last < m.seq"
            ),
            0
        );
        // 2: queued never holds an open lease; no lease means no holder.
        assert_eq!(
            scalar("SELECT COUNT(*) FROM deliveries WHERE state = 'queued' AND lease_open = 1"),
            0
        );
        assert_eq!(
            scalar(
                "SELECT COUNT(*) FROM deliveries WHERE lease_epoch = 0 AND (lease_open = 1 OR holder IS NOT NULL)"
            ),
            0
        );
        // 8: expired never carries outcome_unknown, except a stranded delivery that
        // its deadline settled (SPEC §15.9: `expired` with `outcome_unknown` kept).
        assert_eq!(
            scalar(
                "SELECT COUNT(*) FROM deliveries WHERE state = 'expired' AND outcome_unknown = 1
                    AND stranded = 0"
            ),
            0
        );
        // 6: idempotency rows point at committed sequence numbers.
        assert_eq!(
            scalar(
                "SELECT COUNT(*) FROM idempotency i LEFT JOIN seqs s ON i.swarm = s.swarm
                    AND i.node = s.node WHERE s.last IS NULL OR s.last < i.seq"
            ),
            0
        );
        // 7: every admission has its audit event (fixture rows were seeded without one).
        assert_eq!(
            scalar(
                "SELECT COUNT(*) FROM idempotency i WHERE NOT EXISTS (SELECT 1 FROM audit a
                    WHERE a.delivery_id = i.delivery_id AND a.kind = 'message.admitted')"
            ),
            0
        );
        // H1-2 (Lead #224 N3): a bind marks the session it supersedes, so an open
        // row below its member's latest epoch is marked replaced, and the latest
        // row never is.
        assert_eq!(
            scalar(
                "SELECT COUNT(*) FROM sessions s
                    WHERE s.ended_at IS NULL AND s.replaced_at IS NULL
                      AND s.epoch < (SELECT MAX(t.epoch) FROM sessions t
                                     WHERE t.swarm_id = s.swarm_id AND t.member = s.member)"
            ),
            0
        );
        assert_eq!(
            scalar(
                "SELECT COUNT(*) FROM sessions s
                    WHERE s.replaced_at IS NOT NULL
                      AND s.epoch = (SELECT MAX(t.epoch) FROM sessions t
                                     WHERE t.swarm_id = s.swarm_id AND t.member = s.member)"
            ),
            0
        );
        // H1-2 (Lead #168): no two current sessions of a Swarm share (owner, kind,
        // handle). Current: the member's latest epoch, not ended, of a member whose
        // latest lineage generation (if any) is not terminated. Bindings are stored
        // in the 0.3 (`agent_id`) or 0.4 (`handle`) shape.
        assert_eq!(
            scalar(
                "WITH cur AS (
                    SELECT s.swarm_id, s.driver,
                        json_extract(CAST(s.binding AS TEXT), '$.kind') AS kind,
                        COALESCE(json_extract(CAST(s.binding AS TEXT), '$.handle'),
                                 json_extract(CAST(s.binding AS TEXT), '$.agent_id')) AS handle
                    FROM sessions s
                    WHERE s.ended_at IS NULL
                      AND s.epoch = (SELECT MAX(t.epoch) FROM sessions t
                                     WHERE t.swarm_id = s.swarm_id AND t.member = s.member)
                      AND NOT EXISTS (SELECT 1 FROM lineage l
                          WHERE l.swarm_id = s.swarm_id AND l.member_id = s.member
                            AND l.state = 'terminated'
                            AND l.generation = (SELECT MAX(g.generation) FROM lineage g
                                WHERE g.swarm_id = l.swarm_id AND g.member_id = l.member_id)))
                 SELECT COUNT(*) FROM (SELECT 1 FROM cur
                    GROUP BY swarm_id, driver, kind, handle HAVING COUNT(*) > 1)"
            ),
            0,
            "two current sessions share (owner, kind, handle)"
        );
        // H1-4 (Lead #330 Q4): an operator owner means a pull-only binding (kind
        // `none`), and kind `none` means an operator owner.
        assert_eq!(
            scalar(
                "SELECT COUNT(*) FROM sessions
                    WHERE (json_extract(CAST(binding AS TEXT), '$.kind') IS 'none')
                       <> (substr(driver, 1, 3) = 'op_')"
            ),
            0,
            "a session owner does not fit its binding"
        );
        // H1-4 (SPEC §15.3): only an operator or a driver issues a credential.
        assert_eq!(
            scalar(
                "SELECT COUNT(*) FROM credentials
                    WHERE substr(issued_by, 1, 3) <> 'op_' AND substr(issued_by, 1, 4) <> 'drv_'"
            ),
            0
        );
        // 1, 2: nothing regressed relative to `before`.
        if let Some(before) = before {
            let after = states(db);
            for (dlv, (state, epoch, unknown, _)) in before {
                let (s, e, u, _) = after.get(dlv).unwrap_or_else(|| panic!("{dlv} lost"));
                assert!(e >= epoch, "{dlv}: lease_epoch went back");
                if ["handed_off", "failed", "expired"].contains(&state.as_str()) {
                    assert_eq!(s, state, "{dlv}: terminal state changed");
                }
                if *unknown && s != "queued" && s != "dispatching" {
                    assert!(
                        *u || ["handed_off", "failed"].contains(&s.as_str()),
                        "{dlv}: flag cleared"
                    );
                }
            }
        }
    }

    /// Restarts without a kernel instance, so no grant purge (and none of its audit
    /// rows) runs: the snapshot then compares only what the failed write left behind.
    /// The purge itself is covered in `testkit/tests/operator.rs`.
    fn reopen(h: H) -> H {
        h.restart_with(|c| c.kernel_instance = None).unwrap()
    }

    fn db(h: &H) -> std::path::PathBuf {
        h.service.store().path().to_path_buf()
    }

    // ------------------------------------------------------------ opening

    #[test]
    fn opens_with_wal_full_sync_and_the_current_schema() {
        let h = harness();
        let pragmas: BTreeMap<String, String> =
            h.service.store().pragmas().unwrap().into_iter().collect();
        assert_eq!(pragmas["journal_mode"], "Text(\"wal\")");
        assert_eq!(pragmas["synchronous"], "Integer(2)"); // FULL
        assert_eq!(pragmas["foreign_keys"], "Integer(1)");
        assert_eq!(
            pragmas["user_version"],
            format!("Integer({SCHEMA_VERSION})")
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(db(&h)).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "database file is owner-only");
        }
    }

    #[cfg(unix)]
    #[test]
    fn wal_and_shm_files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let mut h = harness();
        send(&mut h, "alice", "carol", "wal").ok().unwrap();
        let base = db(&h);
        for suffix in ["", "-wal", "-shm"] {
            let path = std::path::PathBuf::from(format!("{}{suffix}", base.display()));
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "{suffix}: mode {mode:o}");
        }
    }

    /// Start-up cost of `quick_check` at the per-kernel queue cap (16,384 open
    /// deliveries). Ignored by default; run with `--ignored --nocapture`.
    #[test]
    #[ignore = "timing measurement"]
    fn quick_check_time_at_the_queue_cap() {
        use swarm_kernel_core::delivery::{DeliveryState, DeliveryStatus};
        use swarm_kernel_core::ids::{DeliveryId, MessageId, Seq};
        use swarm_kernel_core::traits::DeliveryRecord;
        let faults = Arc::new(Failpoints::new());
        let mut store = SqliteStore::create(faults).unwrap();
        let _guard = store.temp_dir().map(DirGuard);
        let body = vec![b'x'; 2_000];
        for i in 1..=16_384u64 {
            let m = MessageId {
                swarm: SWARM.parse().unwrap(),
                origin_node: NODE.parse().unwrap(),
                origin_seq: Seq::new(i).unwrap(),
            };
            let d = DeliveryRecord {
                delivery_id: DeliveryId::from_u128(u128::from(i)),
                message_id: m,
                sender: "alice".parse().unwrap(),
                recipient: "bob".parse().unwrap(),
                status: DeliveryStatus::new(DeliveryState::Queued, false),
                exposed: false,
                lease_epoch: 0,
                lease_open: false,
                lease_holder: None,
                admission_order: 0,
                expires_at: WallMs(NOW),
                hold: None,
                domain: swarm_kernel_core::binding::DeliveryDomain::default(),
                withdrawn: false,
            };
            store.seed_message(d, WallMs(NOW), body.clone()).unwrap();
        }
        let dir = store.dir().unwrap().to_path_buf();
        drop(store);
        let size = std::fs::metadata(dir.join(DB_FILE)).unwrap().len();
        let start = std::time::Instant::now();
        let store = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
        println!(
            "open with quick_check: {:?} for 16384 deliveries, {size} bytes",
            start.elapsed()
        );
        drop(store);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_unsafe_database_files() {
        use std::os::unix::fs::PermissionsExt;
        let faults = || Arc::new(NoFaults) as Arc<dyn FaultInjector>;
        let dir = temp_store_dir().unwrap();
        let _guard = DirGuard(dir.clone());
        drop(SqliteStore::open(&dir, faults()).unwrap());
        let db = dir.join(DB_FILE);
        std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            SqliteStore::open(&dir, faults()),
            Err(OpenError::UnsafeFile(_))
        ));
        std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(SqliteStore::open(&dir, faults()).is_ok());
        // A symlinked database file is refused, even to an owner-only target.
        let other = temp_store_dir().unwrap();
        let _other_guard = DirGuard(other.clone());
        std::fs::rename(&db, other.join(DB_FILE)).unwrap();
        std::os::unix::fs::symlink(other.join(DB_FILE), &db).unwrap();
        assert!(matches!(
            SqliteStore::open(&dir, faults()),
            Err(OpenError::UnsafeFile(_))
        ));
        // So is a directory in its place, and a group-readable -wal.
        std::fs::remove_file(&db).unwrap();
        std::fs::create_dir(&db).unwrap();
        assert!(matches!(
            SqliteStore::open(&dir, faults()),
            Err(OpenError::UnsafeFile(_))
        ));
        std::fs::remove_dir(&db).unwrap();
        std::fs::write(dir.join(format!("{DB_FILE}-wal")), b"").unwrap();
        std::fs::set_permissions(
            dir.join(format!("{DB_FILE}-wal")),
            std::fs::Permissions::from_mode(0o640),
        )
        .unwrap();
        assert!(matches!(
            SqliteStore::open(&dir, faults()),
            Err(OpenError::UnsafeFile(_))
        ));
    }

    #[test]
    fn opening_never_touches_unrelated_files() {
        let dir = temp_store_dir().unwrap();
        let _guard = DirGuard(dir.clone());
        // Names an older build used for its probe, and an arbitrary user file.
        std::fs::write(dir.join(".owner-probe"), b"user data").unwrap();
        std::fs::create_dir(dir.join(".swarm-kernel-owner-probe-0-0")).unwrap();
        let before: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        drop(SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap());
        assert_eq!(
            std::fs::read(dir.join(".owner-probe")).unwrap(),
            b"user data"
        );
        assert!(dir.join(".swarm-kernel-owner-probe-0-0").is_dir());
        let after: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        for name in before {
            assert!(after.contains(&name), "{name:?} removed");
        }
        assert!(
            after.iter().all(|n| !n
                .to_string_lossy()
                .starts_with(".swarm-kernel-owner-probe-")
                || n == ".swarm-kernel-owner-probe-0-0"),
            "probe left behind: {after:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn refuses_unsafe_directories() {
        use std::os::unix::fs::PermissionsExt;
        let faults = || Arc::new(NoFaults) as Arc<dyn FaultInjector>;
        let dir = temp_store_dir().unwrap();
        let _guard = DirGuard(dir.clone());
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750)).unwrap();
        assert!(matches!(
            SqliteStore::open(&dir, faults()),
            Err(OpenError::UnsafeDirectory(_))
        ));
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let link = dir.with_extension("link");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        assert!(matches!(
            SqliteStore::open(&link, faults()),
            Err(OpenError::UnsafeDirectory(_))
        ));
        std::fs::remove_file(&link).unwrap();
        assert!(matches!(
            SqliteStore::open(&dir.join("missing"), faults()),
            Err(OpenError::UnsafeDirectory(_))
        ));
        assert!(SqliteStore::open(&dir, faults()).is_ok());
    }

    #[test]
    fn refuses_a_newer_schema_and_reports_corruption() {
        let faults = || Arc::new(NoFaults) as Arc<dyn FaultInjector>;
        let dir = temp_store_dir().unwrap();
        let _guard = DirGuard(dir.clone());
        drop(SqliteStore::open(&dir, faults()).unwrap());
        let c = Connection::open(dir.join(DB_FILE)).unwrap();
        let newer = SCHEMA_VERSION + 1;
        c.execute_batch(&format!(
            "PRAGMA user_version={newer}; CREATE TABLE later (a)"
        ))
        .unwrap();
        drop(c);
        assert_eq!(
            SqliteStore::open(&dir, faults()).err(),
            Some(OpenError::NewerVersion(newer.into()))
        );

        let bad = temp_store_dir().unwrap();
        let _bad_guard = DirGuard(bad.clone());
        std::fs::write(bad.join(DB_FILE), vec![0x5Au8; 8192]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let owner_only = std::fs::Permissions::from_mode(0o600);
            std::fs::set_permissions(bad.join(DB_FILE), owner_only).unwrap();
        }
        assert_eq!(
            SqliteStore::open(&bad, faults()).err(),
            Some(OpenError::Corrupt)
        );
    }

    #[test]
    fn a_damaged_page_is_corrupt_store_not_silence() {
        let mut h = harness();
        for i in 0..40 {
            send(&mut h, "alice", "carol", &format!("k{i}"))
                .ok()
                .unwrap();
        }
        h.service.store().checkpoint().unwrap();
        let path = db(&h);
        let dir = path.parent().unwrap().to_path_buf();
        let len = std::fs::metadata(&path).unwrap().len();
        drop(h.service);
        // Overwrite the middle of the file: data pages, not the header.
        let mut bytes = std::fs::read(&path).unwrap();
        let start = usize::try_from(len / 2).unwrap();
        for b in &mut bytes[start..start + 4096] {
            *b = 0xA5;
        }
        std::fs::write(&path, bytes).unwrap();
        let reopened = SqliteStore::open(&dir, Arc::new(NoFaults));
        assert_eq!(reopened.err(), Some(OpenError::Corrupt));
    }

    // ------------------------------------------------------------ crash matrix

    /// The operation that reaches each failpoint.
    fn op_for(point: &str) -> fn(&mut H) -> Response {
        fn admit(h: &mut H) -> Response {
            send(h, "alice", "carol", "crash")
        }
        fn lease(h: &mut H) -> Response {
            let d = h.caller("driver").unwrap();
            h.call(&d, "driver.lease", &json!({"max": 16}))
        }
        fn audit(h: &mut H) -> Response {
            let d = h.caller("driver").unwrap();
            h.call(
                &d,
                "driver.report",
                &json!({"delivery_id": D3, "lease_epoch": 1,
                "outcome": {"kind": "refused", "retryable": false}}),
            )
        }
        fn register(h: &mut H) -> Response {
            let o = h.caller("operator").unwrap();
            h.call(
                &o,
                "paseo.swarm.register",
                &json!({"locator": "loc", "team_id": "t", "operation_id": "r1"}),
            )
        }
        fn commit(h: &mut H) -> Response {
            let o = h.caller("operator").unwrap();
            h.call(&o, "policy.commit", &json!({"swarm_id": SWARM, "expected_revision": 1,
                "digest": format!("sha256:{}", "a".repeat(64)), "policy": policy(), "operation_id": "p1"}))
        }
        fn bind(h: &mut H) -> Response {
            let d = h.caller("driver").unwrap();
            h.call(
                &d,
                "session.bind",
                &json!({"swarm_id": SWARM, "member_id": "lead",
                "intent_id": INTENT,
                "binding": {"kind": "paseo", "agent_id": "a"}, "operation_id": "b1"}),
            )
        }
        match point {
            p if p.starts_with("store.admit") => admit,
            p if p.starts_with("store.apply") => lease,
            p if p.starts_with("store.audit") => audit,
            p if p.starts_with("store.register_swarm") => register,
            p if p.starts_with("store.commit_policy") => commit,
            p if p.starts_with("store.bind_session") => bind,
            _ => panic!("no operation for {point}"),
        }
    }

    /// For every failpoint inside a write transaction: the call fails, a reopen (the
    /// recovery path) finds exactly the state from before, the invariants hold, and
    /// retrying the operation succeeds.
    #[test]
    fn every_crash_point_rolls_back_completely() {
        let mut tested = 0;
        for point in points::WRITE_POINTS {
            if point.starts_with("store.prune") {
                continue; // covered by the retention test
            }
            let op = op_for(point);
            let mut h = if point.starts_with("store.commit_policy") {
                H::from_fixture(&on_native()).unwrap()
            } else {
                harness()
            };
            let binds = point.starts_with("store.bind_session");
            if binds {
                to_bind(&mut h);
            }
            let before_rows = h.service.store().snapshot_text();
            let before = states(&db(&h));
            h.faults.arm(point, 1);
            let r = op(&mut h);
            // The terminal-conflict audit answers `internal` too: the audit is part of
            // the refusal and must not be lost silently.
            assert_eq!(r.code(), Some("internal"), "{point}");
            assert_eq!(h.faults.hits(point), 1, "{point} was not reached");
            let mut h = reopen(h);
            assert_eq!(
                h.service.store().snapshot_text(),
                before_rows,
                "{point}: partial state"
            );
            check_invariants(&db(&h), Some(&before));
            // A restart ends the attachment and what was leased under it (SPEC §14.2).
            if !point.starts_with("store.commit_policy") {
                h.attach().unwrap();
            }
            let again = op(&mut h);
            // The lease of the work to bind ended with the restart, and the agent may be
            // there: the driver cannot just bind it again (§14.7).
            let expected_ok = !point.starts_with("store.audit") && !binds;
            assert_eq!(
                again.ok().is_some(),
                expected_ok,
                "{point}: retry gave {:?}",
                again.code()
            );
            check_invariants(&db(&h), Some(&before));
            tested += 1;
        }
        assert_eq!(tested, points::WRITE_POINTS.len() - 1);
    }

    /// The operator write points (SPEC §12.4) the CLI reaches: a failure inside
    /// setting a passphrase or issuing a grant leaves nothing behind after a reopen,
    /// and the retry succeeds. Consumption faults run through the service in
    /// `testkit/tests/operator.rs`.
    #[test]
    fn every_operator_crash_point_rolls_back_completely() {
        use swarm_kernel_core::ids::KernelInstanceId;
        use swarm_kernel_core::operator::{
            Grant, GrantId, GrantKind, OperatorStore, PASSPHRASE_FORMAT, PassphraseRecord,
        };
        use swarm_kernel_core::traits::AuditEvent;
        use swarm_kernel_testkit::harness::INSTANCE;
        const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
        let passphrase = |h: &mut H| {
            h.service.store_mut().set_passphrase(
                PassphraseRecord {
                    principal: OP.parse().unwrap(),
                    phc: "$argon2id$fixture".into(),
                    recovery_phc: "$argon2id$fixture".into(),
                    format: PASSPHRASE_FORMAT,
                    set_at: WallMs(NOW),
                    changed_at: WallMs(NOW),
                },
                1,
                AuditEvent {
                    kind: "operator.passphrase.set",
                    detail: String::new(),
                },
            )
        };
        let grant = |h: &mut H| {
            let instance: KernelInstanceId = INSTANCE.parse().unwrap();
            let by = swarm_kernel_testkit::harness::approval(
                h.service.store_mut(),
                &OP.parse().unwrap(),
            );
            h.service.store_mut().issue_grant(
                Grant {
                    grant_id: GrantId::from_bytes([7; 32]),
                    principal: OP.parse().unwrap(),
                    node: NODE.parse().unwrap(),
                    instance,
                    kind: GrantKind::Operation,
                    method: "policy.commit".into(),
                    swarm: Some(SWARM.parse().unwrap()),
                    operation_id: Some("p1".parse().unwrap()),
                    request_digest: Some([9; 32]),
                    facts_digest: Some([9; 32]),
                    issued_at: WallMs(NOW),
                    expires_at: WallMs(NOW + 300_000),
                    consumed_at: None,
                },
                1,
                by,
                AuditEvent {
                    kind: "operator.grant.issued",
                    detail: String::new(),
                },
            )
        };
        let mut tested = 0;
        for point in [
            points::PASSPHRASE,
            points::PASSPHRASE_COMMIT,
            points::GRANT,
            points::GRANT_AFTER_ROW,
            points::GRANT_COMMIT,
        ] {
            let op: &dyn Fn(&mut H) -> Result<(), swarm_kernel_core::traits::StoreError> =
                if point.starts_with("store.passphrase") {
                    &passphrase
                } else {
                    &grant
                };
            // Passphrases and grants belong to the fixture's stored operator.
            let mut h = harness();
            if !point.starts_with("store.passphrase") {
                // A grant needs an operator with a passphrase.
                let op = OP.parse().unwrap();
                swarm_kernel_testkit::harness::approval(h.service.store_mut(), &op);
            }
            let before_rows = h.service.store().snapshot_text();
            let before = states(&db(&h));
            h.faults.arm(point, 1);
            assert!(op(&mut h).is_err(), "{point}");
            assert_eq!(h.faults.hits(point), 1, "{point} was not reached");
            let mut h = reopen(h);
            assert_eq!(
                h.service.store().snapshot_text(),
                before_rows,
                "{point}: partial state"
            );
            check_invariants(&db(&h), Some(&before));
            op(&mut h).unwrap_or_else(|e| panic!("{point}: retry failed: {e}"));
            check_invariants(&db(&h), Some(&before));
            tested += 1;
        }
        assert_eq!(tested, points::OPERATOR_WRITE_POINTS.len() - 3);
    }

    /// `principal revoke` (SPEC §12.2) is one transaction: a failure before it starts or
    /// at its commit leaves the operator, its driver and observer, their scopes, the
    /// passphrase and the audit log as they were after a reopen. The retry revokes them
    /// and reports the orphaned Swarm.
    #[test]
    fn a_failed_revocation_changes_nothing_and_the_retry_succeeds() {
        use swarm_kernel_core::operator::{OperatorStore, PASSPHRASE_FORMAT, PassphraseRecord};
        use swarm_kernel_core::traits::{AuditEvent, PrincipalRef, PrincipalStore};
        const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
        const OBS: &str = "obs_0123456789ABCDEFGHJKMNPQRS";
        let op = PrincipalRef::Operator(OP.parse().unwrap());
        let driver = PrincipalRef::Driver(DRV.parse().unwrap());
        let observer = PrincipalRef::Observer(OBS.parse().unwrap());
        for point in [points::PRINCIPAL, points::PRINCIPAL_COMMIT] {
            let mut h = harness();
            let store = h.service.store_mut();
            // The fixture stores its driver itself.
            assert!(store.principal(&driver).unwrap().is_some());
            store
                .create_principal(observer, Some(OP.parse().unwrap()), [2; 32], WallMs(NOW))
                .unwrap();
            store
                .set_passphrase(
                    PassphraseRecord {
                        principal: OP.parse().unwrap(),
                        phc: "$argon2id$fixture".into(),
                        recovery_phc: "$argon2id$fixture".into(),
                        format: PASSPHRASE_FORMAT,
                        set_at: WallMs(NOW),
                        changed_at: WallMs(NOW),
                    },
                    1,
                    AuditEvent {
                        kind: "operator.passphrase.set",
                        detail: String::new(),
                    },
                )
                .unwrap();
            let before = h.service.store().snapshot_text();
            assert!(before.contains(OBS), "the snapshot holds principals");
            // Creating the principals passed the same points.
            let hits = h.faults.hits(point);
            h.faults.arm(point, 1);
            // Through the service, as `principal revoke` does: the driver's sessions end
            // in the same transaction (SPEC §15.4, H1-2g).
            let failed = h.service.revoke_principal(&op);
            assert!(failed.is_err(), "{point}");
            assert_eq!(h.faults.hits(point), hits + 1, "{point} was not reached");
            let mut h = reopen(h);
            let reopened = h.service.store().snapshot_text();
            assert_eq!(reopened, before, "{point}: partial state");

            let (done, _) = h.service.revoke_principal(&op).unwrap();
            let store = h.service.store_mut();
            assert_eq!(done.orphaned_count, 1, "{point}");
            assert_eq!(done.orphaned, [SWARM.parse().unwrap()], "{point}");
            for id in [op, driver, observer] {
                let p = store.principal(&id).unwrap().unwrap();
                assert!(p.revoked && p.scopes.is_empty(), "{point}: {id}");
            }
            assert!(store.passphrase(&OP.parse().unwrap()).unwrap().is_none());
        }
    }

    /// Revoking a stored driver principal (SPEC §15.4 "Revoking a driver principal",
    /// H1-2g) is one transaction with the ends of its sessions, the strand of a bound
    /// delivery and the removal of its attachment record: a failure at any point
    /// leaves every table as it was after a reopen, and the retry ends all of it.
    #[test]
    fn a_failed_driver_revocation_changes_nothing_and_the_retry_ends_its_sessions() {
        use swarm_kernel_core::authority::AttachmentRecord;
        use swarm_kernel_core::binding::SessionEndReason;
        use swarm_kernel_core::ids::BindingKind;
        use swarm_kernel_core::traits::{
            AuthorityStore, ControlStore, OutboxStore, PrincipalRef, PrincipalStore,
        };
        let drv: swarm_kernel_core::ids::DriverId = DRV.parse().unwrap();
        let swarm: swarm_kernel_core::ids::SwarmId = SWARM.parse().unwrap();
        let id = PrincipalRef::Driver(drv);
        let points = [
            points::PRINCIPAL,
            points::REVOKE_AFTER_ATTACHMENTS,
            points::LIFECYCLE_AFTER_CAS,
            points::LIFECYCLE_AFTER_DELIVERIES,
            points::PRINCIPAL_COMMIT,
        ];
        for point in points {
            let mut fx = fixture();
            // Stored, as `principal revoke` finds it (Lead #174).
            fx["principals"]["driver"]["operator"] = json!("op_0123456789ABCDEFGHJKMNPQRS");
            // D1 (alice → bob) is bound to bob's session by an earlier lease.
            fx["deliveries"][0]["outcome_unknown"] = json!(true);
            fx["deliveries"][0]["lease_epoch"] = json!(1);
            let mut h = H::from_fixture(&fx).unwrap();
            h.service.store_mut().seed_switches().unwrap();
            let record = AttachmentRecord {
                attach_epoch: 1,
                worker_generation: 1,
                kinds: vec![BindingKind::paseo()],
            };
            h.service
                .store_mut()
                .seed_attachment(&swarm, &drv, &record)
                .unwrap();
            let before = h.service.store().snapshot_text();
            let hits = h.faults.hits(point);
            h.faults.arm(point, 1);
            assert!(h.service.revoke_principal(&id).is_err(), "{point}");
            assert_eq!(h.faults.hits(point), hits + 1, "{point} was not reached");
            let mut h = reopen(h);
            assert_eq!(
                h.service.store().snapshot_text(),
                before,
                "{point}: partial state"
            );

            // The sessions read together are those read one by one, open and ended.
            let ids = ["carol", "nobody", "alice", "bob"].map(|m| m.parse().unwrap());
            let mut open = Vec::new();
            for end in [false, true] {
                if end {
                    h.service.revoke_principal(&id).unwrap();
                }
                let store = h.service.store();
                let together = store.current_sessions(&swarm, &ids.each_ref()).unwrap();
                let alone = ids.each_ref();
                let alone = alone.map(|m| store.current_session(&swarm, m).unwrap());
                assert_eq!(together, alone);
                open.push(together.iter().flatten().count());
            }
            assert_eq!(open, [3, 0]);
            let store = h.service.store();
            for member in ["alice", "bob", "carol"] {
                let member = member.parse().unwrap();
                assert!(store.current_session(&swarm, &member).unwrap().is_none());
                let ended = store
                    .latest_session(&swarm, &member)
                    .unwrap()
                    .unwrap()
                    .ended;
                assert_eq!(ended.map(|e| e.reason), Some(SessionEndReason::Revoked));
            }
            assert!(store.attachment(&swarm, &drv).unwrap().is_none(), "{point}");
            assert!(store.principal(&id).unwrap().unwrap().revoked, "{point}");
            let d1 = store.delivery(&D1.parse().unwrap()).unwrap().unwrap();
            assert!(d1.domain.stranded, "{point}: D1 strands");
        }
    }

    /// A store asked to revoke a driver that still owns an open session, with no
    /// lifecycle writes that end it, refuses: nothing changes (H1-2g).
    #[test]
    fn a_driver_revocation_without_its_session_ends_is_refused() {
        use swarm_kernel_core::traits::{PrincipalRef, PrincipalStore, StoreError};
        let mut fx = fixture();
        fx["principals"]["driver"]["operator"] = json!("op_0123456789ABCDEFGHJKMNPQRS");
        let mut h = H::from_fixture(&fx).unwrap();
        let before = h.service.store().snapshot_text();
        let id = PrincipalRef::Driver(DRV.parse().unwrap());
        let refused = h
            .service
            .store_mut()
            .revoke_principal(&id, WallMs(NOW), &[]);
        assert_eq!(refused, Err(StoreError::Conflict));
        assert_eq!(h.service.store().snapshot_text(), before);
    }

    /// A stored Swarm ID that does not parse is counted but not named, and does not stop
    /// the revocation.
    #[test]
    fn an_unreadable_swarm_id_does_not_stop_a_revocation() {
        use swarm_kernel_core::traits::{PrincipalRef, PrincipalStore};
        const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
        let op = PrincipalRef::Operator(OP.parse().unwrap());
        let mut h = harness();
        let c = Connection::open(db(&h)).unwrap();
        // Sorts before every valid ID, so it would come first if it were named.
        c.execute_batch(&format!(
            "INSERT INTO swarms (swarm_id, project_id, locator, team_id)
               VALUES ('broken', 'proj_0123456789ABCDEFGHJKMNPQRS', 'l', 't');
             INSERT INTO grants VALUES ('{OP}', 'broken', 0, 0, '');"
        ))
        .unwrap();
        drop(c);
        let store = h.service.store_mut();
        // The operator keeps its other Swarms (Lead #461); the list of all principals,
        // which says who holds a Swarm, stays unreadable.
        let swarm = SWARM.parse().unwrap();
        let kept = store.principal(&op).unwrap().unwrap().scopes;
        assert_eq!(kept.into_iter().collect::<Vec<_>>(), [swarm]);
        assert!(store.principals().is_err(), "the row is unreadable");
        // Through the service, which ends the driver's sessions with it.
        let (done, _) = h.service.revoke_principal(&op).unwrap();
        let store = h.service.store_mut();
        assert_eq!(done.orphaned_count, 2);
        assert_eq!(done.orphaned, [SWARM.parse().unwrap()]);
        let p = store.principal(&op).unwrap().unwrap();
        assert!(p.revoked && p.scopes.is_empty() && p.token_hash.is_none());
        assert_eq!(p.epoch, 2);
    }

    /// The shadow write points (SPEC §13.3): a failure inside each transaction leaves
    /// nothing behind after a reopen, and the retry succeeds. Shadow rows are written
    /// apart from delivery state, so the delivery invariants hold throughout.
    #[test]
    fn every_shadow_crash_point_rolls_back_completely() {
        const OBS: &str = "obs_0123456789ABCDEFGHJKMNPQRS";
        let mut fx = on_native();
        fx["principals"]["observer"] = json!({"kind": "observer", "id": OBS,
            "operator": "op_0123456789ABCDEFGHJKMNPQRS", "scopes": [SWARM], "capabilities": ["ext.paseo"]});
        let open = |h: &mut H, op: &str| {
            let o = h.caller("operator").unwrap();
            h.call(
                &o,
                "paseo.shadow.window.open",
                &json!({"swarm_id": SWARM, "observer": OBS,
                "operation_id": op, "policy_revision": 1, "control_revision": 1,
                "mode_revision": 1, "trust": {"host": "unknown",
                "operator_approved_baseline": false, "members_sandboxed": false}}),
            )
        };
        let window = |h: &mut H| {
            let o = h.caller("operator").unwrap();
            let r = h.call(&o, "paseo.shadow.windows", &json!({"swarm_id": SWARM}));
            r.ok().unwrap()["windows"][0]["window_id"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        let submit = |h: &mut H| {
            let w = window(h);
            let obs = h.caller("observer").unwrap();
            h.call(
                &obs,
                "paseo.shadow.submit",
                &json!({"window_id": w, "observations": [
                {"observation_id": "f-1", "observed_at": NOW - 1_000,
                 "capture": {"run_id": "r", "ordinal": 1}, "kind": "fact",
                 "fact": "occupancy", "data": {"member_id": "bob", "agent_ref": "ag-bob",
                    "state": "idle", "reserved": false}},
                {"observation_id": "s-1", "observed_at": NOW - 1_000,
                 "capture": {"run_id": "r", "ordinal": 2}, "kind": "stage",
                 "attempt_id": "a-1", "operation": "expiry", "stage": "expiry",
                 "policy_revision": 1, "native": {"outcome": "expired"},
                 "data": {"delivery_ref": "d-1", "deadline_ms": NOW - 5_000,
                    "now_ms": NOW - 1_000, "trigger": "deadline"}}]}),
            )
        };
        let close = |h: &mut H| {
            let w = window(h);
            let o = h.caller("operator").unwrap();
            h.call(
                &o,
                "paseo.shadow.window.close",
                &json!({"window_id": w, "operation_id": "x1", "reason": "done"}),
            )
        };
        let mut tested = 0;
        for point in points::SHADOW_WRITE_POINTS {
            if point.starts_with("store.shadow_prune") {
                continue; // reached by the retention pass below
            }
            let mut h = Harness::<SqliteStore>::from_fixture(&fx).unwrap();
            let opened = point.starts_with("store.shadow_record");
            if opened {
                open(&mut h, "w1").ok().unwrap();
            }
            let op = |h: &mut H| match point {
                p if p.starts_with("store.shadow_window") => open(h, "w1"),
                _ => submit(h),
            };
            let before_rows = h.service.store().snapshot_text();
            let before = states(&db(&h));
            h.faults.arm(point, 1);
            assert_eq!(op(&mut h).code(), Some("internal"), "{point}");
            assert_eq!(h.faults.hits(point), 1, "{point} was not reached");
            let mut h = reopen(h);
            assert_eq!(
                h.service.store().snapshot_text(),
                before_rows,
                "{point}: partial state"
            );
            check_invariants(&db(&h), Some(&before));
            let again = op(&mut h);
            assert!(
                again.ok().is_some(),
                "{point}: retry gave {:?}",
                again.code()
            );
            if opened {
                // Closing writes through the window point too, after the records.
                close(&mut h).ok().unwrap();
            }
            check_invariants(&db(&h), Some(&before));
            tested += 1;
        }
        assert_eq!(tested, points::SHADOW_WRITE_POINTS.len() - 2);

        // Retention: a prune failure keeps every row; the next pass removes them.
        let mut h = Harness::<SqliteStore>::from_fixture_with(&fx, |c| {
            c.shadow.retention_ms = 1_000;
            c.retention_interval_ms = 1;
        })
        .unwrap();
        open(&mut h, "w1").ok().unwrap();
        submit(&mut h).ok().unwrap();
        close(&mut h).ok().unwrap();
        // Unrelated tick work happens first, while the closed window is still inside
        // retention.
        h.clock.advance_monotonic(2_000_000);
        h.tick().unwrap();
        h.clock.set_wall(WallMs(NOW + 10_000));
        for point in [points::SHADOW_PRUNE, points::SHADOW_PRUNE_COMMIT] {
            let before_rows = h.service.store().snapshot_text();
            let hits = h.faults.hits(point);
            h.faults.arm(point, 1);
            h.clock.advance_monotonic(10);
            let _ = h.tick();
            assert_eq!(h.faults.hits(point), hits + 1, "{point} was not reached");
            h = reopen(h);
            h.clock.set_wall(WallMs(NOW + 10_000));
            assert_eq!(
                h.service.store().snapshot_text(),
                before_rows,
                "{point}: partial prune"
            );
        }
        h.clock.advance_monotonic(10);
        h.tick().unwrap();
        let o = h.caller("operator").unwrap();
        let listed = h.call(&o, "paseo.shadow.windows", &json!({"swarm_id": SWARM}));
        assert_eq!(
            listed.ok().unwrap()["windows"],
            json!([]),
            "pruned after retention"
        );
    }

    /// A crash after COMMIT and before the response: after reopening the change is
    /// there, and the retry is answered as the protocol says (duplicate / original
    /// result / lease timers still run).
    #[test]
    fn a_crash_after_commit_keeps_the_change_and_retries_are_idempotent() {
        let mut h = harness();
        h.faults.arm(AFTER_COMMIT, 1);
        assert_eq!(send(&mut h, "alice", "carol", "k").code(), Some("internal"));
        let mut h = h.restart().unwrap();
        h.attach().unwrap();
        let retry = send(&mut h, "alice", "carol", "k");
        assert_eq!(retry.ok().unwrap()["duplicate"], json!(true));
        assert_eq!(retry.ok().unwrap()["message_id"]["origin_seq"], json!(4));

        let mut native = H::from_fixture(&on_native()).unwrap();
        native.faults.arm(AFTER_COMMIT, 1);
        assert_eq!(
            op_for("store.commit_policy")(&mut native).code(),
            Some("internal")
        );
        let mut native = native.restart().unwrap();
        let again = op_for("store.commit_policy")(&mut native);
        assert_eq!(again.ok().unwrap()["revision"], json!(2));

        // A lease committed before a crash: the first timer pass ends it.
        h.faults.arm(AFTER_COMMIT, 1);
        assert_eq!(op_for("store.apply")(&mut h).code(), Some("internal"));
        let before = states(&db(&h));
        let mut h = h.restart().unwrap();
        h.tick().unwrap();
        let after = states(&db(&h));
        for (dlv, (state, ..)) in &before {
            if state == "dispatching" {
                assert_eq!(after[dlv].0, "uncertain", "{dlv}");
                assert!(after[dlv].2, "{dlv}: outcome_unknown");
            }
        }
        check_invariants(&db(&h), Some(&before));
    }

    #[test]
    fn sequence_numbers_are_never_reused_after_a_restart() {
        let mut h = harness();
        send(&mut h, "alice", "carol", "a").ok().unwrap();
        h.faults.arm(points::ADMIT_AFTER_SEQ, 1);
        assert_eq!(send(&mut h, "alice", "carol", "b").code(), Some("internal"));
        let mut h = h.restart().unwrap();
        h.attach().unwrap();
        let r = send(&mut h, "alice", "carol", "b");
        assert_eq!(r.ok().unwrap()["message_id"]["origin_seq"], json!(5));
    }

    // ------------------------------------------------------------ the ledgers of the tests

    /// The tests start with a copy of an empty ledger. It is the one that the kernel makes: the
    /// same schema, the same rows and settings, and only its owner can read it.
    #[test]
    fn the_copy_that_a_test_starts_with_is_an_upgraded_ledger() {
        fn all(dir: &Path) -> Vec<String> {
            let db = Connection::open(dir.join(DB_FILE)).unwrap();
            let read = |sql: &str| -> Vec<String> {
                let mut stmt = db.prepare(sql).unwrap();
                let n = stmt.column_count();
                let rows = stmt.query_map([], |r| {
                    let row: Result<Vec<_>, _> = (0..n).map(|i| r.get_ref(i)).collect();
                    row.map(|r| format!("{r:?}"))
                });
                rows.unwrap().map(Result::unwrap).collect()
            };
            let mut out = Vec::new();
            for setting in [
                "user_version",
                "application_id",
                "journal_mode",
                "page_size",
                "auto_vacuum",
                "encoding",
                "integrity_check",
                "foreign_key_check",
            ] {
                out.push(format!(
                    "{setting} {:?}",
                    read(&format!("PRAGMA {setting}"))
                ));
            }
            let schema = "SELECT type, name, tbl_name, rootpage, sql FROM sqlite_schema";
            out.extend(read(&format!("{schema} ORDER BY type, name")));
            let mut stmt = db
                .prepare("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name")
                .unwrap();
            let tables = stmt.query_map([], |r| r.get::<_, String>(0)).unwrap();
            for table in tables.map(Result::unwrap) {
                let rows = read(&format!("SELECT * FROM \"{table}\""));
                out.push(format!("{table}: {rows:?}"));
            }
            out
        }
        let made = temp_store_dir().unwrap();
        let _made = DirGuard(made.clone());
        drop(SqliteStore::open(&made, Arc::new(NoFaults)).unwrap());
        let copies = [(); 2].map(|()| SqliteStore::create(Arc::new(Failpoints::new())).unwrap());
        let dirs = copies.each_ref().map(|c| c.temp_dir().unwrap());
        let _dirs = dirs.each_ref().map(|d| DirGuard(d.clone()));
        assert_ne!(dirs[0], dirs[1]);
        drop(copies);
        let want = all(&made);
        assert!(want.len() > 40, "{want:?}");
        for dir in &dirs {
            assert_eq!(all(dir), want);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let mode = |d: &Path| d.join(DB_FILE).metadata().unwrap().permissions().mode();
                assert_eq!(mode(dir), mode(&made));
                assert_eq!(mode(dir) & 0o777, 0o600);
            }
        }
    }

    // ------------------------------------------------------------ retention

    #[test]
    fn retention_prunes_only_old_terminal_messages() {
        let day = 86_400_000;
        let mut fx = fixture();
        fx["config"] = json!({"window_days": 7});
        let faults = Arc::new(Failpoints::new());
        let store = SqliteStore::create(faults.clone()).unwrap();
        let dir = store.temp_dir().map(DirGuard);
        let mut h =
            H::from_fixture_in(&fx, |c| c.retention_ms = Some(10 * day), store, faults, dir)
                .unwrap();
        // A delivered message with an idempotency row, admitted now.
        let kept_key = send(&mut h, "alice", "carol", "keep-key");
        let sent = kept_key.ok().unwrap()["message_id"].clone();
        let d = h.caller("driver").unwrap();
        h.call(&d, "driver.lease", &json!({"max": 16}))
            .ok()
            .unwrap();
        let sent_dlv = kept_key.ok().unwrap()["delivery_id"]
            .as_str()
            .unwrap()
            .to_owned();
        h.call(
            &d,
            "driver.report",
            &json!({"delivery_id": sent_dlv, "lease_epoch": 1,
            "outcome": {"kind": "handed_off"}}),
        )
        .ok()
        .unwrap();
        // 11 days later the terminal ones are older than 10 days: D3 (fixture, terminal
        // at admission) and the delivered message.
        h.clock.advance(11 * day);
        h.tick().unwrap();
        let o = h.caller("operator").unwrap();
        let get =
            |h: &mut H, m: &Value| h.call(&o, "message.get", &json!({"message_id": m})).code();
        assert_eq!(get(&mut h, &sent), Some("not_found"));
        let d3 = json!({"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 3});
        assert_eq!(get(&mut h, &d3), Some("not_found"));
        // D1 and D2 expired at their deadline during this tick, so they have been
        // terminal for less than the period and stay; the sequence counter stays too.
        let st = states(&db(&h));
        assert!(st.contains_key(D1) && st.contains_key(D2));
        let last = h
            .service
            .store()
            .last_seq(&SWARM.parse().unwrap(), &NODE.parse().unwrap())
            .unwrap();
        assert_eq!(last.map(|s| s.get()), Some(4));
        // Idempotency rows older than the 7-day window are gone with the pass, so the
        // key admits a new message with a fresh sequence number.
        let again = send(&mut h, "alice", "carol", "keep-key");
        assert_eq!(again.ok().unwrap()["message_id"]["origin_seq"], json!(5));
        // Exactly one audit event per pass, with counts and ranges only.
        let passes: Vec<_> = h
            .service
            .store()
            .audit_rows()
            .unwrap()
            .into_iter()
            .filter(|(.., k)| k == "retention.pruned")
            .collect();
        assert_eq!(passes.len(), 1);
        // Audit events about pruned messages are kept (append-only).
        let audits = h.service.store().audit_rows().unwrap();
        assert!(
            audits
                .iter()
                .any(|(at, swarm, d, k)| d.as_deref() == Some(sent_dlv.as_str())
                    && k == "message.admitted"
                    && swarm.as_deref() == Some(SWARM)
                    && *at == NOW)
        );
        check_invariants(&db(&h), None);
    }

    /// A retention period shorter than the idempotency window: a terminal message is
    /// kept until the window has passed too, so a duplicate retry never points at a
    /// pruned message.
    #[test]
    fn retention_waits_for_the_idempotency_window() {
        let day = 86_400_000;
        let faults = Arc::new(Failpoints::new());
        let store = SqliteStore::create(faults.clone()).unwrap();
        let dir = store.temp_dir().map(DirGuard);
        let mut h = H::from_fixture_in(
            &fixture(),
            |c| c.retention_ms = Some(day),
            store,
            faults,
            dir,
        )
        .unwrap();
        let first = send(&mut h, "alice", "carol", "k");
        let m = first.ok().unwrap()["message_id"].clone();
        let dl = first.ok().unwrap()["delivery_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let d = h.caller("driver").unwrap();
        h.call(&d, "driver.lease", &json!({"max": 16}))
            .ok()
            .unwrap();
        h.call(
            &d,
            "driver.report",
            &json!({"delivery_id": dl, "lease_epoch": 1,
            "outcome": {"kind": "handed_off"}}),
        )
        .ok()
        .unwrap();
        h.clock.advance(3 * day);
        h.tick().unwrap();
        let o = h.caller("operator").unwrap();
        assert!(
            h.call(&o, "message.get", &json!({"message_id": m}))
                .ok()
                .is_some()
        );
        let retry = send(&mut h, "alice", "carol", "k");
        assert_eq!(retry.ok().unwrap()["duplicate"], json!(true));
        h.clock.advance(5 * day); // past the 7-day window
        h.clock.advance_monotonic(3_600_000);
        h.tick().unwrap();
        assert_eq!(
            h.call(&o, "message.get", &json!({"message_id": m})).code(),
            Some("not_found")
        );
        check_invariants(&db(&h), None);
    }

    #[test]
    fn retention_passes_are_bounded_and_continue() {
        let day = 86_400_000;
        let faults = Arc::new(Failpoints::new());
        let store = SqliteStore::create(faults.clone()).unwrap();
        let dir = store.temp_dir().map(DirGuard);
        let mut h = H::from_fixture_in(
            &fixture(),
            |c| {
                c.retention_ms = Some(day);
                c.retention_batch = 2;
            },
            store,
            faults,
            dir,
        )
        .unwrap();
        // D3 plus D1/D2 once they expire: three terminal messages.
        h.clock.advance(day);
        h.tick().unwrap(); // D1/D2 expire now
        h.clock.advance(8 * day);
        h.tick().unwrap(); // first pass: 2 of 3
        assert_eq!(states(&db(&h)).len(), 1);
        h.tick().unwrap(); // the remainder, without waiting for the interval
        assert_eq!(states(&db(&h)).len(), 0);
        let c = Connection::open(db(&h)).unwrap();
        let details: Vec<String> = c
            .prepare("SELECT detail FROM audit WHERE kind = 'retention.pruned' ORDER BY id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        // Only passes that removed something write an event (SPEC §8, b7513bd); the
        // first tick's pass found nothing yet.
        assert_eq!(details.len(), 2, "{details:?}");
        assert!(details[0].starts_with("2 messages") && details[1].starts_with("1 messages"));
    }

    #[test]
    fn the_audit_log_refuses_updates_and_deletes() {
        let h = harness();
        let c = Connection::open(db(&h)).unwrap();
        c.execute(
            "INSERT INTO audit (at, swarm, delivery_id, kind, detail) VALUES (1, NULL, NULL, 'x', '')",
            [],
        )
        .unwrap();
        assert!(c.execute("UPDATE audit SET kind = 'y'", []).is_err());
        assert!(c.execute("DELETE FROM audit", []).is_err());
    }

    #[test]
    fn retention_is_off_by_default() {
        let mut h = harness();
        h.clock.advance(400 * 86_400_000);
        h.tick().unwrap();
        assert!(states(&db(&h)).contains_key(D3));
        assert!(
            h.service
                .store()
                .audit_rows()
                .unwrap()
                .iter()
                .all(|(.., k)| k != "retention.pruned")
        );
    }

    #[test]
    fn a_failed_prune_changes_nothing() {
        let store = SqliteStore::create(Arc::new(Failpoints::new())).unwrap();
        let _guard = store.temp_dir().map(DirGuard);
        let before = store.snapshot().unwrap();
        let faults = Arc::new(Failpoints::new());
        let dir = store.dir().unwrap().to_path_buf();
        drop(store);
        let mut store = SqliteStore::open(&dir, faults.clone()).unwrap();
        faults.arm(points::PRUNE_COMMIT, 1);
        let all = WallMs((1 << 53) - 1);
        assert_eq!(
            store.prune(all, all, 1_000, WallMs(NOW)),
            Err(StoreError::Injected(InjectedFault {
                point: points::PRUNE_COMMIT
            }))
        );
        assert_eq!(store.snapshot().unwrap(), before);
    }

    // ------------------------------------------------------------ SIGKILL

    /// Child mode of the SIGKILL test: run admissions, leases and reports against the
    /// store in `SWARM_KERNEL_CRASH_DIR` until killed. Ignored unless run by the parent.
    #[test]
    #[ignore = "run only as the child of sigkill_runs_recover"]
    fn sigkill_child() {
        let Ok(dir) = std::env::var("SWARM_KERNEL_CRASH_DIR") else {
            return;
        };
        let faults = Arc::new(Failpoints::new());
        let store =
            SqliteStore::open(Path::new(&dir), faults.clone() as Arc<dyn FaultInjector>).unwrap();
        let mut h = H::from_fixture_in(&fixture(), |_| {}, store, faults, None).unwrap();
        let d = h.caller("driver").unwrap();
        use std::io::Write;
        let mut out = std::io::stdout();
        for i in 0..100_000u64 {
            send(&mut h, "alice", "carol", &format!("k{i}"));
            if i % 3 == 0 {
                let leases = h.call(&d, "driver.lease", &json!({"max": 4}));
                if let Some(ls) = leases.ok().and_then(|r| r["leases"].as_array().cloned()) {
                    for l in ls {
                        h.call(
                            &d,
                            "driver.report",
                            &json!({"delivery_id": l["delivery_id"],
                            "lease_epoch": l["lease_epoch"], "outcome": {"kind": "handed_off"}}),
                        );
                    }
                }
            }
            writeln!(out, "step {i}").unwrap();
            out.flush().unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn sigkill_runs_recover() {
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};
        let runs: u64 = std::env::var("SWARM_KERNEL_SIGKILL_RUNS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(3);
        let exe = std::env::current_exe().unwrap();
        for run in 0..runs {
            let dir = temp_store_dir().unwrap();
            let _guard = DirGuard(dir.clone());
            swarm_kernel_testkit::backend::make_private_dir(&dir).unwrap();
            let mut child = Command::new(&exe)
                .args([
                    "--exact",
                    "tests::sigkill_child",
                    "--ignored",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env("SWARM_KERNEL_CRASH_DIR", &dir)
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            // Kill after a pseudo-random number of completed steps (5..=44).
            let target = 5 + (run.wrapping_mul(2_654_435_761) % 40);
            let stdout = child.stdout.take().unwrap();
            let mut lines = BufReader::new(stdout).lines();
            let mut seen = 0;
            while seen < target {
                match lines.next() {
                    Some(Ok(l)) if l.starts_with("step ") => seen += 1,
                    Some(_) => {}
                    None => break,
                }
            }
            child.kill().unwrap(); // SIGKILL on Unix
            child.wait().unwrap();
            let db = dir.join(DB_FILE);
            check_invariants(&db, None);
            // The store reopens, and admission continues without reusing a seq.
            let faults = Arc::new(Failpoints::new());
            let store = SqliteStore::open(&dir, faults.clone() as Arc<dyn FaultInjector>).unwrap();
            let last = store
                .last_seq(&SWARM.parse().unwrap(), &NODE.parse().unwrap())
                .unwrap()
                .unwrap()
                .get();
            assert!(
                last >= 3 + seen,
                "run {run}: {seen} steps but last seq {last}"
            );
            let mut h = H::from_fixture_in(
                &json!({"principals": fixture()["principals"], "clock": fixture()["clock"]}),
                |_| {},
                store,
                faults,
                None,
            )
            .unwrap();
            h.attach().unwrap();
            let r = send(&mut h, "alice", "carol", "after-crash");
            let ok = r
                .ok()
                .unwrap_or_else(|| panic!("run {run}: refused {:?}", r.code()));
            assert_eq!(ok["message_id"]["origin_seq"], json!(last + 1), "run {run}");
            check_invariants(&db, None);
        }
    }
    /// Rows no kernel writes decode as `Corrupt`, never as a usable record (Lead #141
    /// item 2): an intent lease with only one of `lease_driver` / `lease_attach_epoch`,
    /// an `attach_epoch` of 0, a principal without a lease; attachment kinds that an
    /// attach refuses (`none`, duplicates, more than 8, empty).
    #[test]
    fn rows_no_kernel_writes_are_corrupt() {
        use swarm_kernel_core::ids::{DriverId, IntentId};
        use swarm_kernel_core::lineage::LifecycleStore;
        use swarm_kernel_core::traits::{AuthorityStore, StoreError};
        const I1: &str = "int_0123456789ABCDEFGHJKMNPQRS";
        let dir = temp_store_dir().unwrap();
        let _guard = DirGuard(dir.clone());
        drop(SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap());
        let path = dir.join("ledger.sqlite3");
        let expires_at = i64::try_from(NOW + 1_800_000).unwrap();
        {
            let c = Connection::open(&path).unwrap();
            c.execute_batch(&format!(
                "INSERT INTO swarms VALUES ('{SWARM}', 'prj_0123456789ABCDEFGHJKMNPQRS', 'loc', 'team');
                 INSERT INTO intents (intent_id, swarm_id, seq, kind, member_id, generation,
                     origin, launch_digest, prompt_digest, depends_on, replay_key, state,
                     lease_epoch, outcome_unknown, lease_driver_epoch, lease_idempotent,
                     issued_at, expires_at, exempt, binding_kind, lease_driver,
                     lease_attach_epoch, placement, has_part)
                 VALUES ('{I1}', '{SWARM}', 1, 'create', 'alice', 1, 'apply', zeroblob(32),
                     zeroblob(32), '', 'rk', 'dispatching', 1, 0, 1, 0, {NOW}, {expires_at}, 0,
                     'paseo', '{DRV}', 3, '', 0);
                 INSERT INTO grants (swarm_id, principal, attach_epoch,
                     worker_generation, kinds)
                 VALUES ('{SWARM}', '{DRV}', 1, 1, 'paseo');"
            ))
            .unwrap();
        }
        let intent_id: IntentId = I1.parse().unwrap();
        let swarm = SWARM.parse().unwrap();
        let driver: DriverId = DRV.parse().unwrap();
        // Opened before the damage, as by a running kernel: a start refuses some of it.
        let running = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
        let read_intent = || running.intent(&intent_id).map(|i| i.is_some());
        let read_attachment = || {
            let store = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
            store.attachment(&swarm, &driver).map(|a| a.is_some())
        };
        assert_eq!(read_intent(), Ok(true));
        assert_eq!(read_attachment(), Ok(true));
        let set = |sql: &str| {
            let db = Connection::open(&path).unwrap();
            db.execute_batch(&format!("PRAGMA ignore_check_constraints = ON; {sql}"))
                .unwrap();
        };
        for (damage, repair) in [
            (
                "UPDATE intents SET lease_attach_epoch = NULL",
                "UPDATE intents SET lease_attach_epoch = 3",
            ),
            (
                "UPDATE intents SET lease_driver = NULL",
                &format!("UPDATE intents SET lease_driver = '{DRV}'") as &str,
            ),
            (
                "UPDATE intents SET lease_attach_epoch = 0",
                "UPDATE intents SET lease_attach_epoch = 3",
            ),
            (
                "UPDATE intents SET lease_driver_epoch = NULL, lease_idempotent = NULL",
                "UPDATE intents SET lease_driver_epoch = 1, lease_idempotent = 0",
            ),
            // What the kind, the origin and the outcome of an intent need.
            (
                "UPDATE intents SET origin = 'spawn', generation = NULL",
                "UPDATE intents SET origin = 'spawn', generation = 1",
            ),
            (
                "UPDATE intents SET kind = 'archive'",
                "UPDATE intents SET kind = 'create'",
            ),
            (
                "UPDATE intents SET outcome_unknown = 1",
                "UPDATE intents SET outcome_unknown = 0",
            ),
        ] {
            set(damage);
            assert_eq!(read_intent(), Err(StoreError::corrupt()), "{damage}");
            set(repair);
            assert_eq!(read_intent(), Ok(true), "{repair}");
        }
        for kinds in ["none", "paseo,paseo", "a,b,c,d,e,f,g,h,i", ","] {
            set(&format!("UPDATE grants SET kinds = '{kinds}'"));
            assert_eq!(
                read_attachment(),
                Err(StoreError::corrupt()),
                "kinds {kinds:?}"
            );
        }
        // Kinds without a number, or a number without kinds, cannot be written: the schema's
        // CHECK refuses them.
        set("UPDATE grants SET kinds = 'paseo'");
        assert_eq!(read_attachment(), Ok(true));
    }

    /// The SQL form of the binding invariant (Lead #168) fails on two current
    /// sessions of one owner with one `(kind, handle)`, across both binding shapes.
    #[test]
    #[should_panic(expected = "two current sessions share (owner, kind, handle)")]
    fn the_sql_binding_invariant_catches_a_shared_current_handle() {
        const S1: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
        const S2: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
        let dir = temp_store_dir().unwrap();
        let _guard = DirGuard(dir.clone());
        drop(SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap());
        let path = dir.join("ledger.sqlite3");
        let c = Connection::open(&path).unwrap();
        c.execute_batch(&format!(
            "INSERT INTO swarms VALUES ('{SWARM}', 'prj_0123456789ABCDEFGHJKMNPQRS', 'loc', 'team');
             INSERT INTO sessions (session_id, swarm_id, member, epoch, driver, state, suspended, binding)
                 VALUES ('{S1}', '{SWARM}', 'alice', 1, '{DRV}', 'open', 0,
                 CAST('{{\"kind\":\"paseo\",\"agent_id\":\"x\"}}' AS BLOB));
             INSERT INTO sessions (session_id, swarm_id, member, epoch, driver, state, suspended, binding)
                 VALUES ('{S2}', '{SWARM}', 'bob', 1, '{DRV}', 'open', 0,
                 CAST('{{\"kind\":\"paseo\",\"handle\":\"x\"}}' AS BLOB));"
        ))
        .unwrap();
        drop(c);
        check_invariants(&path, None);
    }

    /// H1-2 N3 (Lead #224): `sessions_open_by_driver` holds only current sessions, so
    /// the revocation read seeks it and touches one row per current session however
    /// many epochs the driver replaced before. Without the replaced mark (control)
    /// every replaced epoch is in the index.
    #[test]
    fn the_revocation_read_skips_replaced_sessions() {
        use swarm_kernel_core::ids::DriverId;
        use swarm_kernel_core::traits::ControlStore;
        let dir = temp_store_dir().unwrap();
        let _guard = DirGuard(dir.clone());
        drop(SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap());
        let path = dir.join(DB_FILE);
        let c = Connection::open(&path).unwrap();
        c.execute_batch(&format!(
            "INSERT INTO swarms VALUES ('{SWARM}', 'prj_0123456789ABCDEFGHJKMNPQRS', 'loc', 'team');"
        ))
        .unwrap();
        c.execute_batch("BEGIN").unwrap();
        for epoch in 1..=300_u32 {
            c.execute(
                "INSERT INTO sessions (session_id, swarm_id, member, epoch, driver, state, suspended, binding,
                    replaced_at)
                 VALUES (?1, ?2, 'alice', ?3, ?4, 'open', 0, CAST('{\"kind\":\"paseo\",\"handle\":\"h\"}' AS BLOB),
                    CASE WHEN ?3 < 300 THEN 1 END)",
                rusqlite::params![
                    format!("sess_{epoch:026}"),
                    SWARM,
                    epoch,
                    DRV
                ],
            )
            .unwrap();
        }
        c.execute_batch("COMMIT").unwrap();
        let indexed = |c: &Connection| -> i64 {
            c.query_row(
                "SELECT COUNT(*) FROM sessions INDEXED BY sessions_open_by_driver
                 WHERE driver = ?1 AND state = 'open' AND replaced_at IS NULL",
                [DRV],
                |r| r.get(0),
            )
            .unwrap()
        };
        assert_eq!(indexed(&c), 1);
        let plan: String = c
            .query_row(
                "EXPLAIN QUERY PLAN SELECT session_id FROM sessions AS s
                 WHERE s.driver = 'd' AND s.state = 'open' AND s.replaced_at IS NULL",
                [],
                |r| r.get(3),
            )
            .unwrap();
        assert!(plan.contains("sessions_open_by_driver"), "{plan}");
        drop(c);
        check_invariants(&path, None);
        let store = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
        let driver: DriverId = DRV.parse().unwrap();
        let open = store.open_sessions_of(&driver).unwrap();
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].epoch.get(), 300);
        drop(store);
        // Control: without the mark the partial index holds every epoch.
        let c = Connection::open(&path).unwrap();
        c.execute("UPDATE sessions SET replaced_at = NULL", [])
            .unwrap();
        assert_eq!(indexed(&c), 300);
    }

    /// An availability row that no kernel writes is reported as corrupt and never
    /// read as "available"; a good row reads back as written.
    #[test]
    fn an_availability_row_that_cannot_be_right_is_corrupt() {
        use swarm_kernel_core::availability::AvailabilityStore;
        use swarm_kernel_core::traits::StoreError;
        let dir = temp_store_dir().unwrap();
        let _guard = DirGuard(dir.clone());
        let mut store = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
        let swarm = SWARM.parse().unwrap();
        let member = "bob".parse().unwrap();
        let good = format!(
            "'{SWARM}', 'bob', 1, 'unavailable', 'network', 'turn-1', zeroblob(32), 5, 5, 10, 15, NULL"
        );
        let put = |row: &str| {
            let c = Connection::open(dir.join(DB_FILE)).unwrap();
            c.execute(
                &format!("INSERT OR REPLACE INTO availability VALUES ({row})"),
                [],
            )
            .unwrap();
        };
        put(&good);
        let read = store.availability(&swarm, &member).unwrap().unwrap();
        assert_eq!(read.wait_end, Some(WallMs(15)));
        assert_eq!(store.waiting(Some(WallMs(14))).unwrap(), []);
        assert_eq!(
            store.waiting(Some(WallMs(15))).unwrap(),
            std::slice::from_ref(&read)
        );
        for (from, to) in [
            ("'unavailable'", "'available'"),
            ("'unavailable'", "'probing'"),
            ("'network'", "'tired'"),
            ("'turn-1'", "NULL"),
            ("'turn-1'", "''"),
            ("zeroblob(32)", "zeroblob(31)"),
            ("'bob', 1,", "'bob', 0,"),
            ("'bob', 1,", "'bob', -1,"),
            ("10, 15, NULL", "NULL, 15, NULL"),
            ("10, 15, NULL", "10, 15, 'dlv'"),
            ("10, 15, NULL", &format!("10, 15, '{D1}'")),
        ] {
            let bad = good.replacen(from, to, 1);
            assert_ne!(bad, good);
            put(&bad);
            assert_eq!(
                store.availability(&swarm, &member).err(),
                Some(StoreError::corrupt()),
                "{bad}"
            );
            assert!(store.availabilities(&swarm).is_err(), "{bad}");
        }
        // A write that does not expect the stored record changes nothing.
        put(&good);
        let write = swarm_kernel_core::availability::AvailabilityWrite {
            swarm,
            member: member.clone(),
            expected: None,
            next: None,
            deadlines: Vec::new(),
            audit: Vec::new(),
            at: WallMs(NOW),
        };
        assert_eq!(
            store.write_availability(write).err(),
            Some(StoreError::Conflict)
        );
        assert_eq!(store.availability(&swarm, &member).unwrap(), Some(read));
    }

    /// Invariant 8 allows `expired` with `outcome_unknown` only for a stranded
    /// delivery (SPEC §15.9 "The deadline settles a stranded delivery"); without the
    /// mark it still fails.
    #[test]
    fn invariant_eight_allows_an_unknown_expiry_only_when_stranded() {
        let h = H::from_fixture(&json!({
            "policy": policy(), "principals": fixture()["principals"],
            "messages": [msg(1, "alice", "bob")],
            "deliveries": [dlv(D1, 1, "queued", 0)]}))
        .unwrap();
        let path = h.service.store().dir().unwrap().join(DB_FILE);
        let set = |stranded: u8| {
            Connection::open(&path)
                .unwrap()
                .execute(
                    &format!(
                        "UPDATE deliveries SET state = 'expired', outcome_unknown = 1, \
                         terminal_at = {NOW}, stranded = {stranded}"
                    ),
                    [],
                )
                .unwrap();
        };
        set(1);
        check_invariants(&path, None);
        // The mark is permanent in the kernel; the raw write stands for a store that
        // lost it.
        set(0);
        let caught = std::panic::catch_unwind(|| check_invariants(&path, None));
        assert!(caught.is_err(), "an unstranded unknown expiry passed");
    }

    /// Lead #275 N1: `lease_open` is stored, never inferred, so a stored value that
    /// cannot be right is corrupt: not 0 or 1, or open without an issued lease (epoch
    /// 0) or while `queued`. A consistent open lease reads, also one without a holder
    /// (imported from a native Swarm).
    #[test]
    fn a_stored_lease_open_that_cannot_be_right_is_corrupt() {
        use swarm_kernel_core::traits::{OutboxStore, StoreError};
        let h = H::from_fixture(&json!({
            "policy": policy(), "principals": fixture()["principals"],
            "messages": [msg(1, "alice", "bob")],
            "deliveries": [dlv(D1, 1, "queued", 0)]}))
        .unwrap();
        let path = h.service.store().dir().unwrap().join(DB_FILE);
        let id = D1.parse().unwrap();
        let set = |state: &str, epoch: u64, open: i64, holder: &str| {
            let db = Connection::open(&path).unwrap();
            db.execute_batch(&format!(
                "PRAGMA ignore_check_constraints = ON;
                 UPDATE deliveries SET state = '{state}', lease_epoch = {epoch},
                     lease_open = {open}, holder = {holder}, exposed = {epoch} > 0,
                     holder_driver_epoch = iif({holder} IS NULL, NULL, 1),
                     holder_attach_epoch = iif({holder} IS NULL, NULL, 1),
                     domain_driver = {holder}, domain_kind = iif({holder} IS NULL, NULL, 'paseo'),
                     domain_handle = iif({holder} IS NULL, NULL, 'a')"
            ))
            .unwrap();
        };
        let drv = format!("'{}'", swarm_kernel_core::ids::DriverId::from_u128(7));
        set("dispatching", 1, 1, &drv);
        assert!(h.service.store().delivery(&id).unwrap().unwrap().lease_open);
        set("uncertain", 1, 0, &drv);
        assert!(!h.service.store().delivery(&id).unwrap().unwrap().lease_open);
        set("uncertain", 1, 1, &drv);
        assert!(h.service.store().delivery(&id).unwrap().unwrap().lease_open);
        for (state, epoch, open, holder) in [
            // Nothing would end it: a revocation asks for the attachment of its lease.
            ("dispatching", 1, 0, drv.as_str()),
            ("dispatching", 0, 0, "NULL"),
            ("dispatching", 1, 2, drv.as_str()),
            ("dispatching", 1, -1, drv.as_str()),
            ("dispatching", 0, 1, drv.as_str()),
            ("queued", 1, 1, drv.as_str()),
            ("uncertain", 1, 1, "NULL"),
        ] {
            set(state, epoch, open, holder);
            assert_eq!(
                h.service.store().delivery(&id).err(),
                Some(StoreError::corrupt()),
                "{state} {epoch} {open} {holder}"
            );
        }
        // The attachment of a lease is there whole, whatever became of the delivery.
        for state in ["dispatching", "uncertain"] {
            for lost in [
                "holder_driver_epoch = NULL",
                "holder_attach_epoch = NULL",
                "holder_driver_epoch = NULL, holder_attach_epoch = NULL",
            ] {
                set(state, 1, 1, &drv);
                assert!(h.service.store().delivery(&id).is_ok(), "{state}");
                let db = Connection::open(&path).unwrap();
                let sql = format!("UPDATE deliveries SET {lost}");
                assert!(db.execute(&sql, []).is_err(), "the table refuses {lost}");
                db.execute_batch(&format!("PRAGMA ignore_check_constraints = ON; {sql}"))
                    .unwrap();
                assert_eq!(
                    h.service.store().delivery(&id).err(),
                    Some(StoreError::corrupt()),
                    "{state}: {lost}"
                );
            }
        }
    }

    /// A start that meets a lease without its attachment does not serve the Swarm, so the
    /// delivery does not stay `dispatching` unseen (SPEC §14.2, §15.11).
    #[test]
    fn a_lease_without_its_attachment_is_damage_at_the_start() {
        for lost in [
            "holder_driver_epoch = NULL, holder_attach_epoch = NULL",
            "holder = NULL, holder_driver_epoch = NULL, holder_attach_epoch = NULL",
            "lease_open = 0",
        ] {
            let mut h = harness();
            let d = h.caller("driver").unwrap();
            h.call(&d, "driver.lease", &json!({"max": 1})).ok().unwrap();
            let c = Connection::open(db(&h)).unwrap();
            let off = "PRAGMA ignore_check_constraints = ON";
            let sql = format!("{off}; UPDATE deliveries SET {lost} WHERE state = 'dispatching'");
            c.execute_batch(&sql).unwrap();
            let mut h = h.restart().unwrap();
            h.tick().unwrap();
            assert!(!h.service.is_served(&h.swarm), "{lost}");
            assert_eq!(states(&db(&h))[D1].0, "dispatching", "{lost}");
        }
    }

    /// Stranding takes a delivery out of `queued` and `dispatching` for good (SPEC
    /// §15.9), so a stranded row in one of these states is corrupt.
    #[test]
    fn a_stranded_delivery_that_could_be_leased_is_corrupt() {
        use swarm_kernel_core::traits::{OutboxStore, StoreError};
        let h = harness();
        let c = Connection::open(db(&h)).unwrap();
        c.execute_batch("PRAGMA ignore_check_constraints = ON")
            .unwrap();
        for (state, reads) in [
            ("queued", false),
            ("dispatching", false),
            ("uncertain", true),
            ("expired", true),
            ("consumed", true),
        ] {
            c.execute(
                "UPDATE deliveries SET state = ?1, lease_epoch = 1, lease_open = 0,
                     terminal_at = iif(?1 IN ('expired', 'consumed'), 5, NULL), exposed = 1, outcome_unknown = 1, stranded = 1 WHERE delivery_id = ?2",
                [state, D1],
            )
            .unwrap();
            let read = h.service.store().delivery(&D1.parse().unwrap());
            if reads {
                assert!(read.unwrap().unwrap().domain.stranded, "{state}");
            } else {
                assert_eq!(read.err(), Some(StoreError::corrupt()), "{state}");
            }
        }
    }

    /// A delivery whose hold cannot be right is corrupt, and a deadline changes only
    /// from the one that was read.
    #[test]
    fn a_hold_that_cannot_be_right_is_corrupt() {
        use swarm_kernel_core::availability::{
            AvailabilityStore, AvailabilityWrite, Deadline, DeadlineWrite, Hold,
        };
        use swarm_kernel_core::traits::{OutboxStore, StoreError};
        let mut h = H::from_fixture(&json!({
            "policy": policy(), "principals": fixture()["principals"],
            "messages": [msg(1, "alice", "bob")],
            "deliveries": [dlv(D1, 1, "queued", 0)]}))
        .unwrap();
        let path = h.service.store().dir().unwrap().join(DB_FILE);
        let id = D1.parse().unwrap();
        let set = |expires: u64, remaining: &str, hard: &str| {
            let hold = match (remaining, hard) {
                (_, "NULL") => "never",
                ("NULL", _) => "released",
                _ => "held",
            };
            let db = Connection::open(&path).unwrap();
            db.execute_batch(&format!(
                "PRAGMA ignore_check_constraints = ON;
                 UPDATE deliveries SET expires_at = {expires}, held_remaining = {remaining},
                     hard_end = {hard}, hold = '{hold}'"
            ))
            .unwrap();
        };
        let end = NOW + 86_400_000;
        let hard = end.to_string();
        for (expires, remaining, hard) in [
            (end, "5", "NULL"),
            (end - 1, "5", hard.as_str()),
            (end + 1, "NULL", hard.as_str()),
            (end, "-1", hard.as_str()),
            (end, "NULL", "-1"),
        ] {
            set(expires, remaining, hard);
            let read = h.service.store().delivery(&id);
            assert_eq!(
                read.err(),
                Some(StoreError::corrupt()),
                "{expires} {remaining}"
            );
        }
        set(end, "5", &hard);
        let held = h.service.store().delivery(&id).unwrap().unwrap().deadline();
        let hold = |remaining_ms| {
            Some(Hold {
                hard_end: WallMs(end),
                remaining_ms,
            })
        };
        assert_eq!(held.hold, hold(Some(5)));
        let free = Deadline {
            expires_at: WallMs(NOW),
            hold: hold(None),
        };
        let write = |expected, next| AvailabilityWrite {
            swarm: SWARM.parse().unwrap(),
            member: "bob".parse().unwrap(),
            expected: None,
            next: None,
            deadlines: vec![DeadlineWrite {
                delivery: id,
                expected,
                next,
            }],
            audit: Vec::new(),
            at: WallMs(NOW),
        };
        let store = h.service.store_mut();
        assert_eq!(
            store.write_availability(write(free, held)).err(),
            Some(StoreError::Conflict),
            "not the deadline that is stored"
        );
        let bad = Deadline {
            expires_at: WallMs(end + 1),
            ..free
        };
        assert_eq!(
            store.write_availability(write(held, bad)).err(),
            Some(StoreError::Conflict),
            "after the hard end"
        );
        assert_eq!(store.delivery(&id).unwrap().unwrap().deadline(), held);
        store.write_availability(write(held, free)).unwrap();
        assert_eq!(store.delivery(&id).unwrap().unwrap().deadline(), free);
    }

    /// The fixture adds the records of ended members and their used IDs in one step, for
    /// tests with a long history. The ledger is the one that the kernel's own write leaves.
    #[test]
    fn ended_members_seeded_in_one_step_leave_the_same_ledger() {
        const SQL: &str = "SELECT * FROM lineage ORDER BY swarm_id, member_id, generation";
        let world = |lineage: &[Value]| -> H {
            let mut f = fixture();
            f["authority"] = json!({SWARM: {"authority": "kernel", "mode_revision": 1}});
            f["lineage"] = Value::from(lineage.to_vec());
            authority_harness(&f).unwrap()
        };
        let member = |name: &str, generation: u32, state: &str| {
            json!({"member_id": name, "generation": generation, "parent_member_id": "lead",
                "provider": "codex", "state": state})
        };
        let live = member("kid", 1, "active");
        let mut all = vec![live.clone()];
        all.extend((0..200).map(|i| member(&format!("x{i}"), 1, "terminated")));
        all.extend((1..=50).map(|g| member("ghost", g, "terminated")));
        let rows = |h: &H, sql: &str| -> Vec<String> {
            let db = Connection::open(h.service.store().dir().unwrap().join(DB_FILE)).unwrap();
            let mut q = db.prepare(sql).unwrap();
            let n = q.column_count();
            let row = |r: &rusqlite::Row<'_>| {
                (0..n)
                    .map(|c| {
                        r.get::<_, rusqlite::types::Value>(c)
                            .map(|v| format!("{v:?}"))
                    })
                    .collect::<Result<Vec<_>, _>>()
            };
            q.query_map([], row)
                .unwrap()
                .map(|r| r.unwrap().join("|"))
                .collect()
        };
        let used = |h: &H| rows(h, "SELECT * FROM used_members ORDER BY swarm_id, member_id");

        let one_step = world(&all);
        let mut one_by_one = world(&[live]);
        let swarm = SWARM.parse().unwrap();
        let before = used(&one_by_one).len();
        let revision = one_by_one
            .service
            .store()
            .authority(&swarm)
            .unwrap()
            .unwrap();
        let mut w = LifecycleWrite::new(swarm, WallMs(NOW), revision.lineage_revision);
        w.lineage = one_step.service.store().all_lineage(&swarm).unwrap();
        w.lineage.retain(|m| m.state == LineageState::Terminated);
        assert_eq!(w.lineage.len(), 250);
        let driver: swarm_kernel_core::ids::DriverId = DRV.parse().unwrap();
        for m in &w.lineage {
            w.asked
                .insert(m.member_id.clone(), Some([driver].into_iter().collect()));
        }
        one_by_one.service.store_mut().commit_lifecycle(w).unwrap();

        assert_eq!(rows(&one_step, SQL), rows(&one_by_one, SQL));
        assert_eq!(used(&one_step), used(&one_by_one));
        // Each name once, however many generations it had.
        assert_eq!(used(&one_step).len(), before + 201);
    }
}
