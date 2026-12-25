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
            "policy": policy(), "policy_revision": 1,
            "principals": {
                "operator": {"kind": "operator", "id": "op_0123456789ABCDEFGHJKMNPQRS", "scopes": [SWARM], "capabilities": ["ext.paseo"]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "capabilities": ["ack"]}},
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
        H::from_fixture(&fixture()).unwrap()
    }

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

    /// A v1 database written by the P1-7 schema opens with this build: it migrates to
    /// v2 in place, keeps every row, and gains the principal tables.
    #[test]
    fn a_v1_database_migrates_to_the_current_schema_with_its_data() {
        let dir = temp_store_dir().unwrap();
        let _guard = DirGuard(dir.clone());
        let path = swarm_kernel_store::create_v1_database(&dir).unwrap();
        let c = Connection::open(&path).unwrap();
        c.execute_batch(&format!(
            "INSERT INTO swarms VALUES ('{SWARM}', 'proj_0123456789ABCDEFGHJKMNPQRS', 'loc', 'team');
             INSERT INTO grants VALUES ('op_0123456789ABCDEFGHJKMNPQRS', '{SWARM}');
             INSERT INTO seqs VALUES ('{SWARM}', '{NODE}', 1);
             INSERT INTO messages VALUES ('{SWARM}', '{NODE}', 1, '{D1}', {NOW}, X'7B7D');
             INSERT INTO deliveries VALUES ('{D1}', '{SWARM}', '{NODE}', 1, 'alice', 'bob',
               'queued', 0, 0, 0, NULL, 0, {}, 1, NULL);
             INSERT INTO audit (at, swarm, delivery_id, kind, detail)
               VALUES ({NOW}, '{SWARM}', '{D1}', 'message.admitted', '');",
            NOW + 1_800_000
        ))
        .unwrap();
        let v: u32 = c
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, 1);
        drop(c);
        let before: (i64, i64, i64) = {
            let c = Connection::open(&path).unwrap();
            c.query_row(
                "SELECT (SELECT COUNT(*) FROM deliveries), (SELECT COUNT(*) FROM audit),
                        (SELECT COUNT(*) FROM grants)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap()
        };
        // Without permission to migrate (another process holds the lock), it refuses.
        assert_eq!(
            SqliteStore::open_with(&dir, Arc::new(NoFaults), false).err(),
            Some(OpenError::NeedsMigration(1))
        );
        let mut store = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
        let pragmas: BTreeMap<String, String> = store.pragmas().unwrap().into_iter().collect();
        assert_eq!(
            pragmas["user_version"],
            format!("Integer({SCHEMA_VERSION})")
        );
        assert_eq!(SCHEMA_VERSION, 23);
        use swarm_kernel_core::traits::{ControlStore, OutboxStore, PrincipalRef, PrincipalStore};
        assert!(store.swarm(&SWARM.parse().unwrap()).unwrap().is_some());
        assert!(store.delivery(&D1.parse().unwrap()).unwrap().is_some());
        let op: PrincipalRef =
            PrincipalRef::Operator("op_0123456789ABCDEFGHJKMNPQRS".parse().unwrap());
        assert_eq!(store.granted_swarms(op).unwrap().len(), 1);
        assert!(store.principals().unwrap().is_empty());
        store
            .create_principal(op, None, [9; 32], WallMs(NOW))
            .unwrap();
        // The pre-existing grant becomes the new principal's scope.
        assert_eq!(store.principal(&op).unwrap().unwrap().scopes.len(), 1);
        drop(store);
        let c = Connection::open(&path).unwrap();
        let after: (i64, i64, i64) = c
            .query_row(
                "SELECT (SELECT COUNT(*) FROM deliveries), (SELECT COUNT(*) FROM audit) - 1,
                        (SELECT COUNT(*) FROM grants)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(
            before, after,
            "rows kept (one principal.created audit added)"
        );
        check_invariants(&path, None);
    }

    #[test]
    fn a_v3_database_migrates_to_v4_and_old_proposals_have_no_capture_point() {
        use swarm_kernel_core::ext_paseo::shadow::ShadowStore;
        const WIN: &str = "win_0123456789ABCDEFGHJKMNPQRS";
        let dir = temp_store_dir().unwrap();
        let _guard = DirGuard(dir.clone());
        let path = swarm_kernel_store::create_v3_database(&dir).unwrap();
        let c = Connection::open(&path).unwrap();
        // A pending proposal written by v3 (no capture point); foreign keys are off,
        // so no window row is needed.
        c.execute_batch(&format!(
            "PRAGMA foreign_keys=OFF;
             INSERT INTO shadow_proposals (window_id, proposal_ref) VALUES ('{WIN}', 'p-1');"
        ))
        .unwrap();
        drop(c);
        assert_eq!(
            SqliteStore::open_with(&dir, Arc::new(NoFaults), false).err(),
            Some(OpenError::NeedsMigration(3))
        );
        let store = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
        let pragmas: BTreeMap<String, String> = store.pragmas().unwrap().into_iter().collect();
        assert_eq!(
            pragmas["user_version"],
            format!("Integer({SCHEMA_VERSION})")
        );
        // Its order is unknown, so an approval cannot see it.
        assert_eq!(
            store.shadow_proposal(&WIN.parse().unwrap(), "p-1").unwrap(),
            None
        );
    }

    #[test]
    fn a_v2_database_migrates_to_the_current_schema_keeping_principals_and_policies() {
        use swarm_kernel_core::ext_paseo::shadow::ShadowStore;
        use swarm_kernel_core::traits::{PrincipalRef, PrincipalStore};
        const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
        const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
        const OBS: &str = "obs_0123456789ABCDEFGHJKMNPQRS";
        let dir = temp_store_dir().unwrap();
        let _guard = DirGuard(dir.clone());
        let path = swarm_kernel_store::create_v2_database(&dir).unwrap();
        let c = Connection::open(&path).unwrap();
        // The driver row comes first on disk: the copy must still satisfy the
        // self-referencing foreign key.
        c.execute_batch(&format!(
            "PRAGMA foreign_keys=OFF;
             INSERT INTO swarms VALUES ('{SWARM}', 'proj_0123456789ABCDEFGHJKMNPQRS', 'loc', 'team');
             INSERT INTO principals VALUES ('{DRV}', 'driver', '{OP}', 2, X'{h}', 0);
             INSERT INTO principals VALUES ('{OP}', 'operator', NULL, 1, X'{k}', 0);
             INSERT INTO grants VALUES ('{OP}', '{SWARM}');
             INSERT INTO policies VALUES ('{SWARM}', 4, 'd', 'pd', X'7B7D', {NOW});",
            h = "AB".repeat(32),
            k = "CD".repeat(32)
        ))
        .unwrap();
        drop(c);
        assert_eq!(
            SqliteStore::open_with(&dir, Arc::new(NoFaults), false).err(),
            Some(OpenError::NeedsMigration(2))
        );
        let mut store = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
        let op = PrincipalRef::Operator(OP.parse().unwrap());
        let drv = PrincipalRef::Driver(DRV.parse().unwrap());
        let all = store.principals().unwrap();
        assert_eq!(all.len(), 2);
        let d = store.principal(&drv).unwrap().unwrap();
        assert_eq!(d.operator, Some(OP.parse().unwrap()));
        assert_eq!(
            (d.epoch, d.token_hash, d.revoked),
            (2, Some([0xAB; 32]), false)
        );
        let o = store.principal(&op).unwrap().unwrap();
        assert_eq!(
            (o.epoch, o.token_hash, o.revoked),
            (1, Some([0xCD; 32]), false)
        );
        assert_eq!((o.operator, o.scopes.len()), (None, 1));
        // A revision committed before v3 has no known committer: never trusted.
        assert_eq!(
            store.policy_committer(&SWARM.parse().unwrap()).unwrap(),
            None
        );
        assert_eq!(store.shadow_total(u64::from(u32::MAX)).unwrap(), 0);
        let obs = PrincipalRef::Observer(OBS.parse().unwrap());
        store
            .create_principal(obs, Some(OP.parse().unwrap()), [7; 32], WallMs(NOW))
            .unwrap();
        assert_eq!(
            store.principal(&obs).unwrap().unwrap().operator,
            Some(OP.parse().unwrap())
        );
        drop(store);
        let c = Connection::open(&path).unwrap();
        // The rebuilt table enforces the observer kind and its operator link.
        let orphan = c.execute(
            "INSERT INTO principals VALUES ('obs_1123456789ABCDEFGHJKMNPQRS', 'observer', NULL, 1, NULL, 0)",
            [],
        );
        assert!(orphan.is_err(), "an observer needs an operator");
        let bad_kind = c.execute(
            "INSERT INTO principals VALUES ('x_1', 'session', '{OP}', 1, NULL, 0)",
            [],
        );
        assert!(bad_kind.is_err());
        let fk: i64 = c
            .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(fk, 0);
        let indexes: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index'
                   AND name IN ('principals_by_token', 'principals_by_operator')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(indexes, 2);
        drop(c);
        check_invariants(&path, None);
    }

    #[test]
    fn refuses_a_newer_schema_and_reports_corruption() {
        let faults = || Arc::new(NoFaults) as Arc<dyn FaultInjector>;
        let dir = temp_store_dir().unwrap();
        let _guard = DirGuard(dir.clone());
        drop(SqliteStore::open(&dir, faults()).unwrap());
        let c = Connection::open(dir.join(DB_FILE)).unwrap();
        c.execute_batch(&format!("PRAGMA user_version={}", SCHEMA_VERSION + 1))
            .unwrap();
        drop(c);
        assert_eq!(
            SqliteStore::open(&dir, faults()).err(),
            Some(OpenError::NewerVersion(SCHEMA_VERSION + 1))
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
            let h = harness();
            let before_rows = h.service.store().snapshot_text();
            let before = states(&db(&h));
            h.faults.arm(point, 1);
            let mut h = h;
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
            let again = op(&mut h);
            let expected_ok = !point.starts_with("store.audit");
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

            h.service.revoke_principal(&id).unwrap();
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
             INSERT INTO grants (principal, swarm_id) VALUES ('{OP}', 'broken');"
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
        let mut fx = fixture();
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
        // Unrelated tick work (the queued deliveries expire) happens first, while the
        // closed window is still inside retention.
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
        let retry = send(&mut h, "alice", "carol", "k");
        assert_eq!(retry.ok().unwrap()["duplicate"], json!(true));
        assert_eq!(retry.ok().unwrap()["message_id"]["origin_seq"], json!(4));

        h.faults.arm(AFTER_COMMIT, 1);
        assert_eq!(
            op_for("store.commit_policy")(&mut h).code(),
            Some("internal")
        );
        let mut h = h.restart().unwrap();
        let again = op_for("store.commit_policy")(&mut h);
        assert_eq!(again.ok().unwrap()["revision"], json!(2));

        // A lease committed before a crash: after the restart grace it lapses.
        h.faults.arm(AFTER_COMMIT, 1);
        assert_eq!(op_for("store.apply")(&mut h).code(), Some("internal"));
        let before = states(&db(&h));
        let mut h = h.restart().unwrap();
        h.clock.advance_monotonic(60_000);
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
            let r = send(&mut h, "alice", "carol", "after-crash");
            let ok = r
                .ok()
                .unwrap_or_else(|| panic!("run {run}: refused {:?}", r.code()));
            assert_eq!(ok["message_id"]["origin_seq"], json!(last + 1), "run {run}");
            check_invariants(&db, None);
        }
    }
    /// A v5 database migrates to v6: every Swarm gets the record of a never-switched
    /// Swarm (native, off, revision 0) registered at its earliest audit time, earlier
    /// operations carry no request digest, and earlier deliveries no driver epoch.
    #[test]
    fn a_v5_database_migrates_to_v6_with_native_authority_records() {
        use swarm_kernel_core::authority::Authority;
        use swarm_kernel_core::ext_paseo::switch::NativeMode;
        use swarm_kernel_core::ext_paseo::switch::SwitchStore;
        use swarm_kernel_core::traits::{
            AuthorityStore, ControlStore, OperationKey, OutboxStore, PrincipalRef,
        };
        const OTHER: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
        const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
        let dir = temp_store_dir().unwrap();
        let _guard = DirGuard(dir.clone());
        let path = swarm_kernel_store::create_v5_database(&dir).unwrap();
        let c = Connection::open(&path).unwrap();
        c.execute_batch(&format!(
            "PRAGMA foreign_keys=OFF;
             INSERT INTO swarms VALUES ('{SWARM}', 'proj_0123456789ABCDEFGHJKMNPQRS', 'loc', 'team');
             INSERT INTO swarms VALUES ('{OTHER}', 'proj_0123456789ABCDEFGHJKMNPQRS', 'loc', 'team-2');
             INSERT INTO seqs VALUES ('{SWARM}', '{NODE}', 1);
             INSERT INTO messages VALUES ('{SWARM}', '{NODE}', 1, '{D1}', {NOW}, X'7B7D');
             INSERT INTO deliveries VALUES ('{D1}', '{SWARM}', '{NODE}', 1, 'alice', 'bob',
               'queued', 0, 0, 0, NULL, 0, {}, 1, NULL);
             INSERT INTO audit (at, swarm, delivery_id, kind, detail)
               VALUES ({NOW}, '{SWARM}', '{D1}', 'message.admitted', '');
             INSERT INTO audit (at, swarm, delivery_id, kind, detail)
               VALUES ({early}, '{SWARM}', NULL, 'swarm.registered', '');
             INSERT INTO operations VALUES ('{OP}', 'swarm.register', 'r1', X'{d}', X'7B7D', {NOW});",
            NOW + 1_800_000,
            early = NOW - 5,
            d = "AB".repeat(32)
        ))
        .unwrap();
        drop(c);
        assert_eq!(
            SqliteStore::open_with(&dir, Arc::new(NoFaults), false).err(),
            Some(OpenError::NeedsMigration(5))
        );
        let store = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
        let pragmas: BTreeMap<String, String> = store.pragmas().unwrap().into_iter().collect();
        assert_eq!(
            pragmas["user_version"],
            format!("Integer({SCHEMA_VERSION})")
        );
        let a = store.authority(&SWARM.parse().unwrap()).unwrap().unwrap();
        assert_eq!(
            (
                a.authority,
                a.ext.native_mode,
                a.ext.mode_revision,
                a.driver_epoch
            ),
            (Authority::Native, NativeMode::Off, 0, 0)
        );
        assert_eq!(
            (
                a.worker_generation,
                a.placement_revision,
                a.ext.registration_revision
            ),
            (0, 0, 0)
        );
        assert_eq!((a.registered_at.0, a.lineage_revision), (NOW - 5, 0));
        assert!(
            a.ext.transition.is_none() && a.ext.registration.is_none() && a.ext.placement.is_none()
        );
        let b = store.authority(&OTHER.parse().unwrap()).unwrap().unwrap();
        assert_eq!(b.registered_at.0, 0, "no audit row: registered at 0");
        assert_eq!(
            store.last_transition(&SWARM.parse().unwrap()).unwrap(),
            None
        );
        let op = store
            .operation(&OperationKey {
                principal: PrincipalRef::Operator(OP.parse().unwrap()),
                method: "paseo.swarm.register",
                operation_id: "r1".parse().unwrap(),
            })
            .unwrap()
            .unwrap();
        assert_eq!(op.request_digest, None);
        assert_eq!(
            store
                .delivery(&D1.parse().unwrap())
                .unwrap()
                .unwrap()
                .lease_holder,
            None
        );
        drop(store);
        check_invariants(&path, None);
    }

    /// A v8 database is upgraded: lineage rows keep their explicit grants, the switch
    /// settlement table starts empty, and a row without a list (default rules, #1393 B)
    /// says so with the word `null`. A missing value is refused (V19, N1).
    #[test]
    fn a_v8_database_keeps_its_grants_and_can_store_that_there_are_none() {
        use swarm_kernel_core::lineage::LineageState;
        let dir = temp_store_dir().unwrap();
        let _guard = DirGuard(dir.clone());
        let path = swarm_kernel_store::create_v8_database(&dir).unwrap();
        let c = Connection::open(&path).unwrap();
        c.execute_batch(&format!(
            "INSERT INTO lineage (swarm_id, member_id, generation, parent_member_id, provider,
               grants, depth, state, origin_node, admitted_at)
             VALUES ('{SWARM}', 'kid', 1, 'lead', 'codex', X'5B5D', 1, 'admitted', '{NODE}', {NOW});"
        ))
        .unwrap();
        drop(c);
        assert_eq!(
            SqliteStore::open_with(&dir, Arc::new(NoFaults), false).err(),
            Some(OpenError::NeedsMigration(8))
        );
        let store = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
        let pragmas: BTreeMap<String, String> = store.pragmas().unwrap().into_iter().collect();
        assert_eq!(
            pragmas["user_version"],
            format!("Integer({SCHEMA_VERSION})")
        );
        let swarm = SWARM.parse().unwrap();
        let lineage = store.all_lineage(&swarm).unwrap();
        assert_eq!(lineage.len(), 1);
        assert_eq!(lineage[0].grants_json.as_deref(), Some(&b"[]"[..]));
        assert_eq!(lineage[0].state, LineageState::Admitted);
        drop(store);
        let c = Connection::open(&path).unwrap();
        let insert = |grants: &str| {
            c.execute_batch(&format!(
                "INSERT INTO lineage (swarm_id, member_id, generation, parent_member_id, provider,
                   grants, depth, state, origin_node, admitted_at)
                 VALUES ('{SWARM}', 'imported', 1, 'lead', 'codex', {grants}, 1, 'admitted',
                   '{NODE}', {NOW});"
            ))
        };
        insert("NULL").unwrap_err();
        insert("CAST('null' AS BLOB)").unwrap();
        let settlements: i64 = c
            .query_row("SELECT COUNT(*) FROM switch_settlements", [], |r| r.get(0))
            .unwrap();
        assert_eq!(settlements, 0);
        drop(c);
        let store = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
        let imported = store
            .all_lineage(&swarm)
            .unwrap()
            .into_iter()
            .find(|m| m.member_id.as_str() == "imported")
            .unwrap();
        assert_eq!(imported.grants_json, None);
        drop(store);
        check_invariants(&path, None);
    }

    /// A v7 database migrates to the current schema through v8: the lifecycle
    /// tables start empty, every Swarm keeps `lineage_revision` 0, and earlier rows
    /// are untouched.
    #[test]
    fn a_v7_database_migrates_to_v8_with_empty_lifecycle_tables() {
        use swarm_kernel_core::lineage::LifecycleStore;
        use swarm_kernel_core::traits::{AuthorityStore, ControlStore, OperationKey, PrincipalRef};
        const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
        let dir = temp_store_dir().unwrap();
        let _guard = DirGuard(dir.clone());
        let path = swarm_kernel_store::create_v7_database(&dir).unwrap();
        let c = Connection::open(&path).unwrap();
        c.execute_batch(&format!(
            "INSERT INTO operations (principal, method, operation_id, params_digest, result, at, request_digest)
               VALUES ('{OP}', 'swarm.register', 'r1', X'{d}', X'7B7D', {NOW}, X'{d}');",
            d = "CD".repeat(32)
        ))
        .unwrap();
        drop(c);
        assert_eq!(
            SqliteStore::open_with(&dir, Arc::new(NoFaults), false).err(),
            Some(OpenError::NeedsMigration(7))
        );
        let store = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
        let pragmas: BTreeMap<String, String> = store.pragmas().unwrap().into_iter().collect();
        assert_eq!(
            pragmas["user_version"],
            format!("Integer({SCHEMA_VERSION})")
        );
        let swarm = SWARM.parse().unwrap();
        assert!(store.all_lineage(&swarm).unwrap().is_empty());
        assert!(store.all_proposals(&swarm).unwrap().is_empty());
        assert!(store.all_intents(&swarm).unwrap().is_empty());
        assert_eq!(
            store
                .spawns_since(&swarm, swarm_kernel_core::traits::WallMs(0))
                .unwrap(),
            0
        );
        assert!(store.authority(&swarm).unwrap().is_none());
        let op = store
            .operation(&OperationKey {
                principal: PrincipalRef::Operator(OP.parse().unwrap()),
                method: "paseo.swarm.register",
                operation_id: "r1".parse().unwrap(),
            })
            .unwrap()
            .unwrap();
        assert_eq!(op.request_digest, Some([0xCD; 32]));
        drop(store);
        check_invariants(&path, None);
    }

    /// A v6 database migrates to v7: earlier operations carry no authentication
    /// method or grant, and the operator tables start empty (no passphrase, no
    /// failures, no grants).
    #[test]
    fn a_v6_database_migrates_to_v7_with_empty_operator_tables() {
        use swarm_kernel_core::operator::OperatorStore;
        use swarm_kernel_core::traits::{ControlStore, OperationKey, PrincipalRef};
        const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
        let dir = temp_store_dir().unwrap();
        let _guard = DirGuard(dir.clone());
        let path = swarm_kernel_store::create_v6_database(&dir).unwrap();
        let c = Connection::open(&path).unwrap();
        c.execute_batch(&format!(
            "INSERT INTO operations (principal, method, operation_id, params_digest, result, at, request_digest)
               VALUES ('{OP}', 'swarm.register', 'r1', X'{d}', X'7B7D', {NOW}, X'{d}');",
            d = "CD".repeat(32)
        ))
        .unwrap();
        drop(c);
        assert_eq!(
            SqliteStore::open_with(&dir, Arc::new(NoFaults), false).err(),
            Some(OpenError::NeedsMigration(6))
        );
        let store = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
        let pragmas: BTreeMap<String, String> = store.pragmas().unwrap().into_iter().collect();
        assert_eq!(
            pragmas["user_version"],
            format!("Integer({SCHEMA_VERSION})")
        );
        let op = store
            .operation(&OperationKey {
                principal: PrincipalRef::Operator(OP.parse().unwrap()),
                method: "paseo.swarm.register",
                operation_id: "r1".parse().unwrap(),
            })
            .unwrap()
            .unwrap();
        assert_eq!(op.request_digest, Some([0xCD; 32]));
        assert!(op.auth.is_none());
        assert!(!store.has_passphrase(&OP.parse().unwrap()).unwrap());
        assert_eq!(store.attempts().unwrap().failures, 0);
        assert!(store.all_grants().unwrap().is_empty());
        drop(store);
        check_invariants(&path, None);
    }

    /// A v9 database migrates to v10: the downgrade manifest and hand-back tables
    /// start empty and nothing earlier changes.
    #[test]
    fn a_v9_database_migrates_to_v10_with_empty_handback_tables() {
        let dir = temp_store_dir().unwrap();
        let _guard = DirGuard(dir.clone());
        let path = swarm_kernel_store::create_v9_database(&dir).unwrap();
        assert_eq!(
            SqliteStore::open_with(&dir, Arc::new(NoFaults), false).err(),
            Some(OpenError::NeedsMigration(9))
        );
        let store = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
        let pragmas: BTreeMap<String, String> = store.pragmas().unwrap().into_iter().collect();
        assert_eq!(
            pragmas["user_version"],
            format!("Integer({SCHEMA_VERSION})")
        );
        drop(store);
        let c = Connection::open(&path).unwrap();
        for table in ["switch_manifest", "handbacks"] {
            let n: i64 = c
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
                .unwrap();
            assert_eq!(n, 0, "{table}");
        }
        drop(c);
        check_invariants(&path, None);
    }

    /// V11 (P3-10b3) adds only partial indexes: existing rows survive and the bounded
    /// lifecycle reads use the new indexes.
    #[test]
    fn a_v10_database_migrates_to_v11_with_bounded_read_indexes() {
        let dir = temp_store_dir().unwrap();
        let _guard = DirGuard(dir.clone());
        let path = swarm_kernel_store::create_v10_database(&dir).unwrap();
        {
            let c = Connection::open(&path).unwrap();
            c.execute_batch(
                "INSERT INTO lineage (swarm_id, member_id, generation, parent_member_id, provider, \
                 grants, depth, state, origin_node, admitted_at) VALUES \
                 ('s', 'm', 1, 'p', 'codex', NULL, 1, 'terminated', 'n', 1), \
                 ('s', 'm', 2, 'p', 'codex', NULL, 1, 'active', 'n', 2);",
            )
            .unwrap();
        }
        assert_eq!(
            SqliteStore::open_with(&dir, Arc::new(NoFaults), false).err(),
            Some(OpenError::NeedsMigration(10))
        );
        let store = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
        let pragmas: BTreeMap<String, String> = store.pragmas().unwrap().into_iter().collect();
        assert_eq!(
            pragmas["user_version"],
            format!("Integer({SCHEMA_VERSION})")
        );
        drop(store);
        let c = Connection::open(&path).unwrap();
        for index in ["lineage_live", "proposals_pending", "intents_open"] {
            let n: i64 = c
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?1",
                    [index],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(n, 1, "{index}");
        }
        let rows: i64 = c
            .query_row("SELECT COUNT(*) FROM lineage", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 2);
        // The bounded reads seek their partial index (rows scanned stay bounded,
        // not only rows returned).
        for (sql, index) in [
            (
                "SELECT generation FROM lineage WHERE swarm_id = 's' AND state != 'terminated' \
                 ORDER BY member_id, generation",
                "lineage_live",
            ),
            (
                "SELECT proposal_id FROM proposals WHERE swarm_id = 's' AND state = 'pending' \
                 ORDER BY created_at, proposal_id",
                "proposals_pending",
            ),
            (
                "SELECT intent_id FROM intents WHERE swarm_id = 's' \
                 AND state NOT IN ('done', 'failed', 'cancelled') ORDER BY seq",
                "intents_open",
            ),
        ] {
            let plan: String = c
                .query_row(&format!("EXPLAIN QUERY PLAN {sql}"), [], |r| r.get(3))
                .unwrap();
            assert!(plan.contains(index), "{plan}");
        }
        drop(c);
        check_invariants(&path, None);
    }

    /// V12 (P3-11a, Lead ruling #1647 R3) adds only the filtered intent indexes:
    /// existing rows survive, and a page filtered by state, by member or by both
    /// seeks an index whose leading columns are its equality filters followed by
    /// `seq`, with no temporary sort, so non-matching retained rows are never read.
    #[test]
    fn a_v11_database_migrates_to_v12_with_filtered_intent_indexes() {
        let dir = temp_store_dir().unwrap();
        let _guard = DirGuard(dir.clone());
        let path = swarm_kernel_store::create_v11_database(&dir).unwrap();
        {
            let c = Connection::open(&path).unwrap();
            c.execute_batch(
                "INSERT INTO intents (intent_id, swarm_id, seq, kind, member_id, origin, \
                 depends_on, replay_key, state, lease_epoch, outcome_unknown, issued_at, \
                 expires_at, exempt) VALUES \
                 ('i1', 's', 1, 'create', 'm', 'spawn', '[]', 'r1', 'done', 0, 0, 1, 2, 0), \
                 ('i2', 's', 2, 'create', 'm', 'spawn', '[]', 'r2', 'pending', 0, 0, 1, 2, 0);",
            )
            .unwrap();
        }
        assert_eq!(
            SqliteStore::open_with(&dir, Arc::new(NoFaults), false).err(),
            Some(OpenError::NeedsMigration(11))
        );
        let store = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
        let pragmas: BTreeMap<String, String> = store.pragmas().unwrap().into_iter().collect();
        assert_eq!(
            pragmas["user_version"],
            format!("Integer({SCHEMA_VERSION})")
        );
        drop(store);
        let c = Connection::open(&path).unwrap();
        let rows: i64 = c
            .query_row("SELECT COUNT(*) FROM intents", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 2);
        // The statements intents_page builds (SqliteStore::intents_page), with and
        // without a cursor.
        let columns = "SELECT intent_id FROM intents WHERE swarm_id = 's'";
        for (filter, index) in [
            ("AND state = 'done'", "intents_by_state"),
            ("AND member_id = 'm'", "intents_by_member"),
            (
                "AND state = 'done' AND member_id = 'm'",
                "intents_by_member_state",
            ),
        ] {
            for cursor in ["", "AND seq < 10"] {
                let sql = format!("{columns} {cursor} {filter} ORDER BY seq DESC LIMIT 5");
                let mut stmt = c.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
                let plan: Vec<String> = stmt
                    .query_map([], |r| r.get::<_, String>(3))
                    .unwrap()
                    .collect::<Result<_, _>>()
                    .unwrap();
                let plan = plan.join(" | ");
                assert!(plan.contains(index), "{sql}: {plan}");
                assert!(!plan.contains("TEMP B-TREE"), "{sql}: {plan}");
                assert!(!plan.starts_with("SCAN"), "{sql}: {plan}");
            }
        }
        // Work, not only the plan: behind 2,000 retained non-matching rows, each
        // filtered page runs no full-scan step and a small number of VM steps. The
        // control disables the index (`+state`) and must cost per retained row, so
        // the measure does detect a scan.
        c.execute_batch("BEGIN").unwrap();
        for seq in 3..2003 {
            c.execute(
                "INSERT INTO intents (intent_id, swarm_id, seq, kind, member_id, origin, \
                 depends_on, replay_key, state, lease_epoch, outcome_unknown, issued_at, \
                 expires_at, exempt) VALUES (?1, 's', ?2, 'create', 'x', 'spawn', '[]', ?1, \
                 'done', 0, 0, 1, 2, 0)",
                rusqlite::params![format!("r{seq}"), seq],
            )
            .unwrap();
        }
        c.execute_batch("COMMIT").unwrap();
        let steps = |filter: &str| {
            let sql = format!("{columns} {filter} ORDER BY seq DESC LIMIT 5");
            let mut stmt = c.prepare(&sql).unwrap();
            let ids: Vec<String> = stmt
                .query_map([], |r| r.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            let full = stmt.get_status(rusqlite::StatementStatus::FullscanStep);
            let vm = stmt.get_status(rusqlite::StatementStatus::VmStep);
            (ids, full, vm)
        };
        for filter in [
            "AND state = 'pending'",
            "AND member_id = 'm'",
            "AND state = 'pending' AND member_id = 'm'",
        ] {
            let (ids, full, vm) = steps(filter);
            assert!(!ids.is_empty(), "{filter}");
            assert_eq!(full, 0, "{filter}");
            assert!(vm < 200, "{filter}: {vm} VM steps");
        }
        let (ids, full, vm) = steps("AND +state = 'pending'");
        assert_eq!(ids, ["i2"]);
        assert!(
            full >= 2000 || vm >= 2000,
            "control: {full} full-scan, {vm} VM steps"
        );
        drop(c);
        check_invariants(&path, None);
    }

    /// V18 (H1-5-VC3 V3): a deadline above the largest number of the protocol, which an
    /// older kernel could store, becomes that number. Damage and every other value stay.
    #[test]
    fn a_v17_database_migrates_to_v18_with_no_deadline_after_the_last() {
        let dir = temp_store_dir().unwrap();
        let _guard = DirGuard(dir.clone());
        let path = swarm_kernel_store::create_v17_database(&dir).unwrap();
        let max: i64 = (1 << 53) - 1;
        let stored = [
            (Some(max + 1), Some(max)),
            (Some(max + 60_000), Some(max)),
            (Some(i64::MAX), Some(max)),
            (Some(max), Some(max)),
            (Some(max - 1), Some(max - 1)),
            (Some(0), Some(0)),
            (Some(-1), Some(-1)),
            (Some(i64::MIN), Some(i64::MIN)),
            (None, None),
        ];
        {
            let c = Connection::open(&path).unwrap();
            c.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
            for (n, (old, _)) in (1..).zip(stored) {
                let sql =
                    "INSERT INTO shadow_attempts VALUES ('win', printf('%02d', ?1), x'00', ?2)";
                c.execute(sql, rusqlite::params![n, old]).unwrap();
            }
        }
        drop(SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap());
        let c = Connection::open(&path).unwrap();
        let mut stmt = c
            .prepare("SELECT next_deadline FROM shadow_attempts ORDER BY attempt_id")
            .unwrap();
        let rows = stmt.query_map([], |r| r.get(0)).unwrap();
        let after: Vec<Option<i64>> = rows.collect::<Result<_, _>>().unwrap();
        assert_eq!(after, stored.map(|(_, new)| new));
    }

    /// V18 (H1-5): what was leased is exposed, nothing else is, and every column a v17
    /// ledger has keeps its value. A leased or consumed row without the mark is corrupt.
    #[test]
    fn a_v17_database_migrates_to_v18_with_leased_deliveries_exposed() {
        use swarm_kernel_core::traits::{OutboxStore, StoreError};
        let dir = temp_store_dir().unwrap();
        let _guard = DirGuard(dir.clone());
        let path = swarm_kernel_store::create_v17_database(&dir).unwrap();
        let columns: Vec<String> = {
            let c = Connection::open(&path).unwrap();
            let mut stmt = c
                .prepare("SELECT 'quote(' || name || ')' FROM pragma_table_info('deliveries')")
                .unwrap();
            let names = stmt.query_map([], |r| r.get(0)).unwrap();
            names.collect::<Result<_, _>>().unwrap()
        };
        let rows = |what: &str| -> Vec<String> {
            let c = Connection::open(&path).unwrap();
            let sql = format!("SELECT {what} FROM deliveries ORDER BY delivery_id");
            let mut stmt = c.prepare(&sql).unwrap();
            let rows = stmt.query_map([], |r| r.get(0)).unwrap();
            rows.collect::<Result<_, _>>().unwrap()
        };
        let all = format!("concat_ws(' ', {})", columns.join(", "));
        {
            let c = Connection::open(&path).unwrap();
            let expires_at = i64::try_from(NOW + 1_800_000).unwrap();
            c.execute(
                &format!("INSERT INTO seqs VALUES ('{SWARM}', '{NODE}', 3)"),
                [],
            )
            .unwrap();
            for (id, seq, state, unknown, epoch) in [
                (D1, 1, "queued", 0, 0),
                (D2, 2, "queued", 1, 3),
                (D3, 3, "uncertain", 1, 1),
            ] {
                c.execute(
                    &format!(
                        "INSERT INTO messages VALUES ('{SWARM}', '{NODE}', ?1, ?2, {NOW}, X'7B7D')"
                    ),
                    rusqlite::params![seq, id],
                )
                .unwrap();
                c.execute(
                    &format!(
                        "INSERT INTO deliveries (delivery_id, swarm, node, seq, sender, recipient,
                             state, outcome_unknown, lease_epoch, lease_open, holder_idempotent,
                             expires_at, admission_order) VALUES
                         (?1, '{SWARM}', '{NODE}', ?2, 'alice', 'bob', ?3, ?4, ?5, 0, 0, ?6, ?2)"
                    ),
                    rusqlite::params![id, seq, state, unknown, epoch, expires_at],
                )
                .unwrap();
            }
        }
        let before = rows(&all);
        assert_eq!(before.len(), 3);
        assert_eq!(
            SqliteStore::open_with(&dir, Arc::new(NoFaults), false).err(),
            Some(OpenError::NeedsMigration(17))
        );
        let store = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
        let read = |id: &str| {
            let fresh = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
            fresh.delivery(&id.parse().unwrap())
        };
        let marks = [D1, D2, D3].map(|id| store.delivery(&id.parse().unwrap()).unwrap());
        assert_eq!(marks.map(|d| d.unwrap().exposed), [false, true, true]);
        drop(store);
        assert_eq!(rows(&all), before);
        assert_eq!(rows("quote(exposed)"), ["0", "1", "1"]);
        let c = Connection::open(&path).unwrap();
        let version: u32 = c
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        check_invariants(&path, None);

        let set = |id: &str, what: &str| {
            c.execute_batch(&format!(
                "UPDATE deliveries SET {what} WHERE delivery_id = '{id}'"
            ))
        };
        assert!(set(D1, "exposed = 2").is_err());
        assert!(set(D1, "exposed = NULL").is_err());
        // An inbox exposes without a lease.
        set(D1, "exposed = 1").unwrap();
        assert!(read(D1).unwrap().unwrap().exposed);
        for (id, damage) in [
            (D2, "exposed = 0"),
            (D3, "exposed = 0"),
            (D1, "exposed = 0, state = 'consumed', terminal_at = 5"),
        ] {
            set(id, damage).unwrap();
            assert_eq!(read(id).err(), Some(StoreError::corrupt()), "{damage}");
        }
        set(D1, "exposed = 1").unwrap();
        assert!(read(D1).unwrap().is_some());
    }

    /// V13 (REQ-1k) adds the availability records and the two hold columns: the rows of
    /// a v12 ledger keep every value, no delivery is held and no member is out.
    #[test]
    fn a_v12_database_migrates_to_v13_with_its_deliveries_untouched() {
        use swarm_kernel_core::availability::AvailabilityStore;
        const V12_COLUMNS: [&str; 16] = [
            "delivery_id",
            "swarm",
            "node",
            "seq",
            "sender",
            "recipient",
            "state",
            "outcome_unknown",
            "lease_epoch",
            "lease_open",
            "holder",
            "holder_idempotent",
            "expires_at",
            "admission_order",
            "terminal_at",
            "holder_driver_epoch",
        ];
        let dir = temp_store_dir().unwrap();
        let _guard = DirGuard(dir.clone());
        let path = swarm_kernel_store::create_v12_database(&dir).unwrap();
        let rows = |extra: &str| -> Vec<String> {
            let c = Connection::open(&path).unwrap();
            let sql = format!(
                "SELECT concat_ws(' ', {}) {extra} \
                 FROM deliveries ORDER BY delivery_id",
                V12_COLUMNS.map(|c| format!("quote({c})")).join(", ")
            );
            let mut stmt = c.prepare(&sql).unwrap();
            let rows = stmt.query_map([], |r| r.get(0)).unwrap();
            rows.collect::<Result<_, _>>().unwrap()
        };
        {
            let c = Connection::open(&path).unwrap();
            let expires_at = i64::try_from(NOW + 1_800_000).unwrap();
            let columns = "delivery_id, swarm, node, seq, sender, recipient, state, \
                outcome_unknown, lease_epoch, lease_open, holder_idempotent, expires_at, \
                admission_order";
            c.execute(
                &format!("INSERT INTO seqs VALUES ('{SWARM}', '{NODE}', 3)"),
                [],
            )
            .unwrap();
            for (id, seq, state, unknown, epoch) in [
                (D1, 1, "queued", 0, 0),
                (D2, 2, "queued", 1, 3),
                (D3, 3, "uncertain", 1, 1),
            ] {
                c.execute(
                    &format!(
                        "INSERT INTO messages VALUES ('{SWARM}', '{NODE}', ?1, ?2, {NOW}, X'7B7D')"
                    ),
                    rusqlite::params![seq, id],
                )
                .unwrap();
                c.execute(
                    &format!(
                        "INSERT INTO deliveries ({columns}) VALUES \
                         (?1, '{SWARM}', '{NODE}', ?2, 'alice', 'bob', ?3, ?4, ?5, 0, 0, ?6, ?2)"
                    ),
                    rusqlite::params![id, seq, state, unknown, epoch, expires_at],
                )
                .unwrap();
            }
        }
        let before = rows("");
        assert_eq!(before.len(), 3);
        assert_eq!(
            SqliteStore::open_with(&dir, Arc::new(NoFaults), false).err(),
            Some(OpenError::NeedsMigration(12))
        );
        let store = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
        let swarm = SWARM.parse().unwrap();
        assert!(store.availabilities(&swarm).unwrap().is_empty());
        assert!(store.waiting(None).unwrap().is_empty());
        drop(store);
        assert_eq!(rows(""), before);
        let held = rows("|| ' ' || quote(held_remaining) || quote(hard_end)");
        assert!(held.iter().all(|r| r.ends_with(" NULLNULL")), "{held:?}");
        let version: u32 = Connection::open(&path)
            .unwrap()
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        check_invariants(&path, None);
    }

    /// H1-2 (V14): a V13 database with a live kernel Swarm migrates with every
    /// existing column untouched. The new columns are empty: no attachment is stored,
    /// no delivery has a domain or a stranded mark, no intent has a kind, a pin or a
    /// lease principal (the server treats all of these conservatively, SPEC §15.8,
    /// §15.9). (The first attach after a restart is in testkit `tests/authority.rs`.)
    #[test]
    fn a_v13_database_with_a_live_kernel_swarm_migrates_to_v14() {
        use swarm_kernel_core::authority::Authority;
        use swarm_kernel_core::binding::DeliveryDomain;
        use swarm_kernel_core::ids::{DeliveryId, DriverId, IntentId};
        use swarm_kernel_core::lineage::LifecycleStore;
        use swarm_kernel_core::traits::{AuthorityStore, OutboxStore};
        const I1: &str = "int_0123456789ABCDEFGHJKMNPQRS";
        const I2: &str = "int_1123456789ABCDEFGHJKMNPQRS";
        let dir = temp_store_dir().unwrap();
        let _guard = DirGuard(dir.clone());
        let path = swarm_kernel_store::create_v13_database(&dir).unwrap();
        let project = |table: &str, columns: &str, key: &str| -> Vec<String> {
            let c = Connection::open(&path).unwrap();
            let cols: Vec<String> = columns
                .split(',')
                .map(|c| format!("quote({})", c.trim()))
                .collect();
            let sql = format!(
                "SELECT concat_ws(' ', {}) FROM {table} ORDER BY {key}",
                cols.join(", ")
            );
            let mut stmt = c.prepare(&sql).unwrap();
            let rows = stmt.query_map([], |r| r.get(0)).unwrap();
            rows.collect::<Result<_, _>>().unwrap()
        };
        const DELIVERY_V13: &str = "delivery_id, swarm, node, seq, sender, recipient, state, \
            outcome_unknown, lease_epoch, lease_open, holder, holder_idempotent, expires_at, \
            admission_order, terminal_at, holder_driver_epoch, held_remaining, hard_end";
        const INTENT_V13: &str = "intent_id, swarm_id, seq, kind, member_id, generation, \
            origin, depends_on, replay_key, state, lease_epoch, outcome_unknown, \
            lease_driver_epoch, lease_idempotent, issued_at, expires_at, exempt";
        const AUTHORITY_V13: &str = "swarm_id, authority, native_mode, mode_revision, \
            driver_epoch, worker_generation, lineage_revision";
        {
            let c = Connection::open(&path).unwrap();
            let expires_at = i64::try_from(NOW + 1_800_000).unwrap();
            c.execute_batch(&format!(
                "INSERT INTO swarms VALUES ('{SWARM}', 'prj_0123456789ABCDEFGHJKMNPQRS', 'loc', 'team');
                 INSERT INTO swarm_authority (swarm_id, authority, native_mode, mode_revision,
                     driver_epoch, worker_generation, placement_revision, registration_revision,
                     registered_at, lineage_revision)
                 VALUES ('{SWARM}', 'kernel', 'off', 2, 7, 3, 0, 0, {NOW}, 4);
                 INSERT INTO seqs VALUES ('{SWARM}', '{NODE}', 3);"
            ))
            .unwrap();
            let columns = "delivery_id, swarm, node, seq, sender, recipient, state, \
                outcome_unknown, lease_epoch, lease_open, holder, holder_idempotent, \
                expires_at, admission_order, holder_driver_epoch";
            for (id, seq, state, unknown, epoch, open) in [
                (D1, 1, "queued", 0, 0, 0),
                (D2, 2, "queued", 1, 3, 0),
                (D3, 3, "dispatching", 0, 1, 1),
            ] {
                c.execute(
                    &format!(
                        "INSERT INTO messages VALUES ('{SWARM}', '{NODE}', ?1, ?2, {NOW}, X'7B7D')"
                    ),
                    rusqlite::params![seq, id],
                )
                .unwrap();
                let holder = (open == 1).then_some(DRV);
                let holder_epoch = (open == 1).then_some(7);
                c.execute(
                    &format!(
                        "INSERT INTO deliveries ({columns}) VALUES \
                         (?1, '{SWARM}', '{NODE}', ?2, 'alice', 'bob', ?3, ?4, ?5, ?6, ?7, 0, \
                          ?8, ?2, ?9)"
                    ),
                    rusqlite::params![
                        id,
                        seq,
                        state,
                        unknown,
                        epoch,
                        open,
                        holder,
                        expires_at,
                        holder_epoch
                    ],
                )
                .unwrap();
            }
            let columns = "intent_id, swarm_id, seq, kind, member_id, generation, origin, \
                launch_digest, prompt_digest, depends_on, replay_key, state, lease_epoch, \
                outcome_unknown, lease_driver_epoch, lease_idempotent, issued_at, expires_at, \
                exempt";
            for (id, seq, state, epoch, driver_epoch) in [
                (I1, 1, "dispatching", 1, Some(7)),
                (I2, 2, "pending", 0, None),
            ] {
                let member = if seq == 1 { "alice" } else { "bob" };
                c.execute(
                    &format!(
                        "INSERT INTO intents ({columns}) VALUES \
                         (?1, '{SWARM}', ?2, 'create', ?3, 1, 'apply', zeroblob(32), \
                          zeroblob(32), '', ?4, ?5, ?6, 0, ?7, ?8, {NOW}, ?9, 0)"
                    ),
                    rusqlite::params![
                        id,
                        seq,
                        member,
                        format!("rk-{member}"),
                        state,
                        epoch,
                        driver_epoch,
                        driver_epoch.map(|_| 0),
                        expires_at
                    ],
                )
                .unwrap();
            }
        }
        let before = (
            project("deliveries", DELIVERY_V13, "delivery_id"),
            project("intents", INTENT_V13, "intent_id"),
            project("swarm_authority", AUTHORITY_V13, "swarm_id"),
        );
        assert_eq!((before.0.len(), before.1.len(), before.2.len()), (3, 2, 1));
        assert_eq!(
            SqliteStore::open_with(&dir, Arc::new(NoFaults), false).err(),
            Some(OpenError::NeedsMigration(13))
        );
        let store = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
        let swarm = SWARM.parse().unwrap();
        let driver: DriverId = DRV.parse().unwrap();
        let record = store.authority(&swarm).unwrap().unwrap();
        assert_eq!(record.authority, Authority::Kernel);
        assert_eq!((record.driver_epoch, record.worker_generation), (7, 3));
        assert_eq!(store.attachment(&swarm, &driver).unwrap(), None);
        for id in [D1, D2, D3] {
            let d = store
                .delivery(&id.parse::<DeliveryId>().unwrap())
                .unwrap()
                .unwrap();
            assert_eq!(d.domain, DeliveryDomain::default(), "{id}");
        }
        let held = store.delivery(&D3.parse().unwrap()).unwrap().unwrap();
        let holder = held.lease_holder.unwrap();
        assert_eq!((holder.driver_epoch, holder.attach_epoch), (Some(7), None));
        for id in [I1, I2] {
            let i = store
                .intent(&id.parse::<IntentId>().unwrap())
                .unwrap()
                .unwrap();
            // 0.3 wrote only Paseo intents; V15 records that as their kind (Lead #201).
            assert_eq!(
                (i.binding_kind.as_str(), i.pin.as_ref()),
                ("paseo", None),
                "{id}"
            );
            if let Some(lease) = &i.lease {
                assert_eq!((lease.principal, lease.attach_epoch), (None, None), "{id}");
            }
        }
        drop(store);
        assert_eq!(
            (
                project("deliveries", DELIVERY_V13, "delivery_id"),
                project("intents", INTENT_V13, "intent_id"),
                project("swarm_authority", AUTHORITY_V13, "swarm_id"),
            ),
            before
        );
        let new_columns = project(
            "deliveries",
            "holder_attach_epoch, domain_driver, domain_kind, domain_handle, stranded",
            "delivery_id",
        );
        assert!(
            new_columns.iter().all(|r| r == "NULL NULL NULL NULL 0"),
            "{new_columns:?}"
        );
        let new_columns = project(
            "intents",
            "binding_kind, lease_driver, lease_attach_epoch, pin_driver, pin_kind",
            "intent_id",
        );
        assert!(
            new_columns
                .iter()
                .all(|r| r == "'paseo' NULL NULL NULL NULL"),
            "{new_columns:?}"
        );
        let attachments: i64 = Connection::open(&path)
            .unwrap()
            .query_row("SELECT count(*) FROM driver_attachments", [], |r| r.get(0))
            .unwrap();
        assert_eq!(attachments, 0);
        let version: u32 = Connection::open(&path)
            .unwrap()
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        check_invariants(&path, None);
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
                     lease_attach_epoch)
                 VALUES ('{I1}', '{SWARM}', 1, 'create', 'alice', 1, 'apply', zeroblob(32),
                     zeroblob(32), '', 'rk', 'dispatching', 1, 0, 1, 0, {NOW}, {expires_at}, 0,
                     'paseo', '{DRV}', 3);
                 INSERT INTO driver_attachments (swarm_id, driver, attach_epoch,
                     worker_generation, kinds)
                 VALUES ('{SWARM}', '{DRV}', 1, 1, 'paseo');"
            ))
            .unwrap();
        }
        let intent_id: IntentId = I1.parse().unwrap();
        let swarm = SWARM.parse().unwrap();
        let driver: DriverId = DRV.parse().unwrap();
        let read_intent = || {
            let store = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
            store.intent(&intent_id).map(|i| i.is_some())
        };
        let read_attachment = || {
            let store = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
            store.attachment(&swarm, &driver).map(|a| a.is_some())
        };
        assert_eq!(read_intent(), Ok(true));
        assert_eq!(read_attachment(), Ok(true));
        let set = |sql: &str| {
            Connection::open(&path).unwrap().execute_batch(sql).unwrap();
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
        ] {
            set(damage);
            assert_eq!(read_intent(), Err(StoreError::corrupt()), "{damage}");
            set(repair);
            assert_eq!(read_intent(), Ok(true), "{repair}");
        }
        for kinds in ["none", "paseo,paseo", "a,b,c,d,e,f,g,h,i", ""] {
            set(&format!("UPDATE driver_attachments SET kinds = '{kinds}'"));
            assert_eq!(
                read_attachment(),
                Err(StoreError::corrupt()),
                "kinds {kinds:?}"
            );
        }
        // `driver_attachments.attach_epoch` 0 cannot be written: the schema's CHECK
        // refuses it.
        set("UPDATE driver_attachments SET kinds = 'paseo'");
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
             INSERT INTO sessions (session_id, swarm_id, member, epoch, driver, binding)
                 VALUES ('{S1}', '{SWARM}', 'alice', 1, '{DRV}',
                 CAST('{{\"kind\":\"paseo\",\"agent_id\":\"x\"}}' AS BLOB));
             INSERT INTO sessions (session_id, swarm_id, member, epoch, driver, binding)
                 VALUES ('{S2}', '{SWARM}', 'bob', 1, '{DRV}',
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
                "INSERT INTO sessions (session_id, swarm_id, member, epoch, driver, binding,
                    replaced_at)
                 VALUES (?1, ?2, 'alice', ?3, ?4, CAST('{\"kind\":\"paseo\",\"handle\":\"h\"}' AS BLOB),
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
                 WHERE driver = ?1 AND ended_at IS NULL AND replaced_at IS NULL",
                [DRV],
                |r| r.get(0),
            )
            .unwrap()
        };
        assert_eq!(indexed(&c), 1);
        let plan: String = c
            .query_row(
                "EXPLAIN QUERY PLAN SELECT session_id FROM sessions AS s
                 WHERE s.driver = 'd' AND s.ended_at IS NULL AND s.replaced_at IS NULL",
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

    /// H1-2d (V15): a V14 database with live sessions migrates with every existing
    /// column untouched, and no session has ended. A row with half an end mark is
    /// corrupt, never read as a live session.
    /// H1-3 (SPEC §15.5): every Swarm of a v15 ledger was registered, so the v16
    /// migration gives each the origin `registered` and no created registration; a
    /// switched (`kernel`) one stays consistent. A row naming an unknown origin is
    /// refused by the column's CHECK.
    #[test]
    fn a_v15_database_migrates_to_v16_with_registered_origins() {
        use swarm_kernel_core::authority::{Authority, SwarmOrigin};
        use swarm_kernel_core::traits::{AuthorityStore, StoreError};
        const NATIVE: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
        let dir = temp_store_dir().unwrap();
        let _guard = DirGuard(dir.clone());
        let path = swarm_kernel_store::create_v15_database(&dir).unwrap();
        {
            // A switched `kernel` Swarm and a `native` one, as schema 15 stored them.
            let c = Connection::open(&path).unwrap();
            c.execute_batch(&format!(
                "INSERT INTO swarms VALUES ('{SWARM}', 'prj_0123456789ABCDEFGHJKMNPQRS', 'loc', 'team');
                 INSERT INTO swarms VALUES ('{NATIVE}', 'prj_1123456789ABCDEFGHJKMNPQRS', 'loc-2', 'team');
                 INSERT INTO swarm_authority (swarm_id, authority, native_mode, mode_revision,
                     driver_epoch, worker_generation, placement_revision, registration_revision,
                     registered_at, lineage_revision)
                 VALUES ('{SWARM}', 'kernel', 'off', 1, 1, 1, 0, 0, 5, 0);
                 INSERT INTO swarm_authority (swarm_id, authority, native_mode, mode_revision,
                     driver_epoch, worker_generation, placement_revision, registration_revision,
                     registered_at, lineage_revision)
                 VALUES ('{NATIVE}', 'native', 'off', 0, 0, 0, 0, 0, 5, 0);"
            ))
            .unwrap();
        }
        let store = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
        let switched: swarm_kernel_core::ids::SwarmId = SWARM.parse().unwrap();
        let native: swarm_kernel_core::ids::SwarmId = NATIVE.parse().unwrap();
        for (id, authority) in [(switched, Authority::Kernel), (native, Authority::Native)] {
            let record = store.authority(&id).unwrap().unwrap();
            assert_eq!(record.origin, SwarmOrigin::Registered, "{id}");
            assert_eq!(record.authority, authority, "{id}");
        }
        let c = Connection::open(&path).unwrap();
        let version: u32 = c
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        let mut stmt = c
            .prepare(
                "SELECT origin, created_title, created_placement FROM swarm_authority \
                 ORDER BY swarm_id",
            )
            .unwrap();
        let rows: Vec<(String, Option<String>, Option<String>)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        drop(stmt);
        assert_eq!(rows, vec![("registered".to_owned(), None, None); 2]);
        check_invariants(&path, None);
        // Lead #270, #272 corruption probes: an unknown origin is refused by the
        // column's CHECK; a registered Swarm with `created_*` values, and a switched
        // Swarm marked `created`, are corrupt when read.
        assert!(
            c.execute("UPDATE swarm_authority SET origin = 'adopted'", [])
                .is_err()
        );
        drop(store);
        let fresh = || SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
        for (sql, id) in [
            (
                format!(
                    "UPDATE swarm_authority SET created_title = 't' WHERE swarm_id = '{NATIVE}'"
                ),
                native,
            ),
            (
                format!(
                    "UPDATE swarm_authority SET created_placement = 'p' WHERE swarm_id = '{SWARM}'"
                ),
                switched,
            ),
            (
                format!("UPDATE swarm_authority SET origin = 'created' WHERE swarm_id = '{SWARM}'"),
                switched,
            ),
            (
                format!(
                    "UPDATE swarm_authority SET origin = 'created' WHERE swarm_id = '{NATIVE}'"
                ),
                native,
            ),
        ] {
            c.execute_batch(&sql).unwrap();
            assert_eq!(
                fresh().authority(&id).err(),
                Some(StoreError::corrupt()),
                "{sql}"
            );
            c.execute_batch(
                "UPDATE swarm_authority SET origin = 'registered', created_title = NULL, \
                 created_placement = NULL",
            )
            .unwrap();
        }
        assert!(fresh().authority(&switched).unwrap().is_some());
    }

    /// H1-4 (V17): a v16 database migrates with an empty credentials table and its
    /// sessions untouched. Corruption probes: the CHECKs refuse a credential row
    /// whose state and state time disagree, an epoch of 0, an expiry not after the
    /// issue, a short token hash and a repeated token hash; a row whose issuer is a
    /// credential reads as corrupt. A session whose owner does not fit its binding
    /// (an operator with a driver binding, a driver with kind `none`) reads as
    /// corrupt (Lead #330 Q4).
    #[test]
    fn a_v16_database_migrates_to_v17_with_no_credentials() {
        use swarm_kernel_core::credential::{CredentialState, CredentialStore};
        use swarm_kernel_core::ids::{CredentialId, SessionId};
        use swarm_kernel_core::traits::{ControlStore, StoreError};
        const S1: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
        const S2: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
        const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
        const C1: &str = "cred_0123456789ABCDEFGHJKMNPQRS";
        const C2: &str = "cred_1123456789ABCDEFGHJKMNPQRS";
        let dir = temp_store_dir().unwrap();
        let _guard = DirGuard(dir.clone());
        let path = swarm_kernel_store::create_v16_database(&dir).unwrap();
        {
            let c = Connection::open(&path).unwrap();
            c.execute_batch(&format!(
                "INSERT INTO swarms VALUES ('{SWARM}', 'prj_0123456789ABCDEFGHJKMNPQRS', 'loc', 'team');
                 INSERT INTO sessions (session_id, swarm_id, member, epoch, driver, binding)
                 VALUES ('{S1}', '{SWARM}', 'alice', 1, '{DRV}',
                     CAST('{{\"kind\":\"acme.chat\",\"handle\":\"h\"}}' AS BLOB));"
            ))
            .unwrap();
        }
        assert_eq!(
            SqliteStore::open_with(&dir, Arc::new(NoFaults), false).err(),
            Some(OpenError::NeedsMigration(16))
        );
        let store = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
        let s1: SessionId = S1.parse().unwrap();
        assert!(store.session(&s1).unwrap().is_some());
        let c1: CredentialId = C1.parse().unwrap();
        assert_eq!(store.credential(&c1).unwrap(), None);
        drop(store);
        let c = Connection::open(&path).unwrap();
        let version: u32 = c
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        let count: i64 = c
            .query_row("SELECT COUNT(*) FROM credentials", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
        check_invariants(&path, None);

        let row = |id: &str,
                   epoch: i64,
                   issued_by: &str,
                   expires: i64,
                   hash: &str,
                   state: &str,
                   state_at: &str| {
            format!(
                "INSERT INTO credentials (credential_id, swarm_id, member, session_id, epoch,
                     ceiling, issued_by, issued_at, expires_at, token_hash, state, state_at)
                 VALUES ('{id}', '{SWARM}', 'alice', '{S1}', {epoch}, x'6E756C6C', '{issued_by}',
                     1000, {expires}, {hash}, '{state}', {state_at})"
            )
        };
        let h1 = "zeroblob(32)";
        let h2 = "randomblob(32)";
        for bad in [
            row(C1, 1, OP, 2000, h1, "live", "5"),
            row(C1, 1, OP, 2000, h1, "revoked", "NULL"),
            row(C1, 1, OP, 2000, h1, "lost", "5"),
            row(C1, 0, OP, 2000, h1, "live", "NULL"),
            row(C1, 1, OP, 1000, h1, "live", "NULL"),
            row(C1, 1, OP, 2000, "zeroblob(31)", "live", "NULL"),
        ] {
            assert!(c.execute_batch(&bad).is_err(), "{bad}");
        }
        c.execute_batch(&row(C1, 1, OP, 2000, h1, "live", "NULL"))
            .unwrap();
        assert!(
            c.execute_batch(&row(C2, 1, DRV, 2000, h1, "live", "NULL"))
                .is_err()
        );
        c.execute_batch(&row(C2, 1, DRV, 2000, h2, "expired", "3000"))
            .unwrap();
        let fresh = || SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
        let c2: CredentialId = C2.parse().unwrap();
        assert_eq!(
            fresh().credential(&c1).unwrap().unwrap().state,
            CredentialState::Live
        );
        assert_eq!(
            fresh().credential(&c2).unwrap().unwrap().state,
            CredentialState::Expired { at: WallMs(3000) }
        );
        let (found, hash) = fresh().credential_by_token(&[0; 32]).unwrap().unwrap();
        assert_eq!((found.credential_id, hash), (c1, [0; 32]));
        check_invariants(&path, None);
        c.execute_batch(&format!(
            "UPDATE credentials SET issued_by = '{C2}' WHERE credential_id = '{C1}'"
        ))
        .unwrap();
        assert_eq!(fresh().credential(&c1).err(), Some(StoreError::corrupt()));
        c.execute_batch(&format!("UPDATE credentials SET issued_by = '{OP}'"))
            .unwrap();

        // The session owner invariant.
        let s2: SessionId = S2.parse().unwrap();
        for (owner, binding) in [
            (OP, r#"{"kind":"acme.chat","handle":"h2"}"#),
            (
                DRV,
                &format!(r#"{{"kind":"none","handle":"{S2}"}}"#) as &str,
            ),
        ] {
            c.execute_batch(&format!(
                "INSERT INTO sessions (session_id, swarm_id, member, epoch, driver, binding)
                 VALUES ('{S2}', '{SWARM}', 'bob', 1, '{owner}', CAST('{binding}' AS BLOB))"
            ))
            .unwrap();
            assert_eq!(
                fresh().session(&s2).err(),
                Some(StoreError::corrupt()),
                "{owner} {binding}"
            );
            c.execute_batch(&format!("DELETE FROM sessions WHERE session_id = '{S2}'"))
                .unwrap();
        }
        // The fitting pull-only shape reads.
        c.execute_batch(&format!(
            "INSERT INTO sessions (session_id, swarm_id, member, epoch, driver, binding)
             VALUES ('{S2}', '{SWARM}', 'bob', 1, '{OP}',
                 CAST('{{\"kind\":\"none\",\"handle\":\"{S2}\"}}' AS BLOB))"
        ))
        .unwrap();
        assert!(fresh().session(&s2).unwrap().is_some());
        check_invariants(&path, None);
    }

    #[test]
    fn a_v14_database_with_sessions_migrates_to_v15() {
        use swarm_kernel_core::ids::MemberId;
        use swarm_kernel_core::traits::{ControlStore, StoreError};
        const S1: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
        const S2: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
        let dir = temp_store_dir().unwrap();
        let _guard = DirGuard(dir.clone());
        let path = swarm_kernel_store::create_v14_database(&dir).unwrap();
        let rows = || -> Vec<String> {
            let c = Connection::open(&path).unwrap();
            let mut stmt = c
                .prepare(
                    "SELECT concat_ws(' ', quote(session_id), quote(swarm_id), quote(member), \
                     quote(epoch), quote(driver), quote(binding)) FROM sessions \
                     ORDER BY session_id",
                )
                .unwrap();
            let rows = stmt.query_map([], |r| r.get(0)).unwrap();
            rows.collect::<Result<_, _>>().unwrap()
        };
        {
            let c = Connection::open(&path).unwrap();
            c.execute_batch(&format!(
                "INSERT INTO swarms VALUES ('{SWARM}', 'prj_0123456789ABCDEFGHJKMNPQRS', 'loc', 'team');
                 INSERT INTO sessions VALUES ('{S1}', '{SWARM}', 'alice', 1, '{DRV}',
                     CAST('{{\"kind\":\"paseo\",\"agent_id\":\"a\"}}' AS BLOB));
                 INSERT INTO sessions VALUES ('{S2}', '{SWARM}', 'alice', 2, '{DRV}',
                     CAST('{{\"kind\":\"acme.chat\",\"handle\":\"h\"}}' AS BLOB));"
            ))
            .unwrap();
        }
        let before = rows();
        assert_eq!(before.len(), 2);
        assert_eq!(
            SqliteStore::open_with(&dir, Arc::new(NoFaults), false).err(),
            Some(OpenError::NeedsMigration(14))
        );
        let store = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
        let swarm = SWARM.parse().unwrap();
        let alice: MemberId = "alice".parse().unwrap();
        let current = store.current_session(&swarm, &alice).unwrap().unwrap();
        assert_eq!(
            (current.session_id.to_string(), current.ended),
            (S2.to_owned(), None)
        );
        let latest = store.latest_session(&swarm, &alice).unwrap().unwrap();
        assert_eq!(latest.session_id, current.session_id);
        drop(store);
        assert_eq!(rows(), before);
        let c = Connection::open(&path).unwrap();
        let marks: i64 = c
            .query_row(
                "SELECT count(*) FROM sessions WHERE ended_at IS NOT NULL OR end_reason IS NOT NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(marks, 0);
        // N3 (Lead #224): the superseded epoch is marked replaced (time unknown, 0),
        // the current one is not.
        let replaced: Vec<(String, Option<i64>)> = {
            let mut stmt = c
                .prepare("SELECT session_id, replaced_at FROM sessions ORDER BY epoch")
                .unwrap();
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
            rows.collect::<Result<_, _>>().unwrap()
        };
        assert_eq!(
            replaced,
            vec![(S1.to_owned(), Some(0)), (S2.to_owned(), None)]
        );
        let version: u32 = c
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        check_invariants(&path, None);
        // Half an end mark: corrupt, not a live session.
        c.execute(
            &format!("UPDATE sessions SET ended_at = {NOW} WHERE session_id = '{S2}'"),
            [],
        )
        .unwrap();
        drop(c);
        let store = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
        assert_eq!(
            store.current_session(&swarm, &alice).err(),
            Some(StoreError::corrupt())
        );
    }

    /// H1-2 #193 (Lead #201): V15 gives every approved launch and every intent written
    /// before it kind `paseo`, because 0.3 had only Paseo bindings; digests and kinds
    /// already stored are untouched. Afterwards a launch row without a kind cannot be
    /// stored, and an intent row without one reads as corrupt: no read path supplies
    /// a kind.
    #[test]
    fn a_v14_database_with_launches_and_intents_migrates_to_v15_with_kind_paseo() {
        use swarm_kernel_core::ids::{IntentId, MemberId};
        use swarm_kernel_core::lineage::LifecycleStore;
        use swarm_kernel_core::traits::StoreError;
        const I1: &str = "int_0123456789ABCDEFGHJKMNPQRS";
        const I2: &str = "int_1123456789ABCDEFGHJKMNPQRS";
        let dir = temp_store_dir().unwrap();
        let _guard = DirGuard(dir.clone());
        let path = swarm_kernel_store::create_v14_database(&dir).unwrap();
        let expires_at = i64::try_from(NOW + 1_800_000).unwrap();
        let intent = |id: &str, seq: u32, kind: &str| {
            format!(
                "INSERT INTO intents (intent_id, swarm_id, seq, kind, member_id, generation,
                     origin, launch_digest, prompt_digest, depends_on, replay_key, state,
                     lease_epoch, outcome_unknown, issued_at, expires_at, exempt, binding_kind)
                 VALUES ('{id}', '{SWARM}', {seq}, 'create', 'alice', NULL, 'apply',
                     zeroblob(32), zeroblob(32), '', 'rk{seq}', 'pending', 0, 0, {NOW},
                     {expires_at}, 0, {kind});"
            )
        };
        {
            let c = Connection::open(&path).unwrap();
            c.execute_batch(&format!(
                "INSERT INTO swarms VALUES ('{SWARM}', 'prj_0123456789ABCDEFGHJKMNPQRS', 'loc', 'team');
                 INSERT INTO member_launch VALUES ('{SWARM}', 'alice', 0, randomblob(32),
                     randomblob(32));
                 INSERT INTO member_launch VALUES ('{SWARM}', 'bob', 2, randomblob(32),
                     randomblob(32));
                 {}
                 {}",
                intent(I1, 1, "NULL"),
                intent(I2, 2, "'acme.chat'")
            ))
            .unwrap();
        }
        let digests = || -> Vec<String> {
            let c = Connection::open(&path).unwrap();
            let mut stmt = c
                .prepare(
                    "SELECT concat_ws(' ', swarm_id, member_id, generation, hex(launch_digest), \
                     hex(prompt_digest)) FROM member_launch ORDER BY member_id",
                )
                .unwrap();
            let rows = stmt.query_map([], |r| r.get(0)).unwrap();
            rows.collect::<Result<_, _>>().unwrap()
        };
        let before = digests();
        assert_eq!(before.len(), 2);
        let store = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
        let swarm = SWARM.parse().unwrap();
        for (member, generation) in [("alice", 0), ("bob", 2)] {
            let member: MemberId = member.parse().unwrap();
            let launch = store
                .approved_launch(&swarm, &member, generation)
                .unwrap()
                .unwrap();
            assert_eq!(
                (launch.generation, launch.binding_kind.as_str()),
                (generation, "paseo"),
                "{member}"
            );
        }
        let kinds: Vec<String> = [I1, I2]
            .iter()
            .map(|id| {
                let id: IntentId = id.parse().unwrap();
                store
                    .intent(&id)
                    .unwrap()
                    .unwrap()
                    .binding_kind
                    .as_str()
                    .to_owned()
            })
            .collect();
        assert_eq!(kinds, ["paseo", "acme.chat"]);
        drop(store);
        assert_eq!(digests(), before);
        let c = Connection::open(&path).unwrap();
        assert!(
            c.execute(
                &format!(
                    "INSERT INTO member_launch (swarm_id, member_id, generation, \
                     launch_digest, prompt_digest) VALUES ('{SWARM}', 'carol', 0, \
                     zeroblob(32), zeroblob(32))"
                ),
                [],
            )
            .is_err()
        );
        c.execute(
            &format!("UPDATE intents SET binding_kind = NULL WHERE intent_id = '{I2}'"),
            [],
        )
        .unwrap();
        drop(c);
        check_invariants(&path, None);
        let store = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
        assert_eq!(
            store.intent(&I2.parse().unwrap()).err(),
            Some(StoreError::corrupt())
        );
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
            Connection::open(&path)
                .unwrap()
                .execute(
                    &format!(
                        "UPDATE deliveries SET state = '{state}', lease_epoch = {epoch}, \
                         lease_open = {open}, holder = {holder}, exposed = {epoch} > 0"
                    ),
                    [],
                )
                .unwrap();
        };
        let drv = format!("'{}'", swarm_kernel_core::ids::DriverId::from_u128(7));
        set("dispatching", 1, 1, &drv);
        assert!(h.service.store().delivery(&id).unwrap().unwrap().lease_open);
        set("dispatching", 1, 0, &drv);
        assert!(!h.service.store().delivery(&id).unwrap().unwrap().lease_open);
        set("uncertain", 1, 1, "NULL");
        assert!(h.service.store().delivery(&id).unwrap().unwrap().lease_open);
        for (state, epoch, open, holder) in [
            ("dispatching", 1, 2, drv.as_str()),
            ("dispatching", 1, -1, drv.as_str()),
            ("dispatching", 0, 1, drv.as_str()),
            ("queued", 1, 1, drv.as_str()),
        ] {
            set(state, epoch, open, holder);
            assert_eq!(
                h.service.store().delivery(&id).err(),
                Some(StoreError::corrupt()),
                "{state} {epoch} {open} {holder}"
            );
        }
    }

    /// Stranding takes a delivery out of `queued` and `dispatching` for good (SPEC
    /// §15.9), so a stranded row in one of these states is corrupt.
    #[test]
    fn a_stranded_delivery_that_could_be_leased_is_corrupt() {
        use swarm_kernel_core::traits::{OutboxStore, StoreError};
        let h = harness();
        let c = Connection::open(db(&h)).unwrap();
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
            Connection::open(&path)
                .unwrap()
                .execute(
                    &format!(
                        "UPDATE deliveries SET expires_at = {expires}, \
                         held_remaining = {remaining}, hard_end = {hard}"
                    ),
                    [],
                )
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
        one_by_one.service.store_mut().commit_lifecycle(w).unwrap();

        assert_eq!(rows(&one_step, SQL), rows(&one_by_one, SQL));
        assert_eq!(used(&one_step), used(&one_by_one));
        // Each name once, however many generations it had.
        assert_eq!(used(&one_step).len(), before + 201);
    }
}
