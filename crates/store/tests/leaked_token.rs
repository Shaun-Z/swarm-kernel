//! `principal rotate --leaked` and `credential list` in the store (SPEC §12.2 "A leaked
//! token", §12.3): which credentials end and which do not, that it is all or nothing, what a
//! call that has begun may still do, and that no damage hides a row or shows what it holds.
//! Without Paseo.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU8, Ordering};
    use swarm_kernel_core::credential::{
        Credential, CredentialState, CredentialStore as _, EndCause, Ended, Leaked, LeakedSwarm,
        NewCredential, NotCovered,
    };
    use swarm_kernel_core::ids::{CredentialId, Epoch, SwarmId};
    use swarm_kernel_core::operator::{Acceptance, SeenSession};
    use swarm_kernel_core::traits::{
        AuditEvent, NoFaults, PrincipalRef, PrincipalStore as _, StoreError, WallMs,
    };
    use swarm_kernel_server::auth::token_hash;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::{Shown, ShownCredential, SqliteStore, points};
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const OP2: &str = "op_1123456789ABCDEFGHJKMNPQRS";
    const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const OBS: &str = "obs_0123456789ABCDEFGHJKMNPQRS";
    const NOBODY: &str = "drv_7123456789ABCDEFGHJKMNPQRS";
    const OTHER: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const TTL: u64 = 86_400_000;
    /// What somebody could have pasted into a wrong column.
    const PASTED: &str = "S3cretS3cretS3cretS3cretS3cretS3cretS3cret0";

    macro_rules! both {
        ($body:ident) => {
            $body::<MemoryStore>();
            $body::<SqliteStore>();
        };
    }

    fn harness<S: FixtureStore>() -> Harness<S> {
        authority_harness::<S>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2,
                "roles": [{"role_id": "plain"}],
                "members": [{"member_id": "lead", "role_id": "plain"},
                    {"member_id": "alice", "role_id": "plain"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "second": {"kind": "operator", "id": OP2, "scopes": []},
                "observer": {"kind": "observer", "id": OBS, "scopes": [SWARM], "operator": OP},
                "driver_a": {"kind": "driver", "id": DRV_A, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]},
                "driver_b": {"kind": "driver", "id": DRV_B, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": [
                {"session_id": LEAD, "member_id": "lead", "driver_id": DRV_A, "epoch": 1},
                {"session_id": ALICE, "member_id": "alice", "driver_id": DRV_B, "epoch": 1}],
            "grants": []
        }))
        .expect("harness")
    }

    fn who(id: &str) -> PrincipalRef {
        match id.split('_').next() {
            Some("op") => PrincipalRef::Operator(id.parse().expect("operator")),
            Some("obs") => PrincipalRef::Observer(id.parse().expect("observer")),
            _ => PrincipalRef::Driver(id.parse().expect("driver")),
        }
    }

    fn id(n: u8) -> CredentialId {
        CredentialId::from_u128(u128::from(n))
    }

    fn swarm() -> SwarmId {
        SWARM.parse().expect("swarm")
    }

    /// Credential `n` of `member`, issued by `by` for `ttl` ms.
    fn issue<S: FixtureStore>(h: &mut Harness<S>, n: u8, member: &str, by: &str, ttl: u64) {
        let session = if member == "lead" { LEAD } else { ALICE };
        let new = NewCredential {
            credential: Credential {
                credential_id: id(n),
                swarm: swarm(),
                member: member.parse().expect("member"),
                session: session.parse().expect("session"),
                epoch: Epoch::new(1).expect("epoch"),
                ceiling: None,
                issued_by: who(by),
                issued_at: WallMs(NOW),
                expires_at: WallMs(NOW.saturating_add(ttl)),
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
        store.issue_credential(new, WallMs(NOW)).expect("issue");
    }

    /// The session of lead is of driver A, the one of alice of driver B. Credentials: 1 and 2
    /// of driver A for both, 3 of driver B, 4 of the operator, and 5 of
    /// driver A whose time has passed at `NOW + 1`.
    fn issued<S: FixtureStore>() -> Harness<S> {
        let mut h = harness::<S>();
        issue(&mut h, 1, "lead", DRV_A, TTL);
        issue(&mut h, 2, "alice", DRV_A, TTL);
        issue(&mut h, 3, "alice", DRV_B, TTL);
        issue(&mut h, 4, "alice", OP, TTL);
        issue(&mut h, 5, "lead", DRV_A, 1);
        h
    }

    fn state<S: FixtureStore>(h: &Harness<S>, n: u8) -> CredentialState {
        let c = h.service.store().credential(&id(n)).expect("read");
        c.expect("row").state
    }

    fn works<S: FixtureStore>(h: &Harness<S>, n: u8) -> bool {
        let mut c = Caller::session(id(n), swarm());
        c.credential_epoch = Some(1);
        matches!(h.service.credential_current(&c), Ok(true))
    }

    /// With a new token each time.
    fn leaked<S: FixtureStore>(h: &mut Harness<S>, whose: &str) -> Leaked {
        static N: AtomicU8 = AtomicU8::new(100);
        let token = [N.fetch_add(1, Ordering::Relaxed); 32];
        let store = h.service.store_mut();
        let done = store.rotate_leaked(
            &who(whose),
            token,
            WallMs(NOW + 1),
            &swarm_kernel_testkit::fakes::forms(),
        );
        done.expect("rotate").expect("stored")
    }

    /// The operator takes the session of lead for its own again.
    fn accept<S: FixtureStore>(h: &mut Harness<S>, suspended: u64) {
        let seen = SeenSession {
            member: "lead".parse().expect("member"),
            session: LEAD.parse().expect("session"),
            epoch: Epoch::new(1).expect("epoch"),
            suspended,
        };
        let op = OP.parse().expect("operator");
        let store = h.service.store_mut();
        let changed = swarm_kernel_testkit::harness::accept_sessions(
            store,
            &op,
            1,
            &swarm(),
            &[seen],
            WallMs(NOW + 1),
        );
        assert!(
            matches!(changed, Ok(Acceptance::Done { .. })),
            "{changed:?}"
        );
    }

    fn audit<S: FixtureStore>(h: &Harness<S>) -> Vec<String> {
        let all = h.service.store().audit_details().into_iter();
        all.filter(|(k, _)| k != "principal.created")
            .filter(|(k, _)| k != "credential.issued")
            .filter(|(k, _)| k.starts_with("credential.") || k.starts_with("principal."))
            .map(|(k, d)| format!("{k} {d}"))
            .collect()
    }

    fn revoked() -> CredentialState {
        CredentialState::Revoked {
            at: WallMs(NOW + 1),
            cause: EndCause::Revoked,
        }
    }

    fn ends_what_it_issued<S: FixtureStore>() {
        let mut h = issued::<S>();
        let epoch = |h: &Harness<S>| {
            let p = h.service.store().principal(&who(DRV_A)).expect("read");
            p.expect("row").epoch
        };
        let before = epoch(&h);
        // The session of lead is the only one of A.
        let one = |ended, sessions, sessions_suspended| LeakedSwarm {
            swarm: Some(swarm()),
            ended,
            sessions,
            also: Ended {
                sessions_suspended,
                ..Ended::default()
            },
        };
        let suspended = one(2, 2, 1);
        let want = Leaked {
            issued: 2,
            total: suspended.also,
            swarms: vec![suspended],
            swarm_count: 1,
            ..Leaked::default()
        };
        assert_eq!(leaked(&mut h, DRV_A), want);
        assert_eq!(Some(epoch(&h)), before.checked_add(1));
        for n in [1, 2] {
            assert_eq!(state(&h, n), revoked(), "{n}");
            assert!(!works(&h, n), "{n}");
        }
        assert_eq!(
            state(&h, 5),
            CredentialState::Expired {
                at: WallMs(NOW + 1)
            }
        );
        assert!(works(&h, 3) && works(&h, 4));
        // One event for each, which a start knows an older row by (SPEC §15.11).
        let gone = |n, member, session| {
            let id = id(n);
            format!(
                "credential.revoked credential {id} member {member} session {session}/1 reason leaked"
            )
        };
        // The order of the credentials says nothing.
        let mut said = audit(&h);
        said[1..4].sort();
        assert_eq!(
            said,
            [
                format!("principal.rotated {DRV_A}"),
                format!(
                    "credential.expired credential {} member lead session {LEAD}/1 \
                     expires_at_ms {}",
                    id(5),
                    NOW + 1
                ),
                gone(1, "lead", LEAD),
                gone(2, "alice", ALICE),
                format!("principal.leaked {DRV_A} credentials 2 unknown_issuer 0 attachments 0"),
            ]
        );
        // Again, after a rotation without the flag and new credentials: D3.
        let store = h.service.store_mut();
        store
            .rotate_principal(&who(DRV_A), [8; 32], WallMs(NOW + 1))
            .expect("rotate");
        accept(&mut h, 1);
        issue(&mut h, 6, "lead", DRV_A, TTL);
        assert!(works(&h, 6));
        // Another principal's, for the session of A.
        issue(&mut h, 7, "lead", OP, TTL);
        let done = leaked(&mut h, DRV_A);
        assert_eq!((done.issued, done.for_sessions), (1, 1));
        assert!(!works(&h, 6) && !works(&h, 7) && works(&h, 3) && works(&h, 4));

        // The operator: its own only, and who else stands under it.
        let live = |principal: &str, n| NotCovered {
            principal: Some(who(principal)),
            operator_known: true,
            live_credentials: Some(n),
        };
        let done = leaked(&mut h, OP);
        assert_eq!((done.issued, done.swarms), (1, vec![one(1, 1, 0)]));
        assert_eq!(done.not_covered_count, 3);
        assert_eq!(
            done.not_covered,
            [live(DRV_A, 0), live(DRV_B, 1), live(OBS, 0)]
        );
        assert!(!works(&h, 4) && works(&h, 3));
        // Nothing of the other operator, and nothing under it.
        assert_eq!(leaked(&mut h, OP2), Leaked::default());
        assert!(works(&h, 3));
    }

    #[test]
    fn a_leaked_token_ends_what_its_principal_issued() {
        both!(ends_what_it_issued);
    }

    /// The answer to `who`, whose token has the epoch that is stored now.
    fn call<S: FixtureStore>(h: &mut Harness<S>, name: &str, method: &str, p: &Value) -> Value {
        let mut c = h.caller(name).expect("caller").on(ConnectionId(1));
        let id = who(if name == "driver_a" { DRV_A } else { DRV_B });
        let stored = h.service.store().principal(&id).expect("read");
        c.credential_epoch = Some(stored.expect("row").epoch);
        let r = h.call(&c, method, p);
        serde_json::from_slice(&r.raw).expect("answer")
    }

    fn attach<S: FixtureStore>(h: &mut Harness<S>, name: &str, generation: u64) -> Value {
        static N: AtomicU8 = AtomicU8::new(0);
        let op = format!("attach-{}", N.fetch_add(1, Ordering::Relaxed));
        let p = json!({"swarm_id": SWARM, "worker_generation": generation,
            "binding_kinds": ["paseo"], "operation_id": op});
        call(h, name, "driver.attach", &p)
    }

    fn attachment<S: FixtureStore>(h: &Harness<S>, driver: &str) -> (u64, u64) {
        let driver = driver.parse().expect("driver");
        let a = h.service.store().attachment(&swarm(), &driver);
        let a = a.expect("read").expect("row");
        (a.attach_epoch, a.worker_generation)
    }

    const LARGEST: u64 = 9_007_199_254_740_991;

    /// The holder of a stolen token attached with the largest worker generation. A rotation
    /// alone leaves the honest driver out; `--leaked` lets it in with any number, and touches
    /// neither another driver nor the attach epoch that leases are held to.
    fn lets_the_honest_driver_in<S: FixtureStore>() {
        let mut h = issued::<S>();
        for (name, generation) in [("driver_a", LARGEST), ("driver_b", 5)] {
            let r = attach(&mut h, name, generation);
            assert!(r.get("error").is_none(), "{r}");
        }
        let plain = h
            .service
            .store_mut()
            .rotate_principal(&who(DRV_A), [8; 32], WallMs(NOW + 1));
        plain.expect("rotate").expect("stored");
        assert_eq!(attachment(&h, DRV_A), (1, LARGEST));
        for generation in [0, 2, LARGEST - 1] {
            let r = attach(&mut h, "driver_a", generation);
            assert_eq!(r["error"]["data"]["reason"], "stale_worker", "{r}");
        }

        leaked(&mut h, DRV_A);
        assert_eq!(attachment(&h, DRV_A), (1, 0));
        assert_eq!(attachment(&h, DRV_B), (2, 5));
        let record = h.service.store().authority(&swarm());
        let record = record.expect("read").expect("row");
        assert_eq!(record.worker_generation, LARGEST);
        let last = audit(&h).pop().expect("audit");
        assert!(last.ends_with(" attachments 1"), "{last}");

        let r = attach(&mut h, "driver_a", 2);
        assert!(r.get("error").is_none(), "{r}");
        assert_eq!(attachment(&h, DRV_A), (3, 2));
        // From here on the rule holds as before, and for the other driver it always did.
        for (name, generation) in [("driver_a", 1), ("driver_b", 4)] {
            let r = attach(&mut h, name, generation);
            assert_eq!(r["error"]["data"]["reason"], "stale_worker", "{r}");
        }
        // The rotation of its operator is not one of the driver.
        leaked(&mut h, OP);
        assert_eq!(attachment(&h, DRV_A), (3, 2));
    }

    #[test]
    fn a_leaked_token_locks_no_honest_driver_out() {
        both!(lets_the_honest_driver_in);
    }

    /// In every Swarm, also in one whose other values cannot be read.
    #[test]
    fn the_worker_generation_goes_back_in_every_swarm() {
        let mut h = issued::<SqliteStore>();
        sql(
            &h,
            &format!(
                "INSERT OR REPLACE INTO grants
                    (swarm_id, principal, attach_epoch, worker_generation, kinds)
                 VALUES ('{SWARM}', '{DRV_A}', 3, {LARGEST}, 'paseo'),
                    ('{OTHER}', '{DRV_A}', 4, 9, '{PASTED}, x'),
                    ('{OTHER}', '{DRV_B}', 5, 7, 'paseo')"
            ),
        );
        leaked(&mut h, DRV_A);
        let all = "SELECT group_concat(attach_epoch || ':' || worker_generation, ' ')
            FROM (SELECT * FROM grants WHERE attach_epoch > 0 ORDER BY attach_epoch)";
        assert_eq!(cell(&h, all), "3:0 4:0 5:7");
        let last = audit(&h).pop().expect("audit");
        assert!(last.ends_with(" attachments 2"), "{last}");
    }

    fn refuses_who_is_gone<S: FixtureStore>() {
        let mut h = issued::<S>();
        h.service.revoke_principal(&who(DRV_B)).expect("revoke");
        let before = audit(&h);
        for gone in [DRV_B, NOBODY] {
            let store = h.service.store_mut();
            let r = store.rotate_leaked(
                &who(gone),
                [9; 32],
                WallMs(NOW + 1),
                &swarm_kernel_testkit::fakes::forms(),
            );
            assert_eq!(r, Ok(None), "{gone}");
        }
        assert_eq!(audit(&h), before);
        assert!(works(&h, 1));
    }

    #[test]
    fn a_revoked_or_unknown_principal_gets_no_token_and_ends_nothing() {
        both!(refuses_who_is_gone);
    }

    fn sql(h: &Harness<SqliteStore>, sql: &str) {
        let file = h.service.store().dir().expect("dir").join("ledger.sqlite3");
        let db = rusqlite::Connection::open(file).expect("open");
        db.execute_batch(&format!(
            "PRAGMA ignore_check_constraints = ON; PRAGMA foreign_keys = OFF; {sql}"
        ))
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
    }

    fn cell(h: &Harness<SqliteStore>, sql: &str) -> String {
        let file = h.service.store().dir().expect("dir").join("ledger.sqlite3");
        let db = rusqlite::Connection::open(file).expect("open");
        db.query_row(sql, [], |r| r.get(0)).expect("one")
    }

    /// A fault anywhere undoes the rotation and every end.
    #[test]
    fn it_is_all_or_nothing() {
        for point in [
            points::PRINCIPAL,
            points::LEAKED_AFTER_ROW,
            points::CREDENTIAL_AFTER_ROW,
            points::PRINCIPAL_COMMIT,
        ] {
            let mut h = issued::<SqliteStore>();
            let before = cell(&h, &all_of(DRV_A));
            h.faults.arm(point, 1);
            let store = h.service.store_mut();
            let r = store.rotate_leaked(
                &who(DRV_A),
                [9; 32],
                WallMs(NOW + 1),
                &swarm_kernel_testkit::fakes::forms(),
            );
            assert!(r.is_err(), "{point}: {r:?}");
            assert_eq!(cell(&h, &all_of(DRV_A)), before, "{point}");
            assert!(works(&h, 1) && works(&h, 2), "{point}");
            assert_eq!(leaked(&mut h, DRV_A).issued, 2, "{point}");
        }
    }

    /// Everything the command can change, as one text.
    fn all_of(principal: &str) -> String {
        format!(
            "SELECT (SELECT group_concat(state || coalesce(state_at, '')) FROM credentials)
                || (SELECT hex(token_hash) || epoch FROM principals
                    WHERE principal_id = '{principal}')
                || (SELECT count(*) FROM audit)"
        )
    }

    /// A call that has passed its check when the command commits writes nothing: the write
    /// reads the credential again (SPEC §12.2).
    #[test]
    fn a_call_that_has_begun_writes_nothing_afterwards() {
        for flag in [false, true] {
            let mut h = issued::<SqliteStore>();
            let dir = h.service.store().dir().expect("dir").to_owned();
            h.faults.hook(points::ADMIT, move || {
                let mut other = SqliteStore::open(&dir, Arc::new(NoFaults)).expect("open");
                let at = WallMs(NOW + 1);
                if flag {
                    other
                        .rotate_leaked(
                            &who(DRV_A),
                            [9; 32],
                            at,
                            &swarm_kernel_testkit::fakes::forms(),
                        )
                        .expect("rotate");
                } else {
                    other
                        .rotate_principal(&who(DRV_A), [9; 32], at)
                        .expect("rotate");
                }
            });
            let mut c = Caller::session(id(1), swarm()).on(ConnectionId(7));
            c.credential_epoch = Some(1);
            let r = h.call(
                &c,
                "message.send",
                &json!({"to": "alice", "thread_id": "t", "summary": "s", "body": "b",
                    "idempotency_key": "k"}),
            );
            let raw = String::from_utf8_lossy(&r.raw).into_owned();
            assert_eq!(raw.contains("unauthenticated"), flag, "{raw}");
            let sent = cell(&h, "SELECT CAST(count(*) AS TEXT) FROM messages");
            assert_eq!(sent, if flag { "0" } else { "1" });
        }
    }

    const COLUMNS: [&str; 11] = [
        "credential_id",
        "swarm_id",
        "member",
        "session_id",
        "epoch",
        "ceiling",
        "issued_at",
        "expires_at",
        "state",
        "state_at",
        "end_cause",
    ];

    /// Values of the type of `column` that are no value of the protocol there. The tables are
    /// STRICT, so another type is a broken file, which every command refuses.
    fn wrong(column: &str) -> Vec<String> {
        let mut values = match column {
            "epoch" | "issued_at" | "expires_at" | "state_at" => {
                vec!["-1".into(), i64::MAX.to_string()]
            }
            "ceiling" | "token_hash" => vec![format!("CAST('{PASTED}' AS BLOB)"), "x'00ff'".into()],
            _ => vec![format!("'{PASTED}'"), "''".into()],
        };
        // A key of a STRICT table takes no NULL, and in the last two it is right for a live row.
        if !matches!(column, "credential_id" | "state_at" | "end_cause") {
            values.push("NULL".into());
        }
        values
    }

    fn broken(h: &Harness<SqliteStore>, n: u8, column: &str, value: &str) {
        let id = id(n);
        let change =
            format!("UPDATE credentials SET {column} = {value} WHERE credential_id = '{id}'");
        // The declared NOT NULL is taken away for the change.
        let set = |from: &str, to: &str| {
            format!(
                "PRAGMA writable_schema = ON;
                 UPDATE sqlite_schema SET sql = replace(sql, '{from}', '{to}')
                     WHERE name = 'credentials';
                 PRAGMA writable_schema = RESET;"
            )
        };
        sql(h, &set("IS NOT NULL", "IS NOT  NULL"));
        sql(h, &set("NOT NULL", "/*n n*/"));
        sql(h, &change);
        sql(h, &set("/*n n*/", "NOT NULL"));
        sql(h, &set("IS NOT  NULL", "IS NOT NULL"));
    }

    /// D1: whatever is broken in a row of the principal, it ends. A row whose issuer nobody
    /// can name ends too and is counted apart; one of another stored principal stays.
    #[test]
    fn no_damage_keeps_one_alive() {
        for column in COLUMNS {
            for value in wrong(column) {
                let mut h = issued::<SqliteStore>();
                broken(&h, 1, column, &value);
                let case = format!("{column} = {value}");
                let done = leaked(&mut h, DRV_A);
                assert_eq!((done.issued, done.unknown_issuer), (2, 0), "{case}");
                assert_eq!(done.unreadable_swarm, column == "swarm_id", "{case}");
                let open = cell(
                    &h,
                    "SELECT CAST(count(*) AS TEXT) FROM credentials
                     WHERE state IS NULL OR state NOT IN ('revoked', 'expired')",
                );
                assert_eq!(open, "2", "{case}");
                assert!(works(&h, 3) && works(&h, 4), "{case}");
            }
        }
        for (issuer, ends) in [
            (format!("'{PASTED}'"), true),
            ("NULL".to_owned(), true),
            (format!("'{NOBODY}'"), true),
            // No observer issues one, so the name is broken.
            (format!("'{OBS}'"), true),
            (format!("'{OP2}'"), false),
            (format!("'{DRV_B}'"), false),
        ] {
            // For the session of B, so that only its issuer decides.
            let mut h = issued::<SqliteStore>();
            broken(&h, 2, "issued_by", &issuer);
            let done = leaked(&mut h, DRV_A);
            let want = (1, u64::from(ends));
            assert_eq!((done.issued, done.unknown_issuer), want, "{issuer}");
            let state = cell(
                &h,
                &format!(
                    "SELECT state FROM credentials WHERE credential_id = '{}'",
                    id(2)
                ),
            );
            assert_eq!(state == "revoked", ends, "{issuer}");
        }
    }

    /// Condition 1: what cannot be read is told, not left out.
    #[test]
    fn who_is_not_covered_and_cannot_be_read_is_told() {
        let mut h = issued::<SqliteStore>();
        sql(
            &h,
            &format!("UPDATE principals SET principal_id = 'x' WHERE principal_id = '{OBS}'"),
        );
        let done = leaked(&mut h, OP);
        assert_eq!(done.not_covered_count, 3);
        assert!(done.unreadable_principals);
        assert!(done.not_covered.contains(&NotCovered {
            principal: None,
            operator_known: true,
            live_credentials: None
        }));
        let mut h = issued::<SqliteStore>();
        sql(
            &h,
            &format!("UPDATE principals SET operator = 'x' WHERE principal_id = '{DRV_B}'"),
        );
        for whose in [OP, OP2] {
            let done = leaked(&mut h, whose);
            assert!(done.unreadable_principals, "{whose}");
            assert!(done.not_covered.contains(&NotCovered {
                principal: Some(who(DRV_B)),
                operator_known: false,
                live_credentials: Some(1)
            }));
        }
        // One that is revoked can do nothing.
        let mut h = issued::<SqliteStore>();
        h.service.revoke_principal(&who(DRV_B)).expect("revoke");
        let done = leaked(&mut h, OP);
        assert_eq!(
            (done.not_covered_count, done.unreadable_principals),
            (2, false)
        );
    }

    fn list(h: &Harness<SqliteStore>, f: impl FnOnce(&mut Shown)) -> Vec<ShownCredential> {
        let mut which = Shown {
            swarm: None,
            issuer: None,
            all: false,
            now: WallMs(NOW + 1),
        };
        f(&mut which);
        h.service.store().show_credentials(&which).expect("list")
    }

    fn ids(rows: &[ShownCredential]) -> Vec<Option<CredentialId>> {
        let mut ids: Vec<_> = rows.iter().map(|c| c.credential_id).collect();
        ids.sort();
        ids
    }

    fn some(ns: &[u8]) -> Vec<Option<CredentialId>> {
        ns.iter().map(|n| Some(id(*n))).collect()
    }

    #[test]
    fn the_list_shows_what_is_live_and_filters() {
        let mut h = issued::<SqliteStore>();
        let before = cell(&h, &all_of(DRV_A));
        let live = list(&h, |_| ());
        assert_eq!(ids(&live), some(&[1, 2, 3, 4]));
        assert!(live.iter().all(|c| c.damaged.is_empty()), "{live:?}");
        // By Swarm, member and ID.
        let order: Vec<_> = live.iter().map(|c| c.credential_id).collect();
        assert_eq!(order, some(&[2, 3, 4, 1]));
        assert_eq!(ids(&list(&h, |s| s.all = true)), some(&[1, 2, 3, 4, 5]));
        assert_eq!(
            ids(&list(&h, |s| s.issuer = Some(who(DRV_A)))),
            some(&[1, 2])
        );
        assert_eq!(ids(&list(&h, |s| s.issuer = Some(who(OP2)))), []);
        assert_eq!(
            ids(&list(&h, |s| s.swarm = Some(swarm()))),
            some(&[1, 2, 3, 4])
        );
        assert_eq!(
            ids(&list(&h, |s| s.swarm = Some(OTHER.parse().expect("id")))),
            []
        );
        assert_eq!(cell(&h, &all_of(DRV_A)), before);
        leaked(&mut h, DRV_A);
        assert_eq!(ids(&list(&h, |_| ())), some(&[3, 4]));
        let all = list(&h, |s| s.all = true);
        assert_eq!(all.iter().filter(|c| c.state == Some(revoked())).count(), 2);
    }

    /// D5 and condition 2 (the ceiling is decoded by the command): a damaged row is there under every filter that it could pass, the
    /// field has a name, and what is stored in it is nowhere.
    #[test]
    fn no_damage_hides_a_row_or_shows_what_it_holds() {
        let named = [
            ("credential_id", "credential_id"),
            ("swarm_id", "swarm_id"),
            ("session_id", "session_id"),
            ("epoch", "epoch"),
            ("issued_by", "issued_by"),
            ("issued_at", "issued_at_ms"),
            ("expires_at", "expires_at_ms"),
            ("state", "state"),
            ("state_at", "state"),
            ("end_cause", "state"),
            ("token_hash", "token_hash"),
            // It reads as a name, but the session is another member's.
            ("member", "member_id"),
        ];
        for (column, field) in named {
            let h = issued::<SqliteStore>();
            broken(&h, 1, column, &wrong(column)[0]);
            for issuer in [None, Some(who(DRV_A))] {
                let rows = list(&h, |s| {
                    s.issuer = issuer;
                    s.swarm = Some(swarm());
                });
                let bad: Vec<_> = rows.iter().filter(|c| !c.damaged.is_empty()).collect();
                assert_eq!(bad.len(), 1, "{column}: {rows:?}");
                assert!(bad[0].damaged.contains(&field), "{column}: {bad:?}");
                let shown = format!("{rows:?}");
                assert!(!shown.contains(PASTED), "{column}: {shown}");
            }
            let left = list(&h, |s| s.issuer = Some(who(DRV_B)));
            let want = 1 + usize::from(column == "issued_by");
            assert_eq!(left.len(), want, "{column}");
        }
        // An issuer that nobody is: shown under every one, and said so.
        let h = issued::<SqliteStore>();
        broken(&h, 1, "issued_by", &format!("'{NOBODY}'"));
        let rows = list(&h, |s| s.issuer = Some(who(DRV_B)));
        assert_eq!(rows.iter().filter(|c| c.issuer_unknown).count(), 1);
    }

    /// The list and the kernel agree about what is damaged.
    #[test]
    fn a_row_is_damaged_for_the_list_when_the_kernel_cannot_read_it() {
        for column in COLUMNS
            .iter()
            .chain(&["issued_by"])
            .filter(|c| **c != "ceiling")
        {
            for value in wrong(column) {
                let h = issued::<SqliteStore>();
                broken(&h, 1, column, &value);
                let row = list(&h, |s| s.all = true);
                let bad = row.iter().filter(|c| !c.damaged.is_empty()).count();
                let read = h.service.store().credential(&id(1));
                let unread = matches!(read, Err(StoreError::Corrupt(_)) | Ok(None));
                let case = format!("{column} = {value}: {read:?}");
                if *column == "member" {
                    // Any text is a member; the kernel refuses it by the session.
                    assert_eq!((bad, works(&h, 1)), (1, false), "{case}");
                } else {
                    assert_eq!(bad == 1, unread, "{case}");
                }
            }
        }
    }
}
