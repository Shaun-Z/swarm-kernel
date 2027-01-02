//! A credential ends for good, so no transaction ends one because a row cannot be read or
//! is not there (SPEC §15.11): the write fails, and after a repair the credential works
//! again. The reads of messages and of the comparison report say so as well instead of
//! answering `internal` or leaving something out. Without Paseo.

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::binding::SessionEndReason;
    use swarm_kernel_core::credential::{
        Credential, CredentialState, CredentialStore as _, NewCredential,
    };
    use swarm_kernel_core::ids::{CredentialId, SwarmId};
    use swarm_kernel_core::lineage::{
        LifecycleStore as _, LifecycleWrite, LineageMember, LineageState, SessionEnd,
        TerminationReason,
    };
    use swarm_kernel_core::operator::{Grant, GrantId, GrantKind};
    use swarm_kernel_core::traits::{
        AuditEvent, AuthorityStore as _, ControlStore as _, DamageStore, ExposeWrite,
        MessageStore as _, OperationKey, OperationRecord, OutboxStore as _, PrincipalRef,
        PrincipalStore as _, StoreError, WallMs, Whose, WriteFence,
    };
    use swarm_kernel_proto::canonical::request_digest_bytes;
    use swarm_kernel_server::auth::token_hash;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_server::conn::{Connection as Session, Step};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::commit_policy;
    use swarm_kernel_testkit::fakes::SeededRandom;
    use swarm_kernel_testkit::harness::{Harness, NoTokens, Response, SWARM};
    use swarm_kernel_testkit::session_rows::{COUNT_EPOCHS, replaced};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const KID: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const NEXT: &str = "sess_3123456789ABCDEFGHJKMNPQRS";
    const WATCHER: &str = "obs_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    /// alice is configured, kid is generated; each has a session with a live credential.
    fn harness(authority: &str, native_mode: &str) -> H {
        let session = |id: &str, member: &str| json!({"session_id": id, "member_id": member, "driver_id": DRV, "epoch": 1});
        // No kernel makes a session in a Swarm that was never switched.
        let sessions = if authority == "kernel" {
            json!([
                session(LEAD, "lead"),
                session(ALICE, "alice"),
                session(KID, "kid")
            ])
        } else {
            json!([])
        };
        let grants = json!([{"capability": "team.message", "scope": "*"}]);
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "plain", "grants": grants}],
                "members": [{"member_id": "lead", "role_id": "plain", "pool": "codex"},
                    {"member_id": "alice", "role_id": "plain", "pool": "codex"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM], "capabilities": ["ext.paseo"]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]},
                "observer": {"kind": "observer", "id": WATCHER, "scopes": [SWARM],
                    "operator": OP, "capabilities": ["ext.paseo"]}},
            "authority": {SWARM: {"authority": authority, "native_mode": native_mode,
                "mode_revision": u8::from(authority == "kernel")}},
            "sessions": sessions,
            "grants": []
        }))
        .unwrap();
        if authority == "kernel" {
            let mut w = write(&h);
            w.raise_lineage().unwrap();
            w.lineage.push(kid());
            h.service.store_mut().commit_lifecycle(w).unwrap();
            issue(&mut h, 1, "alice", ALICE);
            issue(&mut h, 2, "kid", KID);
        }
        h
    }

    fn swarm() -> SwarmId {
        SWARM.parse().unwrap()
    }

    fn kid() -> LineageMember {
        LineageMember {
            swarm: swarm(),
            member_id: "kid".parse().unwrap(),
            generation: 1,
            parent: "lead".parse().unwrap(),
            pool: Some("claude".parse().unwrap()),
            grants_json: Some(b"[]".to_vec()),
            depth: 1,
            state: LineageState::Active,
            origin_node: swarm_kernel_core::ids::NodeId::from_u128(1),
            admitted_at: WallMs(NOW),
            activated_at: Some(WallMs(NOW)),
            activated_epoch: Some(1),
            terminated_at: None,
            terminated_reason: None,
            terminated_by: None,
        }
    }

    /// A write that changes nothing: it only settles the credentials.
    fn write(h: &H) -> LifecycleWrite {
        let record = h.service.store().authority(&swarm()).unwrap().unwrap();
        LifecycleWrite::new(swarm(), WallMs(NOW + 1), record.lineage_revision)
    }

    fn issue(h: &mut H, n: u8, member: &str, session: &str) {
        let new = NewCredential {
            credential: Credential {
                credential_id: CredentialId::from_u128(u128::from(n)),
                swarm: swarm(),
                member: member.parse().unwrap(),
                session: session.parse().unwrap(),
                epoch: swarm_kernel_core::ids::Epoch::new(1).unwrap(),
                ceiling: None,
                issued_by: PrincipalRef::Driver(DRV.parse().unwrap()),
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

    fn live(h: &H) -> Vec<bool> {
        let sql = "SELECT state = 'live' FROM credentials ORDER BY member";
        let db = raw(h);
        let mut stmt = db.prepare(sql).unwrap();
        let rows = stmt.query_map([], |r| r.get(0)).unwrap();
        rows.map(Result::unwrap).collect()
    }

    fn raw(h: &H) -> Connection {
        let c = Connection::open(h.service.store().dir().unwrap().join("ledger.sqlite3")).unwrap();
        c.execute_batch("PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON")
            .unwrap();
        c
    }

    fn call(h: &mut H, who: &str, method: &str, p: &Value) -> Response {
        let c = h.caller(who).unwrap().on(ConnectionId(1));
        h.call(&c, method, p)
    }

    fn attach(h: &mut H) {
        let p = json!({"swarm_id": SWARM, "worker_generation": 1, "binding_kinds": ["paseo"],
            "operation_id": "a"});
        assert!(call(h, "driver", "driver.attach", &p).ok().is_some());
    }

    /// Damages a table and gives back what restores it.
    fn damage(h: &H, table: &str, sql: &str) -> String {
        let keep = format!("CREATE TABLE kept AS SELECT * FROM {table}");
        let db = raw(h);
        db.execute_batch(&keep).unwrap();
        assert!(db.execute(sql, []).unwrap() > 0, "{sql}");
        format!("DELETE FROM {table}; INSERT INTO {table} SELECT * FROM kept; DROP TABLE kept")
    }

    /// Table, damage, and whether it only takes a row away.
    const DAMAGE: &[(&str, &str, bool)] = &[
        ("policies", "UPDATE policies SET policy = x'7b7d'", false),
        ("policies", "UPDATE policies SET policy = x'5b5d'", false),
        ("policies", "UPDATE policies SET policy = x'7b'", false),
        (
            "policies",
            "UPDATE policies SET policy =
                CAST(replace(CAST(policy AS TEXT), '\"alice\"', '\"alicf\"') AS BLOB)",
            false,
        ),
        ("policies", "DELETE FROM policies", true),
        ("lineage", "UPDATE lineage SET state = 'x'", false),
        (
            "lineage",
            "UPDATE lineage SET activated_epoch = 9007199254740993",
            false,
        ),
        // The credential would be older than its own member.
        ("lineage", "UPDATE lineage SET activated_epoch = 5", false),
        // Its key is another one, so it is missing where it was.
        ("lineage", "UPDATE lineage SET swarm_id = 'x'", true),
        ("lineage", "DELETE FROM lineage", true),
        (
            "credentials",
            "UPDATE credentials SET epoch = 0 WHERE member = 'kid'",
            false,
        ),
        (
            "credentials",
            "UPDATE credentials SET epoch = -1 WHERE member = 'alice'",
            false,
        ),
        (
            "sessions",
            "UPDATE sessions SET epoch = 7 WHERE member = 'alice'",
            false,
        ),
        // Open, and over as well.
        (
            "past_sessions",
            "INSERT INTO past_sessions (session_id, swarm_id, member, epoch, driver, binding,
                 suspended, ended_at)
             SELECT session_id, swarm_id, member, epoch, driver, binding, suspended, 1
             FROM sessions WHERE member = 'kid'",
            false,
        ),
        (
            "past_sessions",
            "INSERT INTO past_sessions (session_id, swarm_id, member, epoch, driver, binding,
                 suspended, replaced_at)
             SELECT session_id, swarm_id, member, epoch, driver, binding, suspended, 1
             FROM sessions WHERE member = 'kid'",
            false,
        ),
        (
            "sessions",
            "UPDATE sessions SET swarm_id = 'x' WHERE member = 'kid'",
            false,
        ),
        (
            "sessions",
            "DELETE FROM sessions WHERE member = 'alice'",
            true,
        ),
        (
            "swarm_authority",
            "UPDATE swarm_authority SET authority = 'x'",
            false,
        ),
        ("swarm_authority", "DELETE FROM swarm_authority", true),
        (
            "credentials",
            "UPDATE credentials SET member = 'zoe' WHERE member = 'alice'",
            false,
        ),
    ];

    #[test]
    fn damage_ends_no_credential() {
        for (table, sql, gone) in DAMAGE {
            let mut h = harness("kernel", "off");
            let w = write(&h);
            let repair = damage(&h, table, sql);
            let e = h.service.store_mut().commit_lifecycle(w.clone());
            let e = e.expect_err(sql);
            assert!(matches!(e, StoreError::Corrupt(_)), "{sql}: {e:?}");
            assert_eq!(e.is_missing(), *gone, "{sql}");
            assert_eq!(live(&h), [true, true], "{sql}");
            // A missing row is nobody's damage.
            assert_eq!(rows_met(h.service.store()).is_empty(), *gone, "{sql}");
            raw(&h).execute_batch(&repair).unwrap();
            h.service.store_mut().commit_lifecycle(w).unwrap();
            assert_eq!(live(&h), [true, true], "{sql}");
        }
    }

    /// A credential whose issuer cannot be read ends with its member and its session, by the
    /// write that ends them or with the next one. Left alive, it would refuse every write
    /// once the issuer reads again: nothing would prove its end by then.
    #[test]
    fn an_unreadable_issuer_keeps_no_credential_of_what_is_over() {
        let terminate = |h: &mut H, scope: &str| {
            let mut p = json!({"swarm_id": SWARM, "scope": scope, "operation_id": "t"});
            if scope == "remove" {
                p["target_member_id"] = json!("kid");
            }
            call(h, "operator", "member.terminate", &p)
        };
        for (what, left) in [
            ("nothing", [true, true]),
            ("policy.commit", [false, true]),
            ("remove", [true, false]),
            ("stop_all", [true, false]),
            ("member alone", [true, false]),
            ("replaced", [false, true]),
        ] {
            let mut h = harness("kernel", "off");
            let issuer = |revoked: u8| {
                format!("UPDATE principals SET revoked = {revoked} WHERE principal_id = '{DRV}'")
            };
            assert_eq!(raw(&h).execute(&issuer(7), []).unwrap(), 1);
            let r = match what {
                "policy.commit" => Some(commit(&mut h, "alice")),
                "remove" | "stop_all" => Some(terminate(&mut h, what)),
                "replaced" => {
                    replace_alice(&h);
                    None
                }
                _ => None,
            };
            assert!(r.is_none_or(|r| r.ok().is_some()), "{what}");
            let mut w = write(&h);
            if what == "member alone" {
                w.raise_lineage().unwrap();
                w.lineage.push(over(Some(1)));
            }
            h.service.store_mut().commit_lifecycle(w).unwrap();
            assert_eq!(live(&h), left, "{what}");
            assert_eq!(raw(&h).execute(&issuer(0), []).unwrap(), 1);
            let mut h = h.restart().unwrap();
            assert!(h.service.is_served(&swarm()), "{what}");
            // No pure removal, so it would not go on beside a credential without a proof.
            let w = write(&h);
            h.service.store_mut().commit_lifecycle(w).unwrap();
            assert_eq!(live(&h), left, "{what}");
        }
    }

    /// The issuer of `kid`'s credential does not read, and the lineage of `kid` is not found
    /// under that name. A row that is not there proves no end, so the credential stays, and
    /// it works again after a repair.
    #[test]
    fn an_unreadable_issuer_beside_a_missing_generation_ends_nothing() {
        let mut h = harness("kernel", "off");
        let issuer = |revoked: u8| {
            format!("UPDATE principals SET revoked = {revoked} WHERE principal_id = '{DRV}'")
        };
        let rename = |from: &str, to: &str| {
            format!("UPDATE lineage SET member_id = '{to}' WHERE member_id = '{from}'")
        };
        assert_eq!(raw(&h).execute(&issuer(7), []).unwrap(), 1);
        assert_eq!(raw(&h).execute(&rename("kid", "zz"), []).unwrap(), 1);
        let w = write(&h);
        h.service.store_mut().commit_lifecycle(w).unwrap();
        assert_eq!(live(&h), [true, true]);
        assert_eq!(raw(&h).execute(&issuer(0), []).unwrap(), 1);
        assert_eq!(raw(&h).execute(&rename("zz", "kid"), []).unwrap(), 1);
        let mut h = h.restart().unwrap();
        assert!(h.service.is_served(&swarm()));
        let w = write(&h);
        h.service.store_mut().commit_lifecycle(w).unwrap();
        assert_eq!(live(&h), [true, true]);
    }

    /// A credential that a write did not see, because its row was damaged, is found by the
    /// first start after a repair. A configured member has no generation that shows its end,
    /// but its session does, ended or replaced.
    #[test]
    fn a_credential_that_was_overlooked_ends_after_the_repair() {
        for (what, replaced) in [("ended", false), ("replaced", true)] {
            for column in ["state", "swarm_id"] {
                let mut h = harness("kernel", "off");
                let of = |h: &H, set: &str| {
                    let sql = format!("UPDATE credentials SET {set} WHERE session_id = '{ALICE}'");
                    assert_eq!(raw(h).execute(&sql, []).unwrap(), 1);
                };
                of(&h, &format!("{column} = 'x'"));
                if replaced {
                    replace_alice(&h);
                }
                assert!(commit(&mut h, "alice").ok().is_some(), "{what} {column}");
                let sound = if column == "state" { "live" } else { SWARM };
                of(&h, &format!("{column} = '{sound}'"));
                let h = h.restart().unwrap();
                assert!(h.service.is_served(&swarm()), "{what} {column}");
                assert_eq!(live(&h), [false, true], "{what} {column}");
            }
        }
    }

    /// `alice` gets a newer session.
    fn replace_alice(h: &H) {
        let his = format!("session_id = '{ALICE}'");
        raw(h)
            .execute_batch(&format!(
                "{}
                 INSERT INTO sessions (session_id, swarm_id, member, epoch, driver, suspended, binding)
                 SELECT '{NEXT}', swarm_id, member, 2, driver, 0, binding
                 FROM past_sessions WHERE {his};
                 {COUNT_EPOCHS}",
                replaced(&his, NOW)
            ))
            .unwrap();
    }

    /// `kid`, terminated.
    fn over(activated_epoch: Option<u64>) -> LineageMember {
        LineageMember {
            activated_epoch,
            state: LineageState::Terminated,
            terminated_at: Some(WallMs(NOW + 1)),
            terminated_reason: Some(TerminationReason::Removed),
            terminated_by: Some("test".into()),
            ..kid()
        }
    }

    /// A write that terminates a member is the proof that it is over, also when its generation
    /// has an epoch that does not cover the credential.
    #[test]
    fn a_member_that_the_write_ends_keeps_no_credential() {
        for epoch in ["1", "2", "5"] {
            let of = format!("lineage SET activated_epoch = {epoch} WHERE member_id = 'kid'");
            // The kernel ends the session as well.
            for scope in ["remove", "stop_all"] {
                let mut h = harness("kernel", "off");
                assert_eq!(raw(&h).execute(&format!("UPDATE {of}"), []).unwrap(), 1);
                let mut p = json!({"swarm_id": SWARM, "scope": scope, "operation_id": "t"});
                if scope == "remove" {
                    p["target_member_id"] = json!("kid");
                }
                let r = call(&mut h, "operator", "member.terminate", &p);
                assert!(r.ok().is_some(), "{epoch} {scope}: {r:?}");
                assert_eq!(live(&h), [true, false], "{epoch} {scope}");
                let sql =
                    "SELECT count(*) FROM past_sessions WHERE member = 'kid' AND ended_at > 0";
                let ended: i64 = raw(&h).query_row(sql, [], |r| r.get(0)).unwrap();
                assert_eq!(ended, 1, "{epoch} {scope}");
            }
            // The store does not need that end.
            let mut h = harness("kernel", "off");
            assert_eq!(raw(&h).execute(&format!("UPDATE {of}"), []).unwrap(), 1);
            let mut w = write(&h);
            w.raise_lineage().unwrap();
            w.lineage.push(over(epoch.parse().ok()));
            let store = h.service.store_mut();
            store.commit_lifecycle(w).unwrap();
            assert_eq!(live(&h), [true, false], "{epoch}");
        }
    }

    /// What does nothing but take power away goes on beside the damage: the credential of
    /// the session that ends is over, and no other one is. After the repair the other one
    /// works again.
    #[test]
    fn an_ended_session_takes_only_its_own_credential_along() {
        for (table, sql, gone) in DAMAGE {
            // The row of the session itself, or of its credential, is another test. Without
            // the authority record no lifecycle write goes through (SPEC §15.11).
            if sql.contains("'alice'") && *table != "policies" || *table == "swarm_authority" {
                continue;
            }
            let mut h = harness("kernel", "off");
            let mut w = write(&h);
            w.ended_sessions.push(SessionEnd {
                session_id: ALICE.parse().unwrap(),
                swarm: swarm(),
                member: "alice".parse().unwrap(),
                epoch: swarm_kernel_core::ids::Epoch::new(1).unwrap(),
                reason: SessionEndReason::Lost,
            });
            let repair = damage(&h, table, sql);
            let store = h.service.store_mut();
            store
                .commit_lifecycle(w)
                .unwrap_or_else(|e| panic!("{sql}: {e:?}"));
            assert_eq!(rows_met(store).is_empty(), *gone, "{sql}");
            assert_eq!(live(&h), [false, true], "{sql}");
            raw(&h).execute_batch(&repair).unwrap();
            // The repair brings back the row of the ended session too, if it is in the table.
            let w = write(&h);
            h.service.store_mut().commit_lifecycle(w).unwrap();
            assert_eq!(live(&h), [false, true], "{sql}");
        }
    }

    /// A damaged issuer belongs to no Swarm: it stops nothing and ends nothing. One
    /// without a record counts as gone.
    #[test]
    fn an_unreadable_issuer_ends_no_credential() {
        let mut h = harness("kernel", "off");
        let w = write(&h);
        let sql = "UPDATE principals SET revoked = 7 WHERE principal_id LIKE 'drv_%'";
        let repair = damage(&h, "principals", sql);
        h.service.store_mut().commit_lifecycle(w.clone()).unwrap();
        assert_eq!(live(&h), [true, true]);
        raw(&h).execute_batch(&repair).unwrap();
        raw(&h)
            .execute("DELETE FROM principals WHERE principal_id LIKE 'drv_%'", [])
            .unwrap();
        h.service.store_mut().commit_lifecycle(w).unwrap();
        assert_eq!(live(&h), [false, false]);
    }

    /// The same through a request, which marks the Swarm.
    #[test]
    fn a_request_that_meets_a_damaged_policy_ends_nothing() {
        let mut h = harness("kernel", "off");
        attach(&mut h);
        damage(&h, "policies", "UPDATE policies SET policy = x'7b7d'");
        h.clock.advance(1_000);
        h.tick().unwrap();
        let p = json!({"swarm_id": SWARM});
        let r = call(&mut h, "driver", "driver.intents", &p);
        assert_eq!(r.code(), Some("corrupt_store"));
        assert_eq!(live(&h), [true, true]);
    }

    /// The approved `policy.commit` of a Swarm whose authority is `kernel`, of the stored
    /// policy without `leaves`.
    fn commit(h: &mut H, leaves: &str) -> Response {
        let stored = h.service.store().policy(&swarm()).unwrap().unwrap();
        let mut policy: Value = serde_json::from_slice(&stored.policy).unwrap();
        let members = policy["members"].as_array_mut().unwrap();
        members.retain(|m| m["member_id"] != leaves);
        let replaced: bool = raw(h)
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM sessions WHERE session_id = ?1)",
                [NEXT],
                |r| r.get(0),
            )
            .unwrap();
        let (session, epoch) = if replaced { (NEXT, 2) } else { (ALICE, 1) };
        let plan = match leaves {
            "alice" => json!([{"action": "archive", "member_id": "alice", "replay_key": "r",
                "expected_session": {"session_id": session, "epoch": epoch}}]),
            _ => json!([]),
        };
        let p = json!({"swarm_id": SWARM, "expected_revision": 1, "policy": policy, "plan": plan,
            "digest": format!("sha256:{}", "dd".repeat(32)), "operation_id": "p"});
        let grant = Grant {
            grant_id: GrantId::from_bytes([9; 32]),
            principal: OP.parse().unwrap(),
            node: h.node,
            instance: h.service.config().kernel_instance.unwrap(),
            kind: GrantKind::Operation,
            method: "policy.commit".into(),
            swarm: Some(swarm()),
            operation_id: Some("p".parse().unwrap()),
            request_digest: request_digest_bytes("policy.commit", p.as_object().unwrap()).ok(),
            facts_digest: Some(h.facts_digest("policy.commit", &p)),
            issued_at: WallMs(NOW),
            expires_at: WallMs(NOW + 60_000),
            consumed_at: None,
        };
        h.service.store_mut().seed_grant(&grant).unwrap();
        call(h, "operator", "policy.commit", &p)
    }

    /// An earlier generation that never worked says nothing about the end of a later one.
    #[test]
    fn a_generation_that_never_worked_proves_no_end() {
        let mut h = harness("kernel", "off");
        let mut w = write(&h);
        w.raise_lineage().unwrap();
        w.lineage.push(LineageMember {
            generation: 2,
            ..kid()
        });
        h.service.store_mut().commit_lifecycle(w).unwrap();
        raw(&h)
            .execute_batch(
                "UPDATE lineage SET state = 'terminated', terminated_reason = 'terminated',
                     terminated_at = 1, activated_at = NULL, activated_epoch = NULL
                   WHERE generation = 1",
            )
            .unwrap();
        damage(&h, "lineage", "DELETE FROM lineage WHERE generation = 2");
        let w = write(&h);
        let e = h.service.store_mut().commit_lifecycle(w).unwrap_err();
        assert!(e.is_missing(), "{e:?}");
        assert_eq!(live(&h), [true, true]);
    }

    /// Whoever leaves the policy loses the credential, and nobody else does.
    #[test]
    fn a_policy_commit_ends_the_credentials_of_whom_it_removes() {
        for (leaves, left) in [("nobody", [true, true]), ("alice", [false, true])] {
            let mut h = harness("kernel", "off");
            let r = commit(&mut h, leaves);
            assert!(r.ok().is_some(), "{r:?}");
            assert_eq!(live(&h), left, "{leaves}");
        }
    }

    /// A policy gives power, so its commit does not go on beside damage: it is refused as a
    /// whole, ends nothing and marks the Swarm, unless a row is only missing.
    #[test]
    fn an_approved_policy_is_not_committed_beside_damage() {
        for (table, sql, gone) in DAMAGE {
            for leaves in ["nobody", "alice"] {
                // The request reads these two itself and does not come that far. A plan that
                // archives alice names her session, and is refused when that is another one.
                let own = leaves == "alice" && *table == "sessions" && sql.contains("'alice'");
                if matches!(*table, "policies" | "swarm_authority") || own {
                    continue;
                }
                let mut h = harness("kernel", "off");
                damage(&h, table, sql);
                let r = commit(&mut h, leaves);
                assert_eq!(r.code(), Some("corrupt_store"), "{leaves} {sql}: {r:?}");
                assert_eq!(live(&h), [true, true], "{leaves} {sql}");
                let revision = "SELECT revision FROM policies";
                let revision: i64 = raw(&h).query_row(revision, [], |r| r.get(0)).unwrap();
                assert_eq!(revision, 1, "{leaves} {sql}");
                assert_eq!(h.service.is_served(&swarm()), *gone, "{leaves} {sql}");
            }
        }
    }

    /// The same for the write of a Swarm that this kernel does not decide for.
    #[test]
    fn a_policy_is_not_committed_beside_damage() {
        let mut h = harness("kernel", "off");
        let mut policy = h.service.store().policy(&swarm()).unwrap().unwrap();
        policy.revision += 1;
        let operation = OperationRecord {
            key: OperationKey {
                principal: PrincipalRef::Operator(OP.parse().unwrap()),
                method: "policy.commit",
                operation_id: "p".parse().unwrap(),
            },
            params_digest: [0; 32],
            request_digest: None,
            result: b"{\"a\":1}".to_vec(),
            at: WallMs(NOW),
            auth: None,
        };
        let sql = "UPDATE sessions SET epoch = 7 WHERE member = 'alice'";
        let repair = damage(&h, "sessions", sql);
        let store = h.service.store_mut();
        let e = commit_policy(store, policy.clone(), operation.clone());
        assert!(matches!(e, Err(StoreError::Corrupt(_))), "{e:?}");
        assert_eq!(rows_met(store).len(), 1);
        assert_eq!(live(&h), [true, true]);
        raw(&h).execute_batch(&repair).unwrap();
        let store = h.service.store_mut();
        assert_ne!(
            store.policy(&swarm()).unwrap().unwrap().revision,
            policy.revision
        );
        commit_policy(store, policy, operation).unwrap();
    }

    /// A login that succeeds passed the damage over; one that fails was refused for it.
    #[test]
    fn a_login_says_whether_damage_refused_it() {
        let h = harness("kernel", "off");
        damage(&h, "principals", "UPDATE principals SET epoch = -1");
        let store = h.service.store();
        for (out, whose) in [(Some(()), Whose::Nobody), (None, Whose::Login)] {
            store.at_login(|| {
                let _ = store.principals();
                out
            });
            let met = store.take_damage();
            assert!(
                !met.is_empty() && met.iter().all(|d| d.whose == whose),
                "{met:?}"
            );
        }
    }

    /// The damaged rows met, without the names of credentials that lack a proof.
    fn rows_met(store: &impl DamageStore) -> Vec<Whose> {
        let met = store.take_damage().into_iter().map(|d| d.whose);
        met.filter(|w| !matches!(w, Whose::Unproven(..))).collect()
    }

    /// A write that is refused because nothing proves the end of a credential says which
    /// one, to a caller with the Swarm.
    #[test]
    fn a_refused_write_names_the_credential_without_a_proof() {
        // Another valid session ID, so the credential's own is not there.
        let lose = format!(
            "PRAGMA foreign_keys = OFF;
             UPDATE sessions SET session_id = '{NEXT}' WHERE session_id = '{ALICE}'"
        );
        for access in [true, false] {
            let mut h = harness("kernel", "off");
            raw(&h).execute_batch(&lose).unwrap();
            let of: String = raw(&h)
                .query_row(
                    "SELECT credential_id FROM credentials WHERE session_id = ?1",
                    [ALICE],
                    |r| r.get(0),
                )
                .unwrap();
            let w = write(&h);
            h.service
                .store_mut()
                .read_as(Some(swarm_kernel_core::traits::Reader {
                    principal: PrincipalRef::Operator(OP.parse().unwrap()),
                    scopes: access.then(swarm).into_iter().collect(),
                }));
            if !access {
                raw(&h).execute("DELETE FROM grants", []).unwrap();
            }
            let store = h.service.store_mut();
            let e = store.commit_lifecycle(w).unwrap_err();
            let met = store.take_damage();
            if access {
                assert!(e.is_missing(), "{e:?}");
                let named = Whose::Unproven(swarm(), of.parse().unwrap());
                assert!(met.iter().map(|d| d.whose).eq([named]), "{met:?}");
            } else {
                assert_eq!(e, StoreError::Conflict);
                assert!(met.is_empty(), "{met:?}");
            }
        }
    }

    /// The log names it once, and the Swarm is not marked for a missing row.
    #[test]
    fn the_log_names_the_credential_without_a_proof_once() {
        let mut h = harness("kernel", "off");
        raw(&h)
            .execute_batch(&format!(
                "PRAGMA foreign_keys = OFF;
                 UPDATE sessions SET session_id = '{NEXT}' WHERE session_id = '{ALICE}'"
            ))
            .unwrap();
        let of: String = raw(&h)
            .query_row(
                "SELECT credential_id FROM credentials WHERE session_id = ?1",
                [ALICE],
                |r| r.get(0),
            )
            .unwrap();
        h.service.take_notes();
        for lines in [1, 0] {
            let w = write(&h);
            let e = h.service.store_mut().commit_lifecycle(w).unwrap_err();
            assert!(e.is_missing(), "{e:?}");
            h.tick().unwrap();
            let notes = h.service.take_notes();
            assert_eq!(notes.len(), lines, "{notes:?}");
            let named = |n: &String| n.contains(SWARM) && n.contains(&of);
            assert!(notes.iter().all(named), "{notes:?}");
        }
        assert_eq!(commit(&mut h, "nobody").code(), Some("corrupt_store"));
        assert!(h.service.is_served(&swarm()));
        // The way out that the line offers.
        let c = h.caller("operator").unwrap().on(ConnectionId(1));
        let p = json!({"swarm_id": SWARM, "credential_id": of});
        let r = h.call(&c, "session.credential.revoke", &p);
        assert!(r.ok().is_some(), "{r:?}");
        let w = write(&h);
        h.service.store_mut().commit_lifecycle(w).unwrap();
    }

    /// The row of the caller itself is damaged: the write is refused before it touches a
    /// Swarm, so the Swarm it is about is not held to account.
    #[test]
    fn a_damaged_writer_marks_no_swarm() {
        let mut h = harness("kernel", "off");
        let w = write(&h);
        h.service.store_mut().set_write_fence(Some(WriteFence {
            principal: PrincipalRef::Driver(DRV.parse().unwrap()),
            credential_epoch: Some(1),
        }));
        damage(&h, "principals", "UPDATE principals SET epoch = -1");
        let store = h.service.store_mut();
        let e = store.commit_lifecycle(w).unwrap_err();
        assert!(matches!(e, StoreError::Corrupt(_)), "{e:?}");
        let whose: Vec<Whose> = store.take_damage().into_iter().map(|d| d.whose).collect();
        assert_eq!(whose, [Whose::Nobody]);
    }

    /// A write that names only deliveries says whose the damaged one is.
    #[test]
    fn a_damaged_delivery_marks_its_swarm() {
        let mut h = harness("kernel", "off");
        attach(&mut h);
        let p = json!({"swarm_id": SWARM, "from": {"session_id": LEAD, "epoch": 1},
            "to": "alice", "thread_id": "t", "summary": "s", "body": "b",
            "idempotency_key": "k"});
        assert!(call(&mut h, "driver", "message.send", &p).ok().is_some());
        let sent = h.service.store().messages_after(&swarm(), None, 9).unwrap();
        let exposed = [ExposeWrite {
            delivery_id: sent[0].delivery.delivery_id,
            expected: sent[0].delivery.status,
            audit: AuditEvent {
                kind: "delivery.exposed",
                detail: String::new(),
            },
            at: WallMs(NOW),
        }];
        damage(&h, "deliveries", "UPDATE deliveries SET state = 'x'");
        let store = h.service.store_mut();
        let e = store.expose(&exposed, &[]).unwrap_err();
        assert!(matches!(e, StoreError::Corrupt(_)), "{e:?}");
        let whose: Vec<Whose> = store.take_damage().into_iter().map(|d| d.whose).collect();
        assert_eq!(whose, [Whose::Swarm(swarm())]);
    }

    /// The stored answer of an operation names no Swarm: one log line says that it is
    /// damaged, and the Swarm stays served.
    #[test]
    fn a_damaged_answer_is_logged_once() {
        let mut h = harness("kernel", "off");
        attach(&mut h);
        let p = json!({"swarm_id": SWARM, "reason": "lost", "operation_id": "end",
            "session": {"session_id": ALICE, "epoch": 1}});
        let r = call(&mut h, "driver", "session.end", &p);
        assert!(r.ok().is_some(), "{r:?}");
        let sql = "UPDATE operations SET result = x'7b' WHERE operation_id = 'end'";
        damage(&h, "operations", sql);
        let who = h.caller("driver").unwrap().on(ConnectionId(1));
        for lines in [1, 0] {
            let mut conn = Session::authenticated(who.clone());
            let raw = json!({"id": 1, "method": "session.end", "params": p}).to_string();
            let step = conn.on_payload(raw.as_bytes(), &SeededRandom::new(1), &NoTokens);
            let Step::Execute { method, params, .. } = step else {
                unreachable!("{step:?}")
            };
            let reply = h.service.handle(&who, method, params);
            assert_eq!(reply.notes.len(), lines, "{:?}", reply.notes);
            let named = |n: &String| n.contains("a stored operation row is damaged and names no");
            assert!(reply.notes.iter().all(named), "{:?}", reply.notes);
            let r = call(&mut h, "driver", "session.end", &p);
            assert_eq!(r.code(), Some("corrupt_store"));
        }
        assert!(h.service.is_served(&swarm()));
    }

    #[test]
    fn a_delivery_without_its_message_is_no_internal_error() {
        let mut h = harness("kernel", "off");
        attach(&mut h);
        for key in ["a", "b"] {
            let p = json!({"swarm_id": SWARM, "from": {"session_id": LEAD, "epoch": 1},
                "to": "alice", "thread_id": "t", "summary": "s", "body": key,
                "idempotency_key": key});
            assert!(call(&mut h, "driver", "message.send", &p).ok().is_some());
        }
        let message = h.service.store().messages_after(&swarm(), None, 9).unwrap()[1]
            .delivery
            .message_id;
        let db = raw(&h);
        db.execute("DELETE FROM messages WHERE seq = 2", [])
            .unwrap();
        let store = h.service.store();
        let missing = StoreError::missing();
        assert_eq!(store.message(&message).unwrap_err(), missing);
        assert_eq!(
            store.messages_after(&swarm(), None, 9).unwrap_err(),
            missing
        );
        let inbox = store.inbox(&swarm(), &"alice".parse().unwrap(), None, 8);
        assert_eq!(inbox.unwrap_err(), missing);
        assert!(store.take_damage().is_empty());
        let r = call(
            &mut h,
            "operator",
            "message.list",
            &json!({"swarm_id": SWARM}),
        );
        assert_eq!(r.code(), Some("corrupt_store"));
        // Nothing is marked: the rest of the Swarm works.
        let r = call(
            &mut h,
            "operator",
            "policy.get",
            &json!({"swarm_id": SWARM}),
        );
        assert!(r.ok().is_some(), "{r:?}");
    }

    /// A count that no row of the report has a place for fails the report. At start the
    /// words are compared, too.
    #[test]
    fn a_report_leaves_no_count_out() {
        let of = |changed: &str| {
            let mut h = harness("native", "shadow");
            let open = json!({"swarm_id": SWARM, "observer": WATCHER, "operation_id": "open",
                "policy_revision": 1, "control_revision": 1, "mode_revision": 0,
                "trust": {"host": "sandboxed", "operator_approved_baseline": true,
                    "members_sandboxed": true}});
            let r = call(&mut h, "operator", "paseo.shadow.window.open", &open);
            assert!(r.ok().is_some(), "{r:?}");
            let sql = "INSERT INTO paseo_shadow_aggregates
                SELECT window_id, 'spawn', 'submit', 'mismatch', '', 1 FROM paseo_shadow_windows";
            raw(&h).execute(sql, []).unwrap();
            let sql = format!("UPDATE paseo_shadow_aggregates SET {changed}");
            raw(&h).execute(&sql, []).unwrap();
            h
        };
        let report = |h: &mut H| {
            let p = json!({"swarm_id": SWARM});
            let r = call(h, "operator", "paseo.shadow.report", &p);
            r.code().map(str::to_owned)
        };
        for sound in [
            "n = 2",
            "stage = 'handoff', counter = 'dropped', code = 'c'",
        ] {
            let mut h = of(sound).restart().unwrap();
            assert_eq!(report(&mut h), None, "{sound}");
        }
        let corrupt = Some("corrupt_store".to_owned());
        for word in ["counter = 'x'", "operation = 'x'", "stage = 'x'"] {
            assert_eq!(report(&mut of(word)), corrupt, "{word}");
            let mut h = of(word).restart().unwrap();
            let r = call(
                &mut h,
                "operator",
                "policy.get",
                &json!({"swarm_id": SWARM}),
            );
            assert_eq!(r.code(), Some("corrupt_store"), "{word}");
        }
        // An operation without this stage.
        assert_eq!(report(&mut of("stage = 'handoff'")), corrupt);
    }
}
