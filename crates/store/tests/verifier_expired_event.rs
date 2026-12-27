//! SPEC §8 "Audit" and §15.3: a credential whose time had passed gets `credential.expired` from
//! the write that notices it, also when that write ends others. The event says when the time
//! ran out and not when somebody noticed it, it is of the Swarm of the credential, and it shows
//! nothing that does not belong into its columns. Without Paseo.

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use serde_json::json;
    use swarm_kernel_core::credential::{Credential, CredentialState, NewCredential};
    use swarm_kernel_core::ids::{CredentialId, DriverId, Epoch};
    use swarm_kernel_core::traits::{AuditEvent, PrincipalRef, WallMs};
    use swarm_kernel_server::auth::token_hash;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    /// When the time of credential 1 runs out, and when somebody notices it.
    const END: u64 = NOW + 1_000;
    const SEEN: u64 = NOW + 9_000;
    /// What somebody could have pasted into a wrong column, and what no column takes. A text
    /// that is also a name of a member is not tried here.
    const PASTED: &str = "S3cret S3cret S3cret S3cret!";

    fn id(n: u8) -> CredentialId {
        CredentialId::from_u128(u128::from(n))
    }

    fn driver() -> PrincipalRef {
        PrincipalRef::Driver(DRV.parse::<DriverId>().unwrap())
    }

    /// `lead` with two credentials of its driver. The time of the first one ends at `END`.
    fn harness<S: FixtureStore>() -> Harness<S> {
        let mut h = authority_harness::<S>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "roles": [{"role_id": "plain"}],
                "members": [{"member_id": "lead", "role_id": "plain"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["lifecycle"]}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": [{"session_id": LEAD, "member_id": "lead", "driver_id": DRV, "epoch": 1}]
        }))
        .unwrap();
        for (n, end) in [(1, END), (2, NOW + 3_600_000)] {
            let new = NewCredential {
                credential: Credential {
                    credential_id: id(n),
                    swarm: SWARM.parse().unwrap(),
                    member: "lead".parse().unwrap(),
                    session: LEAD.parse().unwrap(),
                    epoch: Epoch::new(1).unwrap(),
                    ceiling: None,
                    issued_by: driver(),
                    issued_at: WallMs(NOW),
                    expires_at: WallMs(end),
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
        h.clock.advance(SEEN - NOW);
        h
    }

    /// The driver ends the session.
    fn ends<S: FixtureStore>(h: &mut Harness<S>) {
        let c = h.caller("driver").unwrap().on(ConnectionId(1));
        let p = json!({"swarm_id": SWARM, "worker_generation": 1, "binding_kinds": ["paseo"],
            "operation_id": "attach"});
        let r = h.call(&c, "driver.attach", &p);
        assert!(r.ok().is_some(), "{r:?}");
        let p = json!({"swarm_id": SWARM, "session": {"session_id": LEAD, "epoch": 1},
            "reason": "exited", "operation_id": "end"});
        let r = h.call(&c, "session.end", &p);
        assert!(r.ok().is_some(), "{r:?}");
    }

    /// The token of the driver leaked, which ends what it issued.
    fn leaks<S: FixtureStore>(h: &mut Harness<S>) {
        let forms = swarm_kernel_testkit::fakes::forms();
        let store = h.service.store_mut();
        let done = store.rotate_leaked(&driver(), [9; 32], WallMs(SEEN), &forms);
        assert!(done.unwrap().is_some());
    }

    fn expired<S: FixtureStore>(h: &Harness<S>) -> Vec<String> {
        let all = h.service.store().audit_details().into_iter();
        let of = all.filter(|(k, _)| k == "credential.expired");
        of.map(|(_, detail)| detail).collect()
    }

    fn says(credential: &str, member: &str, session: &str) -> String {
        format!("credential {credential} member {member} session {session} expires_at_ms {END}")
    }

    fn the_time_is_the_end<S: FixtureStore>() {
        for noticed in [ends::<S>, leaks::<S>] {
            let mut h = harness::<S>();
            noticed(&mut h);
            let want = says(&id(1).to_string(), "lead", &format!("{LEAD}/1"));
            assert_eq!(expired(&h), [want]);
        }
    }

    #[test]
    fn the_event_says_when_the_time_ran_out() {
        the_time_is_the_end::<MemoryStore>();
        the_time_is_the_end::<SqliteStore>();
    }

    fn raw(h: &Harness<SqliteStore>) -> Connection {
        let c = Connection::open(h.service.store().dir().unwrap().join("ledger.sqlite3")).unwrap();
        c.execute_batch("PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON")
            .unwrap();
        c
    }

    #[test]
    fn the_event_is_of_the_swarm_and_of_the_time_it_was_noticed() {
        for noticed in [ends::<SqliteStore>, leaks::<SqliteStore>] {
            let mut h = harness::<SqliteStore>();
            noticed(&mut h);
            let sql = "SELECT swarm, at FROM audit WHERE kind = 'credential.expired'";
            let row = raw(&h).query_row(sql, [], |r| Ok((r.get(0)?, r.get(1)?)));
            let row: (Option<String>, i64) = row.unwrap();
            assert_eq!(row, (Some(SWARM.to_owned()), i64::try_from(SEEN).unwrap()));
        }
    }

    /// The audit is never pruned, so what is in a wrong column must not get into it.
    #[test]
    fn a_value_that_cannot_be_read_is_not_shown() {
        let (own, of) = (id(1).to_string(), format!("{LEAD}/1"));
        for (column, want) in [
            ("credential_id", says("unreadable", "lead", &of)),
            ("member", says(&own, "unreadable", &of)),
            ("session_id", says(&own, "lead", "unreadable/1")),
        ] {
            let mut h = harness::<SqliteStore>();
            let sql = format!("UPDATE credentials SET {column} = ?1 WHERE expires_at = {END}");
            assert_eq!(raw(&h).execute(&sql, [PASTED]).unwrap(), 1, "{column}");
            leaks(&mut h);
            assert_eq!(expired(&h), [want], "{column}");
            for (kind, detail) in h.service.store().audit_details().unwrap() {
                assert!(!detail.contains(PASTED), "{column}: {kind} {detail}");
            }
        }
    }
}
