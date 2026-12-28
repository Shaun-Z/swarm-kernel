//! AUDIT-KINDS (kernel-dev): a token that somebody pasted into the column `member` of a
//! credential reads as a member's name. The audit is never pruned, so no event shows it
//! (SPEC §8 "Audit"): the name has to be the one of the credential's session.

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use serde_json::json;
    use swarm_kernel_core::credential::{
        Credential, CredentialState, CredentialStore, NewCredential,
    };
    use swarm_kernel_core::ids::{CredentialId, DriverId, Epoch, MemberId};
    use swarm_kernel_core::traits::{AuditEvent, PrincipalRef, PrincipalStore, WallMs};
    use swarm_kernel_server::auth::token_hash;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    /// When the time of credential 1 runs out, and when somebody notices it.
    const END: u64 = NOW + 1_000;
    const SEEN: u64 = NOW + 9_000;
    /// The form of a token: 32 bytes in base64url.
    const TOKEN: &str = "Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4Zm9vYmFyYmE";

    fn id(n: u8) -> CredentialId {
        CredentialId::from_u128(u128::from(n))
    }

    fn driver() -> PrincipalRef {
        PrincipalRef::Driver(DRV.parse::<DriverId>().unwrap())
    }

    /// `lead` with two credentials of its driver. The time of the first one ends at `END`.
    fn harness() -> Harness<SqliteStore> {
        let mut h = authority_harness::<SqliteStore>(&json!({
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
    fn ends(h: &mut Harness<SqliteStore>) {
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
    fn leaks(h: &mut Harness<SqliteStore>) {
        let forms = swarm_kernel_testkit::fakes::forms();
        let store = h.service.store_mut();
        let done = store.rotate_leaked(&driver(), [9; 32], WallMs(SEEN), &forms);
        assert!(done.unwrap().is_some());
    }

    /// The next login with the credential, or the timer.
    fn signs_in(h: &mut Harness<SqliteStore>) {
        h.service.record_expiry(&id(1), WallMs(SEEN));
    }

    fn ticks(h: &mut Harness<SqliteStore>) {
        h.tick().unwrap();
    }

    fn revokes(h: &mut Harness<SqliteStore>, by: &serde_json::Value) {
        let c = h.caller("operator").unwrap();
        let mut p = json!({"swarm_id": SWARM});
        p.as_object_mut()
            .unwrap()
            .extend(by.as_object().unwrap().clone());
        let r = h.call(&c, "session.credential.revoke", &p);
        assert!(r.ok().is_some(), "{r:?}");
    }

    fn revokes_the_session(h: &mut Harness<SqliteStore>) {
        revokes(h, &json!({"session": {"session_id": LEAD, "epoch": 1}}));
    }

    fn revokes_the_expired_one(h: &mut Harness<SqliteStore>) {
        revokes(h, &json!({"credential_id": id(1).to_string()}));
    }

    fn revokes_the_live_one(h: &mut Harness<SqliteStore>) {
        revokes(h, &json!({"credential_id": id(2).to_string()}));
    }

    fn raw(h: &Harness<SqliteStore>) -> Connection {
        let c = Connection::open(h.service.store().dir().unwrap().join("ledger.sqlite3")).unwrap();
        c.execute_batch("PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON")
            .unwrap();
        c
    }

    type Way = fn(&mut Harness<SqliteStore>);

    /// Each way that writes the member into the audit, and the events that it writes for the
    /// two credentials: the first has expired, the second is live.
    const WAYS: [(&str, Way, &[&str]); 7] = [
        ("end of the session", ends, &["credential.expired"]),
        (
            "leaked token",
            leaks,
            &["credential.expired", "credential.revoked"],
        ),
        ("sign-in", signs_in, &["credential.expired"]),
        ("timer", ticks, &["credential.expired"]),
        (
            "revoked session",
            revokes_the_session,
            &["credential.expired", "credential.revoked"],
        ),
        (
            "revoked, expired",
            revokes_the_expired_one,
            &["credential.expired"],
        ),
        (
            "revoked, live",
            revokes_the_live_one,
            &["credential.revoked"],
        ),
    ];

    /// `(kind, member)` of the events of single credentials that name a member.
    fn named(h: &Harness<SqliteStore>) -> Vec<(String, String)> {
        let all = h.service.store().audit_details().unwrap().into_iter();
        let of = all.filter_map(|(kind, detail)| {
            let member = detail.split(" member ").nth(1)?.split(' ').next()?;
            let own = kind == "credential.expired" || kind == "credential.revoked";
            own.then(|| (kind, member.to_owned()))
        });
        of.collect()
    }

    fn both(kinds: &[&str], member: &str) -> Vec<(String, String)> {
        let of = kinds.iter().map(|k| ((*k).to_owned(), member.to_owned()));
        of.collect()
    }

    #[test]
    fn no_event_shows_a_token_from_the_member_column() {
        assert!(TOKEN.parse::<MemberId>().is_ok(), "it reads as a name");
        for (way, act, kinds) in WAYS {
            let mut h = harness();
            act(&mut h);
            assert_eq!(named(&h), both(kinds, "lead"), "{way}");

            let mut h = harness();
            let sql = "UPDATE credentials SET member = ?1";
            assert_eq!(raw(&h).execute(sql, [TOKEN]).unwrap(), 2);
            act(&mut h);
            assert_eq!(named(&h), both(kinds, "unreadable"), "{way}");
            for (kind, detail) in h.service.store().audit_details().unwrap() {
                assert!(!detail.contains(TOKEN), "{way}: {kind} {detail}");
            }
        }
    }

    /// Without a session of the Swarm to compare with, the name is one that the Swarm has used.
    #[test]
    fn beside_a_lost_session_the_name_is_one_of_the_swarm() {
        let ways: Vec<_> = WAYS
            .into_iter()
            .filter(|(way, ..)| ["sign-in", "leaked token"].contains(way))
            .collect();
        let lost = [
            "DELETE FROM sessions",
            // One of another Swarm, whose member has the same name, says nothing here.
            "UPDATE sessions SET swarm_id = 'swarm_1123456789ABCDEFGHJKMNPQRS',
                member = (SELECT member FROM credentials LIMIT 1)",
        ];
        for (member, shown) in [("lead", "lead"), (TOKEN, "unreadable")] {
            for ((way, act, kinds), sql) in ways.iter().flat_map(|w| lost.map(|sql| (w, sql))) {
                let mut h = harness();
                let paste = "UPDATE credentials SET member = ?1";
                assert_eq!(raw(&h).execute(paste, [member]).unwrap(), 2);
                assert_eq!(raw(&h).execute(sql, []).unwrap(), 1);
                act(&mut h);
                let shown = both(kinds, shown);
                assert_eq!(named(&h), shown, "{way}: {sql}");
            }
        }
    }
}
