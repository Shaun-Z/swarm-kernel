//! SPEC §8 "Audit": an event of a credential names its member only when that is the member of
//! the credential's session or, if the session is lost, an ID that the Swarm has used. Each
//! record that decides this is damaged, with each name in the column, for each way that writes
//! such an event. What the kernel shows is compared with the rule, read from the ledger by this
//! file alone. Whatever the name is, the credential ends. Without Paseo.

#[cfg(test)]
mod tests {
    use rusqlite::{Connection, OptionalExtension as _};
    use serde_json::json;
    use swarm_kernel_core::credential::{
        Credential, CredentialState, CredentialStore as _, NewCredential,
    };
    use swarm_kernel_core::ids::{CredentialId, DriverId, Epoch, MemberId};
    use swarm_kernel_core::traits::{AuditEvent, PrincipalRef, PrincipalStore as _, WallMs};
    use swarm_kernel_server::auth::token_hash;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const SWARM2: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const CODER: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const GUEST: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const END: u64 = NOW + 1_000;
    const SEEN: u64 = NOW + 9_000;
    /// The form of a token of the kernel, which is also the form of a name.
    const TOKEN: &str = "Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4Zm9vYmFyYmE";

    fn id(n: u8) -> CredentialId {
        CredentialId::from_u128(u128::from(n))
    }

    fn driver() -> PrincipalRef {
        PrincipalRef::Driver(DRV.parse::<DriverId>().unwrap())
    }

    /// `lead` and `coder` in one Swarm, `guest` in another one. `lead` has two credentials; the
    /// time of the first ran out at `END`, and nobody has noticed.
    fn harness() -> H {
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "roles": [{"role_id": "plain"}],
                "members": [{"member_id": "lead", "role_id": "plain"},
                    {"member_id": "coder", "role_id": "plain"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM, SWARM2]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM, SWARM2],
                    "operator": OP, "capabilities": ["lifecycle"]}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": [
                {"session_id": LEAD, "member_id": "lead", "driver_id": DRV, "epoch": 1},
                {"session_id": CODER, "member_id": "coder", "driver_id": DRV, "epoch": 1}]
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
        // The other Swarm needs no more than the rows that could be taken for the right ones.
        raw(&h)
            .execute_batch(&format!(
                "INSERT INTO sessions SELECT '{GUEST}', '{SWARM2}', 'guest', epoch, driver, binding,
                    state, ended_at, end_reason, replaced_at, suspended
                 FROM sessions WHERE session_id = '{LEAD}';
                 INSERT INTO used_members VALUES ('{SWARM2}', 'guest', '[]', NULL)"
            ))
            .unwrap();
        h.clock.advance(SEEN - NOW);
        h
    }

    fn raw(h: &H) -> Connection {
        let c = Connection::open(h.service.store().dir().unwrap().join("ledger.sqlite3")).unwrap();
        c.execute_batch("PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON")
            .unwrap();
        c
    }

    fn revokes(h: &mut H, n: u8) {
        let c = h.caller("operator").unwrap();
        let p = json!({"swarm_id": SWARM, "credential_id": id(n).to_string()});
        let r = h.call(&c, "session.credential.revoke", &p);
        assert!(r.ok().is_some(), "{r:?}");
    }

    type Way = fn(&mut H);

    /// The ways that need no sound session, with the credential whose event names a member.
    const WAYS: [(&str, Way, u8, &str); 5] = [
        (
            "sign-in",
            |h| h.service.record_expiry(&id(1), WallMs(SEEN)),
            1,
            "credential.expired",
        ),
        (
            "timer",
            |h| drop(h.tick().unwrap()),
            1,
            "credential.expired",
        ),
        (
            "leaked token",
            |h| {
                let forms = swarm_kernel_testkit::fakes::forms();
                let store = h.service.store_mut();
                let done = store.rotate_leaked(&driver(), [9; 32], WallMs(SEEN), &forms);
                assert!(done.unwrap().is_some());
            },
            1,
            "credential.expired",
        ),
        (
            "revoked, expired",
            |h| revokes(h, 1),
            1,
            "credential.expired",
        ),
        ("revoked, live", |h| revokes(h, 2), 2, "credential.revoked"),
    ];

    /// What stands in the column `member` of the credential.
    const NAMES: [&str; 5] = ["lead", "coder", "guest", "nobody", TOKEN];

    /// What happened to the session that the credential names.
    fn sessions() -> Vec<(&'static str, String)> {
        let lead = format!("WHERE session_id = '{LEAD}'");
        vec![
            ("sound", "SELECT 1".into()),
            ("lost", format!("DELETE FROM sessions {lead}")),
            ("all lost", "DELETE FROM sessions".into()),
            (
                "moved to another Swarm",
                format!("UPDATE sessions SET swarm_id = '{SWARM2}' {lead}"),
            ),
            (
                "another one of the Swarm",
                format!("UPDATE credentials SET session_id = '{CODER}'"),
            ),
            (
                "one of another Swarm",
                format!("UPDATE credentials SET session_id = '{GUEST}'"),
            ),
            (
                "of no name",
                format!("UPDATE sessions SET member = '' {lead}"),
            ),
            (
                "of a new name",
                format!("UPDATE sessions SET member = 'nobody' {lead}"),
            ),
        ]
    }

    /// What happened to the record of used IDs.
    const USED: [(&str, &str); 3] = [
        ("sound", "SELECT 1"),
        ("lost", "DELETE FROM used_members"),
        (
            "of another Swarm",
            "UPDATE used_members SET swarm_id = 'swarm_1123456789ABCDEFGHJKMNPQRS'",
        ),
    ];

    /// The rule of the specification, asked of the ledger.
    fn may_show(c: &Connection, n: u8) -> Option<String> {
        let get = |sql: &str, args: &[&str]| {
            let args = rusqlite::params_from_iter(args.iter());
            c.query_row(sql, args, |r| r.get::<_, String>(0))
                .optional()
                .unwrap()
        };
        let id = id(n).to_string();
        let of = |column: &str| {
            let sql = format!("SELECT {column} FROM credentials WHERE credential_id = ?1");
            get(&sql, &[&id]).unwrap()
        };
        let (name, session) = (of("member"), of("session_id"));
        let sql = "SELECT member FROM sessions WHERE session_id = ?1 AND swarm_id = ?2";
        let shown = match get(sql, &[&session, SWARM]) {
            Some(member) => member == name,
            None => {
                let sql = "SELECT member_id FROM used_members WHERE member_id = ?1
                     AND swarm_id = ?2 LIMIT 1";
                get(sql, &[&name, SWARM]).is_some()
            }
        };
        shown.then_some(name)
    }

    #[test]
    fn an_event_names_the_member_of_the_session_or_an_id_that_the_swarm_has_used() {
        assert!(TOKEN.parse::<MemberId>().is_ok(), "it reads as a name");
        let (mut names, mut hidden) = (0_u32, 0_u32);
        for (way, act, n, kind) in WAYS {
            for name in NAMES {
                for (session, sql) in sessions() {
                    for (used, sql2) in USED {
                        let at = format!("{way}, column {name}, session {session}, IDs {used}");
                        let mut h = harness();
                        let c = raw(&h);
                        c.execute("UPDATE credentials SET member = ?1", [name])
                            .unwrap();
                        c.execute_batch(&format!("{sql}; {sql2}")).unwrap();
                        let want = may_show(&c, n);
                        act(&mut h);

                        let own = format!("credential {} member ", id(n));
                        let events: Vec<_> = h.service.store().audit_details().unwrap();
                        let of: Vec<&str> = events
                            .iter()
                            .filter(|(k, _)| k == kind)
                            .filter_map(|(_, detail)| detail.strip_prefix(&own)?.split(' ').next())
                            .collect();
                        assert_eq!(of, [want.as_deref().unwrap_or("unreadable")], "{at}");
                        for (kind, detail) in &events {
                            // The other Swarm has events of its own, for its session.
                            let guest = kind.starts_with("credential.") && detail.contains("guest");
                            assert!(!guest, "{at}: {kind} {detail}");
                            assert!(!detail.contains(TOKEN), "{at}: {kind} {detail}");
                        }
                        let sql = "SELECT state FROM credentials WHERE credential_id = ?1";
                        let state: String =
                            c.query_row(sql, [id(n).to_string()], |r| r.get(0)).unwrap();
                        let over = kind.trim_start_matches("credential.");
                        assert_eq!(state, over, "{at}: the name stops no end");
                        match want {
                            Some(_) => names += 1,
                            None => hidden += 1,
                        }
                    }
                }
            }
        }
        assert!(names > 50 && hidden > 300, "{names} {hidden}");
    }
}
