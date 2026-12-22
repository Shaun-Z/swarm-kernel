//! H1-4, verifier (Lead #369): a damaged policy, authority or lineage row in one Swarm
//! does not stop a revocation. Each damage is a raw SQL update of a real database; after
//! it the revocation must commit, revoke the principal, end the sessions it owns and
//! mark exactly the credentials it ends, as it does without the damage. Without Paseo.

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::credential::{
        Credential, CredentialState, CredentialStore, NewCredential,
    };
    use swarm_kernel_core::ids::{CredentialId, Epoch};
    use swarm_kernel_core::traits::{AuditEvent, ControlStore, PrincipalRef, WallMs};
    use swarm_kernel_server::auth::token_hash;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const SWARM2: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const DRV_C: &str = "drv_2123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const KID: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const CAROL: &str = "sess_3123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    /// `SWARM` (the damaged one): lead, alice and her child kid on `driver_a`.
    /// `SWARM2`: carol on `driver_b`. `driver_c` has nothing but its scope.
    fn harness() -> H {
        let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
        let scopes = json!([SWARM, SWARM2]);
        let driver = |id: &str| {
            json!({"kind": "driver", "id": id, "scopes": scopes, "operator": OP,
                "capabilities": ["ack", "lifecycle"]})
        };
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 1, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "boss", "grants": [{"capability": "swarm.spawn"},
                    {"capability": "team.message", "scope": "*"}]}],
                "members": [
                    {"member_id": "lead", "role_id": "boss", "provider": "claude"},
                    {"member_id": "carol", "role_id": "boss", "provider": "claude"},
                    {"member_id": "alice", "role_id": "boss", "provider": "codex"}],
                "concurrency": {"per_provider": {"codex": 4}, "expiry_minutes": 30},
                "spawn_policy": {"auto_approve": true, "max_generated_members": 6,
                    "max_depth": 2, "allowed_providers": ["codex"]}},
            "authority": {SWARM: kernel, SWARM2: kernel},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": scopes},
                "driver_a": driver(DRV_A), "driver_b": driver(DRV_B),
                "driver_c": driver(DRV_C)},
            "lineage": [{"member_id": "kid", "parent_member_id": "alice", "provider": "codex",
                "depth": 1, "state": "active", "activated_epoch": 1,
                "grants": [{"capability": "team.message", "scope": "*"}]}],
            "sessions": [
                {"session_id": LEAD, "member_id": "lead", "driver_id": DRV_A, "epoch": 1},
                {"session_id": ALICE, "member_id": "alice", "driver_id": DRV_A, "epoch": 1},
                {"session_id": KID, "member_id": "kid", "driver_id": DRV_A, "epoch": 1,
                    "binding": {"kind": "paseo", "agent_id": "fixture-agent"}},
                {"session_id": CAROL, "member_id": "carol", "driver_id": DRV_B, "epoch": 1,
                    "swarm_id": SWARM2}],
            "grants": []
        }))
        .unwrap();
        let mut policy = h.service.store().policy(&h.swarm).unwrap().unwrap();
        policy.swarm = SWARM2.parse().unwrap();
        FixtureStore::seed_policy(h.service.store_mut(), policy).unwrap();
        for (n, member, session, by, swarm) in [
            (1, "alice", ALICE, DRV_A, SWARM),
            (2, "kid", KID, DRV_A, SWARM),
            (3, "alice", ALICE, OP, SWARM),
            (4, "lead", LEAD, DRV_B, SWARM),
            (5, "carol", CAROL, DRV_A, SWARM2),
        ] {
            let new = NewCredential {
                credential: Credential {
                    credential_id: id(n),
                    swarm: swarm.parse().unwrap(),
                    member: member.parse().unwrap(),
                    session: session.parse().unwrap(),
                    epoch: Epoch::new(1).unwrap(),
                    ceiling: None,
                    issued_by: who(by),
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
        h
    }

    fn id(n: u8) -> CredentialId {
        CredentialId::from_u128(u128::from(n))
    }

    fn who(id: &str) -> PrincipalRef {
        if id == OP {
            PrincipalRef::Operator(id.parse().unwrap())
        } else {
            PrincipalRef::Driver(id.parse().unwrap())
        }
    }

    /// Another connection to the harness's database.
    fn raw(h: &H) -> Connection {
        let file = std::fs::read_dir(h.service.store().dir().unwrap())
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| std::fs::read(p).is_ok_and(|b| b.starts_with(b"SQLite format 3")))
            .unwrap();
        Connection::open(file).unwrap()
    }

    const DAMAGE: &[(&str, &str)] = &[
        (
            "policy: not JSON",
            "UPDATE policies SET policy = CAST('{' AS BLOB)",
        ),
        ("policy: empty", "UPDATE policies SET policy = x''"),
        (
            "policy: not UTF-8",
            "UPDATE policies SET policy = x'ff00fe'",
        ),
        (
            "policy: members not a list",
            "UPDATE policies SET policy = CAST('{\"members\":7}' AS BLOB)",
        ),
        (
            "policy: a scalar",
            "UPDATE policies SET policy = CAST('7' AS BLOB)",
        ),
        (
            "policy: bad digest",
            "UPDATE policies SET digest = 'x', policy_digest = 'x'",
        ),
        ("policy: bad revision", "UPDATE policies SET revision = -1"),
        ("policy: missing", "DELETE FROM policies"),
        (
            "authority: unknown value",
            "UPDATE swarm_authority SET authority = 'garbage'",
        ),
        (
            "authority: unknown mode",
            "UPDATE swarm_authority SET native_mode = 'garbage'",
        ),
        (
            "authority: bad mode revision",
            "UPDATE swarm_authority SET mode_revision = -1",
        ),
        (
            "authority: bad lineage revision",
            "UPDATE swarm_authority SET lineage_revision = -1",
        ),
        (
            "authority: bad driver epoch",
            "UPDATE swarm_authority SET driver_epoch = -1",
        ),
        (
            "authority: bad time",
            "UPDATE swarm_authority SET registered_at = -1",
        ),
        ("authority: missing", "DELETE FROM swarm_authority"),
        (
            "lineage: grants not JSON",
            "UPDATE lineage SET grants = CAST('{' AS BLOB)",
        ),
        (
            "lineage: unknown state",
            "UPDATE lineage SET state = 'garbage'",
        ),
        ("lineage: bad member", "UPDATE lineage SET member_id = ''"),
        (
            "lineage: bad parent",
            "UPDATE lineage SET parent_member_id = ''",
        ),
        ("lineage: bad depth", "UPDATE lineage SET depth = -1"),
        (
            "lineage: bad generation",
            "UPDATE lineage SET generation = -1",
        ),
        (
            "lineage: bad epoch",
            "UPDATE lineage SET activated_epoch = -1",
        ),
        (
            "lineage: bad origin",
            "UPDATE lineage SET origin_node = 'x'",
        ),
        ("lineage: bad time", "UPDATE lineage SET admitted_at = -1"),
        ("lineage: missing", "DELETE FROM lineage"),
    ];

    /// What the revocation of `target` leaves, read as raw rows so that the damage does
    /// not stop the reading.
    fn after(target: &str, sql: &str) -> Value {
        let mut h = harness();
        if !sql.is_empty() {
            // The deletes and updates touch only the first Swarm.
            let n = raw(&h)
                .execute(&format!("{sql} WHERE swarm_id = ?1"), [SWARM])
                .unwrap();
            assert_eq!(n, 1, "{sql}");
        }
        let result = match h.service.revoke_principal(&who(target)) {
            Ok(_) => "ok".to_owned(),
            Err(e) => format!("{e:?}"),
        };
        let db = raw(&h);
        let rows = |sql: &str| -> Vec<String> {
            let mut s = db.prepare(sql).unwrap();
            let r = s.query_map([], |r| r.get::<_, String>(0)).unwrap();
            r.map(|r| r.unwrap()).collect()
        };
        json!({
            "result": result,
            "revoked": rows("SELECT principal_id FROM principals WHERE revoked = 1 ORDER BY 1"),
            "ended": rows("SELECT member FROM sessions WHERE ended_at IS NOT NULL ORDER BY 1"),
            "credentials": rows("SELECT credential_id || ' ' || state || ' ' || COALESCE(end_cause, '')
                || ' by ' || issued_by FROM credentials ORDER BY 1"),
        })
    }

    /// Every damage of one table, for every kind of principal; all differences at once.
    fn matrix(table: &str) {
        let mut wrong = Vec::new();
        for (label, target) in [
            ("nothing there", DRV_C),
            ("an issuer there", DRV_B),
            ("owner of the sessions there", DRV_A),
            ("the operator", OP),
        ] {
            let expected = after(target, "");
            assert_eq!(expected["result"], json!("ok"), "{label}");
            for (name, sql) in DAMAGE.iter().filter(|(name, _)| name.starts_with(table)) {
                let got = after(target, sql);
                if got != expected {
                    wrong.push(format!("{label} | {name} | {got}"));
                }
            }
        }
        assert!(wrong.is_empty(), "{}:\n{}", wrong.len(), wrong.join("\n"));
    }

    #[test]
    fn a_damaged_policy_in_one_swarm_does_not_stop_a_revocation() {
        matrix("policy");
    }

    #[test]
    fn a_damaged_authority_record_in_one_swarm_does_not_stop_a_revocation() {
        matrix("authority");
    }

    #[test]
    fn a_damaged_lineage_row_in_one_swarm_does_not_stop_a_revocation() {
        matrix("lineage");
    }

    /// The control has teeth: the undamaged revocations end what the table says.
    #[test]
    fn the_undamaged_revocations_end_what_they_should() {
        let causes = |target: &str| -> Vec<String> {
            after(target, "")["credentials"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c.as_str().unwrap().split(' ').nth(2).unwrap().to_owned())
                .collect()
        };
        assert_eq!(causes(DRV_C), ["", "", "", "", ""]);
        let (issuer, session) = ("issuer_revoked", "session_ended");
        assert_eq!(causes(DRV_B), ["", "", "", issuer, session]);
        assert_eq!(causes(DRV_A), [issuer, issuer, session, session, issuer]);
        assert_eq!(causes(OP), [issuer; 5]);
    }
}
