//! A proposal that `principal rotate --leaked` or `principal revoke --leaked` rejects stays
//! rejected (SPEC §12.2), also when the operator approves it at the same moment.
//!
//! The command runs beside a serving kernel. It is placed between the decision of the request
//! and its write by a hook, and not by time.

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::traits::{
        DamageStore as _, NoFaults, PrincipalRef, PrincipalStore as _, WallMs,
    };
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::fakes::forms;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const OTHER: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    fn call(h: &mut H, who: &str, method: &str, p: &Value) -> Result<Value, Value> {
        let mut c = h.caller(who).unwrap().on(ConnectionId(1));
        c.extension = who == "operator";
        let r = h.call(&c, method, p);
        match r.ok() {
            Some(result) => Ok(Value::Object(result.clone())),
            None => {
                let raw: Value = serde_json::from_slice(&r.raw).unwrap();
                Err(raw["error"]["data"].clone())
            }
        }
    }

    fn db(h: &H) -> Connection {
        Connection::open(h.service.store().dir().unwrap().join("ledger.sqlite3")).unwrap()
    }

    fn one(h: &H, sql: &str) -> String {
        db(h).query_row(sql, [], |r| r.get(0)).unwrap()
    }

    /// The driver asks for the member `kid` in the name of `lead`, and a human has to say yes.
    fn asked() -> H {
        let driver = |id: &str| {
            json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                "capabilities": ["ack", "lifecycle"]})
        };
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "boss", "grants": [{"capability": "swarm.spawn"}]}],
                "members": [{"member_id": "lead", "role_id": "boss", "pool": "p"}],
                "concurrency": {"pools": {"p": 8, "q": 8}, "expiry_minutes": 30},
                "spawn_policy": {"auto_approve": true, "max_generated_members": 6,
                    "max_depth": 2, "allowed_pools": ["p"], "out_of_policy": "propose"}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM],
                    "capabilities": ["ext.paseo"]},
                "driver": driver(DRV), "other": driver(OTHER)},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
            "sessions": [{"session_id": LEAD, "member_id": "lead", "driver_id": DRV, "epoch": 1}]
        }))
        .unwrap();
        let attach = json!({"swarm_id": SWARM, "worker_generation": 1,
            "binding_kinds": ["paseo"], "operation_id": "attach"});
        call(&mut h, "driver", "driver.attach", &attach).unwrap();
        let asked = call(&mut h, "driver", "member.spawn", &ask("first")).unwrap();
        assert_eq!(asked["outcome"], "pending");
        h.service.store_mut().seed_switches().unwrap();
        h
    }

    /// The same request each time, in the name of `lead`.
    fn ask(operation: &str) -> Value {
        let digest = |c: &str| format!("sha256:{}", c.repeat(64));
        json!({"swarm_id": SWARM, "parent": {"session_id": LEAD, "epoch": 1},
            "member_id": "kid", "binding_kind": "paseo", "pool": "q", "grants": [],
            "replay_key": "kid", "request_digest": digest("a"), "launch_digest": digest("b"),
            "prompt_digest": digest("c"), "operation_id": operation})
    }

    fn approve_of(h: &H) -> Value {
        let hex = one(h, "SELECT lower(hex(proposal_digest)) FROM proposals");
        json!({"swarm_id": SWARM, "operation_id": "approve",
            "proposal_id": one(h, "SELECT proposal_id FROM proposals"),
            "proposal_digest": format!("sha256:{hex}")})
    }

    /// The command for the first driver, as another process runs it beside the kernel. A driver
    /// that is revoked already has a second half of `principal revoke --leaked`.
    fn leaked(dir: &std::path::Path, revoked: bool) {
        let mut store = SqliteStore::open_beside_damage(dir, Arc::new(NoFaults), false).unwrap();
        let id = PrincipalRef::Driver(DRV.parse().unwrap());
        let done = if revoked {
            store.end_leaked(&id, WallMs(NOW + 1), &forms())
        } else {
            store.rotate_leaked(&id, [9; 32], WallMs(NOW + 1), &forms())
        };
        let done = done.unwrap().unwrap();
        assert_eq!(done.total.proposals_rejected, 1, "what the human reads");
    }

    /// The state of the proposal, and how many members `kid` there are.
    fn state(h: &H) -> (String, i64) {
        let members = "SELECT count(*) FROM lineage WHERE member_id = 'kid'";
        let members = db(h).query_row(members, [], |r| r.get(0)).unwrap();
        (one(h, "SELECT state FROM proposals"), members)
    }

    /// `ok`, or why the kernel says no.
    fn approve(h: &mut H, p: &Value) -> String {
        let _ = h.approve("operator", "member.approve", p);
        match call(h, "operator", "member.approve", p) {
            Ok(_) => "ok".to_owned(),
            Err(e) => e["reason"].as_str().unwrap_or_default().to_owned(),
        }
    }

    /// The operator opens a session for `lead` that belongs to no driver.
    fn moved(h: &mut H) {
        let p = json!({"swarm_id": SWARM, "member_id": "lead", "operation_id": "open",
            "expected_session": {"session_id": LEAD, "epoch": 1}});
        h.approve("operator", "session.open", &p).unwrap();
        call(h, "operator", "session.open", &p).unwrap();
    }

    /// Without a race: the approval works before the command, and is refused after it.
    #[test]
    fn a_proposal_is_approved_before_the_command_and_not_after_it() {
        for (first, answer, found) in [
            (false, "ok", ("approved", 1)),
            (true, "proposal_closed", ("rejected", 0)),
        ] {
            let mut h = asked();
            moved(&mut h);
            let p = approve_of(&h);
            if first {
                leaked(h.service.store().dir().unwrap(), false);
            }
            assert_eq!(approve(&mut h, &p), answer);
            assert_eq!(state(&h), (found.0.to_owned(), found.1));
        }
    }

    /// The command commits between the decision of the request and its write.
    #[test]
    fn a_proposal_rejected_beside_its_approval_admits_nobody() {
        for revoked in [false, true] {
            let mut h = asked();
            moved(&mut h);
            let p = approve_of(&h);
            let dir = h.service.store().dir().unwrap().to_owned();
            if revoked {
                let id = PrincipalRef::Driver(DRV.parse().unwrap());
                h.service.revoke_principal(&id).unwrap();
            }
            let beside = dir.clone();
            h.faults
                .hook(points::LIFECYCLE, move || leaked(&beside, revoked));
            let answer = approve(&mut h, &p);
            assert!(!h.faults.hooked(), "the command did not run");
            let store =
                SqliteStore::open_to_serve_with(&dir, Arc::new(NoFaults), || false).unwrap();
            assert_eq!(state(&h), ("rejected".to_owned(), 0), "revoked: {revoked}");
            assert_ne!(answer, "ok", "revoked: {revoked}");
            assert_eq!(approve(&mut h, &p), "proposal_closed", "the next try");
            assert!(store.take_damage().is_empty(), "revoked: {revoked}");
        }
    }

    /// Another driver has the session of `lead` now and repeats the request, and the command
    /// commits before that is written. "One that another driver asked for too ends as well, and
    /// that driver has to ask again" (SPEC §12.2).
    #[test]
    fn a_proposal_rejected_beside_a_repeat_stays_rejected() {
        let mut h = asked();
        let to = format!("UPDATE sessions SET driver = '{OTHER}' WHERE member = 'lead'");
        assert_eq!(db(&h).execute(&to, []).unwrap(), 1);
        let attach = json!({"swarm_id": SWARM, "worker_generation": 1,
            "binding_kinds": ["paseo"], "operation_id": "attach"});
        call(&mut h, "other", "driver.attach", &attach).unwrap();
        let dir = h.service.store().dir().unwrap().to_owned();
        h.faults
            .hook(points::LIFECYCLE, move || leaked(&dir, false));
        let answer = call(&mut h, "other", "member.spawn", &ask("again"));
        assert!(!h.faults.hooked(), "the command did not run");
        let first = "SELECT state FROM proposals ORDER BY created_at, rowid LIMIT 1";
        assert_eq!(one(&h, first), "rejected", "{answer:?}");
    }
}
