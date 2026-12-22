//! H1-4, verifier (Lead #381): a driver is revoked while the authority record of its
//! Swarm is damaged, the record is repaired, and another driver takes the members over.
//! Whatever the revocation could not settle there, nothing is leased to the revoked
//! driver and nothing of its sessions reaches the other one: no delivery it may have
//! handed off, no reset of a session that ended. The revocation runs on a connection of
//! its own, as `principal revoke` does. The control is the same run without damage.
//! SQLite, without Paseo.

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::traits::{NoFaults, PrincipalRef};
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_server::{Config, Service};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::fakes::SeededRandom;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const NODE: &str = "node_0123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    /// lead → alice; an earlier lease of `driver_a` may have handed it off.
    const MAYBE_SENT: &str = "dlv_0123456789ABCDEFGHJKMNPQRS";
    /// lead → alice behind it, and bob → alice: never leased.
    const BEHIND: &str = "dlv_1123456789ABCDEFGHJKMNPQRS";
    const FRESH: &str = "dlv_2123456789ABCDEFGHJKMNPQRS";
    const NEVER_RAN: &str = "int_0123456789ABCDEFGHJKMNPQRS";
    const MAY_HAVE_RUN: &str = "int_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    fn d(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    fn policy() -> Value {
        json!({"format": 1, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "orchestrator"},
                {"role_id": "worker", "grants": [{"capability": "team.message", "scope": "*"}]}],
            "members": [
                {"member_id": "lead", "role_id": "orchestrator", "provider": "claude"},
                {"member_id": "alice", "role_id": "worker", "provider": "codex"},
                {"member_id": "bob", "role_id": "worker", "provider": "codex"}],
            "concurrency": {"per_provider": {"claude": 1, "codex": 4}, "expiry_minutes": 30}})
    }

    /// The operator's way back for alice: a new session. (Lead stays busy with the
    /// `cleanup` of the reset that may have run, SPEC §14.7.)
    fn recovery(op: &str) -> Value {
        json!({"swarm_id": SWARM, "expected_revision": 1, "digest": d("dd"),
            "policy": policy(), "plan": [{"action": "create", "member_id": "alice",
                "launch_digest": d("bb"), "prompt_digest": d("cc"), "replay_key": "rk-new"}],
            "operation_id": op})
    }

    /// Ends alice's reset where the revocation could not.
    fn abandon() -> Value {
        json!({"intent_id": NEVER_RAN, "action": "abandon",
            "operation_id": "op-abandon"})
    }

    /// Like the operator's approval, a grant names the Swarm only when the call does.
    fn grant(method: &str, params: &Value) -> Value {
        let mut g = json!({"operator": "operator", "kind": "operation", "method": method,
            "operation_id": params["operation_id"],
            "request": {"method": method, "params": params}});
        if let Some(swarm) = params.get("swarm_id") {
            g["swarm_id"] = swarm.clone();
        }
        g
    }

    /// `driver_a` owns the sessions of lead and alice, `driver_b` bob's.
    fn harness() -> H {
        let driver = |id: &str| {
            json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                "capabilities": ["ack", "lifecycle"]})
        };
        let message = |seq: u64, from: &str| {
            json!({"message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": seq},
                "thread_id": "t1", "summary": "s", "body": "b",
                "from_member_id": from, "to_member_id": "alice", "admitted_at_utc_ms": NOW})
        };
        let queued = |id: &str, seq: u64, leases: u64| {
            json!({"delivery_id": id,
                "message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": seq},
                "state": "queued", "outcome_unknown": leases > 0, "lease_epoch": leases,
                "lease_open": false, "expires_at_utc_ms": NOW + 1_800_000})
        };
        let reset = |id: &str, member: &str, session: &str| {
            json!({"intent_id": id, "kind": "reset", "member_id": member, "origin": "apply",
                "replay_key": format!("rk-{member}"), "launch_digest": d("bb"),
                "prompt_digest": d("cc"),
                "expected_session": {"session_id": session, "epoch": 1}})
        };
        let mut ran = reset(MAY_HAVE_RUN, "lead", LEAD);
        ran["lease_epoch"] = json!(1);
        ran["driver_epoch"] = json!(1);
        ran["outcome_unknown"] = json!(true);
        ran["leased_by"] = json!("driver_a");
        authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": policy(),
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver_a": driver(DRV_A), "driver_b": driver(DRV_B)},
            "passphrases": ["operator"],
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": [
                {"session_id": LEAD, "member_id": "lead", "driver_id": DRV_A, "epoch": 1},
                {"session_id": ALICE, "member_id": "alice", "driver_id": DRV_A, "epoch": 1},
                {"session_id": BOB, "member_id": "bob", "driver_id": DRV_B, "epoch": 1}],
            "messages": [message(1, "lead"), message(2, "lead"), message(3, "bob")],
            "deliveries": [queued(MAYBE_SENT, 1, 1), queued(BEHIND, 2, 0), queued(FRESH, 3, 0)],
            "intents": [reset(NEVER_RAN, "alice", ALICE), ran],
            "grants": [grant("policy.commit", &recovery("op-1")),
                grant("intent.resolve", &abandon()),
                grant("policy.commit", &recovery("op-2"))]
        }))
        .unwrap()
    }

    fn call(h: &mut H, who: &str, method: &str, p: &Value) -> Result<Value, Value> {
        let connection = ConnectionId(if who == "driver_a" { 1 } else { 2 });
        let c = h.caller(who).unwrap().on(connection);
        let r = h.call_at(&c, "0.3".parse().unwrap(), method, p);
        r.ok()
            .map(|m| Value::Object(m.clone()))
            .ok_or_else(|| serde_json::from_slice::<Value>(&r.raw).unwrap()["error"].clone())
    }

    fn attach(h: &mut H, who: &str, op: &str) -> Result<Value, Value> {
        let p = json!({"swarm_id": SWARM, "worker_generation": 1, "binding_kinds": ["paseo"],
            "operation_id": op});
        call(h, who, "driver.attach", &p)
    }

    /// The values of `field` in the list `list` of a result, sorted.
    fn each(result: &Value, list: &str, field: &str) -> Vec<String> {
        let items = result[list].as_array().unwrap();
        let mut out: Vec<String> = items
            .iter()
            .map(|i| {
                i[field]
                    .as_str()
                    .unwrap_or_else(|| panic!("{i}"))
                    .to_owned()
            })
            .collect();
        out.sort();
        out
    }

    fn raw(h: &H) -> Connection {
        let file = std::fs::read_dir(h.service.store().dir().unwrap())
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| std::fs::read(p).is_ok_and(|b| b.starts_with(b"SQLite format 3")))
            .unwrap();
        Connection::open(file).unwrap()
    }

    /// Revokes `driver_a` from another process while `damage` holds, then repairs it.
    fn revoke_while_damaged(h: &H, damage: Option<&str>) {
        let db = raw(h);
        db.execute_batch("CREATE TEMP TABLE saved AS SELECT * FROM swarm_authority")
            .unwrap();
        if let Some(sql) = damage {
            assert_eq!(db.execute(sql, []).unwrap(), 1);
        }
        let store = SqliteStore::open(h.service.store().dir().unwrap(), Arc::new(NoFaults));
        Service::new(
            store.unwrap(),
            h.clock.clone(),
            Arc::new(SeededRandom::new(7)),
            Arc::new(NoFaults),
            Config::new(h.node),
        )
        .unwrap()
        .revoke_principal(&PrincipalRef::Driver(DRV_A.parse().unwrap()))
        .unwrap();
        db.execute_batch(
            "BEGIN; DELETE FROM swarm_authority;
             INSERT INTO swarm_authority SELECT * FROM saved; COMMIT;",
        )
        .unwrap();
    }

    fn ticks(h: &mut H) {
        for _ in 0..3 {
            h.clock.advance(10_000);
            h.tick().unwrap();
        }
    }

    fn takeover(damage: Option<&str>) {
        let mut h = harness();
        attach(&mut h, "driver_a", "a").unwrap();
        revoke_while_damaged(&h, damage);
        ticks(&mut h);

        // The revoked driver gets nothing. (Its connection is closed as well; that is
        // the transport's part, which these calls bypass.)
        for (method, list, p) in [
            ("driver.lease", "leases", json!({"max": 8})),
            ("driver.intents", "intents", json!({"swarm_id": SWARM})),
        ] {
            if let Ok(r) = call(&mut h, "driver_a", method, &p) {
                assert_eq!(r[list], json!([]), "{method}");
            }
        }
        assert!(attach(&mut h, "driver_a", "again").is_err());

        // No reset of an ended session reaches the other driver, and no delivery.
        attach(&mut h, "driver_b", "b").unwrap();
        let swarm = json!({"swarm_id": SWARM});
        let work = call(&mut h, "driver_b", "driver.intents", &swarm).unwrap();
        assert_eq!(work["intents"], json!([]), "a reset of an ended session");
        let leased = call(&mut h, "driver_b", "driver.lease", &json!({"max": 8})).unwrap();
        assert_eq!(leased["leases"], json!([]));

        // The operator creates a new session for alice, and the other driver binds it.
        // Only where the record was damaged may her old reset have to be ended first.
        if let Err(e) = call(&mut h, "operator", "policy.commit", &recovery("op-1")) {
            assert!(damage.is_some(), "{e}");
            assert_eq!(e["data"]["reason"], json!("member_busy"), "{e}");
            call(&mut h, "operator", "intent.resolve", &abandon()).unwrap();
            call(&mut h, "operator", "policy.commit", &recovery("op-2")).unwrap();
        }
        let work = call(&mut h, "driver_b", "driver.intents", &swarm).unwrap();
        assert_eq!(each(&work, "intents", "member_id"), ["alice"]);
        assert_eq!(each(&work, "intents", "kind"), ["create"]);
        let p = json!({"swarm_id": SWARM, "member_id": "alice",
            "binding": {"kind": "paseo", "handle": "new"}, "operation_id": "bind",
            "intent_id": work["intents"][0]["intent_id"]});
        let bound = call(&mut h, "driver_b", "session.bind", &p).unwrap();
        assert_eq!(bound["session"]["epoch"], json!(2), "{bound}");

        // What was never leased arrives; what may have been handed off never does.
        let mut arrived = Vec::new();
        for _ in 0..3 {
            let r = call(&mut h, "driver_b", "driver.lease", &json!({"max": 8})).unwrap();
            for l in r["leases"].as_array().unwrap() {
                arrived.push(l["delivery_id"].as_str().unwrap().to_owned());
                let p = json!({"delivery_id": l["delivery_id"],
                    "lease_epoch": l["lease_epoch"], "outcome": {"kind": "handed_off"}});
                call(&mut h, "driver_b", "driver.report", &p).unwrap();
            }
            ticks(&mut h);
        }
        arrived.sort();
        assert_eq!(arrived, [BEHIND, FRESH]);
        let left = h.record(&MAYBE_SENT.parse().unwrap()).unwrap();
        assert!(left.domain.stranded, "{left:?}");
        assert!(left.status.outcome_unknown, "{left:?}");
    }

    #[test]
    fn another_driver_takes_over_after_a_revocation() {
        takeover(None);
    }

    #[test]
    fn a_repaired_record_brings_nothing_of_the_revoked_driver_back() {
        takeover(Some("UPDATE swarm_authority SET lineage_revision = -1"));
    }

    #[test]
    fn a_restored_record_brings_nothing_of_the_revoked_driver_back() {
        takeover(Some("DELETE FROM swarm_authority"));
    }
}
