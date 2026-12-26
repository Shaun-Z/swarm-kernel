//! Words that a kernel once knew and none writes: a row that has one is damage, not a state
//! in which nothing happens (SPEC §15.11). SQLite only, without Paseo.

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::operator::{Grant, GrantId, GrantKind};
    use swarm_kernel_core::traits::WallMs;
    use swarm_kernel_proto::canonical::request_digest_bytes;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{Harness, NODE, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    /// One queued message and one intent.
    fn world() -> H {
        let digest = format!("sha256:{}", "bb".repeat(32));
        let id = json!({"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 1});
        let member = |m: &str| json!({"member_id": m, "role_id": "w", "pool": "p"});
        let mut h = authority_harness::<SqliteStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "w",
                    "grants": [{"capability": "team.message", "scope": "*"}]}],
                "members": [member("lead"), member("bob")],
                "concurrency": {"pools": {"p": 1}, "expiry_minutes": 30}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP}},
            "messages": [{"message_id": id, "from_member_id": "lead", "to_member_id": "bob",
                "thread_id": "t", "summary": "s", "body": "b", "admitted_at_utc_ms": NOW}],
            "deliveries": [{"message_id": id, "delivery_id": "dlv_0123456789ABCDEFGHJKMNPQRS",
                "state": "queued", "lease_epoch": 0, "expires_at_utc_ms": NOW + 3_600_000}],
        }))
        .unwrap();
        h.seed_intents(&json!({"intents": [
            {"intent_id": "int_0123456789ABCDEFGHJKMNPQRS", "kind": "create",
                "member_id": "lead", "origin": "apply", "replay_key": "k",
                "launch_digest": digest, "prompt_digest": digest, "binding_kind": "paseo"}]}))
            .unwrap();
        h
    }

    fn code(h: &mut H, method: &str) -> Option<String> {
        let c = h.caller("operator").unwrap().on(ConnectionId(4));
        let p: Value = json!({"swarm_id": SWARM});
        h.call(&c, method, &p).code().map(str::to_owned)
    }

    /// Whether a running kernel and one that starts call the row that `sql` leaves sound.
    fn sound(sql: &str, method: &str) -> [bool; 2] {
        [false, true].map(|restart| {
            let mut h = world();
            let file = h.service.store().dir().unwrap().join("ledger.sqlite3");
            let db = Connection::open(file).unwrap();
            assert_eq!(db.execute(sql, []), Ok(1), "{sql}");
            drop(db);
            if restart {
                h = h.restart().unwrap();
                return h.service.is_served(&SWARM.parse().unwrap());
            }
            let got = code(&mut h, method);
            let served = h.service.is_served(&SWARM.parse().unwrap());
            assert_eq!(
                got.as_deref(),
                (!served).then_some("corrupt_store"),
                "{sql}"
            );
            served
        })
    }

    #[test]
    fn a_delivery_that_was_admitted_and_not_queued_is_damage() {
        for (state, is) in [("queued", true), ("admitted", false)] {
            let sql = format!("UPDATE deliveries SET state = '{state}'");
            assert_eq!(sound(&sql, "message.list"), [is; 2], "{state}");
        }
    }

    #[test]
    fn an_intent_that_ended_for_a_reason_no_kernel_gives_is_damage() {
        for (reason, is) in [
            ("abandoned", true),
            ("member_terminated", false),
            ("never_bound", false),
            ("owner_changed", false),
        ] {
            let sql = format!(
                "UPDATE intents SET state = 'cancelled', settled_at = {NOW}, reason = '{reason}'"
            );
            assert_eq!(sound(&sql, "intent.list"), [is; 2], "{reason}");
        }
    }

    /// A switch to `native` has begun, and `state` is written as the frozen state of the
    /// message or the intent.
    fn frozen(kind: &str, state: &str) -> (H, Caller, Value) {
        let mut h = world();
        let p = json!({"swarm_id": SWARM, "operation_id": "begin", "to": "native",
            "native_mode": "off", "expected_mode_revision": 1, "expected_policy_revision": 1,
            "drain_timeout_ms": 60_000,
            "host": {"control_revision": 7, "worker_ref": "w",
                "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}}});
        let method = "paseo.swarm.mode.begin";
        let digest = request_digest_bytes(method, p.as_object().unwrap()).unwrap();
        let grant = Grant {
            grant_id: GrantId::from_bytes([1; 32]),
            principal: OP.parse().unwrap(),
            node: h.node,
            instance: h.service.config().kernel_instance.unwrap(),
            kind: GrantKind::Operation,
            method: method.into(),
            swarm: Some(h.swarm),
            operation_id: Some("begin".parse().unwrap()),
            request_digest: Some(digest),
            facts_digest: Some(h.facts_digest(method, &p)),
            issued_at: WallMs(NOW),
            expires_at: WallMs(NOW + 300_000),
            consumed_at: None,
        };
        h.service.store_mut().seed_grant(&grant).unwrap();
        let c = h
            .caller("operator")
            .unwrap()
            .on(ConnectionId(4))
            .with_extension(true);
        let r = h.call(&c, method, &p);
        assert_eq!(r.code(), None, "{}", String::from_utf8_lossy(&r.raw));
        let transition = r.ok().unwrap()["transition_id"].clone();
        let sql = "UPDATE paseo_switch_manifest SET state = ?1 WHERE kind = ?2";
        assert_eq!(ledger(&h).execute(sql, [state, kind]), Ok(1));
        (h, c, transition)
    }

    fn ledger(h: &H) -> Connection {
        let dir = h.service.store().dir().unwrap();
        Connection::open(dir.join("ledger.sqlite3")).unwrap()
    }

    /// The state that a switch froze is shown in the manifest and written into the hand-back
    /// for good. Both read it as strictly, whichever comes first.
    #[test]
    fn a_frozen_state_that_no_kernel_writes_is_damage() {
        let message = [
            ("queued", true),
            ("dispatching", true),
            ("uncertain", true),
            ("admitted", false),
            ("handed_off", false),
            ("consumed", false),
            ("x", false),
        ];
        let intent = [
            ("pending", true),
            ("uncertain", true),
            ("done", false),
            ("cancelled", false),
            ("x", false),
        ];
        let cases = message
            .map(|c| ("message", c))
            .into_iter()
            .chain(intent.map(|c| ("intent", c)));
        for (kind, (state, is)) in cases {
            let want = (!is).then_some("corrupt_store");
            let (mut h, c, transition) = frozen(kind, state);
            let p = json!({"swarm_id": SWARM, "transition_id": transition});
            let r = h.call(&c, "paseo.swarm.mode.manifest", &p);
            assert_eq!(r.code(), want, "manifest: {kind} {state}");

            // Nobody has read the manifest here.
            let (mut h, c, transition) = frozen(kind, state);
            h.clock.set_wall(WallMs(NOW + 61_000));
            let p = json!({"transition_id": transition, "operation_id": "commit"});
            let r = h.call(&c, "paseo.swarm.mode.commit", &p);
            assert_eq!(r.code(), want, "commit: {kind} {state}");
            let sql = "SELECT COUNT(*) FROM paseo_handback_items
                WHERE instr(CAST(canonical AS TEXT), ?1) > 0";
            let before = format!("\"before\":\"{state}\"");
            let n: i64 = ledger(&h).query_row(sql, [before], |r| r.get(0)).unwrap();
            assert_eq!(n, i64::from(is), "record: {kind} {state}");
        }
    }
}
