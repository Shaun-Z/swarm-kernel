//! `shadow.submit` counts the stored observations of the whole kernel (SPEC §13.4). One
//! damaged or wrong count of another Swarm stops no observer (SPEC §15.11,
//! verifier-critical V1 of H1-5-VC3). SQLite, without Paseo.

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::shadow::ShadowStore;
    use swarm_kernel_core::traits::DamageStore;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const OBS: &str = "obs_0123456789ABCDEFGHJKMNPQRS";
    const OTHER: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    /// A sound `native` Swarm with an observer and an open window.
    fn harness() -> (H, Value) {
        let mut h = H::from_fixture(&json!({
            "policy": {"format": 1, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "worker"}],
                "members": [{"member_id": "lead", "role_id": "worker", "provider": "codex"}],
                "concurrency": {"per_provider": {"codex": 8}, "expiry_minutes": 30}},
            "policy_revision": 1,
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "observer": {"kind": "observer", "id": OBS, "operator": OP, "scopes": [SWARM]}},
            "clock": {"now_utc_ms": NOW, "monotonic_ms": 0}}))
        .unwrap();
        let p = json!({"swarm_id": SWARM, "observer": OBS, "operation_id": "w",
            "policy_revision": 1, "control_revision": 1, "mode_revision": 1,
            "trust": {"host": "sandboxed", "operator_approved_baseline": true,
                "members_sandboxed": true}});
        let c = h.caller("operator").unwrap();
        let r = h.call(&c, "shadow.window.open", &p);
        let window = r.ok().unwrap()["window_id"].clone();
        (h, window)
    }

    fn db(h: &H) -> Connection {
        let file = h.service.store().dir().unwrap().join("ledger.sqlite3");
        Connection::open(file).unwrap()
    }

    /// A closed window of another Swarm with `count` stored observations. The table takes
    /// a text there only while its schema is changed, as after damage of the file.
    fn other_window(h: &H, count: &str) {
        let strict = |from: &str, to: &str| {
            format!(
                "PRAGMA writable_schema = ON;
                 UPDATE sqlite_schema SET sql = replace(sql, '{from}', '{to}')
                 WHERE name = 'shadow_windows' AND type = 'table';"
            )
        };
        db(h).execute_batch(&strict(") STRICT", ") /*s*/")).unwrap();
        db(h)
            .execute_batch(&format!(
                "INSERT INTO swarms (swarm_id, project_id, locator, team_id) VALUES
                   ('{OTHER}', 'proj_1123456789ABCDEFGHJKMNPQRS', '/other', 'other');
                 INSERT INTO shadow_windows (window_id, swarm_id, observer, operator, state,
                   opened_at, closed_at, policy_revision, control_revision, mode_revision, trust,
                   baseline_trusted, control_rollback, comparator_version, policy, open_operation,
                   observations, facts, simulated_seq)
                 VALUES ('win_1A23456789ABCDEFGHJKMNPQR1', '{OTHER}', '{OBS}', '{OP}', 'closed',
                   {NOW}, {NOW}, 1, 0, 0, x'7b7d', 0, 0, 'v', x'7b7d', 'open', {count}, 0, 0);"
            ))
            .unwrap();
        db(h).execute_batch(&strict(") /*s*/", ") STRICT")).unwrap();
    }

    #[test]
    fn a_wrong_count_of_another_swarm_stops_no_observer() {
        for count in [
            "0",
            "-1",
            "9007199254740992",
            "9007199254740991",
            "1.5",
            "'x'",
        ] {
            let (mut h, window) = harness();
            other_window(&h, count);
            for n in 1..=2 {
                let p = json!({"window_id": window, "observations": [{
                    "observation_id": format!("o-{n}"), "observed_at": NOW,
                    "capture": {"run_id": "r", "ordinal": n}, "kind": "stage",
                    "attempt_id": format!("a{n}"), "operation": "capped_send",
                    "stage": "submit", "policy_revision": 1,
                    "native": {"outcome": "allow"}, "data": {}}]});
                let c = h.caller("observer").unwrap();
                let r = h.call(&c, "shadow.submit", &p);
                let raw = String::from_utf8_lossy(&r.raw).into_owned();
                assert!(r.ok().is_some(), "{count}: {raw}");
                assert_eq!(
                    r.ok().unwrap()["results"][0]["status"],
                    "recorded",
                    "{count}"
                );
                // It says nothing about the other Swarm either.
                assert_eq!(h.service.take_notes(), Vec::<String>::new(), "{count}");
                for swarm in [SWARM, OTHER] {
                    assert!(h.service.is_served(&swarm.parse().unwrap()), "{count}");
                }
            }
        }
    }

    /// A readable count still counts, up to one full window, unless its Swarm is marked.
    #[test]
    fn a_window_adds_what_it_may_hold_at_most() {
        for (count, sum) in [
            ("0", 0),
            ("3", 3),
            ("10", 10),
            ("11", 10),
            ("9007199254740991", 10),
            ("9007199254740992", 0),
            ("-1", 0),
            ("1.5", 0),
            ("'x'", 0),
        ] {
            let (h, _) = harness();
            other_window(&h, count);
            let mut store = h.service.into_store();
            assert_eq!(store.shadow_total(10), Ok(sum), "{count}");
            assert!(store.take_damage().is_empty(), "{count}");
            store.leave_out(&BTreeSet::from([OTHER.parse().unwrap()]));
            assert_eq!(store.shadow_total(10), Ok(0), "{count}");
        }
    }
}
