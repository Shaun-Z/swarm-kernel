//! The list of Swarms of a driver and an observer (SPEC §14.2, §15.11): it says no more than
//! which Swarms they have, and a damaged Swarm hides neither itself nor the others.
//! SQLite only, without Paseo.

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{Harness, Response, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    type H = Harness<SqliteStore>;

    const OTHER: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const HIDDEN: &str = "swarm_2123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const OBS: &str = "obs_0123456789ABCDEFGHJKMNPQRS";

    fn world() -> H {
        let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
        authority_harness::<SqliteStore>(&json!({
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "boss"}],
                "members": [{"member_id": "lead", "role_id": "boss"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "authority": {SWARM: kernel, OTHER: kernel, HIDDEN: kernel},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM, OTHER]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM, OTHER], "operator": OP},
                "observer": {"kind": "observer", "id": OBS, "scopes": [SWARM, OTHER],
                    "operator": OP},
                "hidden": {"kind": "operator", "id": "op_1123456789ABCDEFGHJKMNPQRS",
                    "scopes": [HIDDEN]}},
        }))
        .unwrap()
    }

    fn list(h: &mut H, who: &str, echo: bool, p: &Value) -> Response {
        let c = h.caller(who).unwrap().on(ConnectionId(4));
        h.call(&c.with_extension(echo), "swarm.list", p)
    }

    fn change(h: &H, sql: &str) {
        let file = h.service.store().dir().unwrap().join("ledger.sqlite3");
        let db = Connection::open(file).unwrap();
        db.execute_batch("PRAGMA ignore_check_constraints = 1; PRAGMA foreign_keys = 0")
            .unwrap();
        assert!(db.execute(sql, []).unwrap() > 0, "{sql}");
    }

    #[test]
    fn a_driver_and_an_observer_read_ids_only_also_beside_damage() {
        let both = json!({"swarms": [{"swarm_id": SWARM}, {"swarm_id": OTHER}]});
        for sql in [
            "",
            "DELETE FROM swarm_authority WHERE swarm_id = $",
            "UPDATE swarm_authority SET authority = 'x' WHERE swarm_id = $",
            "UPDATE policies SET revision = -1 WHERE swarm_id = $",
            "UPDATE swarms SET team_id = '' WHERE swarm_id = $",
        ] {
            for restart in [false, true] {
                let mut h = world();
                if !sql.is_empty() {
                    change(&h, &sql.replace('$', &format!("'{SWARM}'")));
                }
                if restart {
                    h = h.restart().unwrap();
                }
                for (who, echo) in [("driver", false), ("driver", true), ("observer", true)] {
                    let r = list(&mut h, who, echo, &json!({}));
                    let got = r.ok().cloned().map(Value::Object);
                    assert_eq!(got.as_ref(), Some(&both), "{who} {echo} {restart} {sql}");
                }
                let r = list(&mut h, "operator", false, &json!({}));
                // It names the damaged one after the others.
                let swarms = r.ok().unwrap()["swarms"].as_array().unwrap();
                let (last, first) = swarms.split_last().unwrap();
                let named = *last == json!({"swarm_id": SWARM, "damaged": true});
                assert_eq!(named, !sql.is_empty(), "{restart} {sql}");
                assert_eq!(first.len(), 1, "{restart} {sql}");
                assert_eq!(
                    first[0]["swarm_id"] == json!(OTHER),
                    named,
                    "{restart} {sql}"
                );
            }
        }
    }

    /// A connection may be older than a grant, and it may use that Swarm at once.
    #[test]
    fn a_swarm_granted_after_the_login_is_listed() {
        let both = json!({"swarms": [{"swarm_id": SWARM}, {"swarm_id": OTHER}]});
        for who in ["driver", "observer"] {
            let mut h = world();
            let mut c = h.caller(who).unwrap().on(ConnectionId(4));
            assert!(c.scopes.remove(&OTHER.parse().unwrap()));
            let r = h.call(&c, "swarm.list", &json!({}));
            assert_eq!(
                r.ok().cloned().map(Value::Object),
                Some(both.clone()),
                "{who}"
            );
        }
    }

    /// Nobody knows which Swarm such a scope named, so no list may look complete.
    #[test]
    fn a_scope_that_names_no_swarm_refuses_the_list() {
        for who in ["driver", "observer"] {
            let mut h = world();
            let id = if who == "driver" { DRV } else { OBS };
            change(
                &h,
                &format!(
                    "UPDATE grants SET swarm_id = 'x' WHERE principal LIKE '%{id}' AND swarm_id = '{OTHER}'"
                ),
            );
            assert_eq!(
                list(&mut h, who, false, &json!({})).code(),
                Some("corrupt_store")
            );
        }
    }

    #[test]
    fn only_an_operator_filters_by_team() {
        let mut h = world();
        for who in ["driver", "observer"] {
            let r = list(&mut h, who, false, &json!({"team_id": "team-x"}));
            assert_eq!(r.code(), Some("invalid_params"), "{who}");
        }
        let r = list(&mut h, "operator", false, &json!({"team_id": "team-x"}));
        assert!(r.code().is_none());
    }
}
