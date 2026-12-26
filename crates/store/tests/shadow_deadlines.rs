//! An observer names the deadline of the stage that follows (SPEC §13.8). Every number of
//! the protocol is valid there, so none is refused and none is taken for damage (B4 of the
//! verifier, #469): after the last ones no moment is left, and the stage is never
//! `missing`. SQLite, without Paseo.

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{Harness, Response, SWARM};

    type H = Harness<SqliteStore>;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const OBS: &str = "obs_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const MAX: u64 = (1 << 53) - 1;

    fn harness() -> H {
        H::from_fixture(&json!({
            "policy": {"format": 1, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "worker"}],
                "members": [{"member_id": "lead", "role_id": "worker", "provider": "codex"}],
                "concurrency": {"per_provider": {"codex": 8}, "expiry_minutes": 30}},
            "policy_revision": 1,
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM], "capabilities": ["ext.paseo"]},
                "observer": {"kind": "observer", "id": OBS, "operator": OP, "scopes": [SWARM], "capabilities": ["ext.paseo"]}},
            "clock": {"now_utc_ms": NOW, "monotonic_ms": 0}}))
        .unwrap()
    }

    #[track_caller]
    fn ok(r: &Response) -> Value {
        assert!(r.ok().is_some(), "{}", String::from_utf8_lossy(&r.raw));
        Value::Object(r.ok().unwrap().clone())
    }

    fn call(h: &mut H, who: &str, method: &str, p: &Value) -> Value {
        let c = h.caller(who).unwrap();
        ok(&h.call(&c, method, p))
    }

    /// When the timer looks at the attempt next.
    fn next_deadline(h: &H) -> Option<i64> {
        let db = h.service.store().dir().unwrap().join("ledger.sqlite3");
        Connection::open(db)
            .unwrap()
            .query_row("SELECT next_deadline FROM paseo_shadow_attempts", [], |r| {
                r.get(0)
            })
            .unwrap()
    }

    /// The stages of each operation up to the one that names `deadline`, and the next.
    fn flow(operation: &str, deadline: u64) -> Vec<(&'static str, &'static str, Value)> {
        match operation {
            "expiry" => vec![
                (
                    "expiry",
                    "uncertain",
                    json!({"delivery_ref": "d", "deadline_ms": deadline, "now_ms": NOW,
                        "was_handed_off": "passed", "trigger": "deadline"}),
                ),
                (
                    "outcome",
                    "uncertain",
                    json!({"delivery_ref": "d", "persisted": "written"}),
                ),
            ],
            "capped_send" => vec![
                ("submit", "allow", json!({})),
                (
                    "enqueue",
                    "queued",
                    json!({"provider": "codex", "deadline_ms": deadline, "delivery_ref": "d"}),
                ),
                ("outcome", "handed_off", json!({"ledger_marker": "written"})),
            ],
            _ => vec![
                (
                    "drain",
                    "allow",
                    json!({"delivery_ref": "d", "deadline_ms": deadline, "provider": "codex",
                        "running": 1, "reserved": 0, "cap": 3, "position": 1, "claimed": true,
                        "prior_state": "queued", "block": "none",
                        "checks": {"live_sender": "passed", "grants": "passed",
                            "ancestry": "passed", "project": "passed", "workspace": "passed"},
                        "sender_binding": "matched", "recipient_binding": "matched"}),
                ),
                ("handoff", "handed_off", json!({"paseo_attempted": true})),
            ],
        }
    }

    #[test]
    fn every_deadline_of_the_protocol_is_recorded() {
        for operation in ["expiry", "capped_send", "drain"] {
            for deadline in [NOW + 60_000, MAX - 60_000, MAX - 1, MAX] {
                let case = format!("{operation} {deadline}");
                let mut h = harness();
                let late = h.service.config().shadow.late_threshold_ms;
                let p = json!({"swarm_id": SWARM, "observer": OBS, "operation_id": "w",
                    "policy_revision": 1, "control_revision": 1, "mode_revision": 1,
                    "trust": {"host": "sandboxed", "operator_approved_baseline": true,
                        "members_sandboxed": true}});
                let window = call(&mut h, "operator", "paseo.shadow.window.open", &p);
                let mut flow = flow(operation, deadline);
                let last = flow.pop().unwrap();
                let submit = |h: &mut H, n: usize, (stage, outcome, data)| {
                    let p = json!({"window_id": window["window_id"], "observations": [{
                        "observation_id": format!("o-{n}"), "observed_at": NOW,
                        "capture": {"run_id": "r", "ordinal": n}, "kind": "stage",
                        "attempt_id": "a", "operation": operation, "stage": stage,
                        "policy_revision": 1, "native": {"outcome": outcome}, "data": data}]});
                    let r = call(h, "observer", "paseo.shadow.submit", &p);
                    assert_eq!(r["results"][0]["status"], "recorded", "{case}: {r}");
                };
                let n = flow.len();
                for (i, stage) in (1..).zip(flow) {
                    submit(&mut h, i, stage);
                }
                let due = i64::try_from((deadline + late).min(MAX)).unwrap();
                assert_eq!(next_deadline(&h), Some(due), "{case}");
                h.clock.advance(60_000 + late - 1);
                h.tick().unwrap();
                assert_eq!(next_deadline(&h), Some(due), "{case}");
                h.clock.advance(1);
                h.tick().unwrap();
                // The ordinary one is `missing` now.
                let waits = deadline > NOW + 60_000;
                assert_eq!(next_deadline(&h).is_some(), waits, "{case}");
                submit(&mut h, n + 1, last);
                assert!(h.service.is_served(&SWARM.parse().unwrap()), "{case}");
            }
        }
    }
}
