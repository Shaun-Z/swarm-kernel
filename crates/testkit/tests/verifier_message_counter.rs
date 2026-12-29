//! K-COUNTER, verifier (EXT-PASEO §14.9 "Message numbers", §14.2): the message counter in the
//! answer of `paseo.swarm.mode.get` belongs to one Swarm and to the kernel's own node. Whoever may
//! not see the Swarm learns nothing of it, whether it is sound or damaged.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{Harness, NODE, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const OTHER: &str = "swarm_00000000000000000000000002";
    const UNKNOWN: &str = "swarm_00000000000000000000000003";
    const FAR: &str = "node_1123456789ABCDEFGHJKMNPQRS";
    const MODE: &str = "paseo.swarm.mode.get";

    /// Two Swarms, of which the drivers see one each. One message with the number 7 in the first.
    fn start(changes: &[&str]) -> Harness<SqliteStore> {
        let driver = |id: &str, swarm: &str| {
            json!({"kind": "driver", "id": id, "scopes": [swarm], "operator": OP,
                "capabilities": ["ack", "ext.paseo"]})
        };
        let mut h = authority_harness::<SqliteStore>(&json!({
            "policy": {"format": 2,
                "roles": [{"role_id": "worker", "grants": []}],
                "members": [{"member_id": "lead", "role_id": "worker"},
                    {"member_id": "alice", "role_id": "worker"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "authority": {
                SWARM: {"authority": "native", "native_mode": "off", "mode_revision": 0},
                OTHER: {"authority": "native", "native_mode": "off", "mode_revision": 0}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM, OTHER],
                    "capabilities": ["ext.paseo"]},
                "first": driver("drv_0123456789ABCDEFGHJKMNPQRS", SWARM),
                "second": driver("drv_1123456789ABCDEFGHJKMNPQRS", OTHER)},
            "messages": [{"message_id":
                    {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 7},
                "thread_id": "t1", "summary": "s", "body": "b", "from_member_id": "lead",
                "to_member_id": "alice", "admitted_at_utc_ms": 1_700_000_000_000_u64}]
        }))
        .unwrap();
        for sql in changes {
            let done = h.service.store_mut().change_silently(sql);
            assert_eq!(done, Ok(1), "{sql}");
        }
        h.take_notes();
        h
    }

    fn ask(h: &mut Harness<SqliteStore>, who: &str, swarm: &str) -> Result<Value, String> {
        let caller = h.caller(who).unwrap();
        let r = h.call(&caller, MODE, &json!({"swarm_id": swarm}));
        match r.ok() {
            Some(answer) => Ok(Value::Object(answer.clone())),
            None => Err(format!("{:?}", r.result)),
        }
    }

    /// The number, or `None` when the answer says that it is damaged.
    fn counter(h: &mut Harness<SqliteStore>, who: &str, swarm: &str) -> Option<u64> {
        let answer = ask(h, who, swarm).unwrap();
        let number = answer.get("message_counter").map(|n| n.as_u64().unwrap());
        let damaged = answer.get("message_counter_damaged") == Some(&json!(true));
        assert_ne!(number.is_some(), damaged, "{answer}");
        number
    }

    const LOST: &str = "DELETE FROM seqs WHERE swarm != ''";

    /// A driver outside the Swarm gets the answer of an unknown ID, the same whether the counter is
    /// sound or lost, and causes no line in the log. One inside gets the number.
    #[test]
    fn a_stranger_learns_nothing_of_the_counter() {
        for (changes, wanted) in [(&[][..], Some(7)), (&[LOST][..], None)] {
            let mut h = start(changes);
            let foreign = ask(&mut h, "second", SWARM).unwrap_err();
            let unknown = ask(&mut h, "second", UNKNOWN).unwrap_err();
            assert_eq!(foreign, unknown);
            assert!(foreign.contains("NotFound"), "{foreign}");
            assert_eq!(h.take_notes(), Vec::<String>::new());
            assert_eq!(counter(&mut h, "first", SWARM), wanted);
            assert_eq!(counter(&mut h, "operator", SWARM), wanted);
            // Once in each run, with the name of the Swarm and without a number.
            let notes = h.take_notes();
            assert_eq!(notes.len(), usize::from(wanted.is_none()), "{notes:?}");
            assert!(notes.iter().all(|n| n.contains(SWARM)), "{notes:?}");
        }
    }

    /// What one Swarm has, or has lost, changes nothing in the answer of another.
    #[test]
    fn a_swarm_has_a_counter_of_its_own() {
        let mut h = start(&[]);
        assert_eq!(counter(&mut h, "second", OTHER), Some(0));
        let mut h = start(&[LOST]);
        assert_eq!(counter(&mut h, "second", OTHER), Some(0));
        assert_eq!(counter(&mut h, "operator", SWARM), None);
        assert_eq!(counter(&mut h, "operator", OTHER), Some(0));
        let below = format!("INSERT INTO seqs (swarm, node, last) VALUES ('{OTHER}', '{NODE}', 3)");
        let mut h = start(&[&below]);
        assert_eq!(counter(&mut h, "second", OTHER), Some(3));
        assert_eq!(counter(&mut h, "first", SWARM), Some(7));
        // A hand-back and a switch of the first one, which name the numbers 5 and 6.
        let named = [
            format!("INSERT INTO paseo_handed_back VALUES ('{SWARM}', 'hb', 1, '{NODE}', 5)"),
            format!(
                "INSERT INTO paseo_swarm_transitions (transition_id, swarm_id, operation_id,
                     from_authority, to_authority, phase, started_at, drain_deadline, committed_at,
                     principal, begin_params, mode_revision, policy_revision, lineage_revision,
                     placement_revision, closed_at)
                 VALUES ('trn_0123456789ABCDEFGHJKMNPQRS', '{SWARM}', 'op', 'native', 'kernel',
                     'committed', 1, 2, 3, 'p', CAST('{{\"last_native_seq\": 6}}' AS BLOB),
                     0, 0, 0, 0, 3)"
            ),
        ];
        for sql in &named {
            let mut h = start(&[sql]);
            assert_eq!(counter(&mut h, "operator", OTHER), Some(0), "{sql}");
            assert_eq!(counter(&mut h, "operator", SWARM), Some(7), "{sql}");
            let mut h = start(&[LOST, "DELETE FROM deliveries", "DELETE FROM messages", sql]);
            assert_eq!(counter(&mut h, "operator", SWARM), None, "{sql}");
        }
    }

    /// Messages and counters of another node say nothing about this one.
    #[test]
    fn another_node_has_a_counter_of_its_own() {
        let theirs = [
            format!("INSERT INTO seqs (swarm, node, last) VALUES ('{SWARM}', '{FAR}', 90)"),
            format!(
                "INSERT INTO messages (swarm, node, seq, delivery_id, admitted_at, content)
                 SELECT swarm, '{FAR}', 90, 'dlv_1123456789ABCDEFGHJKMNPQRS', admitted_at, content
                 FROM messages"
            ),
        ];
        let mut h = start(&[&theirs[0], &theirs[1]]);
        assert_eq!(counter(&mut h, "operator", SWARM), Some(7));
        // The number of the other node does not stand in for a lost one.
        let mut h = start(&[LOST, &theirs[0], &theirs[1]]);
        assert_eq!(counter(&mut h, "operator", SWARM), None);
    }
}
