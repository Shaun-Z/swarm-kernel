//! H1-LEASE-COST, by the verifier: what `driver.lease` gives when a message that waits, or that it
//! has already chosen, cannot be given out. The expectations are written out, so they
//! hold without the copy of the old selection.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_core::traits::{ControlStore as _, PolicyRecord, policy_digest};
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    /// One is asked before [`SWARM`], the other after it.
    const OTHERS: [&str; 2] = [
        "swarm_0023456789ABCDEFGHJKMNPQRS",
        "swarm_1123456789ABCDEFGHJKMNPQRS",
    ];
    const DRIVER: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const PEOPLE: [&str; 5] = ["a", "b", "c", "d", "mute"];

    struct World {
        h: Harness<SqliteStore>,
        other: &'static str,
        sent: u32,
    }

    fn session(swarm: &str, member: &str) -> String {
        let s = usize::from(swarm != SWARM);
        let m = PEOPLE.iter().position(|p| *p == member).unwrap();
        format!("sess_0{s}{m}3456789ABCDEFGHJKMNPQRS")
    }

    /// Two Swarms of one driver, with the same members and without a pool.
    fn world(other: &'static str) -> World {
        let any = json!([{"capability": "team.message", "scope": "*"}]);
        let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
        let sessions: Vec<Value> = [SWARM, other]
            .iter()
            .flat_map(|s| PEOPLE.map(|m| (*s, m)))
            .map(|(s, m)| {
                json!({"swarm_id": s, "session_id": session(s, m), "member_id": m,
                    "driver_id": DRIVER, "epoch": 1})
            })
            .collect();
        let f = json!({
            "clock": {"now_utc_ms": 1_700_000_000_000_u64},
            "policy": {"format": 2,
                "roles": [{"role_id": "w", "grants": any}],
                "members": PEOPLE.map(|m| json!({"member_id": m, "role_id": "w"})),
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "authority": {SWARM: kernel, other: kernel},
            "principals": {"d": {"kind": "driver", "id": DRIVER, "scopes": [SWARM, other],
                "operator": "op_0123456789ABCDEFGHJKMNPQRS",
                "capabilities": ["ack", "lifecycle"]}},
            "sessions": sessions});
        let mut w = World {
            h: authority_harness::<SqliteStore>(&f).unwrap(),
            other,
            sent: 0,
        };
        let copied = w.sql(&format!(
            "INSERT INTO policies SELECT '{other}', revision, digest, policy_digest, policy,
                committed_at, committed_by FROM policies WHERE swarm_id = '{SWARM}'"
        ));
        assert_eq!(copied, 1);
        for s in [SWARM, other] {
            w.call(
                "driver.attach",
                &json!({"swarm_id": s, "worker_generation": 1, "binding_kinds": ["paseo"],
                    "operation_id": format!("attach-{s}")}),
            );
        }
        w
    }

    impl World {
        fn call(&mut self, method: &str, p: &Value) -> Value {
            let c = self.h.caller("d").unwrap().on(ConnectionId(1));
            let r = self.h.call(&c, method, p);
            let ok = r.ok().unwrap_or_else(|| panic!("{method}: {r:?}"));
            Value::Object(ok.clone())
        }

        fn sql(&mut self, sql: &str) -> usize {
            self.h.service.store_mut().change_silently(sql).unwrap()
        }

        /// A message of `from` to `to`; it answers with the ID of the delivery.
        fn send(&mut self, swarm: &str, from: &str, to: &str) -> String {
            self.sent = self.sent.saturating_add(1);
            let r = self.call(
                "message.send",
                &json!({"swarm_id": swarm, "to": to, "thread_id": "t", "summary": "s",
                    "from": {"session_id": session(swarm, from), "epoch": 1}, "body": "b",
                    "idempotency_key": format!("k{}", self.sent)}),
            );
            r["delivery_id"].as_str().unwrap().to_owned()
        }

        fn lease(&mut self) -> Vec<String> {
            let r = self.call("driver.lease", &json!({"max": 8}));
            let ids = |l: &Value| l["delivery_id"].as_str().unwrap().to_owned();
            r["leases"].as_array().unwrap().iter().map(ids).collect()
        }

        fn is(&mut self, delivery: &str, state: &str) -> bool {
            self.sql(&format!(
                "UPDATE deliveries SET state = state WHERE delivery_id = '{delivery}' AND state = '{state}'"
            )) == 1
        }

        /// `mute` may not write any more in the other Swarm.
        fn silence(&mut self) {
            let old = (self.h.service.store())
                .policy(&self.other.parse().unwrap())
                .unwrap()
                .unwrap();
            let text = String::from_utf8(old.policy.clone()).unwrap();
            let policy = text.replace("\"mute\"", "\"gone\"").into_bytes();
            let new = PolicyRecord {
                revision: old.revision.saturating_add(1),
                policy_digest: policy_digest(&policy),
                policy,
                ..old
            };
            self.h.service.store_mut().seed_policy(&new).unwrap();
        }
    }

    /// The messages of both Swarms, one after the other: of the other Swarm one that is lost, one
    /// that can go, and the last one.
    struct Sent {
        lost: String,
        fine: String,
        last: String,
        here: [String; 2],
    }

    fn mixed(w: &mut World) -> Sent {
        let other = w.other;
        let lost = w.send(other, "mute", "a");
        let first = w.send(SWARM, "a", "b");
        let fine = w.send(other, "a", "b");
        let second = w.send(SWARM, "a", "c");
        let last = w.send(other, "a", "c");
        Sent {
            lost,
            fine,
            last,
            here: [first, second],
        }
    }

    /// The damaged message is the last of its Swarm. The first damage shows when the waiting messages
    /// are read, the second one only when the message is about to go: then others of its Swarm are
    /// chosen already, and one is to end because its sender may not write. All of that is left
    /// out. The other Swarm gets all of its messages, in their order, in the same call.
    #[test]
    fn damage_of_a_waiting_message_leaves_out_its_swarm_and_no_other() {
        let damages = [
            "UPDATE deliveries SET stranded = 1 WHERE delivery_id = 'ID'",
            "UPDATE messages SET content = x'00' WHERE delivery_id = 'ID'",
        ];
        for other in OTHERS {
            for damage in damages {
                let mut w = world(other);
                let sent = mixed(&mut w);
                w.silence();
                assert_eq!(w.sql(&damage.replace("ID", &sent.last)), 1);
                assert_eq!(w.lease(), sent.here, "{other}: {damage}");
                for d in [&sent.lost, &sent.fine, &sent.last] {
                    assert!(w.is(d, "queued"), "{other}: {damage}");
                }
                assert!(w.lease().is_empty());
            }
            // Without the damage both get theirs, and the lost one ends.
            let mut w = world(other);
            let sent = mixed(&mut w);
            w.silence();
            let [first, second] = sent.here;
            assert_eq!(w.lease(), [first, sent.fine, second, sent.last]);
            assert!(!w.is(&sent.lost, "queued"));
        }
    }

    /// In the pair of a message that goes to a person and not to the recipient (SPEC §15.9), the
    /// next one goes in the same call. It keeps its place among the others.
    #[test]
    fn a_stranded_message_gives_its_place_to_the_next_one() {
        let mut w = world(OTHERS[1]);
        let stranded = [w.send(SWARM, "a", "b"), w.send(SWARM, "a", "b")];
        let between = w.send(SWARM, "a", "c");
        let next = w.send(SWARM, "a", "b");
        let behind = w.send(SWARM, "a", "b");
        let last = w.send(SWARM, "a", "d");
        for d in &stranded {
            let sql =
                format!("UPDATE deliveries SET outcome_unknown = 1 WHERE delivery_id = '{d}'");
            assert_eq!(w.sql(&sql), 1);
        }
        assert_eq!(w.lease(), [between, next, last]);
        assert!(w.is(&behind, "queued"));
        for d in &stranded {
            assert!(w.is(d, "uncertain"));
        }
    }

    /// The numbers of a pair decide its order, and the local admission decides between pairs. A
    /// ledger whose two orders differ gets both right.
    #[test]
    fn numbers_order_a_pair_and_admission_orders_the_pairs() {
        let mut w = world(OTHERS[1]);
        let early = w.send(SWARM, "a", "b");
        let late = w.send(SWARM, "a", "b");
        let other = w.send(SWARM, "a", "c");
        let sql = format!(
            "UPDATE deliveries SET admission_order = admission_order + 100 WHERE delivery_id = '{early}'"
        );
        assert_eq!(w.sql(&sql), 1);
        assert_eq!(w.lease(), [other, early]);
        assert!(w.is(&late, "queued"));
    }

    /// Of a sender whose own session is only suspended (SPEC §12.2) nothing goes, and nothing ends.
    /// The other senders of the recipient go on. Once a human accepts the session, its messages go in
    /// their order. The old selection asks the same function, so a comparison would not see this.
    #[test]
    fn the_messages_of_a_suspended_sender_wait() {
        let mut w = world(OTHERS[1]);
        let held = [w.send(SWARM, "a", "b"), w.send(SWARM, "a", "b")];
        let elsewhere = w.send(SWARM, "a", "c");
        let other = w.send(SWARM, "d", "b");
        let suspend = |at: Option<u64>, w: &mut World| {
            let store = w.h.service.store_mut();
            let (swarm, a) = (SWARM.parse().unwrap(), "a".parse().unwrap());
            let mut s = store.current_session(&swarm, &a).unwrap().unwrap();
            s.suspended = at;
            FixtureStore::seed_session(store, s).unwrap();
        };
        suspend(Some(1), &mut w);
        assert_eq!(w.lease(), [other]);
        for d in held.iter().chain([&elsewhere]) {
            assert!(w.is(d, "queued"));
        }
        suspend(None, &mut w);
        let [first, second] = held;
        assert_eq!(w.lease(), [first, elsewhere]);
        assert!(w.is(&second, "queued"));
    }
}
