//! SPEC §8 `requeue`: an operator brings no message back whose sender may not send it now. The
//! next lease makes the same check, so the message would only wait and end as before.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const GEN: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    struct World<S: FixtureStore> {
        h: Harness<S>,
        n: u32,
    }

    fn policy(bob: &Value) -> Value {
        json!({"format": 2, "orchestrator_member_id": "lead",
            "roles": [
                {"role_id": "boss", "grants": [{"capability": "swarm.spawn"},
                    {"capability": "team.message", "scope": "*"}]},
                {"role_id": "worker", "grants": bob}],
            "members": [{"member_id": "lead", "role_id": "boss", "pool": "p"},
                {"member_id": "bob", "role_id": "worker", "pool": "p"}],
            "concurrency": {"pools": {"p": 9}, "expiry_minutes": 30},
            "spawn_policy": {"auto_approve": true, "max_generated_members": 6,
                "max_depth": 2, "allowed_pools": ["p"]}})
    }

    impl<S: FixtureStore> World<S> {
        /// `from` sent `to` a message, and nobody knows whether it arrived.
        fn uncertain(from: &str, to: &str) -> (Self, Value) {
            let session = |id: &str, m: &str| {
                json!({"session_id": id, "member_id": m, "driver_id": DRV, "epoch": 1,
                    "binding": {"kind": "paseo", "handle": m}})
            };
            let h = authority_harness::<S>(&json!({
                "clock": {"now_utc_ms": NOW},
                "policy": policy(&json!([{"capability": "team.message", "scope": "*"}])),
                "principals": {
                    "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                    "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                        "capabilities": ["ack", "lifecycle"]}},
                "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                    "mode_revision": 1}},
                "sessions": [session(LEAD, "lead"), session(BOB, "bob"), session(GEN, "gen")],
                "lineage": [{"member_id": "gen", "parent_member_id": "lead", "pool": "p",
                    "depth": 1, "state": "active", "activated_epoch": 1,
                    "grants": [{"capability": "team.message", "scope": "*"}]}]
            }))
            .unwrap();
            let mut w = Self { h, n: 0 };
            let p = json!({"swarm_id": SWARM, "worker_generation": 1, "binding_kinds": ["paseo"],
                "operation_id": "attach"});
            w.done("driver", "driver.attach", &p);
            let p = json!({"swarm_id": SWARM, "from": of(from), "to": to, "thread_id": "t",
                "summary": "s", "body": "b", "idempotency_key": "k"});
            w.done("driver", "message.send", &p);
            let leased = w.done("driver", "driver.lease", &json!({"max": 1}));
            let id = leased["leases"][0]["delivery_id"].clone();
            let p = json!({"delivery_id": id, "lease_epoch": 1,
                "outcome": {"kind": "uncertain", "reason": "lost"}});
            w.done("driver", "driver.report", &p);
            (w, id)
        }

        /// The result, or the code with the reason.
        fn call(&mut self, who: &str, method: &str, p: &Value) -> Result<Value, String> {
            let c = self.h.caller(who).unwrap().on(ConnectionId(1));
            let r = self.h.call(&c, method, p);
            if let Some(ok) = r.ok() {
                return Ok(Value::Object(ok.clone()));
            }
            let raw: Value = serde_json::from_slice(&r.raw).unwrap();
            let reason = raw["error"]["data"]["reason"].as_str().unwrap_or("-");
            Err(format!("{} {reason}", r.code().unwrap()))
        }

        #[track_caller]
        fn done(&mut self, who: &str, method: &str, p: &Value) -> Value {
            self.call(who, method, p)
                .unwrap_or_else(|e| panic!("{method}: {e}"))
        }

        fn approved(&mut self, method: &str, p: &Value) -> Result<Value, String> {
            self.h.approve("operator", method, p).unwrap();
            self.call("operator", method, p)
        }

        fn requeue(&mut self, id: &Value) -> Result<Value, String> {
            self.n += 1;
            let p = json!({"swarm_id": SWARM, "delivery_id": id, "action": "requeue",
                "accept_duplicate": true, "operation_id": format!("requeue-{}", self.n)});
            self.approved("delivery.resolve", &p)
        }

        fn remove(&mut self, member: &str) {
            let p = json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": member,
                "operation_id": "remove"});
            self.done("operator", "member.terminate", &p);
        }

        /// `state` and `lease_epoch` of the delivery.
        fn is(&self, id: &Value) -> (String, u64) {
            let r = self.h.record(&id.as_str().unwrap().parse().unwrap());
            let r = r.unwrap();
            (r.status.state.as_str().to_owned(), r.lease_epoch)
        }

        fn refuses(&mut self, id: &Value, why: &str) {
            let before = self.is(id);
            assert_eq!(before.0, "uncertain");
            assert_eq!(self.requeue(id), Err(why.to_owned()));
            assert_eq!(self.is(id), before);
            // The way that is left.
            let p = json!({"swarm_id": SWARM, "delivery_id": id, "action": "abandon",
                "operation_id": "abandon"});
            assert_eq!(
                self.approved("delivery.resolve", &p).unwrap()["state"],
                "failed"
            );
        }

        /// The message goes out once more.
        fn queues(&mut self, id: &Value) {
            assert_eq!(self.requeue(id).unwrap()["state"], "queued");
            let leased = self.done("driver", "driver.lease", &json!({"max": 9}));
            assert_eq!(leased["leases"][0]["delivery_id"], *id);
        }
    }

    fn of(member: &str) -> Value {
        let id = match member {
            "lead" => LEAD,
            "bob" => BOB,
            _ => GEN,
        };
        json!({"session_id": id, "epoch": 1})
    }

    fn an_ended_sender<S: FixtureStore>() {
        let (mut w, id) = World::<S>::uncertain("gen", "lead");
        w.remove("gen");
        w.refuses(&id, "forbidden not_live");
    }

    fn a_sender_without_the_right<S: FixtureStore>() {
        let (mut w, id) = World::<S>::uncertain("bob", "lead");
        let digest = format!("sha256:{}", "a".repeat(64));
        let p = json!({"swarm_id": SWARM, "expected_revision": 1, "digest": digest,
            "policy": policy(&json!([])), "operation_id": "commit", "plan": []});
        w.approved("policy.commit", &p).unwrap();
        w.refuses(&id, "forbidden not_granted");
    }

    fn a_recipient_that_is_gone<S: FixtureStore>() {
        let (mut w, id) = World::<S>::uncertain("lead", "gen");
        w.remove("gen");
        w.refuses(&id, "conflict owner_changed");
    }

    fn a_sender_without_a_session<S: FixtureStore>() {
        let (mut w, id) = World::<S>::uncertain("bob", "lead");
        let p = json!({"swarm_id": SWARM, "session": of("bob"), "reason": "exited",
            "operation_id": "end"});
        w.done("driver", "session.end", &p);
        w.queues(&id);
    }

    fn a_sender_after_a_reset<S: FixtureStore>() {
        let (mut w, id) = World::<S>::uncertain("bob", "lead");
        let digest = |c: &str| format!("sha256:{}", c.repeat(64));
        let p = json!({"swarm_id": SWARM, "expected_revision": 1, "digest": digest("a"),
            "policy": policy(&json!([{"capability": "team.message", "scope": "*"}])),
            "operation_id": "commit",
            "plan": [{"action": "reset", "member_id": "bob", "binding_kind": "paseo",
                "expected_session": of("bob"), "launch_digest": digest("b"),
                "prompt_digest": digest("c"), "replay_key": "reset"}]});
        w.approved("policy.commit", &p).unwrap();
        let work = w.done("driver", "driver.intents", &json!({"swarm_id": SWARM}));
        let p = json!({"swarm_id": SWARM, "member_id": "bob", "operation_id": "bind",
            "intent_id": work["intents"][0]["intent_id"],
            "binding": {"kind": "paseo", "handle": "bob-2"}});
        assert_eq!(w.done("driver", "session.bind", &p)["session"]["epoch"], 2);
        w.queues(&id);
    }

    macro_rules! both {
        ($($name:ident),* $(,)?) => {
            mod sqlite { $(#[test] fn $name() { super::$name::<super::SqliteStore>(); })* }
            mod memory { $(#[test] fn $name() { super::$name::<super::MemoryStore>(); })* }
        };
    }
    both!(
        an_ended_sender,
        a_sender_without_the_right,
        a_recipient_that_is_gone,
        a_sender_without_a_session,
        a_sender_after_a_reset,
    );
}
