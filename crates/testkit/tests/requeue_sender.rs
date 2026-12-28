//! SPEC §8 `requeue`: an operator brings no message back whose sender may not send it now. The
//! next lease makes the same check, so the message would only wait and end as before.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_server::caller::{Caller, ConnectionId};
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
    const KID: &str = "sess_3123456789ABCDEFGHJKMNPQRS";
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
            Self::sent(from, to, true)
        }

        /// As [`Self::uncertain`], or with its lease still open.
        fn sent(from: &str, to: &str, reported: bool) -> (Self, Value) {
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
                "sessions": [session(LEAD, "lead"), session(BOB, "bob"), session(GEN, "gen"),
                    session(KID, "kid")],
                "lineage": [{"member_id": "gen", "parent_member_id": "lead", "pool": "p",
                    "depth": 1, "state": "active", "activated_epoch": 1,
                    "grants": [{"capability": "team.message", "scope": "*"}]},
                    {"member_id": "kid", "parent_member_id": "gen", "pool": "p",
                    "depth": 2, "state": "active", "activated_epoch": 1,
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
            if reported {
                w.done("driver", "driver.report", &p);
            }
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
            self.n = self.n.saturating_add(1);
            let p = json!({"swarm_id": SWARM, "delivery_id": id, "action": "requeue",
                "accept_duplicate": true, "operation_id": format!("requeue-{}", self.n)});
            self.approved("delivery.resolve", &p)
        }

        fn remove(&mut self, member: &str) {
            let p = json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": member,
                "operation_id": "remove"});
            self.done("operator", "member.terminate", &p);
        }

        /// The policy with these members beside `lead`, and what their agents do.
        fn commit(&mut self, revision: u64, members: &[&str], plan: Value) {
            self.n = self.n.saturating_add(1);
            let mut next = policy(&json!([{"capability": "team.message", "scope": "*"}]));
            let of = |m: &&str| json!({"member_id": m, "role_id": "worker", "pool": "p"});
            let all = next["members"].as_array_mut().unwrap();
            all.truncate(1);
            all.extend(members.iter().map(of));
            let digest = format!("sha256:{}", "a".repeat(64));
            let p = json!({"swarm_id": SWARM, "expected_revision": revision, "digest": digest,
                "policy": next, "operation_id": format!("commit-{}", self.n), "plan": plan});
            self.approved("policy.commit", &p).unwrap();
        }

        fn stranded(&self, id: &Value) -> bool {
            let id = id.as_str().unwrap().parse().unwrap();
            self.h.record(&id).unwrap().domain.stranded
        }

        /// Every event about the delivery that says it is stranded.
        fn strands(&self, id: &Value) -> Vec<String> {
            let all = self.h.service.store().audit_details();
            let of = |(kind, detail): (String, String)| {
                let rest = detail.strip_prefix(id.as_str()?)?;
                (kind == "delivery.stranded").then(|| rest.trim().to_owned())
            };
            all.into_iter().filter_map(of).collect()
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
            "kid" => KID,
            _ => GEN,
        };
        json!({"session_id": id, "epoch": 1})
    }

    fn an_ended_sender<S: FixtureStore>() {
        let (mut w, id) = World::<S>::uncertain("gen", "lead");
        w.remove("gen");
        assert!(w.stranded(&id));
        w.refuses(&id, "conflict owner_changed");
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

    const GONE: &str = "after member_end reason member_terminated";

    /// SPEC §15.9: nobody who gets the ID later is the sender of an old message.
    fn a_configured_sender_that_comes_back<S: FixtureStore>() {
        let (mut w, id) = World::<S>::uncertain("bob", "lead");
        assert!(!w.stranded(&id));
        let archive = json!([{"action": "archive", "member_id": "bob", "replay_key": "out",
            "expected_session": of("bob")}]);
        w.commit(1, &[], archive);
        assert!(w.stranded(&id));
        assert_eq!(w.strands(&id), [format!("member bob {GONE}")]);
        w.commit(2, &["bob"], json!([]));
        w.refuses(&id, "conflict owner_changed");
    }

    /// Every way a member ends, and what it sent to somebody who stays.
    fn every_way_out<S: FixtureStore>() {
        let end = |scope: &str, target: Option<&str>, by: Option<Value>| {
            let mut p = json!({"swarm_id": SWARM, "scope": scope, "operation_id": "end"});
            if let Some(target) = target {
                p["target_member_id"] = json!(target);
            }
            if let Some(by) = by {
                p["actor"] = by;
            }
            p
        };
        for (who, p) in [
            ("driver", end("one", Some("gen"), Some(of("lead")))),
            ("operator", end("remove", Some("gen"), None)),
            ("operator", end("stop_all", None, None)),
        ] {
            let (mut w, id) = World::<S>::uncertain("gen", "lead");
            w.done(who, "member.terminate", &p);
            assert_eq!(w.is(&id).0, "uncertain");
            assert!(w.stranded(&id), "{p}");
            assert_eq!(w.strands(&id), [format!("member gen {GONE}")], "{p}");
            // Its deadline settles it from now on.
            w.h.clock.advance(31 * 60_000);
            w.h.tick().unwrap();
            assert_eq!(w.is(&id).0, "expired", "{p}");
            let left = w.h.record(&id.as_str().unwrap().parse().unwrap()).unwrap();
            assert!(left.status.outcome_unknown && left.domain.stranded, "{p}");
        }
    }

    /// The recipient reads the message and says that it has it, also when its sender ended.
    fn the_recipient_still_has_it<S: FixtureStore>() {
        let (mut w, id) = World::<S>::uncertain("gen", "lead");
        w.remove("gen");
        let p = json!({"swarm_id": SWARM, "session": of("lead")});
        let issued = w.done("driver", "session.credential.issue", &p);
        let credential = issued["credential_id"].as_str().unwrap().parse().unwrap();
        let mut lead = Caller::session(credential, SWARM.parse().unwrap()).on(ConnectionId(9));
        lead.credential_epoch = Some(1);
        w.h.clock.advance(29 * 60_000);
        let r = w.h.call(&lead, "message.inbox", &json!({}));
        let inbox = Value::Object(r.ok().unwrap().clone());
        let message = &inbox["items"][0]["message"];
        assert_eq!(message["body"], "b", "{inbox}");
        let p = json!({"message_ids": [message["message_id"]]});
        let r = w.h.call(&lead, "message.ack", &p);
        assert_eq!(r.ok().unwrap()["results"][0]["result"], "consumed");
        assert_eq!(w.is(&id).0, "consumed");
    }

    /// A ledger with an `uncertain` message of `gen`, who is what `lineage` says.
    fn stored<S: FixtureStore>(lineage: &Value) -> (World<S>, Value) {
        let id = json!({"swarm_id": SWARM, "origin_node": "node_0123456789ABCDEFGHJKMNPQRS",
            "origin_seq": 1});
        let delivery = json!("dlv_0123456789ABCDEFGHJKMNPQRS");
        let h = authority_harness::<S>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": policy(&json!([])),
            "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "lineage": lineage,
            "messages": [{"message_id": id, "from_member_id": "gen", "to_member_id": "lead",
                "thread_id": "t", "summary": "s", "body": "b", "admitted_at_utc_ms": NOW}],
            "deliveries": [{"message_id": id, "delivery_id": delivery, "state": "uncertain",
                "lease_epoch": 1, "lease_open": false,
                "expires_at_utc_ms": NOW + 24 * 3_600_000}]
        }))
        .unwrap();
        (World { h, n: 0 }, delivery)
    }

    /// What an end passed over because of damage, the next start does (SPEC §15.11).
    fn a_start_after_an_end_that_missed_it<S: FixtureStore>() {
        let (mut w, id) = stored::<S>(&json!([]));
        assert!(!w.stranded(&id));
        for _ in 0..2 {
            w.h = w.h.restart().unwrap();
            assert_eq!(w.strands(&id), [format!("member gen {GONE}")]);
        }
        w.refuses(&id, "conflict owner_changed");
    }

    /// The timer ends a member that never had a session.
    fn a_member_that_never_bound<S: FixtureStore>() {
        let (mut w, id) = stored::<S>(&json!([{"member_id": "gen", "parent_member_id": "lead",
            "pool": "p", "depth": 1, "state": "admitted",
            "grants": [{"capability": "team.message", "scope": "*"}]}]));
        w.h.tick().unwrap();
        assert!(!w.stranded(&id));
        w.h.clock.advance(3_600_000);
        w.h.tick().unwrap();
        assert_eq!(w.strands(&id), [format!("member gen {GONE}")]);
        w.refuses(&id, "conflict owner_changed");
    }

    /// Everybody below a member ends with it.
    fn a_child_that_ends_with_its_parent<S: FixtureStore>() {
        let (mut w, id) = World::<S>::sent("kid", "lead", true);
        w.remove("gen");
        assert_eq!(w.strands(&id), [format!("member kid {GONE}")]);
    }

    /// The lease stays open, and what the driver reports late still counts.
    fn a_message_under_way<S: FixtureStore>() {
        let (mut w, id) = World::<S>::sent("gen", "lead", false);
        assert_eq!(w.is(&id).0, "dispatching");
        w.remove("gen");
        assert_eq!(w.is(&id).0, "uncertain");
        assert!(w.stranded(&id));
        let p = json!({"delivery_id": id, "lease_epoch": 1, "outcome": {"kind": "handed_off"}});
        let told = w.done("driver", "driver.report", &p);
        assert_eq!(told["state"], "handed_off", "{told}");
    }

    /// The policy takes the member over, so it does not end.
    fn an_adopted_member<S: FixtureStore>() {
        let (mut w, id) = World::<S>::uncertain("gen", "lead");
        w.commit(1, &["bob", "gen"], json!([]));
        assert!(!w.stranded(&id));
        w.queues(&id);
    }

    /// What somebody else sent to the member that ends is not its own.
    fn a_message_to_the_member<S: FixtureStore>() {
        let (mut w, id) = World::<S>::uncertain("lead", "gen");
        w.remove("gen");
        let all = w.strands(&id);
        assert_eq!(
            all,
            ["member gen after session_change reason owner_changed"]
        );
    }

    /// Only the parent of the sender is suspended. A human can accept it, so the message is not
    /// lost: it is queued, and goes out after that. The test edits the ledger, because
    /// `principal rotate --leaked` ends what those below a suspended member sent.
    #[test]
    fn a_sender_below_a_suspended_member() {
        let (mut w, id) = World::<SqliteStore>::uncertain("kid", "bob");
        let file = w.h.service.store().dir().unwrap().join("ledger.sqlite3");
        let db = rusqlite::Connection::open(file).unwrap();
        let parent = "UPDATE sessions SET suspended = ?1 WHERE member = 'gen'";
        assert_eq!(db.execute(parent, [1]).unwrap(), 1);
        assert_eq!(w.requeue(&id).unwrap()["state"], "queued");
        let leased = w.done("driver", "driver.lease", &json!({"max": 9}));
        assert_eq!(leased["leases"], json!([]));
        assert_eq!(w.is(&id).0, "queued");
        assert_eq!(db.execute(parent, [0]).unwrap(), 1);
        let leased = w.done("driver", "driver.lease", &json!({"max": 9}));
        assert_eq!(leased["leases"][0]["delivery_id"], id);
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
        a_configured_sender_that_comes_back,
        every_way_out,
        a_start_after_an_end_that_missed_it,
        a_member_that_never_bound,
        the_recipient_still_has_it,
        a_child_that_ends_with_its_parent,
        a_message_under_way,
        an_adopted_member,
        a_message_to_the_member,
    );
}
