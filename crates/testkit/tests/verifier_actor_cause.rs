//! SPEC §8 "Audit": an event names the caller only if the call caused it. Here one party
//! causes something and another one is the first to meet it. The one that meets it must not
//! be named, and no detail names anything of another Swarm.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_core::operator::{Grant, GrantId, GrantKind};
    use swarm_kernel_core::traits::{Clock, WallMs};
    use swarm_kernel_proto::canonical::request_digest_bytes;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, NODE, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DLV: &str = "dlv_0123456789ABCDEFGHJKMNPQRS";
    const SWARM2: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const ELSEWHERE: &str = "sess_4123456789ABCDEFGHJKMNPQRS";
    const INTENT: &str = "int_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    macro_rules! both {
        ($($name:ident => $run:ident;)*) => {$(
            mod $name {
                #[test]
                fn sqlite() {
                    super::$run::<super::SqliteStore>();
                }

                #[test]
                fn memory() {
                    super::$run::<super::MemoryStore>();
                }
            }
        )*};
    }

    both! {
        who_meets_a_lost_authorization_did_not_cause_it => lost;
        who_asks_for_work_did_not_bind_the_object_again => in_use;
        no_detail_names_a_session_of_another_swarm => elsewhere;
        a_refused_bind_did_not_give_the_member_its_session => has_session;
        a_refused_approval_did_not_take_the_name => name_taken;
        who_asks_for_work_did_not_move_the_recipient => stranded;
        who_ends_a_session_did_not_let_its_credentials_expire => credentials;
        what_a_call_ends_is_still_the_callers => contrast;
    }

    type Rows = Vec<(String, String, String)>;

    fn sess(n: u64) -> Value {
        json!({"session_id": format!("sess_{n}123456789ABCDEFGHJKMNPQRS"), "epoch": 1})
    }

    fn message(n: u64) -> Value {
        json!({"swarm_id": SWARM, "origin_node": NODE, "origin_seq": n})
    }

    fn digest(c: &str) -> String {
        format!("sha256:{}", c.repeat(64))
    }

    fn policy(members: &[&str], sends: bool) -> Value {
        let mut grants = vec![json!({"capability": "swarm.spawn"})];
        if sends {
            grants.push(json!({"capability": "team.message", "scope": "*"}));
        }
        let members: Vec<Value> = members
            .iter()
            .map(|m| json!({"member_id": m, "role_id": "w", "pool": "codex"}))
            .collect();
        json!({"format": 2, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "w", "grants": grants}], "members": members,
            "concurrency": {"pools": {"codex": 8, "claude": 1}, "expiry_minutes": 30},
            "spawn_policy": {"auto_approve": true, "max_generated_members": 6, "max_depth": 2,
                "allowed_pools": ["codex"], "out_of_policy": "propose"}})
    }

    struct World<S: FixtureStore> {
        h: Harness<S>,
        n: u8,
    }

    impl<S: FixtureStore> World<S> {
        /// The driver owns the sessions of `lead`, `alice` and `bob`.
        fn new(more: &Value) -> Self {
            let bound = |n: u64, m: &str| {
                json!({"session_id": sess(n)["session_id"], "member_id": m, "driver_id": DRV,
                    "epoch": 1, "binding": {"kind": "paseo", "handle": m}})
            };
            let kernel = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
            let mut f = json!({
                "clock": {"now_utc_ms": NOW},
                "policy": policy(&["lead", "alice", "bob"], true),
                "principals": {
                    "operator": {"kind": "operator", "id": OP, "scopes": [SWARM, SWARM2]},
                    "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM, SWARM2],
                        "operator": OP, "capabilities": ["ack", "lifecycle"]}},
                "passphrases": ["operator"],
                "authority": {SWARM: kernel, SWARM2: kernel},
                "sessions": [bound(1, "lead"), bound(2, "alice"), bound(3, "bob")],
                "grants": []
            });
            for (key, value) in more.as_object().unwrap() {
                if let Some(list) = f[key].as_array_mut() {
                    list.extend(value.as_array().unwrap().iter().cloned());
                } else {
                    f[key] = value.clone();
                }
            }
            let mut w = Self {
                h: authority_harness::<S>(&f).unwrap(),
                n: 0,
            };
            let p = json!({"swarm_id": SWARM, "worker_generation": 1, "binding_kinds": ["paseo"],
                "operation_id": w.op()});
            w.done("driver", "driver.attach", &p);
            w
        }

        fn op(&mut self) -> String {
            self.n = self.n.checked_add(1).unwrap();
            format!("op-{}", self.n)
        }

        /// The answer, or the reason (else the code) of a refusal.
        fn by(&mut self, c: &Caller, method: &str, p: &Value) -> Result<Value, String> {
            let r = self.h.call(c, method, p);
            if let Some(ok) = r.ok() {
                return Ok(Value::Object(ok.clone()));
            }
            let raw: Value = serde_json::from_slice(&r.raw).unwrap();
            let e = &raw["error"];
            let why = e["data"]["reason"].as_str().or(e["code"].as_str());
            Err(why.unwrap().to_owned())
        }

        fn call(&mut self, who: &str, method: &str, p: &Value) -> Result<Value, String> {
            let c = self.h.caller(who).unwrap().on(ConnectionId(1));
            self.by(&c, method, p)
        }

        #[track_caller]
        fn done(&mut self, who: &str, method: &str, p: &Value) -> Value {
            self.call(who, method, p)
                .unwrap_or_else(|e| panic!("{method} {p}: {e}"))
        }

        /// A request of the operator with its approval.
        fn gated(&mut self, method: &str, p: &Value) -> Result<Value, String> {
            self.n = self.n.checked_add(1).unwrap();
            let at = self.h.clock.wall();
            let grant = Grant {
                grant_id: GrantId::from_bytes([self.n; 32]),
                principal: OP.parse().unwrap(),
                node: self.h.node,
                instance: self.h.service.config().kernel_instance.unwrap(),
                kind: GrantKind::Operation,
                method: method.to_owned(),
                swarm: p.get("swarm_id").map(|_| self.h.swarm),
                operation_id: Some(p["operation_id"].as_str().unwrap().parse().unwrap()),
                request_digest: Some(request_digest_bytes(method, p.as_object().unwrap()).unwrap()),
                facts_digest: Some(self.h.facts_digest(method, p)),
                issued_at: at,
                expires_at: WallMs(at.0.saturating_add(300_000)),
                consumed_at: None,
            };
            self.h.service.store_mut().seed_grant(&grant).unwrap();
            self.call("operator", method, p)
        }

        fn commit(&mut self, policy: &Value) {
            let now = self.done("operator", "policy.get", &json!({"swarm_id": SWARM}));
            let p = json!({"swarm_id": SWARM, "expected_revision": now["revision"],
                "digest": digest("d"), "policy": policy, "plan": [], "operation_id": self.op()});
            self.gated("policy.commit", &p).unwrap();
        }

        /// Alice writes to bob.
        fn send(&mut self, key: &str) {
            let p = json!({"swarm_id": SWARM, "from": sess(2), "to": "bob", "thread_id": "t",
                "summary": "s", "body": "b", "idempotency_key": key});
            self.done("driver", "message.send", &p);
        }

        /// A credential of bob.
        fn bob(&mut self, ttl_ms: u64) -> Caller {
            let p = json!({"swarm_id": SWARM, "ttl_ms": ttl_ms, "session": sess(3)});
            let issued = self.done("driver", "session.credential.issue", &p);
            let id = issued["credential_id"].as_str().unwrap().parse().unwrap();
            let mut bob = Caller::session(id, SWARM.parse().unwrap()).on(ConnectionId(9));
            bob.credential_epoch = Some(1);
            bob
        }

        fn spawn(&mut self, name: &str, pool: &str) -> Value {
            let op = self.op();
            let p = json!({"swarm_id": SWARM, "parent": sess(1), "member_id": name,
                "binding_kind": "paseo", "pool": pool, "grants": [],
                "request_digest": digest("a"), "launch_digest": digest("e"),
                "prompt_digest": digest("c"), "replay_key": op, "operation_id": op});
            self.done("driver", "member.spawn", &p)
        }

        fn intents(&mut self) -> Vec<Value> {
            let r = self.done("driver", "driver.intents", &json!({"swarm_id": SWARM}));
            r["intents"].as_array().unwrap().clone()
        }

        fn bind(&mut self, i: &Value, member: &str, handle: &str) -> Result<Value, String> {
            let p = json!({"swarm_id": SWARM, "operation_id": self.op(), "member_id": member,
                "intent_id": i["intent_id"], "binding": {"kind": "paseo", "handle": handle}});
            self.call("driver", "session.bind", &p)
        }

        fn remove(&mut self, name: &str) {
            let p = json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": name,
                "operation_id": self.op()});
            self.done("operator", "member.terminate", &p);
        }

        /// `(kind, actor, detail)` of what `f` writes.
        fn written(&mut self, f: impl FnOnce(&mut Self)) -> Rows {
            let mark = self.h.service.store().audit_mark();
            f(self);
            self.h.service.store().audit_after(mark)
        }
    }

    /// `(actor, detail)` of the one event of `kind`.
    #[track_caller]
    fn one<'a>(rows: &'a Rows, kind: &str) -> (&'a str, &'a str) {
        let mut of = rows.iter().filter(|(k, ..)| k == kind);
        let (_, actor, detail) = of.next().unwrap_or_else(|| panic!("no {kind}: {rows:?}"));
        assert!(of.next().is_none(), "two {kind}: {rows:?}");
        (actor, detail)
    }

    /// The operator took the right to send away; a driver or the recipient finds the message.
    fn lost<S: FixtureStore>() {
        for met_by in ["driver.lease", "message.inbox", "message.ack"] {
            let mut w = World::<S>::new(&json!({}));
            let bob = w.bob(3_600_000);
            w.send("k1");
            let rows = w.written(|w| w.commit(&policy(&["lead", "alice", "bob"], false)));
            let early = rows
                .iter()
                .any(|(k, ..)| k == "delivery.authorization_lost");
            assert!(!early, "the commit settles it itself: {rows:?}");
            let rows = w.written(|w| match met_by {
                "driver.lease" => {
                    let r = w.done("driver", met_by, &json!({"max": 1}));
                    assert_eq!(r["leases"], json!([]));
                }
                "message.inbox" => {
                    let r = w.by(&bob, met_by, &json!({})).unwrap();
                    assert_eq!(r["items"], json!([]));
                }
                _ => {
                    let p = json!({"message_ids": [message(1)]});
                    let r = w.by(&bob, met_by, &p).unwrap();
                    assert_eq!(r["results"][0]["result"], "closed");
                }
            });
            let (actor, _) = one(&rows, "delivery.authorization_lost");
            assert_eq!(actor, "kernel", "met by {met_by}");
        }
    }

    /// The object of an ended member is bound again while its `archive` may have run. The
    /// operator lets it run once more, and the driver that asks for work meets the new session.
    fn in_use<S: FixtureStore>() {
        let mut w = World::<S>::new(&json!({}));
        w.spawn("kid", "codex");
        let create = w.intents();
        w.bind(&create[0], "kid", "object").unwrap();
        w.remove("kid");
        w.spawn("new", "codex");
        let work = w.intents();
        let of = |kind: &str| work.iter().find(|i| i["kind"] == kind).unwrap().clone();
        w.bind(&of("create"), "new", "object").unwrap();
        // The attachment of the lease ends, so nobody knows whether the archive ran.
        let p = json!({"swarm_id": SWARM, "worker_generation": 2, "binding_kinds": ["paseo"],
            "operation_id": w.op()});
        w.done("driver", "driver.attach", &p);
        let p = json!({"intent_id": of("archive")["intent_id"], "action": "retry",
            "accept_duplicate": true, "operation_id": w.op()});
        w.gated("intent.resolve", &p).unwrap();
        let rows = w.written(|w| assert_eq!(w.intents(), Vec::<Value>::new()));
        let (actor, detail) = one(&rows, "intent.superseded");
        assert!(detail.contains("binding_in_use"), "{detail}");
        assert_eq!(actor, "kernel");
    }

    /// The object is bound in another Swarm, whose operator can be somebody else.
    fn elsewhere<S: FixtureStore>() {
        let mut w = World::<S>::new(&json!({
            "sessions": [{"session_id": ELSEWHERE, "member_id": "zoe", "driver_id": DRV,
                "epoch": 1, "swarm_id": SWARM2,
                "binding": {"kind": "paseo", "handle": "alice"}}],
            "intents": [{"intent_id": INTENT, "kind": "archive", "member_id": "alice",
                "origin": "apply", "replay_key": "rk", "expected_session": sess(2)}]}));
        let rows = w.written(|w| assert_eq!(w.intents(), Vec::<Value>::new()));
        let (actor, detail) = one(&rows, "intent.superseded");
        assert!(detail.contains("binding_in_use"), "{detail}");
        assert!(
            !detail.contains(ELSEWHERE) && !detail.contains(SWARM2) && !detail.contains("zoe"),
            "of another Swarm: {detail}"
        );
        assert_eq!(actor, "kernel");
    }

    /// The driver starts the member that already has a session, and its bind is refused.
    fn has_session<S: FixtureStore>() {
        let mut w = World::<S>::new(&json!({
            "intents": [{"intent_id": INTENT, "kind": "create", "member_id": "alice",
                "origin": "apply", "replay_key": "rk", "launch_digest": digest("b"),
                "prompt_digest": digest("c")}]}));
        let work = w.intents();
        let rows = w.written(|w| {
            let refused = w.bind(&work[0], "alice", "another").unwrap_err();
            assert_eq!(refused, "intent_stale");
        });
        let (actor, detail) = one(&rows, "intent.superseded");
        assert!(detail.contains("member_has_session"), "{detail}");
        assert_eq!(actor, "kernel");
    }

    /// A policy took the proposed name, then the operator approves the proposal.
    fn name_taken<S: FixtureStore>() {
        let mut w = World::<S>::new(&json!({}));
        let proposed = w.spawn("kid", "claude");
        assert_eq!(proposed["outcome"], "pending", "{proposed}");
        let rows = w.written(|w| w.commit(&policy(&["lead", "alice", "bob", "kid"], true)));
        let early = rows.iter().any(|(k, ..)| k == "member.proposal_superseded");
        assert!(!early, "the commit closes it itself: {rows:?}");
        let of = &proposed["proposal"];
        let p = json!({"swarm_id": SWARM, "proposal_id": of["proposal_id"],
            "proposal_digest": of["proposal_digest"], "operation_id": w.op()});
        let rows = w.written(|w| {
            assert_eq!(w.gated("member.approve", &p).unwrap_err(), "member_exists");
        });
        let (actor, _) = one(&rows, "member.proposal_superseded");
        assert_eq!(actor, "kernel");
        // The approval itself was used by the operator.
        assert_eq!(one(&rows, "operator.grant.consumed").0, OP);
    }

    /// Nothing says to whom the message may have been handed: no lease gives it to anybody.
    fn stranded<S: FixtureStore>() {
        let mut w = World::<S>::new(&json!({
            "messages": [{"message_id": message(1), "from_member_id": "alice",
                "to_member_id": "bob", "thread_id": "t", "summary": "s", "body": "b",
                "admitted_at_utc_ms": NOW}],
            "deliveries": [{"message_id": message(1), "delivery_id": DLV, "state": "queued",
                "lease_epoch": 1, "lease_open": false, "outcome_unknown": true, "domain": null,
                "expires_at_utc_ms": NOW + 3_600_000}]}));
        let rows = w.written(|w| {
            let r = w.done("driver", "driver.lease", &json!({"max": 1}));
            assert_eq!(r["leases"], json!([]));
        });
        assert_eq!(one(&rows, "delivery.stranded").0, "kernel");
    }

    /// One credential ran out, one still works, and the driver ends the session of both.
    fn credentials<S: FixtureStore>() {
        for live in [true, false] {
            let mut w = World::<S>::new(&json!({}));
            w.bob(60_000);
            if live {
                w.bob(3_600_000);
            }
            w.h.clock.advance(60_000);
            let rows = w.written(|w| {
                let p = json!({"swarm_id": SWARM, "session": sess(3), "reason": "exited",
                    "operation_id": w.op()});
                w.done("driver", "session.end", &p);
            });
            assert_eq!(one(&rows, "credential.expired").0, "kernel");
            if live {
                let (actor, detail) = one(&rows, "credential.ended");
                assert_eq!(
                    (actor, detail.contains("expired")),
                    (DRV, false),
                    "{detail}"
                );
            } else {
                let ended = rows.iter().any(|(k, ..)| k == "credential.ended");
                assert!(!ended, "it ended nothing: {rows:?}");
            }
            assert_eq!(one(&rows, "session.ended").0, DRV);
        }
    }

    /// The same kinds of event name the caller when the call is the cause.
    fn contrast<S: FixtureStore>() {
        // The operator ends the parent of a proposal, and a member with an open `create`.
        let mut w = World::<S>::new(&json!({}));
        w.spawn("kid", "codex");
        w.spawn("later", "claude");
        let refuse = {
            let mut p = policy(&["lead", "alice", "bob"], true);
            p["spawn_policy"]["out_of_policy"] = json!("refuse");
            p
        };
        let rows = w.written(|w| w.commit(&refuse));
        assert_eq!(one(&rows, "member.proposal_superseded").0, OP);
        // The driver binds the object of a waiting `archive` again.
        let mut w = World::<S>::new(&json!({}));
        w.spawn("kid", "codex");
        let create = w.intents();
        w.bind(&create[0], "kid", "object").unwrap();
        w.spawn("new", "codex");
        let create = w.intents();
        w.remove("kid");
        let rows = w.written(|w| {
            w.bind(&create[0], "new", "object").unwrap();
        });
        let (actor, detail) = one(&rows, "intent.superseded");
        assert!(detail.contains("bound_again"), "{detail}");
        assert_eq!(actor, DRV);
        // The driver ends the session to which a message may have been handed.
        let mut w = World::<S>::new(&json!({}));
        w.send("k1");
        let r = w.done("driver", "driver.lease", &json!({"max": 1}));
        let p = json!({"delivery_id": r["leases"][0]["delivery_id"],
            "lease_epoch": r["leases"][0]["lease_epoch"], "outcome": {"kind": "uncertain"}});
        w.done("driver", "driver.report", &p);
        let rows = w.written(|w| {
            let p = json!({"swarm_id": SWARM, "session": sess(3), "reason": "exited",
                "operation_id": w.op()});
            w.done("driver", "session.end", &p);
        });
        assert_eq!(one(&rows, "delivery.stranded").0, DRV);
    }
}
