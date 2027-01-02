//! A policy commit that removes a configured member settles its open deliveries like a
//! termination (SPEC §14.6, H1-REREAD-FIX part A): a later member with the same ID gets
//! nothing of them.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_core::binding::SessionEndReason;
    use swarm_kernel_core::lineage::LineageState;
    use swarm_kernel_core::operator::{Grant, GrantId, GrantKind};
    use swarm_kernel_core::traits::{Clock as _, WallMs};
    use swarm_kernel_proto::ext_paseo::switch::manifest_digest;
    use swarm_kernel_proto::wire::PolicyWire;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_server::event::Event;
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, Response, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    /// Every backend runs `$body`.
    macro_rules! both {
        ($($name:ident),+ $(,)?) => {$(
            #[test]
            fn $name() {
                bodies::$name::<MemoryStore>();
                bodies::$name::<SqliteStore>();
            }
        )+};
    }

    fn digest(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    fn policy(members: &[&str]) -> Value {
        let members: Vec<Value> = members
            .iter()
            .map(|m| json!({"member_id": m, "role_id": "boss", "pool": "codex"}))
            .collect();
        json!({"format": 2, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "boss", "grants": [{"capability": "swarm.spawn"},
                {"capability": "team.message", "scope": "*"}]}],
            "members": members,
            "concurrency": {"pools": {"codex": 8}, "expiry_minutes": 30},
            "spawn_policy": {"auto_approve": true, "max_generated_members": 6, "max_depth": 2,
                "allowed_pools": ["codex"]}})
    }

    /// `driver` owns the sessions of lead and alice.
    fn harness<S: FixtureStore>(authority: &str) -> Harness<S> {
        let mut h = authority_harness::<S>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": policy(&["lead", "alice", "bob"]),
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM], "capabilities": ["ext.paseo"]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle", "availability"]}},
            "authority": {SWARM: {"authority": authority, "native_mode": "off",
                "mode_revision": if authority == "kernel" { 1 } else { 2 }}},
            "sessions": [
                {"session_id": LEAD, "member_id": "lead", "driver_id": DRV, "epoch": 1},
                {"session_id": ALICE, "member_id": "alice", "driver_id": DRV, "epoch": 1}],
            "grants": []
        }))
        .expect("harness");
        if authority == "kernel" {
            attach(&mut h);
        }
        h
    }

    fn caller<S: FixtureStore>(h: &Harness<S>, who: &str) -> Caller {
        h.caller(who).expect("caller").on(ConnectionId(1))
    }

    fn call<S: FixtureStore>(h: &mut Harness<S>, who: &str, method: &str, p: &Value) -> Response {
        let c = caller(h, who);
        h.call(&c, method, p)
    }

    /// Approved and called by the operator.
    fn approved<S: FixtureStore>(h: &mut Harness<S>, method: &str, p: &Value, n: u8) -> Response {
        let grant = Grant {
            grant_id: GrantId::from_bytes([n; 32]),
            principal: caller(h, "operator").operator_id().expect("operator"),
            node: h.node,
            instance: h.service.config().kernel_instance.expect("instance"),
            kind: GrantKind::Operation,
            method: method.to_owned(),
            swarm: Some(h.swarm),
            operation_id: Some(p["operation_id"].as_str().expect("op").parse().expect("id")),
            request_digest: Some(
                swarm_kernel_proto::canonical::request_digest_bytes(
                    method,
                    p.as_object().expect("params"),
                )
                .expect("digest"),
            ),
            facts_digest: Some(h.facts_digest(method, p)),
            issued_at: h.clock.wall(),
            expires_at: WallMs(h.clock.wall().0.saturating_add(300_000)),
            consumed_at: None,
        };
        h.service.store_mut().seed_grant(&grant).expect("grant");
        call(h, "operator", method, p)
    }

    fn ok(r: &Response) -> Value {
        Value::Object(r.ok().unwrap_or_else(|| panic!("{r:?}")).clone())
    }

    /// Sends from the member of `session` and returns the delivery.
    fn send<S: FixtureStore>(h: &mut Harness<S>, session: &str, to: &str, key: &str) -> String {
        let p = json!({"swarm_id": SWARM, "from": {"session_id": session, "epoch": 1},
            "to": to, "thread_id": "t", "summary": "s", "body": key, "idempotency_key": key});
        let r = ok(&call(h, "driver", "message.send", &p));
        r["delivery_id"].as_str().expect("delivery").to_owned()
    }

    fn commit<S: FixtureStore>(h: &mut Harness<S>, revision: u64, members: &[&str]) -> Response {
        let n = u8::try_from(revision).expect("small");
        let archive = json!({"action": "archive", "member_id": "alice", "replay_key": "rk",
            "expected_session": {"session_id": ALICE, "epoch": 1}});
        let plan = if members.contains(&"alice") {
            vec![]
        } else {
            vec![archive]
        };
        let mut p = json!({"swarm_id": SWARM, "expected_revision": revision,
            "digest": digest("dd"), "policy": policy(members), "plan": plan,
            "operation_id": format!("commit-{revision}")});
        if !h
            .service
            .store()
            .authority(&h.swarm)
            .expect("read")
            .expect("row")
            .is_kernel()
        {
            p.as_object_mut().expect("params").remove("plan");
        }
        approved(h, "policy.commit", &p, n)
    }

    fn spawn_params(parent: &str, member: &str) -> Value {
        json!({"swarm_id": SWARM, "parent": {"session_id": parent, "epoch": 1},
            "member_id": member, "binding_kind": "paseo", "pool": "codex",
            "grants": [{"capability": "swarm.spawn"},
                {"capability": "team.message", "scope": "*"}],
            "request_digest": digest("aa"), "launch_digest": digest("bb"),
            "prompt_digest": digest("cc"), "replay_key": format!("rk-{member}"),
            "operation_id": format!("spawn-{member}")})
    }

    /// A generated member with a session.
    fn spawn<S: FixtureStore>(h: &mut Harness<S>, parent: &str, member: &str) {
        let p = spawn_params(parent, member);
        ok(&call(h, "driver", "member.spawn", &p));
        let r = ok(&call(
            h,
            "driver",
            "driver.intents",
            &json!({"swarm_id": SWARM}),
        ));
        let intents = r["intents"].as_array().expect("intents");
        let create = intents
            .iter()
            .find(|i| i["kind"] == "create")
            .expect("create");
        let p = json!({"swarm_id": SWARM, "member_id": member,
            "operation_id": format!("bind-{member}"), "intent_id": create["intent_id"],
            "binding": {"kind": "paseo", "handle": format!("again-{member}")}});
        ok(&call(h, "driver", "session.bind", &p));
    }

    /// Every delivery by the body of its message: its state and the unknown outcome.
    fn states<S: FixtureStore>(h: &mut Harness<S>) -> Vec<(String, String, bool)> {
        let r = ok(&call(
            h,
            "operator",
            "message.list",
            &json!({"swarm_id": SWARM}),
        ));
        let mut all: Vec<_> = r["messages"]
            .as_array()
            .expect("messages")
            .iter()
            .map(|m| {
                let d = &m["delivery"];
                let state = d["state"].as_str().expect("state").to_owned();
                let unknown = d["outcome_unknown"].as_bool().expect("flag");
                (m["body"].as_str().expect("body").to_owned(), state, unknown)
            })
            .collect();
        all.sort();
        all
    }

    /// One delivery in every open state to or from alice, and two that are not hers.
    fn waiting<S: FixtureStore>(authority: &str) -> Harness<S> {
        let mut h = harness::<S>(authority);
        if authority == "kernel" {
            mail(&mut h);
            spawn(&mut h, LEAD, "kid");
            send(&mut h, LEAD, "kid", "other-kid");
            return h;
        }
        let host = h.to_kernel().expect("kernel");
        attach(&mut h);
        mail(&mut h);
        h.to_host(host).expect("host");
        h
    }

    fn attach<S: FixtureStore>(h: &mut Harness<S>) {
        let p = json!({"swarm_id": SWARM, "worker_generation": 1,
            "binding_kinds": ["paseo"], "operation_id": "att"});
        ok(&call(h, "driver", "driver.attach", &p));
    }

    fn mail<S: FixtureStore>(h: &mut Harness<S>) {
        let lease = |h: &mut Harness<S>, id: &str| {
            let r = ok(&call(h, "driver", "driver.lease", &json!({"max": 1})));
            assert_eq!(r["leases"][0]["delivery_id"], *id, "{r}");
        };
        let unknown = send(h, LEAD, "alice", "to-unknown");
        lease(h, &unknown);
        let p = json!({"delivery_id": unknown, "lease_epoch": 1,
            "outcome": {"kind": "uncertain"}});
        ok(&call(h, "driver", "driver.report", &p));
        let leased = send(h, ALICE, "lead", "from-dispatching");
        lease(h, &leased);
        let p = json!({"swarm_id": SWARM, "delivery_id": unknown, "action": "requeue",
            "accept_duplicate": true, "operation_id": "requeue"});
        ok(&approved(h, "delivery.resolve", &p, 90));
        send(h, LEAD, "alice", "to-queued");
        send(h, ALICE, "bob", "from-queued");
        send(h, LEAD, "bob", "other");
    }

    /// A policy commit with an `archive` for each of `ended`.
    fn commit_ending<S: FixtureStore>(
        h: &mut Harness<S>,
        revision: u64,
        members: &[&str],
        ended: &[&str],
    ) {
        let mut plan = Vec::new();
        for m in ended {
            let session = session_of(h, m).expect("session");
            plan.push(json!({"action": "archive", "member_id": m,
                "replay_key": format!("end-{m}"), "expected_session": session}));
        }
        let p = json!({"swarm_id": SWARM, "expected_revision": revision,
            "digest": digest("dd"), "policy": policy(members), "plan": plan,
            "operation_id": format!("commit-{revision}")});
        let n = u8::try_from(revision).expect("small");
        ok(&approved(h, "policy.commit", &p, n));
    }

    fn session_of<S: FixtureStore>(h: &Harness<S>, member: &str) -> Option<Value> {
        let member = member.parse().expect("member");
        let s = h.service.store().current_session(&h.swarm, &member);
        s.expect("read")
            .map(|s| json!({"session_id": s.session_id.to_string(), "epoch": s.epoch.get()}))
    }

    /// The live lineage as the operator reads it.
    fn lineage<S: FixtureStore>(h: &mut Harness<S>) -> Vec<String> {
        let r = ok(&call(
            h,
            "operator",
            "lineage.get",
            &json!({"swarm_id": SWARM}),
        ));
        let members = r["members"].as_array().expect("members").iter();
        members
            .map(|m| m["member_id"].as_str().expect("id").to_owned())
            .collect()
    }

    /// The latest generation of a member: its state and why it ended.
    fn latest<S: FixtureStore>(h: &Harness<S>, member: &str) -> (LineageState, Option<String>) {
        let member = member.parse().expect("member");
        let m = h.service.store().latest_lineage(&h.swarm, &member);
        let m = m.expect("read").expect("generation");
        (m.state, m.terminated_reason.map(|r| r.to_string()))
    }

    fn send_as<S: FixtureStore>(h: &mut Harness<S>, member: &str, to: &str, key: &str) -> Response {
        let from = session_of(h, member);
        let p = json!({"swarm_id": SWARM, "from": from, "to": to, "thread_id": "t",
            "summary": "s", "body": key, "idempotency_key": key});
        call(h, "driver", "message.send", &p)
    }

    fn row(body: &str, state: &str, unknown: bool) -> (String, String, bool) {
        (body.to_owned(), state.to_owned(), unknown)
    }

    mod bodies {
        use super::*;

        pub fn a_removed_member_leaves_nothing_open<S: FixtureStore>() {
            let mut h = waiting::<S>("kernel");
            let before = states(&mut h);
            let open = [
                row("from-dispatching", "dispatching", false),
                row("from-queued", "queued", false),
                row("other", "queued", false),
                row("other-kid", "queued", false),
                row("to-queued", "queued", false),
                row("to-unknown", "queued", true),
            ];
            assert_eq!(before, open);
            let r = commit(&mut h, 1, &["lead", "bob"]);
            ok(&r);
            let settled = [
                row("from-dispatching", "uncertain", true),
                row("from-queued", "expired", false),
                row("other", "queued", false),
                row("other-kid", "queued", false),
                row("to-queued", "expired", false),
                row("to-unknown", "uncertain", true),
            ];
            assert_eq!(states(&mut h), settled);
            // As after a termination: an event for each change, and an audit event.
            let sent = r
                .events
                .iter()
                .filter(|e| matches!(e, Event::MessageState { .. }));
            assert_eq!(sent.count(), 4, "{:?}", r.events);
            let audits = h.service.store().audit_details();
            let settled_by = audits
                .iter()
                .filter(|(k, _)| k == "delivery.member_terminated");
            assert_eq!(settled_by.count(), 4);

            // The driver ends the old session of alice. No spawn gets the name again. When the
            // policy brings alice back, nothing of before goes to it or out in its name.
            let r = ok(&call(
                &mut h,
                "driver",
                "driver.intents",
                &json!({"swarm_id": SWARM}),
            ));
            let p = json!({"intent_id": r["intents"][0]["intent_id"], "lease_epoch": 1,
                "outcome": {"kind": "done"}});
            ok(&call(&mut h, "driver", "driver.intent_report", &p));
            let r = call(
                &mut h,
                "driver",
                "member.spawn",
                &spawn_params(LEAD, "alice"),
            );
            assert!(
                String::from_utf8_lossy(&r.raw).contains("member_exists"),
                "{r:?}"
            );
            for again in [false, true] {
                if again {
                    ok(&commit(&mut h, 2, &["lead", "alice", "bob"]));
                }
                let r = ok(&call(&mut h, "driver", "driver.lease", &json!({"max": 64})));
                let leased = r["leases"].as_array().expect("leases").iter();
                let leased: Vec<&Value> = leased.map(|l| &l["message"]["body"]).collect();
                // Only what waited for kid all the time.
                let kid = if again { vec![] } else { vec!["other-kid"] };
                assert_eq!(leased, kid);
                let of_alice = |s: &(String, String, bool)| !s.0.starts_with("other");
                let now: Vec<_> = states(&mut h).into_iter().filter(of_alice).collect();
                let then: Vec<_> = settled.iter().filter(|s| of_alice(s)).cloned().collect();
                assert_eq!(now, then);
            }
        }

        /// A generated member whose ID the new policy takes over is not removed.
        pub fn an_adopted_member_keeps_its_deliveries<S: FixtureStore>() {
            let mut h = waiting::<S>("kernel");
            let before = states(&mut h);
            ok(&commit(&mut h, 1, &["lead", "alice", "bob", "kid"]));
            assert_eq!(states(&mut h), before);
        }

        /// A delivery between a removed member and its generated child is settled once.
        pub fn a_removed_parent_and_its_child<S: FixtureStore>() {
            let mut h = harness::<S>("kernel");
            spawn(&mut h, ALICE, "child");
            send(&mut h, ALICE, "child", "between");
            ok(&commit(&mut h, 1, &["lead", "bob"]));
            assert_eq!(states(&mut h), [row("between", "expired", false)]);
        }

        /// It raises the revision of the policy and no other, says so in one event and in its
        /// answer, and changes nothing else.
        pub fn a_native_commit_that_ends_nothing<S: FixtureStore>() {
            let mut h = waiting::<S>("native");
            let before = states(&mut h);
            let session = session_of(&h, "alice");
            let lineage = |h: &Harness<S>| {
                let row = h.service.store().authority(&h.swarm).expect("read");
                row.expect("row").lineage_revision
            };
            let (revision, mark) = (lineage(&h), h.service.store().audit_mark());
            let r = commit(&mut h, 1, &["lead", "alice", "bob"]);
            assert!(r.events.is_empty(), "{:?}", r.events);
            let r = ok(&r);
            let keys: Vec<&String> = r.as_object().expect("object").keys().collect();
            assert_eq!(keys, ["policy_digest", "revision"]);
            assert_eq!(r["revision"], json!(2));
            assert_eq!(lineage(&h), revision);
            let added = h.service.store().audit_after(mark);
            let (kinds, details): (Vec<_>, Vec<_>) =
                added.iter().map(|e| (e.0.as_str(), e.2.as_str())).unzip();
            assert_eq!(kinds, ["operator.grant.consumed", "policy.committed"]);
            let digest = r["policy_digest"].as_str().expect("digest");
            let says = format!("{SWARM} revision 2 digest {digest}");
            assert!(details[1].starts_with(&says), "{details:?}");
            assert_eq!(states(&mut h), before);
            assert_eq!(session_of(&h, "alice"), session);
        }

        /// A commit on `native` takes the same from a removed member as one on `kernel`: her session
        /// and her open deliveries, of the others none.
        pub fn a_native_commit_takes_the_session_and_the_deliveries<S: FixtureStore>() {
            let mut h = waiting::<S>("native");
            let mut want = states(&mut h);
            for (_, state, unknown) in want.iter_mut().filter(|r| !r.0.starts_with("other")) {
                *unknown |= state != "queued";
                *state = if *unknown { "uncertain" } else { "expired" }.to_owned();
            }
            ok(&commit(&mut h, 1, &["lead", "bob"]));
            assert_eq!(states(&mut h), want);
            assert_eq!(session_of(&h, "alice"), None);
        }

        /// A member that is removed on a `native` Swarm and comes back is another one: nothing
        /// of her first session works.
        pub fn a_member_that_comes_back_on_native_has_no_session<S: FixtureStore>() {
            let mut h = harness::<S>("native");
            let old = session_of(&h, "alice").expect("session");
            let id = |s: &Value| s["session_id"].as_str().expect("id").parse().expect("id");
            let end = |h: &Harness<S>, s: &Value| {
                let row = h
                    .service
                    .store()
                    .session(&id(s))
                    .expect("read")
                    .expect("row");
                row.ended.map(|e| e.reason)
            };
            assert_eq!(end(&h, &old), None);
            ok(&commit(&mut h, 1, &["lead", "bob"]));
            assert_eq!(end(&h, &old), Some(SessionEndReason::Terminated));
            assert_eq!(session_of(&h, "alice"), None);
            ok(&commit(&mut h, 2, &["lead", "alice", "bob"]));
            assert_eq!(session_of(&h, "alice"), None);
            assert_eq!(end(&h, &old), Some(SessionEndReason::Terminated));
            let p = json!({"swarm_id": SWARM, "member_id": "alice", "operation_id": "again",
                "binding": {"kind": "paseo", "handle": "alice-2"}});
            // The host decides who runs her. The kernel takes no session of her there.
            assert_eq!(
                call(&mut h, "driver", "session.bind", &p).code(),
                Some("conflict")
            );
            assert_eq!(session_of(&h, "alice"), None);
            // Her first session sends nothing and says nothing about her.
            let p = json!({"swarm_id": SWARM, "from": old, "to": "lead", "thread_id": "t",
                "summary": "s", "body": "b", "idempotency_key": "late"});
            assert!(call(&mut h, "driver", "message.send", &p).ok().is_none());
        }

        /// One commit removes alice and names her child in the policy: the child and what
        /// is below it stay, the rest of her descendants end (SPEC §14.8).
        pub fn an_adopted_child_of_a_removed_member_stays<S: FixtureStore>() {
            let mut h = harness::<S>("kernel");
            spawn(&mut h, ALICE, "child");
            spawn(&mut h, ALICE, "other");
            for (parent, below) in [("child", "grandchild"), ("other", "nephew")] {
                let s = session_of(&h, parent).expect("session");
                spawn(&mut h, s["session_id"].as_str().expect("id"), below);
            }
            let kept = ["child", "grandchild"].map(|m| session_of(&h, m));
            for m in ["child", "grandchild", "other", "nephew"] {
                send(&mut h, LEAD, m, m);
            }
            commit_ending(&mut h, 1, &["lead", "bob", "child"], &["alice"]);
            assert_eq!(["child", "grandchild"].map(|m| session_of(&h, m)), kept);
            assert_eq!(["other", "nephew"].map(|m| session_of(&h, m)), [None, None]);
            let after = [
                row("child", "queued", false),
                row("grandchild", "queued", false),
                row("nephew", "expired", false),
                row("other", "expired", false),
            ];
            assert_eq!(states(&mut h), after);
            assert_eq!(lineage(&mut h), ["grandchild"]);
            let ended = (LineageState::Terminated, Some("parent_removed".to_owned()));
            assert_eq!(latest(&h, "other"), ended);
            assert_eq!(latest(&h, "nephew"), ended);
            ok(&send_as(&mut h, "child", "lead", "still"));
            ok(&send_as(&mut h, "grandchild", "lead", "still-below"));
        }

        /// A later commit that removes an adopted member ends it completely, with
        /// everything below it: no lineage generation comes back as `active`.
        pub fn an_adopted_member_is_removed_for_good<S: FixtureStore>() {
            let mut h = harness::<S>("kernel");
            spawn(&mut h, LEAD, "kid");
            commit_ending(&mut h, 1, &["lead", "alice", "bob", "kid"], &[]);
            let s = session_of(&h, "kid").expect("session");
            spawn(&mut h, s["session_id"].as_str().expect("id"), "below");
            send(&mut h, LEAD, "kid", "to-kid");
            send(&mut h, LEAD, "below", "to-below");
            commit_ending(&mut h, 2, &["lead", "alice", "bob"], &["kid"]);
            assert_eq!(lineage(&mut h), [""; 0]);
            let removed = (LineageState::Terminated, Some("removed".to_owned()));
            assert_eq!(latest(&h, "kid"), removed);
            let below = (LineageState::Terminated, Some("parent_removed".to_owned()));
            assert_eq!(latest(&h, "below"), below);
            assert_eq!(["kid", "below"].map(|m| session_of(&h, m)), [None, None]);
            let after = [
                row("to-below", "expired", false),
                row("to-kid", "expired", false),
            ];
            assert_eq!(states(&mut h), after);
            let p = json!({"swarm_id": SWARM, "from": {"session_id": LEAD, "epoch": 1},
                "to": "kid", "thread_id": "t", "summary": "s", "body": "b",
                "idempotency_key": "ghost"});
            let r = call(&mut h, "driver", "message.send", &p);
            assert_eq!(r.code(), Some("not_found"));
        }

        /// The same for a member that was adopted before it ever bound: its `create`
        /// ends, too.
        pub fn an_adopted_member_that_never_bound<S: FixtureStore>() {
            let mut h = harness::<S>("kernel");
            let p = spawn_params(LEAD, "kid");
            ok(&call(&mut h, "driver", "member.spawn", &p));
            commit_ending(&mut h, 1, &["lead", "alice", "bob", "kid"], &[]);
            commit_ending(&mut h, 2, &["lead", "alice", "bob"], &[]);
            let removed = (LineageState::Terminated, Some("removed".to_owned()));
            assert_eq!(latest(&h, "kid"), removed);
            let open = h.service.store().open_intents(&h.swarm).expect("read");
            assert!(open.is_empty(), "{open:?}");
        }

        /// A removal on `native` settles her deliveries and no other. The switch to `kernel` waits
        /// for those, and nothing is left for it to settle (§14.9).
        pub fn a_switch_waits_for_the_messages_that_a_removal_leaves<S: FixtureStore>() {
            let mut h = waiting::<S>("native");
            ok(&commit(&mut h, 1, &["lead", "bob"]));
            let wire: PolicyWire = serde_json::from_value(policy(&["lead", "bob"])).expect("wire");
            let none = manifest_digest(std::iter::empty()).expect("digest");
            let p = json!({"swarm_id": SWARM, "operation_id": "begin", "to": "kernel",
                "drain_timeout_ms": 60_000,
                "host": {"control_revision": 7, "worker_ref": "w",
                    "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}},
                "manifest_digest": none.as_str(), "manifest_count": 0,
                "placement": {"project_ref": "p", "workspace_ref": "w"},
                "import": [], "parentless_generated": [],
                "resulting_policy_digest": wire.digest().expect("digest").as_str(),
                "confirmed_differences": [], "drivers": [DRV], "last_native_seq": 41,
                "expected_mode_revision": 2, "expected_policy_revision": 2,
                "expected_lineage_revision": 0, "expected_placement_revision": 0,
                "expected_driver_epoch": 1});
            // `other` is of members that stay.
            let r = approved(&mut h, "paseo.swarm.mode.begin", &p, 7);
            let raw: Value = serde_json::from_slice(&r.raw).expect("json");
            let data = &raw["error"]["data"];
            assert_eq!(
                (&data["reason"], &data["count"]),
                (&json!("open_deliveries"), &json!(1))
            );
            let until = data["expires_at_ms"].as_u64().expect("time");
            h.clock.advance(until.checked_sub(NOW).expect("later"));
            h.tick().expect("tick");
            let begun = ok(&approved(&mut h, "paseo.swarm.mode.begin", &p, 8));
            let p = json!({"operation_id": "end", "transition_id": begun["transition_id"],
                "bindings": [{"member_id": "lead", "driver_id": DRV,
                    "binding": {"kind": "paseo", "handle": "lead"}}]});
            let done = ok(&call(&mut h, "operator", "paseo.swarm.mode.commit", &p));
            let over = ["expired", "uncertain"];
            let states = states(&mut h);
            assert!(
                states.iter().all(|r| over.contains(&r.1.as_str())),
                "{states:?}"
            );
            assert_eq!(done["settled"], json!([]));
        }
    }

    both!(
        an_adopted_child_of_a_removed_member_stays,
        an_adopted_member_is_removed_for_good,
        an_adopted_member_that_never_bound,
        a_switch_waits_for_the_messages_that_a_removal_leaves,
        a_removed_member_leaves_nothing_open,
        an_adopted_member_keeps_its_deliveries,
        a_removed_parent_and_its_child,
        a_native_commit_that_ends_nothing,
        a_native_commit_takes_the_session_and_the_deliveries,
        a_member_that_comes_back_on_native_has_no_session,
    );

    /// A commit that fails, at whichever step, changes no delivery.
    #[test]
    fn a_failed_commit_settles_nothing() {
        for point in [
            points::POLICY_AFTER_CAS,
            points::LIFECYCLE_AFTER_ROWS,
            points::LIFECYCLE_AFTER_DELIVERIES,
            points::LIFECYCLE_COMMIT,
        ] {
            let mut h = waiting::<SqliteStore>("kernel");
            let before = states(&mut h);
            h.faults.arm(point, 1);
            let r = commit(&mut h, 1, &["lead", "bob"]);
            assert!(r.ok().is_none(), "{point}");
            assert!(r.events.is_empty(), "{point}: {:?}", r.events);
            assert_eq!(states(&mut h), before, "{point}");
        }
        // A policy that somebody else committed in between.
        let mut h = waiting::<SqliteStore>("kernel");
        let before = states(&mut h);
        assert_eq!(commit(&mut h, 2, &["lead", "bob"]).code(), Some("conflict"));
        assert_eq!(states(&mut h), before);
    }
}
