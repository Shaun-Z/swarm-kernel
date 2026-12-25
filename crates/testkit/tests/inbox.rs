//! `message.inbox` (SPEC §15.9): what a session's member still has to handle. On both
//! stores and without Paseo. Crashes and races with another process are in
//! `chain_fence.rs` and in the store's `inbox_failures.rs`.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_core::delivery::{DeliveryState, DeliveryStatus};
    use swarm_kernel_core::ids::DeliveryId;
    use swarm_kernel_core::traits::DeliveryRecord;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_server::event::Event;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, NODE, Response, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OTHER: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const MEMBERS: [&str; 3] = ["alice", "bob", "carol"];
    const NOW: u64 = 1_700_000_000_000;
    const HOUR: u64 = 3_600_000;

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
        unhandled_messages_are_listed_in_order => listed;
        nothing_of_others_is_listed => others;
        params_outside_the_schema_change_nothing => shapes;
        only_sessions_have_an_inbox => roles;
        a_listing_marks_each_delivery_once => marks;
        a_thread_is_listed_without_touching_the_rest => threads;
        pages_continue_where_they_ended => pages;
        a_cursor_belongs_to_its_credential_and_params => cursors;
        a_cursor_outlives_its_message => pruned;
        a_message_admitted_later_is_on_a_later_page => later;
        no_page_exceeds_the_frame => sizes;
        what_can_never_be_shown_blocks_nothing => oversized;
        an_admitted_message_can_always_be_listed => admitted;
        a_passed_deadline_is_left_to_the_timer => deadlines;
        a_revocation_before_the_first_look_expires => revoked;
        a_listing_wakes_no_driver_and_leases_nothing => push;
        a_drain_keeps_its_manifest => drain;
        a_hint_follows_every_queued_message => hinted;
        a_hint_waits_for_no_driver => held;
        a_stranded_delivery_says_so => marked;
    }

    fn seq(n: u64) -> Value {
        json!({"swarm_id": SWARM, "origin_node": NODE, "origin_seq": n})
    }

    fn dlv(n: u64) -> String {
        format!("dlv_0{n}23456789ABCDEFGHJKMNPQRS")
    }

    fn sess(member: &str) -> String {
        let n = MEMBERS.iter().position(|m| *m == member).unwrap();
        format!("sess_{n}123456789ABCDEFGHJKMNPQRS")
    }

    /// Message `n` from alice to `to`, and its delivery in `state` with `extra` fields;
    /// it was leased when its state needs that.
    fn add(f: &mut Value, n: u64, to: &str, state: &str, extra: &Value) {
        let leased = u64::from(state != "queued");
        let mut d = json!({"message_id": seq(n), "delivery_id": dlv(n), "state": state,
            "lease_epoch": leased, "lease_open": leased == 1 && state != "consumed",
            "expires_at_utc_ms": NOW + HOUR});
        if leased == 1 {
            d["lease_holder"] = json!("driver");
        }
        for (k, v) in extra.as_object().unwrap() {
            d[k] = v.clone();
        }
        let from = if to == "alice" { "carol" } else { "alice" };
        f["messages"]
            .as_array_mut()
            .unwrap()
            .push(json!({"message_id": seq(n),
            "from_member_id": from, "to_member_id": to, "thread_id": "t",
            "summary": "s", "body": "b", "admitted_at_utc_ms": NOW}));
        f["deliveries"].as_array_mut().unwrap().push(d);
    }

    fn fixture() -> Value {
        let sessions: Vec<Value> = MEMBERS
            .iter()
            .map(|m| {
                json!({"session_id": sess(m), "member_id": m, "driver_id": DRV,
                "epoch": 1})
            })
            .collect();
        let members: Vec<Value> = MEMBERS
            .iter()
            .map(|m| json!({"member_id": m, "role_id": "w", "provider": "codex"}))
            .collect();
        json!({
            "clock": {"now_utc_ms": NOW},
            "policy": policy(&members),
            "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM], "capabilities": ["ext.paseo"]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle", "availability"]}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": sessions, "messages": [], "deliveries": [], "grants": []
        })
    }

    fn policy(members: &[Value]) -> Value {
        json!({"format": 1, "orchestrator_member_id": "carol",
            "roles": [{"role_id": "w",
                "grants": [{"capability": "team.message", "scope": "*"}]}],
            "members": members,
            "concurrency": {"per_provider": {"codex": 4}, "expiry_minutes": 30}})
    }

    /// As [`fixture`], and the senders lost the grant to write to bob.
    fn revoking() -> Value {
        let mut f = fixture();
        f["policy"]["roles"][0]["grants"] = json!([{"capability": "swarm.spawn"}]);
        f
    }

    fn harness<S: FixtureStore>(f: &Value) -> Harness<S> {
        let mut h = authority_harness::<S>(f).unwrap();
        let p = json!({"swarm_id": SWARM, "worker_generation": 1,
            "binding_kinds": ["paseo"], "operation_id": "attach"});
        ok(&call(&mut h, "driver", "driver.attach", &p));
        h
    }

    fn call<S: FixtureStore>(h: &mut Harness<S>, who: &str, method: &str, p: &Value) -> Response {
        let c = h
            .caller(who)
            .unwrap()
            .on(ConnectionId(u64::from(who == "driver")));
        h.call_at(&c, "0.4".parse().unwrap(), method, p)
    }

    #[track_caller]
    fn ok(r: &Response) -> Value {
        let result = r.ok();
        assert!(result.is_some(), "{}", String::from_utf8_lossy(&r.raw));
        Value::Object(result.unwrap().clone())
    }

    /// A new credential of bob, with the ceiling that allows nothing it could do.
    fn bob<S: FixtureStore>(h: &mut Harness<S>) -> Caller {
        let p = json!({"swarm_id": SWARM, "ceiling": [],
            "session": {"session_id": sess("bob"), "epoch": 1}});
        let issued = ok(&call(h, "driver", "session.credential.issue", &p));
        let id = issued["credential_id"].as_str().unwrap().parse().unwrap();
        let mut bob = Caller::session(id, SWARM.parse().unwrap()).on(ConnectionId(9));
        bob.credential_epoch = Some(1);
        bob
    }

    fn try_ack<S: FixtureStore>(h: &mut Harness<S>, who: &Caller, ids: &[Value]) -> Response {
        let p = json!({"message_ids": ids});
        h.call_at(who, "0.4".parse().unwrap(), "message.ack", &p)
    }

    /// The results of `message.ack` for messages `ns`, which it names in their order.
    #[track_caller]
    fn ack<S: FixtureStore>(h: &mut Harness<S>, who: &Caller, ns: &[u64]) -> Vec<String> {
        let ids: Vec<Value> = ns.iter().map(|n| seq(*n)).collect();
        let r = ok(&try_ack(h, who, &ids));
        let results = r["results"].as_array().unwrap();
        let named: Vec<Value> = results.iter().map(|r| r["message_id"].clone()).collect();
        assert_eq!(named, ids);
        results
            .iter()
            .map(|r| r["result"].as_str().unwrap().to_owned())
            .collect()
    }

    fn stored<S: FixtureStore>(h: &Harness<S>, n: u64) -> DeliveryRecord {
        let id = dlv(n).parse().unwrap();
        h.service.store().delivery(&id).unwrap().unwrap()
    }

    fn state<S: FixtureStore>(h: &Harness<S>, n: u64) -> (DeliveryState, bool) {
        let DeliveryStatus {
            state,
            outcome_unknown,
        } = stored(h, n).status;
        (state, outcome_unknown)
    }

    /// The audit events of delivery `n` of these kinds.
    fn audits<S: FixtureStore>(h: &Harness<S>, n: u64) -> Vec<String> {
        let id = Some(dlv(n).parse().unwrap());
        let all = h.service.store().audit_view();
        all.into_iter()
            .filter(|a| a.2 == id)
            .map(|a| a.3.to_owned())
            .collect()
    }

    fn lease<S: FixtureStore>(h: &mut Harness<S>) -> Vec<String> {
        ok(&call(h, "driver", "driver.lease", &json!({"max": 8})))["leases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["delivery_id"].as_str().unwrap().to_owned())
            .collect()
    }

    /// The states that `message.state` events of `events` name.
    fn announced(events: &[Event]) -> Vec<(String, String)> {
        events
            .iter()
            .filter_map(|e| match e {
                Event::MessageState { params, .. } => Some((
                    params.delivery_id.to_string(),
                    format!("{:?}", params.state),
                )),
                _ => None,
            })
            .collect()
    }

    fn try_inbox<S: FixtureStore>(h: &mut Harness<S>, who: &Caller, p: &Value) -> Response {
        h.call_at(who, "0.4".parse().unwrap(), "message.inbox", p)
    }

    #[track_caller]
    fn inbox<S: FixtureStore>(h: &mut Harness<S>, who: &Caller, p: &Value) -> Value {
        ok(&try_inbox(h, who, p))
    }

    /// The sequence numbers a result lists.
    fn numbers(r: &Value) -> Vec<u64> {
        r["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["message"]["message_id"]["origin_seq"].as_u64().unwrap())
            .collect()
    }

    /// Every page from the first to the last, for `p`.
    fn all_pages<S: FixtureStore>(h: &mut Harness<S>, who: &Caller, p: &Value) -> Vec<Vec<u64>> {
        let mut p = p.clone();
        let mut pages = Vec::new();
        loop {
            let r = inbox(h, who, &p);
            pages.push(numbers(&r));
            assert!(pages.len() < 100);
            match r.get("next_cursor") {
                Some(c) => p["cursor"] = c.clone(),
                None => return pages,
            }
        }
    }

    fn history<S: FixtureStore>(h: &mut Harness<S>, who: &Caller) -> Vec<u64> {
        let p = json!({"swarm_id": SWARM});
        let r = ok(&h.call_at(who, "0.4".parse().unwrap(), "message.list", &p));
        let list = r["messages"].as_array().unwrap();
        list.iter()
            .map(|m| m["message_id"]["origin_seq"].as_u64().unwrap())
            .collect()
    }

    fn listed<S: FixtureStore>() {
        let mut f = fixture();
        let states = [
            "queued",
            "dispatching",
            "consumed",
            "handed_off",
            "failed",
            "uncertain",
            "expired",
        ];
        for (n, s) in (1..).zip(states) {
            add(&mut f, n, "bob", s, &json!({}));
        }
        f["messages"][0]["thread_title"] = json!("title");
        f["messages"][0]["reply_to"] = seq(4);
        f["messages"][0]["tag"] = json!("task");
        let mut h = harness::<S>(&f);
        let who = bob(&mut h);
        let r = inbox(&mut h, &who, &json!({}));
        assert_eq!(numbers(&r), [1, 2, 4, 6]);
        assert!(r.get("next_cursor").is_none());
        assert_eq!(r["as_of"]["read_at_ms"], NOW);
        // A session never has the echo of the extension (SPEC §15.12).
        assert!(r["as_of"].get("mode_revision").is_none());
        for (i, s) in ["queued", "dispatching", "handed_off", "uncertain"]
            .iter()
            .enumerate()
        {
            let item = &r["items"][i];
            assert_eq!(item["delivery_state"], *s);
            assert_eq!(item["message"]["delivery"]["state"], *s);
            assert_eq!(item["expires_at_ms"], NOW + HOUR);
            assert_eq!(item.as_object().unwrap().len(), 3);
        }
        assert_eq!(
            r["items"][0]["message"],
            json!({"message_id": seq(1), "from_member_id": "alice", "to_member_id": "bob",
                "thread_id": "t", "thread_title": "title", "reply_to": seq(4),
                "summary": "s", "tag": "task", "body": "b", "admitted_at_ms": NOW,
                "delivery": {"delivery_id": dlv(1), "state": "queued",
                    "outcome_unknown": false, "expires_at_ms": NOW + HOUR},
                "sender_auth": "driver"})
        );

        // One that a session sent names its credential.
        let p = json!({"swarm_id": SWARM,
            "session": {"session_id": sess("alice"), "epoch": 1}});
        let issued = ok(&call(&mut h, "driver", "session.credential.issue", &p));
        let id = issued["credential_id"].clone();
        let mut alice = Caller::session(
            id.as_str().unwrap().parse().unwrap(),
            SWARM.parse().unwrap(),
        )
        .on(ConnectionId(8));
        alice.credential_epoch = Some(1);
        let p = json!({"to": "bob",
            "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": "k"});
        let sent = ok(&h.call_at(&alice, "0.4".parse().unwrap(), "message.send", &p));
        let r = inbox(&mut h, &who, &json!({}));
        let last = &r["items"][4]["message"];
        assert_eq!(last["message_id"], sent["message_id"]);
        assert_eq!(last["sender_auth"], "session");
        assert_eq!(last["credential_id"], id);
    }

    /// Not another member's, the member's own, or another Swarm's.
    fn others<S: FixtureStore>() {
        let mut f = fixture();
        add(&mut f, 1, "carol", "queued", &json!({}));
        add(&mut f, 2, "alice", "handed_off", &json!({}));
        f["messages"][1]["from_member_id"] = json!("bob");
        add(&mut f, 3, "bob", "queued", &json!({}));
        for rows in ["messages", "deliveries"] {
            f[rows][2]["message_id"]["swarm_id"] = json!(OTHER);
        }
        f["authority"][OTHER] = f["authority"][SWARM].clone();
        f["principals"]["operator"]["scopes"] = json!([SWARM, OTHER]);
        let mut h = harness::<S>(&f);
        let who = bob(&mut h);
        assert_eq!(inbox(&mut h, &who, &json!({}))["items"], json!([]));
        for n in [1, 2, 3] {
            assert!(audits(&h, n).is_empty() && !stored(&h, n).exposed || n == 2);
        }
    }

    fn shapes<S: FixtureStore>() {
        let mut f = fixture();
        add(&mut f, 1, "bob", "queued", &json!({}));
        let mut h = harness::<S>(&f);
        let who = bob(&mut h);
        for p in [
            json!({"limit": 0}),
            json!({"limit": 201}),
            json!({"limit": 256}),
            json!({"limit": null}),
            json!({"cursor": null}),
            json!({"cursor": ""}),
            json!({"cursor": "AAAA"}),
            json!({"thread_id": null}),
            json!({"swarm_id": SWARM}),
            json!({"member_id": "bob"}),
            json!({"session": {"session_id": sess("bob"), "epoch": 1}}),
        ] {
            let r = try_inbox(&mut h, &who, &p);
            assert_eq!(r.code(), Some("invalid_params"), "{p}");
        }
        assert!(!stored(&h, 1).exposed);
        for limit in [1, 200] {
            let r = inbox(&mut h, &who, &json!({"limit": limit}));
            assert_eq!(numbers(&r), [1]);
        }
    }

    fn roles<S: FixtureStore>() {
        let mut f = fixture();
        add(&mut f, 1, "bob", "queued", &json!({}));
        let mut h = harness::<S>(&f);
        for who in ["driver", "operator"] {
            let r = call(&mut h, who, "message.inbox", &json!({}));
            assert_eq!(r.code(), Some("forbidden"), "{who}");
        }
        assert!(!stored(&h, 1).exposed);
    }

    /// Nothing else about the delivery changes, and the message enters the history.
    fn marks<S: FixtureStore>() {
        let mut f = fixture();
        add(&mut f, 1, "bob", "queued", &json!({}));
        add(&mut f, 2, "bob", "handed_off", &json!({"exposed": true}));
        let mut h = harness::<S>(&f);
        let who = bob(&mut h);
        let before = stored(&h, 1);
        assert!(!before.exposed);
        assert_eq!(history(&mut h, &who), [2]);
        for _ in 0..2 {
            let r = try_inbox(&mut h, &who, &json!({}));
            assert_eq!(numbers(&ok(&r)), [1, 2]);
            assert!(r.events.is_empty(), "{:?}", r.events);
            let mut marked = before.clone();
            marked.exposed = true;
            assert_eq!(stored(&h, 1), marked);
            assert_eq!(audits(&h, 1), ["message.exposed"]);
            assert_eq!(audits(&h, 2), [""; 0]);
        }
        let detail = format!(
            "{} session {} epoch 1",
            who.credential_id().unwrap(),
            sess("bob")
        );
        let details = format!("{:?}", h.service.store().audit_details());
        assert_eq!(details.matches(&detail).count(), 1, "{details}");
        assert_eq!(history(&mut h, &who).len(), 2);
        assert_eq!(ack(&mut h, &who, &[1]), ["consumed"]);
        assert_eq!(numbers(&inbox(&mut h, &who, &json!({}))), [2]);
    }

    /// The other threads are neither marked nor settled.
    fn threads<S: FixtureStore>() {
        let mut f = revoking();
        for n in 1..=4 {
            let state = if n == 4 { "handed_off" } else { "queued" };
            add(&mut f, n, "bob", state, &json!({}));
        }
        for (i, t) in ["a", "b", "a", "b"].iter().enumerate() {
            f["messages"][i]["thread_id"] = json!(t);
        }
        let mut h = harness::<S>(&f);
        let who = bob(&mut h);
        let r = inbox(&mut h, &who, &json!({"thread_id": "b"}));
        assert_eq!(numbers(&r), [4]);
        assert_eq!(state(&h, 2).0, DeliveryState::Expired);
        for n in [1, 3] {
            assert_eq!(state(&h, n).0, DeliveryState::Queued);
            assert!(!stored(&h, n).exposed && audits(&h, n).is_empty());
        }
        let r = inbox(&mut h, &who, &json!({"thread_id": "c"}));
        assert_eq!(r["items"], json!([]));
    }

    /// Only what a page lists is marked. More messages than one read of the store takes.
    fn pages<S: FixtureStore>() {
        let mut f = fixture();
        for n in 1..=9 {
            add(&mut f, n, "bob", "queued", &json!({}));
        }
        let mut h = harness::<S>(&f);
        let who = bob(&mut h);
        let p = json!({"limit": 4});
        assert_eq!(numbers(&inbox(&mut h, &who, &p)), [1, 2, 3, 4]);
        assert!(stored(&h, 4).exposed && !stored(&h, 5).exposed);
        let pages = all_pages(&mut h, &who, &p);
        assert_eq!(pages, [vec![1, 2, 3, 4], vec![5, 6, 7, 8], vec![9]]);
        // A full last page has no successor.
        let pages = all_pages(&mut h, &who, &json!({"limit": 3}));
        assert_eq!(pages.len(), 3);

        let mut h = harness::<S>(&many(60));
        let who = bob(&mut h);
        let r = inbox(&mut h, &who, &json!({}));
        assert_eq!(numbers(&r), (1..=50).collect::<Vec<_>>());
        let pages = all_pages(&mut h, &who, &json!({"limit": 25}));
        assert_eq!(pages.concat(), (1..=60).collect::<Vec<_>>());
        assert_eq!(pages.len(), 3);
        let pages = all_pages(&mut h, &who, &json!({"limit": 200}));
        assert_eq!(pages, [(1..=60).collect::<Vec<_>>()]);
    }

    /// `count` queued messages to bob.
    fn many(count: u64) -> Value {
        let mut f = fixture();
        for n in 1..=count {
            add(&mut f, n, "bob", "queued", &json!({}));
            let id = DeliveryId::from_u128(u128::from(n)).to_string();
            let d = f["deliveries"].as_array_mut().unwrap().last_mut();
            d.unwrap()["delivery_id"] = json!(id);
        }
        f
    }

    fn cursors<S: FixtureStore>() {
        let mut f = fixture();
        for n in 1..=3 {
            add(&mut f, n, "bob", "queued", &json!({}));
        }
        let mut h = harness::<S>(&f);
        let (who, second) = (bob(&mut h), bob(&mut h));
        let first = inbox(&mut h, &who, &json!({"limit": 1}));
        let at = first["next_cursor"].clone();
        for (caller, p) in [
            (&second, json!({"limit": 1, "cursor": at})),
            (&who, json!({"limit": 2, "cursor": at})),
            (&who, json!({"cursor": at})),
            (&who, json!({"limit": 1, "thread_id": "t", "cursor": at})),
        ] {
            let r = try_inbox(&mut h, caller, &p);
            assert_eq!(r.code(), Some("invalid_params"), "{p}");
        }
        let p = json!({"swarm_id": SWARM, "limit": 1, "cursor": at});
        let r = h.call_at(&who, "0.4".parse().unwrap(), "message.list", &p);
        assert_eq!(r.code(), Some("invalid_params"));
        assert!(!stored(&h, 2).exposed);
        // Also when the message it names is handled by now.
        assert_eq!(ack(&mut h, &who, &[1]), ["consumed"]);
        let r = inbox(&mut h, &who, &json!({"limit": 1, "cursor": at}));
        assert_eq!(numbers(&r), [2]);
    }

    /// Retention removes the message a cursor names. The next page leaves out nothing that
    /// follows it and repeats nothing before it.
    fn pruned<S: FixtureStore>() {
        let mut f = fixture();
        let far = json!({"expires_at_utc_ms": NOW + 100 * HOUR});
        for n in 1..=3 {
            add(&mut f, n, "bob", "queued", &far);
        }
        let mut h = harness::<S>(&f);
        let who = bob(&mut h);
        let first = inbox(&mut h, &who, &json!({"limit": 2}));
        assert_eq!(ack(&mut h, &who, &[2]), ["consumed"]);
        let mut h = h
            .restart_with(|c| {
                c.retention_ms = Some(HOUR);
                c.idempotency_window_ms = HOUR;
            })
            .unwrap();
        for _ in 0..3 {
            h.clock.advance(2 * HOUR);
            h.tick().unwrap();
        }
        let gone = h.service.store().delivery(&dlv(2).parse().unwrap());
        assert_eq!(gone.unwrap(), None);
        let p = json!({"limit": 2, "cursor": first["next_cursor"]});
        assert_eq!(all_pages(&mut h, &who, &p), [[3]]);
    }

    fn later<S: FixtureStore>() {
        let mut f = fixture();
        for n in 1..=2 {
            add(&mut f, n, "bob", "handed_off", &json!({}));
        }
        let mut h = harness::<S>(&f);
        let who = bob(&mut h);
        let first = inbox(&mut h, &who, &json!({"limit": 1}));
        send(&mut h, "k", "b").unwrap();
        let p = json!({"limit": 1, "cursor": first["next_cursor"]});
        assert_eq!(all_pages(&mut h, &who, &p), [vec![2], vec![3]]);
    }

    /// A message from alice to bob, or the error code.
    fn send<S: FixtureStore>(h: &mut Harness<S>, key: &str, body: &str) -> Result<(), String> {
        let p = json!({"swarm_id": SWARM, "to": "bob",
            "from": {"session_id": sess("alice"), "epoch": 1}, "thread_id": "t",
            "summary": "s", "body": body, "idempotency_key": key});
        let r = call(h, "driver", "message.send", &p);
        r.code().map_or(Ok(()), |c| Err(c.to_owned()))
    }

    fn sizes<S: FixtureStore>() {
        let mut f = fixture();
        for n in 1..=8 {
            add(&mut f, n, "bob", "queued", &json!({}));
            let len = [1, 998, 1_995, 2_992, 3_989, 4_986, 5_983, 980]
                [usize::try_from(n).unwrap().saturating_sub(1)];
            f["messages"].as_array_mut().unwrap().last_mut().unwrap()["body"] =
                json!("x".repeat(len));
        }
        let mut h = harness::<S>(&f);
        let who = bob(&mut h);
        for max_frame in (16_384..18_000).step_by(37) {
            h = h.restart_with(|c| c.max_frame = max_frame).unwrap();
            let mut p = json!({});
            let mut seen = Vec::new();
            loop {
                let r = try_inbox(&mut h, &who, &p);
                assert!(r.raw.len() <= max_frame, "{} of {max_frame}", r.raw.len());
                let r = ok(&r);
                assert!(!numbers(&r).is_empty());
                seen.extend(numbers(&r));
                match r.get("next_cursor") {
                    Some(c) => p["cursor"] = c.clone(),
                    None => break,
                }
            }
            assert_eq!(seen, (1..=8).collect::<Vec<_>>(), "{max_frame}");
        }
    }

    /// Admitted before `max_frame` was lowered. It is not marked, the operator's log says
    /// so, and it can still be acknowledged.
    fn oversized<S: FixtureStore>() {
        let mut f = fixture();
        for n in 1..=3 {
            add(&mut f, n, "bob", "queued", &json!({}));
        }
        f["messages"][0]["body"] = json!("x".repeat(17_000));
        f["messages"][2]["body"] = json!("x".repeat(17_000));
        f["config"] = json!({"max_frame": 16_384});
        let mut h = harness::<S>(&f);
        let who = bob(&mut h);
        let p = json!({"limit": 1});
        let r = h.call_at(&who, "0.4".parse().unwrap(), "message.inbox", &p);
        assert_eq!(numbers(&ok(&r)), [2]);
        assert!(ok(&r).get("next_cursor").is_none());
        for n in [1, 3] {
            assert!(!stored(&h, n).exposed && audits(&h, n).is_empty());
        }
        assert_eq!(ack(&mut h, &who, &[1]), ["consumed"]);
        assert_eq!(numbers(&inbox(&mut h, &who, &p)), [2]);
    }

    /// SPEC §15.9: `message.send` refuses what the inbox could not show alone.
    fn admitted<S: FixtureStore>() {
        // The second takes six bytes for one.
        for (unit, least) in [("x", 13_000), ("\u{1}", 2_100)] {
            let mut f = fixture();
            f["config"] = json!({"max_frame": 16_384});
            let mut h = harness::<S>(&f);
            let who = bob(&mut h);
            let (mut low, mut high) = (1, 16_384);
            while usize::abs_diff(high, low) > 1 {
                let mid = usize::midpoint(low, high);
                let key = format!("k{mid}");
                match send(&mut h, &key, &unit.repeat(mid)) {
                    Ok(()) => {
                        low = mid;
                        let r = try_inbox(&mut h, &who, &json!({}));
                        assert!(r.raw.len() <= 16_384, "{}", r.raw.len());
                        let r = ok(&r);
                        let n = r["items"][0]["message"]["message_id"]["origin_seq"].as_u64();
                        assert_eq!(numbers(&r).len(), 1, "{mid}");
                        assert_eq!(ack(&mut h, &who, &[n.unwrap()]), ["consumed"]);
                    }
                    Err(code) => {
                        assert_eq!(code, "invalid_params", "{mid}");
                        high = mid;
                    }
                }
            }
            assert!(low > least, "{low}");
        }
    }

    fn deadlines<S: FixtureStore>() {
        let mut f = fixture();
        let past = |mut v: Value| {
            v["expires_at_utc_ms"] = json!(NOW + 1_000);
            v
        };
        add(&mut f, 1, "bob", "queued", &past(json!({})));
        add(&mut f, 2, "bob", "dispatching", &past(json!({})));
        add(&mut f, 3, "bob", "handed_off", &past(json!({})));
        let unknown = json!({"outcome_unknown": true});
        add(&mut f, 4, "bob", "uncertain", &past(unknown));
        let mark = json!({"outcome_unknown": true, "stranded": true});
        add(&mut f, 5, "bob", "uncertain", &past(mark));
        let mut h = harness::<S>(&f);
        let who = bob(&mut h);
        h.clock.advance(1_000);
        let r = try_inbox(&mut h, &who, &json!({}));
        assert_eq!(numbers(&ok(&r)), [2, 3, 4]);
        assert!(r.events.is_empty());
        assert_eq!(state(&h, 1).0, DeliveryState::Queued);
        assert_eq!(state(&h, 5).0, DeliveryState::Uncertain);
        assert!(!stored(&h, 1).exposed && audits(&h, 1).is_empty());
        h.tick().unwrap();
        assert_eq!(state(&h, 1).0, DeliveryState::Expired);
        assert_eq!(state(&h, 5).0, DeliveryState::Expired);

        let mut h = harness::<S>(&f);
        let who = bob(&mut h);
        h.clock.advance(999);
        assert_eq!(numbers(&inbox(&mut h, &who, &json!({}))), [1, 2, 3, 4, 5]);
    }

    /// Everything `queued` is checked, shown before or not. The rest was handed over.
    fn revoked<S: FixtureStore>() {
        let mut f = revoking();
        add(&mut f, 1, "bob", "queued", &json!({}));
        add(&mut f, 2, "bob", "queued", &json!({"exposed": true}));
        let bound = json!({"lease_epoch": 1, "lease_holder": "driver",
            "outcome_unknown": true, "exposed": true});
        add(&mut f, 3, "bob", "queued", &bound);
        for (n, s) in (4..).zip(["dispatching", "handed_off", "uncertain"]) {
            add(&mut f, n, "bob", s, &json!({}));
        }
        let mut h = harness::<S>(&f);
        let who = bob(&mut h);
        let r = try_inbox(&mut h, &who, &json!({}));
        // The third is uncertain from this call on; the next one lists it.
        assert_eq!(numbers(&ok(&r)), [4, 5, 6]);
        let told = [(1, "Expired"), (2, "Expired"), (3, "Uncertain")];
        let told = told.map(|(n, s)| (dlv(n), s.to_owned()));
        assert_eq!(announced(&r.events), told);
        assert_eq!(state(&h, 1), (DeliveryState::Expired, false));
        assert_eq!(state(&h, 2), (DeliveryState::Expired, false));
        assert_eq!(state(&h, 3), (DeliveryState::Uncertain, true));
        assert!(!stored(&h, 1).exposed);
        for n in 1..=3 {
            assert_eq!(audits(&h, n), ["delivery.authorization_lost"]);
        }
        // The body of what was never shown stays out of the history.
        assert!(!history(&mut h, &who).contains(&1));
        assert!(history(&mut h, &who).contains(&2));
        let r = try_inbox(&mut h, &who, &json!({}));
        assert_eq!(numbers(&ok(&r)), [3, 4, 5, 6]);
        assert!(r.events.is_empty());
    }

    /// Listing is not leasing: the driver can still push, in the order of the pair.
    fn push<S: FixtureStore>() {
        let mut f = fixture();
        add(&mut f, 1, "bob", "queued", &json!({}));
        add(&mut f, 2, "bob", "queued", &json!({}));
        let mut h = harness::<S>(&f);
        let who = bob(&mut h);
        assert_eq!(numbers(&inbox(&mut h, &who, &json!({}))), [1, 2]);
        assert_eq!(ack(&mut h, &who, &[1]), ["consumed"]);
        assert_eq!(lease(&mut h), [dlv(2)]);
        let r = inbox(&mut h, &who, &json!({}));
        assert_eq!(r["items"][0]["delivery_state"], "dispatching");
    }

    /// The members that `inbox.available` events of `events` are for.
    fn hints(events: &[Event]) -> Vec<String> {
        let mut all = Vec::new();
        for e in events {
            if let Event::InboxAvailable { swarm, member } = e {
                assert_eq!(swarm.to_string(), SWARM);
                all.push(member.to_string());
            }
        }
        all
    }

    fn sending(key: &str) -> Value {
        json!({"swarm_id": SWARM, "to": "bob",
            "from": {"session_id": sess("alice"), "epoch": 1}, "thread_id": "t",
            "summary": "s", "body": "b", "idempotency_key": key})
    }

    /// SPEC §15.9 "Events": at admission and at every return to `queued`, at most once in
    /// 100 ms, and never for another change.
    fn hinted<S: FixtureStore>() {
        let mut h = harness::<S>(&fixture());
        let who = bob(&mut h);
        let send = |h: &mut Harness<S>, key: &str| {
            let r = call(h, "driver", "message.send", &sending(key));
            ok(&r);
            hints(&r.events)
        };
        assert_eq!(send(&mut h, "a"), ["bob"]);
        // A repeated request admits nothing.
        h.clock.advance(100);
        assert!(send(&mut h, "a").is_empty());
        assert!(hints(&h.tick().unwrap()).is_empty());
        // Two more inside one interval: one now, one when it has passed.
        assert_eq!(send(&mut h, "b"), ["bob"]);
        assert!(send(&mut h, "c").is_empty());
        h.clock.advance(99);
        assert!(hints(&h.tick().unwrap()).is_empty());
        h.clock.advance(1);
        assert_eq!(hints(&h.tick().unwrap()), ["bob"]);
        h.clock.advance(1_000);
        assert!(hints(&h.tick().unwrap()).is_empty());

        // Neither a lease, a handoff, a listing nor an acknowledgement is a new message.
        let mut others = Vec::new();
        let r = call(&mut h, "driver", "driver.lease", &json!({"max": 1}));
        let leased = ok(&r)["leases"][0].clone();
        others.extend(hints(&r.events));
        let report = |outcome: Value| {
            json!({"delivery_id": leased["delivery_id"], "lease_epoch": leased["lease_epoch"],
                "outcome": outcome})
        };
        let r = try_inbox(&mut h, &who, &json!({}));
        let second = ok(&r)["items"][1]["message"]["message_id"].clone();
        others.extend(hints(&r.events));
        others.extend(hints(&try_ack(&mut h, &who, &[second]).events));
        assert!(others.is_empty(), "{others:?}");
        // A refused delivery that returns to `queued` is one again.
        let p = report(json!({"kind": "refused", "reason": "provider_unavailable",
            "retryable": true}));
        let r = call(&mut h, "driver", "driver.report", &p);
        assert_eq!(ok(&r)["state"], "queued");
        assert_eq!(hints(&r.events), ["bob"]);
    }

    /// Lead #420 point 6: what holds back a push holds back no hint.
    fn held<S: FixtureStore>() {
        for state in ["available", "unavailable", "probing"] {
            let mut f = fixture();
            if state != "available" {
                f["availability"] = json!({"bob": {"state": state}});
            }
            let mut h = harness::<S>(&f);
            h.clock.advance(1_000);
            h.tick().unwrap();
            let r = call(&mut h, "driver", "message.send", &sending("a"));
            ok(&r);
            assert_eq!(hints(&r.events), ["bob"], "{state}");
            let pushed = |e: &Event| matches!(e, Event::DeliveryAvailable { .. });
            if state == "unavailable" {
                assert!(!r.events.iter().any(pushed));
            }
        }
    }

    /// The hint of a delivery whose committed change could not be read back. Only the
    /// SQLite store can fail a read.
    #[test]
    fn a_missed_hint_is_sent_once() {
        use swarm_kernel_store::points;
        let mut f = fixture();
        add(&mut f, 1, "bob", "queued", &json!({}));
        let mut h = harness::<SqliteStore>(&f);
        let leased = ok(&call(&mut h, "driver", "driver.lease", &json!({"max": 1})));
        let lease = &leased["leases"][0];
        h.clock.advance(1_000);
        h.tick().unwrap();
        h.faults.arm_after(points::APPLY_COMMIT, points::READ);
        let p = json!({"delivery_id": lease["delivery_id"],
            "lease_epoch": lease["lease_epoch"], "outcome": {"kind": "refused",
                "reason": "provider_unavailable", "retryable": true}});
        let r = call(&mut h, "driver", "driver.report", &p);
        assert!(hints(&r.events).is_empty());
        assert!(hints(&h.tick().unwrap()).is_empty());
        h.faults.disarm(points::READ);
        assert_eq!(state(&h, 1).0, DeliveryState::Queued);
        let mut all = Vec::new();
        for _ in 0..3 {
            h.clock.advance(1_000);
            all.extend(hints(&h.tick().unwrap()));
        }
        assert_eq!(all, ["bob"]);
    }

    /// SPEC §15.9 "The stranded mark on the wire", listed and in its event.
    fn marked<S: FixtureStore>() {
        let mut f = fixture();
        let mark = json!({"outcome_unknown": true, "stranded": true});
        add(&mut f, 1, "bob", "uncertain", &mark);
        add(
            &mut f,
            2,
            "bob",
            "uncertain",
            &json!({"outcome_unknown": true}),
        );
        let mut h = harness::<S>(&f);
        let who = bob(&mut h);
        let r = inbox(&mut h, &who, &json!({}));
        let delivery = |i: usize| r["items"][i]["message"]["delivery"].clone();
        assert_eq!(delivery(0)["stranded"], true);
        assert!(delivery(1).get("stranded").is_none(), "{r}");
        // Also in the terminal state.
        let events = try_ack(&mut h, &who, &[seq(1), seq(2)]).events;
        let marks: Vec<(String, bool)> = events
            .iter()
            .filter_map(|e| match e {
                Event::MessageState {
                    params, stranded, ..
                } => Some((params.delivery_id.to_string(), *stranded)),
                _ => None,
            })
            .collect();
        assert_eq!(marks, [(dlv(1), true), (dlv(2), false)]);
    }

    /// Lead #417 item 5: a listing during a drain changes nothing the switch froze.
    fn drain<S: FixtureStore>() {
        let begin = json!({"swarm_id": SWARM, "operation_id": "begin", "to": "native",
            "native_mode": "off", "expected_mode_revision": 1, "expected_policy_revision": 1,
            "expected_lineage_revision": 0, "expected_placement_revision": 0,
            "expected_driver_epoch": 1, "drain_timeout_ms": 600_000,
            "host": {"control_revision": 7, "worker_ref": "w",
                "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}}});
        let mut f = fixture();
        add(&mut f, 1, "bob", "queued", &json!({}));
        add(&mut f, 2, "bob", "queued", &json!({}));
        f["grants"] = json!([{"operator": "operator", "kind": "operation",
            "method": "paseo.swarm.mode.begin", "swarm_id": SWARM, "operation_id": "begin",
            "request": {"method": "paseo.swarm.mode.begin", "params": begin}}]);
        let mut h = harness::<S>(&f);
        let who = bob(&mut h);
        let begun = ok(&call(&mut h, "operator", "paseo.swarm.mode.begin", &begin));
        assert_eq!(begun["manifest_count"], 2);
        let transition = begun["transition_id"].clone();
        let p = json!({"swarm_id": SWARM, "transition_id": transition});
        // What the switch froze, without the states of now that the items show beside it.
        let frozen = |h: &mut Harness<S>| {
            let mut m = ok(&call(h, "operator", "paseo.swarm.mode.manifest", &p));
            for item in m["items"].as_array_mut().unwrap() {
                let item = item.as_object_mut().unwrap();
                item.retain(|k, _| !["state", "outcome_unknown"].contains(&k.as_str()));
            }
            m
        };
        let before = frozen(&mut h);
        assert_eq!(numbers(&inbox(&mut h, &who, &json!({}))), [1, 2]);
        assert!(stored(&h, 1).exposed);
        assert_eq!(frozen(&mut h), before);
    }
}
