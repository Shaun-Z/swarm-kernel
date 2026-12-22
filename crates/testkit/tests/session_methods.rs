//! What a session principal may call (SPEC §15.3, H1-4 step d), on both store
//! backends and without Paseo: `message.send`, `message.get`, `message.list`,
//! `session.info` and `capability.check`. The sender, the actor, the viewer and the
//! Swarm come from the credential; the ceiling narrows what it does at each use; it
//! sees an inbound message only after a driver leased it; and every request reads the
//! credential again.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_core::credential::{CredentialState, TTL_DEFAULT_MS};
    use swarm_kernel_core::delivery::DeliveryState;
    use swarm_kernel_core::ids::{CredentialId, DriverId};
    use swarm_kernel_core::traits::PolicyRecord;
    use swarm_kernel_proto::handshake::Version;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_server::event::Event;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, Response, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const OTHER: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    /// Every backend runs `$body` with its own `Harness` type.
    macro_rules! both {
        ($body:ident) => {
            $body::<MemoryStore>();
            $body::<SqliteStore>();
        };
    }

    fn worker_grants() -> Value {
        json!([{"capability": "team.message", "scope": "*"},
            {"capability": "files.read", "scope": ["a", "b"]},
            {"capability": "web.search"}])
    }

    /// `driver_a` owns lead's and alice's sessions, `driver_b` bob's.
    fn fixture() -> Value {
        json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "plain"},
                    {"role_id": "worker", "grants": worker_grants()}],
                "members": [
                    {"member_id": "lead", "role_id": "plain"},
                    {"member_id": "alice", "role_id": "worker"},
                    {"member_id": "bob", "role_id": "worker"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver_a": {"kind": "driver", "id": DRV_A, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]},
                "driver_b": {"kind": "driver", "id": DRV_B, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": [
                {"session_id": LEAD, "member_id": "lead", "driver_id": DRV_A, "epoch": 1},
                {"session_id": ALICE, "member_id": "alice", "driver_id": DRV_A, "epoch": 1},
                {"session_id": BOB, "member_id": "bob", "driver_id": DRV_B, "epoch": 1}],
            "grants": []
        })
    }

    fn harness<S: FixtureStore>() -> Harness<S> {
        attached(&fixture())
    }

    /// A harness over `f` with both drivers attached.
    fn attached<S: FixtureStore>(f: &Value) -> Harness<S> {
        let mut h = authority_harness::<S>(f).expect("harness");
        for who in ["driver_a", "driver_b"] {
            let r = call(
                &mut h,
                who,
                "driver.attach",
                &json!({"swarm_id": SWARM, "worker_generation": 1,
                    "binding_kinds": ["paseo"], "operation_id": format!("att-{who}")}),
            );
            assert!(r.ok().is_some(), "{r:?}");
        }
        h
    }

    fn call<S: FixtureStore>(h: &mut Harness<S>, who: &str, method: &str, p: &Value) -> Response {
        let c = h.caller(who).expect("caller").on(ConnectionId(1));
        h.call_at(&c, Version::V0_3, method, p)
    }

    /// A credential for `session`, issued by its driver; the caller the transport
    /// builds for it.
    fn credential<S: FixtureStore>(
        h: &mut Harness<S>,
        session: &str,
        ceiling: Option<Value>,
    ) -> Caller {
        let who = if session == BOB {
            "driver_b"
        } else {
            "driver_a"
        };
        let mut p = json!({"swarm_id": SWARM, "session": {"session_id": session, "epoch": 1}});
        if let Some(c) = ceiling {
            p.as_object_mut()
                .expect("params")
                .insert("ceiling".into(), c);
        }
        let r = call(h, who, "session.credential.issue", &p);
        let ok = r.ok().unwrap_or_else(|| panic!("issue: {r:?}"));
        let id: CredentialId = ok["credential_id"]
            .as_str()
            .expect("id")
            .parse()
            .expect("credential id");
        let mut c = Caller::session(id, SWARM.parse().expect("swarm"));
        c.credential_epoch = Some(1);
        c
    }

    fn act<S: FixtureStore>(h: &mut Harness<S>, c: &Caller, method: &str, p: &Value) -> Response {
        h.call_at(c, Version::V0_3, method, p)
    }

    fn send(to: &str, key: &str) -> Value {
        json!({"to": to, "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": key})
    }

    fn with(mut p: Value, key: &str, v: Value) -> Value {
        p.as_object_mut().expect("params").insert(key.into(), v);
        p
    }

    fn driver_send(from: &str, to: &str, key: &str) -> Value {
        with(
            with(send(to, key), "swarm_id", json!(SWARM)),
            "from",
            json!({"session_id": from, "epoch": 1}),
        )
    }

    fn error(r: &Response) -> Value {
        serde_json::from_slice::<Value>(&r.raw).map_or(Value::Null, |v| v["error"].clone())
    }

    fn admitted(r: &Response) -> Value {
        Value::Object(r.ok().unwrap_or_else(|| panic!("{r:?}")).clone())
    }

    fn listed<S: FixtureStore>(h: &mut Harness<S>, c: &Caller) -> Vec<Value> {
        let r = act(h, c, "message.list", &json!({"swarm_id": SWARM}));
        admitted(&r)["messages"]
            .as_array()
            .expect("messages")
            .iter()
            .map(|m| m["message_id"].clone())
            .collect()
    }

    fn queued<S: FixtureStore>(h: &Harness<S>) -> usize {
        h.service
            .store()
            .deliveries_in(&h.swarm, &[DeliveryState::Queued])
            .expect("read")
            .len()
    }

    fn audits<S: FixtureStore>(h: &Harness<S>, kind: &str) -> Vec<String> {
        h.service
            .store()
            .audit_details()
            .into_iter()
            .filter(|(k, _)| k == kind)
            .map(|(_, d)| d)
            .collect()
    }

    /// The drivers named by the reply's `message.state` events, in order.
    fn state_drivers(r: &Response) -> Vec<Option<DriverId>> {
        r.events
            .iter()
            .filter_map(|e| match e {
                Event::MessageState { driver, .. } => Some(*driver),
                _ => None,
            })
            .collect()
    }

    fn content<S: FixtureStore>(h: &Harness<S>, id: &Value) -> Value {
        let id: swarm_kernel_proto::wire::MessageIdWire =
            serde_json::from_value(id.clone()).expect("message id");
        let m = h
            .service
            .store()
            .message(&id.to_core().expect("id"))
            .expect("read")
            .expect("stored");
        serde_json::from_slice(&m.content).expect("content")
    }

    /// The sender is the credential's member; a forged sender, actor, viewer or Swarm
    /// is `invalid_params` and records nothing.
    fn sender_from_credential<S: FixtureStore>() {
        let mut h = harness::<S>();
        let alice = credential(&mut h, ALICE, None);
        let lead = json!({"session_id": LEAD, "epoch": 1});
        for forged in [
            with(send("bob", "f"), "from", lead.clone()),
            with(send("bob", "f"), "swarm_id", json!(SWARM)),
            with(send("bob", "f"), "swarm_id", json!(OTHER)),
            with(send("bob", "f"), "viewer", lead.clone()),
        ] {
            let r = act(&mut h, &alice, "message.send", &forged);
            assert_eq!(r.code(), Some("invalid_params"), "{forged}");
        }
        let check = json!({"capability": "web.search", "purpose": "p"});
        for key in ["actor", "from", "viewer"] {
            let r = act(
                &mut h,
                &alice,
                "capability.check",
                &with(check.clone(), key, lead.clone()),
            );
            assert_eq!(r.code(), Some("invalid_params"), "{key}");
        }
        let r = act(
            &mut h,
            &alice,
            "capability.check",
            &with(check, "swarm_id", json!(SWARM)),
        );
        assert_eq!(r.code(), Some("invalid_params"));
        assert_eq!(queued(&h), 0);
        assert!(audits(&h, "capability.checked").is_empty());

        let r = act(&mut h, &alice, "message.send", &send("bob", "k"));
        let ok = admitted(&r);
        let cred = alice.credential_id().expect("session").to_string();
        let stored = content(&h, &ok["message_id"]);
        assert_eq!(stored["sender_auth"], json!("session"));
        assert_eq!(stored["credential_id"], json!(cred));
        assert_eq!(stored.get("attested_by"), None);
        let got = act(
            &mut h,
            &alice,
            "message.get",
            &json!({"message_id": ok["message_id"]}),
        );
        let m = admitted(&got)["message"].clone();
        assert_eq!(m["from_member_id"], json!("alice"));
        // The 0.3 record shape is unchanged until H1-7.
        assert_eq!(m.get("sender_auth"), None);
        assert_eq!(m.get("credential_id"), None);
        // A repeat of the key is the same message; the driver path stores `driver`.
        let again = act(&mut h, &alice, "message.send", &send("bob", "k"));
        assert_eq!(admitted(&again)["duplicate"], json!(true));
        let d = call(
            &mut h,
            "driver_a",
            "message.send",
            &driver_send(ALICE, "bob", "d"),
        );
        let stored = content(&h, &admitted(&d)["message_id"]);
        assert_eq!(stored["sender_auth"], json!("driver"));
        assert_eq!(stored["attested_by"], json!(DRV_A));
    }

    /// `message.state` of a session-sent message names no driver at admission and at
    /// the later change its recipient's driver makes; a driver-sent one names the
    /// driver that attested it, both times.
    fn events_name_no_driver<S: FixtureStore>() {
        let a: DriverId = DRV_A.parse().expect("driver");
        for (by_session, expected) in [(true, None), (false, Some(a))] {
            let mut h = harness::<S>();
            let r = if by_session {
                let alice = credential(&mut h, ALICE, None);
                act(&mut h, &alice, "message.send", &send("bob", "k"))
            } else {
                call(
                    &mut h,
                    "driver_a",
                    "message.send",
                    &driver_send(ALICE, "bob", "k"),
                )
            };
            assert_eq!(state_drivers(&r), vec![expected], "{by_session}");
            let leased = call(&mut h, "driver_b", "driver.lease", &json!({"max": 8}));
            assert_eq!(state_drivers(&leased), vec![expected], "{by_session}");
        }
    }

    /// Inbound messages are visible, listed and citable only once leased; a message
    /// between others never is; its own sent messages always are.
    fn exposure<S: FixtureStore>() {
        let mut h = harness::<S>();
        let bob = credential(&mut h, BOB, None);
        let alice = credential(&mut h, ALICE, None);
        let s = act(&mut h, &alice, "message.send", &send("bob", "in"));
        let inbound = admitted(&s)["message_id"].clone();
        let s = act(&mut h, &alice, "message.send", &send("lead", "x"));
        let foreign = admitted(&s)["message_id"].clone();
        let get = |id: &Value| json!({"message_id": id});
        let cite = |id: &Value, key: &str| with(send("alice", key), "reply_to", id.clone());

        for id in [&inbound, &foreign] {
            let r = act(&mut h, &bob, "message.get", &get(id));
            assert_eq!(r.code(), Some("not_found"));
            let r = act(&mut h, &bob, "message.send", &cite(id, "r0"));
            assert_eq!(r.code(), Some("not_found"));
        }
        assert_eq!(listed(&mut h, &bob), Vec::<Value>::new());
        // The sender sees its own messages while they wait.
        assert_eq!(
            listed(&mut h, &alice),
            vec![inbound.clone(), foreign.clone()]
        );

        let l = call(&mut h, "driver_b", "driver.lease", &json!({"max": 8}));
        assert_eq!(admitted(&l)["leases"].as_array().map(Vec::len), Some(1));
        let r = act(&mut h, &bob, "message.get", &get(&inbound));
        assert_eq!(admitted(&r)["message"]["from_member_id"], json!("alice"));
        assert_eq!(listed(&mut h, &bob), vec![inbound.clone()]);
        let r = act(&mut h, &bob, "message.send", &cite(&inbound, "r1"));
        assert!(r.ok().is_some(), "{r:?}");
        let r = act(&mut h, &bob, "message.get", &get(&foreign));
        assert_eq!(r.code(), Some("not_found"));

        // A viewer is refused by shape; another Swarm is unknown.
        let viewer = json!({"session_id": BOB, "epoch": 1});
        for (method, p) in [
            ("message.get", get(&inbound)),
            ("message.list", json!({"swarm_id": SWARM})),
        ] {
            let r = act(&mut h, &bob, method, &with(p, "viewer", viewer.clone()));
            assert_eq!(r.code(), Some("invalid_params"), "{method}");
        }
        let r = act(&mut h, &bob, "message.list", &json!({"swarm_id": OTHER}));
        assert_eq!(r.code(), Some("not_found"));
        let mut other = inbound;
        other["swarm_id"] = json!(OTHER);
        let r = act(&mut h, &bob, "message.get", &get(&other));
        assert_eq!(r.code(), Some("not_found"));
    }

    fn allowed<S: FixtureStore>(
        h: &mut Harness<S>,
        c: &Caller,
        cap: &str,
        scope: Option<&str>,
    ) -> bool {
        let mut p = json!({"capability": cap, "purpose": "p"});
        if let Some(s) = scope {
            p = with(p, "scope", json!(s));
        }
        let r = act(h, c, "capability.check", &p);
        admitted(&r)["allowed"].as_bool().expect("allowed")
    }

    /// The ceiling narrows sends and checks alike, at each use; `[]` only receives;
    /// narrowing the member's grants applies at once and widening stays capped.
    fn ceilings<S: FixtureStore>() {
        let mut h = harness::<S>();
        let free = credential(&mut h, ALICE, None);
        let only_bob = credential(
            &mut h,
            ALICE,
            Some(json!([{"capability": "team.message", "scope": ["bob"]},
                {"capability": "files.read", "scope": ["b"]}])),
        );
        let none = credential(&mut h, ALICE, Some(json!([])));
        for (n, (c, to, ok)) in [
            (&free, "bob", true),
            (&free, "lead", true),
            (&only_bob, "bob", true),
            (&only_bob, "lead", false),
            (&none, "bob", false),
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(allowed(&mut h, c, "team.message", Some(to)), ok, "{n}");
            let r = act(&mut h, c, "message.send", &send(to, &format!("c{n}")));
            assert_eq!(r.code(), (!ok).then_some("forbidden"), "{n}");
        }
        assert!(allowed(&mut h, &only_bob, "files.read", Some("b")));
        assert!(!allowed(&mut h, &only_bob, "files.read", Some("a")));
        assert!(!allowed(&mut h, &only_bob, "web.search", None));
        assert!(!allowed(&mut h, &none, "web.search", None));
        assert!(allowed(&mut h, &free, "web.search", None));
        // Receive-only still reads its member's history.
        assert_eq!(listed(&mut h, &none).len(), 3);

        // Alice's Role loses files.read and gains shell.
        set_worker_grants(
            &mut h,
            json!([{"capability": "team.message", "scope": "*"}, {"capability": "shell"}]),
        );
        assert!(!allowed(&mut h, &only_bob, "files.read", Some("b")));
        assert!(allowed(&mut h, &free, "shell", None));
        assert!(!allowed(&mut h, &only_bob, "shell", None));
    }

    fn set_worker_grants<S: FixtureStore>(h: &mut Harness<S>, grants: Value) {
        change_policy(h, |wire| {
            for role in wire["roles"].as_array_mut().expect("roles") {
                if role["role_id"] == json!("worker") {
                    role["grants"] = grants.clone();
                }
            }
        });
    }

    /// Commits the policy of the Swarm with `edit` applied, as the next revision.
    fn change_policy<S: FixtureStore>(h: &mut Harness<S>, edit: impl Fn(&mut Value)) {
        let old = h
            .service
            .store()
            .policy(&h.swarm)
            .expect("read")
            .expect("policy");
        let mut wire: Value = serde_json::from_slice(&old.policy).expect("json");
        edit(&mut wire);
        let record = PolicyRecord {
            revision: old.revision.saturating_add(1),
            policy: serde_json::to_vec(&wire).expect("encode"),
            ..old
        };
        h.service.store_mut().seed_policy(record).expect("seed");
    }

    /// Every credential of the member spends one budget, a malformed or format-1-only
    /// question spends none, and the audit names the credential.
    fn check_budget<S: FixtureStore>() {
        let mut h = harness::<S>();
        let first = credential(&mut h, ALICE, None);
        let second = credential(&mut h, ALICE, None);
        let q = json!({"capability": "web.search", "purpose": "p"});
        for name in ["swarm.propose", "paseo.read"] {
            let r = act(
                &mut h,
                &first,
                "capability.check",
                &json!({"capability": name, "purpose": "p"}),
            );
            assert_eq!(r.code(), Some("invalid_params"), "{name}");
        }
        for n in 0..60 {
            let c = if n % 2 == 0 { &first } else { &second };
            let r = act(&mut h, c, "capability.check", &q);
            assert!(r.ok().is_some(), "{n}: {r:?}");
        }
        for c in [&first, &second] {
            let r = act(&mut h, c, "capability.check", &q);
            assert_eq!(r.code(), Some("busy"));
        }
        // A new credential does not refill it; bob and alice's driver have their own.
        let third = credential(&mut h, ALICE, None);
        let r = act(&mut h, &third, "capability.check", &q);
        assert_eq!(r.code(), Some("busy"));
        let bob = credential(&mut h, BOB, None);
        assert!(act(&mut h, &bob, "capability.check", &q).ok().is_some());
        let r = call(
            &mut h,
            "driver_a",
            "capability.check",
            &with(
                with(q, "swarm_id", json!(SWARM)),
                "actor",
                json!({"session_id": ALICE, "epoch": 1}),
            ),
        );
        assert!(r.ok().is_some(), "{r:?}");
        let rows = audits(&h, "capability.checked");
        assert_eq!(rows.len(), 62);
        let id = first.credential_id().expect("id").to_string();
        assert!(rows[0].starts_with(&format!("{id} actor ")), "{}", rows[0]);
        assert_eq!(rows[0].matches(&id).count(), 1, "{}", rows[0]);
    }

    /// The longest `capability.checked` row that a session and a driver can write stays
    /// within the bound of SPEC §14.11: a 64-byte member ID, purpose and capability name,
    /// the longest namespace and a 53-bit epoch.
    fn check_detail_bound<S: FixtureStore>() {
        let long = "m".repeat(64);
        let session = "sess_4123456789ABCDEFGHJKMNPQRS";
        let epoch = 9_007_199_254_740_991_u64;
        let mut f = fixture();
        f["policy"]["members"]
            .as_array_mut()
            .unwrap()
            .push(json!({"member_id": long, "role_id": "worker"}));
        f["sessions"].as_array_mut().unwrap().push(
            json!({"session_id": session, "member_id": long, "driver_id": DRV_A, "epoch": epoch}),
        );
        let mut h = attached::<S>(&f);
        let at = json!({"session_id": session, "epoch": epoch});
        let r = call(
            &mut h,
            "driver_a",
            "session.credential.issue",
            &json!({"swarm_id": SWARM, "session": at}),
        );
        let id = admitted(&r)["credential_id"].as_str().unwrap().to_owned();
        let mut c = Caller::session(id.parse().unwrap(), SWARM.parse().unwrap());
        c.credential_epoch = Some(epoch);
        let q = json!({"capability": format!("{}:{}", "n".repeat(32), "c".repeat(64)),
            "scope": "x".repeat(1_024), "purpose": "p".repeat(64)});
        let r = act(&mut h, &c, "capability.check", &q);
        assert_eq!(admitted(&r)["allowed"], json!(false));
        let q = with(with(q, "swarm_id", json!(SWARM)), "actor", at);
        let r = call(&mut h, "driver_a", "capability.check", &q);
        assert_eq!(admitted(&r)["allowed"], json!(false));
        let rows = audits(&h, "capability.checked");
        let sizes: Vec<usize> = rows.iter().map(String::len).collect();
        // Only the reason varies beyond this. `delegation_exceeds` is its longest name,
        // seven bytes longer.
        let longest: Vec<usize> = sizes.iter().map(|n| n.saturating_add(7)).collect();
        assert!(rows.iter().all(|r| r.ends_with("reason not_granted")));
        assert_eq!((sizes, longest), (vec![451, 450], vec![458, 457]));
    }

    #[test]
    fn the_audit_row_of_a_check_is_bounded() {
        both!(check_detail_bound);
    }

    fn info<S: FixtureStore>(h: &mut Harness<S>, c: &Caller) -> Value {
        admitted(&act(h, c, "session.info", &json!({})))
    }

    /// `session.info` names the credential's session and the grants that apply now.
    fn session_info<S: FixtureStore>() {
        let mut h = harness::<S>();
        let c = credential(&mut h, ALICE, None);
        let i = info(&mut h, &c);
        assert_eq!(i["swarm_id"], json!(SWARM));
        assert_eq!(i["member_id"], json!("alice"));
        assert_eq!(i["session"], json!({"session_id": ALICE, "epoch": 1}));
        assert_eq!(
            i["credential_id"],
            json!(c.credential_id().expect("id").to_string())
        );
        assert_eq!(i["expires_at_ms"], json!(NOW + TTL_DEFAULT_MS));
        assert_eq!(i.get("ceiling"), None);
        assert_eq!(i["as_of"]["read_at_ms"], json!(NOW));
        let mut got = i["effective"].as_array().expect("effective").clone();
        got.sort_by_key(|g| g["capability"].to_string());
        assert_eq!(
            got,
            vec![
                json!({"capability": "files.read", "scope": ["a", "b"]}),
                json!({"capability": "team.message", "scope": "*"}),
                json!({"capability": "web.search"}),
            ]
        );
        // The intersection with a ceiling.
        let ceiling = json!([{"capability": "team.message", "scope": ["bob"]},
            {"capability": "files.read", "scope": ["b"]}]);
        let c = credential(&mut h, ALICE, Some(ceiling.clone()));
        let i = info(&mut h, &c);
        assert_eq!(i["ceiling"], ceiling);
        let mut got = i["effective"].as_array().expect("effective").clone();
        got.sort_by_key(|g| g["capability"].to_string());
        assert_eq!(
            got,
            vec![
                json!({"capability": "files.read", "scope": ["b"]}),
                json!({"capability": "team.message", "scope": ["bob"]}),
            ]
        );
        let c = credential(&mut h, ALICE, Some(json!([])));
        assert_eq!(info(&mut h, &c)["effective"], json!([]));
        // Lead's Role names no grants: the default rules, so `effective` is absent.
        let c = credential(&mut h, LEAD, None);
        assert_eq!(info(&mut h, &c).get("effective"), None);
        // No params, and no other role.
        let r = act(&mut h, &c, "session.info", &json!({"swarm_id": SWARM}));
        assert_eq!(r.code(), Some("invalid_params"));
        for who in ["driver_a", "operator"] {
            let r = call(&mut h, who, "session.info", &json!({}));
            assert_eq!(r.code(), Some("forbidden"), "{who}");
        }
    }

    /// Everything else is `forbidden` for a session principal.
    fn nothing_else<S: FixtureStore>() {
        let mut h = harness::<S>();
        let c = credential(&mut h, ALICE, None);
        for (method, p) in [
            ("driver.lease", json!({"max": 1})),
            ("policy.get", json!({"swarm_id": SWARM})),
            ("swarm.status", json!({"swarm_id": SWARM})),
            (
                "session.credential.issue",
                json!({"swarm_id": SWARM, "session": {"session_id": ALICE, "epoch": 1}}),
            ),
            (
                "session.credential.revoke",
                json!({"swarm_id": SWARM, "session": {"session_id": ALICE, "epoch": 1}}),
            ),
        ] {
            let r = act(&mut h, &c, method, &p);
            assert_eq!(r.code(), Some("forbidden"), "{method}");
        }
    }

    /// Each request reads the credential again: after a revocation, and at the first
    /// request past its expiry (which records it), the answer is `unauthenticated`
    /// (which closes the connection, `Reply::closes`) and nothing is written.
    fn checked_at_each_request<S: FixtureStore>() {
        let mut h = harness::<S>();
        let c = credential(&mut h, ALICE, None);
        let id = c.credential_id().expect("id");
        assert!(act(&mut h, &c, "session.info", &json!({})).ok().is_some());
        let r = call(
            &mut h,
            "driver_a",
            "session.credential.revoke",
            &json!({"swarm_id": SWARM, "credential_id": id.to_string()}),
        );
        assert!(r.ok().is_some(), "{r:?}");
        let calls = [
            ("message.send", send("bob", "k")),
            ("message.list", json!({"swarm_id": SWARM})),
            ("session.info", json!({})),
            (
                "capability.check",
                json!({"capability": "web.search", "purpose": "p"}),
            ),
        ];
        for (method, p) in &calls {
            let r = act(&mut h, &c, method, p);
            assert_eq!(r.code(), Some("unauthenticated"), "{method}");
        }

        let c = credential(&mut h, ALICE, None);
        let id = c.credential_id().expect("id");
        h.clock.advance(TTL_DEFAULT_MS);
        let r = act(&mut h, &c, "message.send", &send("bob", "k"));
        assert_eq!(r.code(), Some("unauthenticated"));
        let stored = h.service.store().credential(&id).expect("read");
        assert!(
            matches!(
                stored.map(|c| c.state),
                Some(CredentialState::Expired { .. })
            ),
            "the request records the expiry"
        );
        assert_eq!(audits(&h, "credential.expired").len(), 1);
        assert_eq!(queued(&h), 0);
        assert!(audits(&h, "capability.checked").is_empty());
    }

    /// The rows of the revocation table that leave the credential itself `live` in the
    /// store refuse the next request too: a replaced session and a member that left
    /// the policy.
    fn ended_without_a_revocation<S: FixtureStore>() {
        for replaced in [true, false] {
            let mut h = harness::<S>();
            let c = credential(&mut h, ALICE, None);
            if replaced {
                let mut s = h
                    .service
                    .store()
                    .current_session(&h.swarm, &"alice".parse().expect("member"))
                    .expect("read")
                    .expect("session");
                s.epoch = s.epoch.next().expect("epoch");
                s.session_id = "sess_7123456789ABCDEFGHJKMNPQRS".parse().expect("id");
                h.service.store_mut().seed_session(s).expect("seed");
            } else {
                change_policy(&mut h, |wire| {
                    wire["members"]
                        .as_array_mut()
                        .expect("members")
                        .retain(|m| m["member_id"] != json!("alice"));
                });
            }
            let id = c.credential_id().expect("id");
            let stored = h.service.store().credential(&id).expect("read");
            assert_eq!(stored.map(|c| c.state), Some(CredentialState::Live));
            for (method, p) in [
                ("message.list", json!({"swarm_id": SWARM})),
                ("session.info", json!({})),
                ("message.send", send("bob", "k")),
            ] {
                let r = act(&mut h, &c, method, &p);
                assert_eq!(r.code(), Some("unauthenticated"), "{replaced} {method}");
            }
            assert_eq!(queued(&h), 0);
        }
    }

    /// Under a format-1 policy, whose drivers may ask about `swarm.propose` and
    /// `paseo.read`, a session still may not: their rules know no ceiling.
    fn format_1_names<S: FixtureStore>() {
        let mut f = fixture();
        f["policy"] = json!({"format": 1, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "plain"}],
            "members": [
                {"member_id": "lead", "role_id": "plain", "provider": "claude"},
                {"member_id": "alice", "role_id": "plain", "provider": "claude"},
                {"member_id": "bob", "role_id": "plain", "provider": "claude"}],
            "concurrency": {"per_provider": {"claude": 1}, "expiry_minutes": 30}});
        let mut h = attached::<S>(&f);
        let c = credential(&mut h, LEAD, None);
        for name in ["swarm.propose", "paseo.read"] {
            let q = json!({"capability": name, "purpose": "p"});
            let r = act(&mut h, &c, "capability.check", &q);
            assert_eq!(r.code(), Some("invalid_params"), "{name}");
            let q = with(
                with(q, "swarm_id", json!(SWARM)),
                "actor",
                json!({"session_id": LEAD, "epoch": 1}),
            );
            let r = call(&mut h, "driver_a", "capability.check", &q);
            assert!(r.ok().is_some(), "{name}: {r:?}");
        }
    }

    /// The admission gate of an open switch holds for a session, whose request names
    /// no Swarm; reads go on.
    fn open_switch<S: FixtureStore>() {
        let mut f = fixture();
        f["authority"][SWARM]["transition"] = json!({
            "transition_id": "trn_0123456789ABCDEFGHJKMNPQRS", "operation_id": "sw-1",
            "from": "kernel", "to": "native", "phase": "draining_out",
            "started_at_ms": NOW, "drain_deadline_ms": NOW + 600_000});
        let mut h = attached::<S>(&f);
        let c = credential(&mut h, ALICE, None);
        let r = act(&mut h, &c, "message.send", &send("bob", "k"));
        assert_eq!(
            error(&r)["data"]["reason"],
            json!("transition_in_progress"),
            "{r:?}"
        );
        assert_eq!(queued(&h), 0);
        assert!(act(&mut h, &c, "session.info", &json!({})).ok().is_some());
    }

    #[test]
    fn the_sender_comes_from_the_credential() {
        both!(sender_from_credential);
    }

    #[test]
    fn events_of_a_session_sent_message_name_no_driver() {
        both!(events_name_no_driver);
    }

    #[test]
    fn an_inbound_message_is_visible_once_leased() {
        both!(exposure);
    }

    #[test]
    fn the_ceiling_applies_at_each_use() {
        both!(ceilings);
    }

    #[test]
    fn a_members_credentials_share_one_check_budget() {
        both!(check_budget);
    }

    #[test]
    fn session_info_shows_what_applies_now() {
        both!(session_info);
    }

    #[test]
    fn a_session_may_call_nothing_else() {
        both!(nothing_else);
    }

    #[test]
    fn every_request_checks_the_credential_again() {
        both!(checked_at_each_request);
    }

    #[test]
    fn a_replaced_session_and_a_removed_member_are_refused() {
        both!(ended_without_a_revocation);
    }

    #[test]
    fn a_session_may_not_ask_the_format_1_names() {
        both!(format_1_names);
    }

    #[test]
    fn an_open_switch_refuses_a_sessions_send() {
        both!(open_switch);
    }
}
