//! H1-4 step d, verifier: a session principal attacked through the service (SPEC
//! §15.3, §15.7, §15.9), without Paseo. What it cannot see must not show in any
//! answer; every end of its credential that commits before its write refuses the
//! write; and `capability.check`, `message.send` and `session.info` agree with an
//! independent reading of the ceiling rule over many grant lists.

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    use serde_json::{Map, Value, json};
    use swarm_kernel_core::credential::{CredentialStore, Revoke};
    use swarm_kernel_core::ids::CredentialId;
    use swarm_kernel_core::traits::{
        AuditEvent, AuthorityStore, ControlStore, NoFaults, OperationKey, OperationRecord,
        PolicyRecord, PrincipalRef, PrincipalStore, WallMs, policy_digest,
    };
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_server::{Config, OfflineRequest, Service};
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::fakes::{ManualClock, SeededRandom};
    use swarm_kernel_testkit::harness::{Harness, INSTANCE, Response, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const KID: &str = "sess_3123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const MINUTE: u64 = 60_000;

    /// Everything a ceiling below may be cut from.
    fn all_grants() -> Value {
        json!([{"capability": "team.message", "scope": "*"}, {"capability": "files.read"},
            {"capability": "shell"}, {"capability": "web.search"}, {"capability": "acme:tool"}])
    }

    /// `driver_a` owns lead's, alice's and kid's sessions, `driver_b` bob's.
    fn fixture(format: u8) -> Value {
        let mut f = json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "plain"}, {"role_id": "worker", "grants": all_grants()}],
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
        });
        if format == 1 {
            f["policy"] = json!({"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "boss", "grants": [{"capability": "swarm.spawn"},
                    {"capability": "web.search"},
                    {"capability": "team.message", "scope": "*"}]}],
                "members": [
                    {"member_id": "lead", "role_id": "boss", "pool": "claude"},
                    {"member_id": "bob", "role_id": "boss", "pool": "claude"},
                    {"member_id": "alice", "role_id": "boss", "pool": "codex"}],
                "concurrency": {"pools": {"codex": 4}, "expiry_minutes": 30},
                "spawn_policy": {"auto_approve": true, "max_generated_members": 6,
                    "max_depth": 2, "allowed_pools": ["codex"]}});
            f["sessions"].as_array_mut().unwrap().push(
                json!({"session_id": KID, "member_id": "kid", "driver_id": DRV_A, "epoch": 1,
                    "binding": {"kind": "paseo", "handle": "fixture-agent"}}),
            );
        }
        f
    }

    fn attached<S: FixtureStore>(f: &Value) -> Harness<S> {
        let mut h = authority_harness::<S>(f).unwrap();
        for who in ["driver_a", "driver_b"] {
            let p = json!({"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": format!("att-{who}")});
            ok(&call(&mut h, who, "driver.attach", &p));
        }
        h
    }

    fn call<S: FixtureStore>(h: &mut Harness<S>, who: &str, method: &str, p: &Value) -> Response {
        let c = h.caller(who).unwrap().on(ConnectionId(1));
        h.call(&c, method, p)
    }

    fn act<S: FixtureStore>(h: &mut Harness<S>, c: &Caller, method: &str, p: &Value) -> Response {
        h.call(c, method, p)
    }

    fn ok(r: &Response) -> Value {
        Value::Object(r.ok().unwrap_or_else(|| panic!("{r:?}")).clone())
    }

    fn error(r: &Response) -> Value {
        serde_json::from_slice::<Value>(&r.raw).unwrap()["error"].clone()
    }

    fn try_credential<S: FixtureStore>(
        h: &mut Harness<S>,
        session: &str,
        ceiling: Option<&Value>,
    ) -> Result<(Caller, CredentialId), Value> {
        let who = if session == BOB {
            "driver_b"
        } else {
            "driver_a"
        };
        let mut p = json!({"swarm_id": SWARM, "session": {"session_id": session, "epoch": 1}});
        if let Some(c) = ceiling {
            p["ceiling"] = c.clone();
        }
        let r = call(h, who, "session.credential.issue", &p);
        let Some(o) = r.ok() else {
            return Err(error(&r));
        };
        let id: CredentialId = o["credential_id"].as_str().unwrap().parse().unwrap();
        let mut c = Caller::session(id, SWARM.parse().unwrap());
        c.credential_epoch = Some(1);
        Ok((c, id))
    }

    fn credential<S: FixtureStore>(
        h: &mut Harness<S>,
        session: &str,
        ceiling: Option<&Value>,
    ) -> Caller {
        try_credential(h, session, ceiling).unwrap().0
    }

    fn send(to: &str, key: &str) -> Value {
        json!({"to": to, "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": key})
    }

    fn driver_send(from: &str, to: &str, key: &str) -> Value {
        let mut p = send(to, key);
        p["swarm_id"] = json!(SWARM);
        p["from"] = json!({"session_id": from, "epoch": 1});
        p
    }

    fn stored<S: FixtureStore>(h: &Harness<S>, id: &Value) -> Value {
        let id: swarm_kernel_proto::wire::MessageIdWire =
            serde_json::from_value(id.clone()).unwrap();
        let m = h.service.store().message(&id.to_core().unwrap());
        serde_json::from_slice(&m.unwrap().unwrap().content).unwrap()
    }

    // ------------------------------------------------------------ what is hidden

    /// A message that no driver leased answers as an ID that never existed: the same
    /// bytes from `message.get` and from `reply_to`, no trace in any page of
    /// `message.list`, and still so once its delivery expired unleased.
    fn hidden<S: FixtureStore>() {
        let mut h = attached::<S>(&fixture(2));
        let bob = credential(&mut h, BOB, None);
        let mut ids = Vec::new();
        for n in 0..3 {
            let r = call(
                &mut h,
                "driver_a",
                "message.send",
                &driver_send(ALICE, "bob", &format!("k{n}")),
            );
            ids.push(ok(&r)["message_id"].clone());
        }
        let own =
            ok(&act(&mut h, &bob, "message.send", &send("alice", "own")))["message_id"].clone();
        // Also one after the visible message: a full page with only hidden messages
        // behind it must not say that more follow.
        let r = call(
            &mut h,
            "driver_a",
            "message.send",
            &driver_send(ALICE, "bob", "behind"),
        );
        ids.push(ok(&r)["message_id"].clone());
        let mut unknown = ids[0].clone();
        unknown["origin_seq"] = json!(999);
        for expired in [false, true] {
            if expired {
                h.clock.advance(31 * MINUTE);
                h.tick().unwrap();
                let r = call(
                    &mut h,
                    "operator",
                    "message.get",
                    &json!({"message_id": ids[0]}),
                );
                assert_eq!(ok(&r)["message"]["delivery"]["state"], json!("expired"));
            }
            for id in &ids {
                let get = |id: &Value| json!({"message_id": id});
                let hidden = act(&mut h, &bob, "message.get", &get(id));
                let never = act(&mut h, &bob, "message.get", &get(&unknown));
                assert_eq!(error(&hidden)["code"], json!("not_found"));
                assert_eq!(error(&hidden), error(&never));
                let cite = |id: &Value| {
                    let mut p = send("alice", "cite");
                    p["reply_to"] = id.clone();
                    p
                };
                let hidden = act(&mut h, &bob, "message.send", &cite(id));
                let never = act(&mut h, &bob, "message.send", &cite(&unknown));
                assert_eq!(error(&hidden)["code"], json!("not_found"));
                assert_eq!(error(&hidden), error(&never));
            }
            // One item per page: no page and no cursor for the hidden ones, before or after.
            let p = json!({"swarm_id": SWARM, "limit": 1});
            let page = ok(&act(&mut h, &bob, "message.list", &p));
            assert_eq!(page["messages"].as_array().unwrap().len(), 1);
            assert_eq!(page["messages"][0]["message_id"], own);
            assert!(page.get("next_cursor").is_none(), "{page}");
        }
    }

    #[test]
    fn a_message_never_leased_shows_in_no_answer() {
        hidden::<MemoryStore>();
        hidden::<SqliteStore>();
    }

    /// Once leased it stays history, whatever became of the delivery; and a cursor
    /// belongs to the credential that got it.
    fn history<S: FixtureStore>() {
        let mut h = attached::<S>(&fixture(2));
        let bob = credential(&mut h, BOB, None);
        let other = credential(&mut h, BOB, None);
        for n in 0..2 {
            ok(&call(
                &mut h,
                "driver_a",
                "message.send",
                &driver_send(ALICE, "bob", &format!("k{n}")),
            ));
            let leased = ok(&call(
                &mut h,
                "driver_b",
                "driver.lease",
                &json!({"max": 8}),
            ));
            let l = &leased["leases"][0];
            let p = json!({"delivery_id": l["delivery_id"], "lease_epoch": l["lease_epoch"],
                "outcome": {"kind": "handed_off"}});
            ok(&call(&mut h, "driver_b", "driver.report", &p));
        }
        h.clock.advance(31 * MINUTE);
        h.tick().unwrap();
        let p = json!({"swarm_id": SWARM, "limit": 1});
        let first = ok(&act(&mut h, &bob, "message.list", &p));
        let next = json!({"swarm_id": SWARM, "limit": 1, "cursor": first["next_cursor"]});
        let second = ok(&act(&mut h, &bob, "message.list", &next));
        assert_ne!(
            first["messages"][0]["message_id"],
            second["messages"][0]["message_id"]
        );
        assert!(second.get("next_cursor").is_none(), "{second}");
        let r = act(&mut h, &other, "message.list", &next);
        assert_eq!(error(&r)["code"], json!("invalid_params"), "{r:?}");
    }

    #[test]
    fn a_leased_message_stays_history() {
        history::<MemoryStore>();
        history::<SqliteStore>();
    }

    // ------------------------------------------------------------ the record

    /// The record of a session-sent message has the fields of a driver-sent one, says so,
    /// and names the credential, which is all it has more. The same key and content from the
    /// member's driver is the same message and changes nothing of it.
    fn records<S: FixtureStore>() {
        let mut h = attached::<S>(&fixture(2));
        let (alice, id) = try_credential(&mut h, ALICE, None).unwrap();
        let second = credential(&mut h, ALICE, None);
        let sent = ok(&act(&mut h, &alice, "message.send", &send("bob", "k")));
        let from_driver = ok(&call(
            &mut h,
            "driver_a",
            "message.send",
            &driver_send(ALICE, "bob", "d"),
        ));
        let record = |h: &mut Harness<S>, id: &Value| -> Map<String, Value> {
            let r = ok(&call(
                h,
                "operator",
                "message.get",
                &json!({"message_id": id}),
            ));
            r["message"].as_object().unwrap().clone()
        };
        let mut by_session = record(&mut h, &sent["message_id"]);
        let by_driver = record(&mut h, &from_driver["message_id"]);
        assert_eq!(by_session["sender_auth"], json!("session"));
        assert_eq!(by_driver["sender_auth"], json!("driver"));
        assert_eq!(
            by_session.remove("credential_id"),
            Some(json!(id.to_string()))
        );
        assert!(!json!(by_driver).to_string().contains("cred_"));
        assert!(by_session.keys().eq(by_driver.keys()));
        let content = stored(&h, &sent["message_id"]);
        assert_eq!(content["sender_auth"], json!("session"));
        assert_eq!(content["credential_id"], json!(id.to_string()));
        for again in [
            act(&mut h, &second, "message.send", &send("bob", "k")),
            call(
                &mut h,
                "driver_a",
                "message.send",
                &driver_send(ALICE, "bob", "k"),
            ),
        ] {
            let again = ok(&again);
            assert_eq!(again["duplicate"], json!(true));
            assert_eq!(again["message_id"], sent["message_id"]);
        }
        assert_eq!(stored(&h, &sent["message_id"]), content);
    }

    #[test]
    fn the_record_output_does_not_change_and_a_repeat_changes_nothing() {
        records::<MemoryStore>();
        records::<SqliteStore>();
    }

    // ------------------------------------------------------------ the ceiling

    /// A generated member may write to its parent without holding `team.message`
    /// (§15.6 rule 4); a credential's ceiling must allow the target on its own.
    fn topology<S: FixtureStore>() {
        let mut f = fixture(1);
        f["lineage"] = json!([{"member_id": "kid", "parent_member_id": "alice",
            "pool": "codex", "depth": 1, "state": "active", "activated_epoch": 1,
            "grants": [{"capability": "team.message", "scope": ["bob"]},
                {"capability": "web.search"}]}]);
        let mut h = attached::<S>(&f);
        let message = |to: &str| json!([{"capability": "team.message", "scope": [to]}]);
        let search = json!([{"capability": "web.search"}]);
        let cases = [
            (None, "alice", true),
            (Some(json!([])), "alice", false),
            (Some(search), "alice", false),
            (Some(message("bob")), "alice", false),
            (Some(message("bob")), "bob", true),
        ];
        let driver = call(
            &mut h,
            "driver_a",
            "message.send",
            &driver_send(KID, "alice", "d"),
        );
        ok(&driver);
        for (n, (ceiling, to, allowed)) in cases.into_iter().enumerate() {
            let (c, id) = try_credential(&mut h, KID, ceiling.as_ref()).unwrap();
            let r = act(&mut h, &c, "message.send", &send(to, &format!("k{n}")));
            assert_eq!(
                r.code(),
                (!allowed).then_some("forbidden"),
                "{ceiling:?} {to}: {r:?}"
            );
            let q = json!({"capability": "team.message", "scope": to, "purpose": "p"});
            let r = ok(&act(&mut h, &c, "capability.check", &q));
            assert_eq!(r["allowed"], json!(allowed), "{ceiling:?} {to}");
            let p = json!({"swarm_id": SWARM, "credential_id": id.to_string()});
            ok(&call(&mut h, "driver_a", "session.credential.revoke", &p));
        }
    }

    #[test]
    fn the_ceiling_also_limits_what_the_parent_rule_allows() {
        topology::<MemoryStore>();
        topology::<SqliteStore>();
    }

    /// A small deterministic generator (xorshift).
    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0.checked_rem(n).unwrap()
        }

        /// Up to four grants, capabilities repeated and scoped at random.
        fn grants(&mut self) -> Value {
            (0..self.below(5))
                .map(|_| {
                    let pick = |r: &mut Self, from: &[&str]| -> Vec<String> {
                        let all = from.iter().map(|s| (*s).to_owned());
                        let some: Vec<String> = all.filter(|_| r.below(2) == 0).collect();
                        if some.is_empty() {
                            vec![from[0].to_owned()]
                        } else {
                            some
                        }
                    };
                    match self.below(7) {
                        0 => json!({"capability": "team.message", "scope": "*"}),
                        1 | 2 => json!({"capability": "team.message",
                            "scope": pick(self, &["lead", "bob"])}),
                        3 => json!({"capability": "files.read"}),
                        4 => json!({"capability": "files.read", "scope": pick(self, &["a", "b"])}),
                        5 => json!({"capability": "shell"}),
                        _ => json!({"capability": "acme:tool", "scope": pick(self, &["a", "b"])}),
                    }
                })
                .collect()
        }
    }

    /// The rule of §15.7 read independently: some entry of the list allows it.
    fn lists(grants: &Value, capability: &str, scope: &str) -> bool {
        grants.as_array().unwrap().iter().any(|g| {
            g["capability"] == json!(capability)
                && match &g["scope"] {
                    Value::Null => true,
                    Value::String(s) => s == "*",
                    s => s.as_array().unwrap().contains(&json!(scope)),
                }
        })
    }

    fn set_worker_grants<S: FixtureStore>(h: &mut Harness<S>, grants: &Value) {
        let old = h.service.store().policy(&h.swarm).unwrap().unwrap();
        let mut wire: Value = serde_json::from_slice(&old.policy).unwrap();
        wire["roles"][1]["grants"] = grants.clone();
        let next = PolicyRecord {
            revision: old.revision.saturating_add(1),
            policy: serde_json::to_vec(&wire).unwrap(),
            ..old
        };
        h.service.store_mut().seed_policy(next).unwrap();
    }

    /// For random ceilings and later random Role grants, the check, the send and
    /// `session.info` all say what both lists say.
    fn agreement<S: FixtureStore>() -> (u32, u32) {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        let (mut yes, mut no) = (0, 0);
        for round in 0..30 {
            let mut h = attached::<S>(&fixture(2));
            let ceiling = rng.grants();
            let c = credential(&mut h, ALICE, Some(&ceiling));
            let role = rng.grants();
            set_worker_grants(&mut h, &role);
            let info = ok(&act(&mut h, &c, "session.info", &json!({})));
            assert_eq!(info["ceiling"], ceiling);
            for (capability, scopes) in [
                ("team.message", ["lead", "bob"]),
                ("files.read", ["a", "b"]),
                ("shell", ["a", "b"]),
                ("acme:tool", ["a", "b"]),
            ] {
                for scope in scopes {
                    let both =
                        lists(&role, capability, scope) && lists(&ceiling, capability, scope);
                    let at = format!("{round} {capability} {scope}: {role} under {ceiling}");
                    let q = json!({"capability": capability, "scope": scope, "purpose": "p"});
                    let r = ok(&act(&mut h, &c, "capability.check", &q));
                    assert_eq!(r["allowed"], json!(both), "check {at}");
                    assert_eq!(
                        lists(&info["effective"], capability, scope),
                        both,
                        "info {at} {info}"
                    );
                    if capability == "team.message" {
                        let r = act(&mut h, &c, "message.send", &send(scope, scope));
                        assert_eq!(r.code(), (!both).then_some("forbidden"), "send {at}");
                    }
                    yes = u32::saturating_add(yes, u32::from(both));
                    no = u32::saturating_add(no, u32::from(!both));
                }
            }
        }
        (yes, no)
    }

    #[test]
    fn check_send_and_info_agree_with_both_lists() {
        for (yes, no) in [agreement::<MemoryStore>(), agreement::<SqliteStore>()] {
            assert!(yes >= 20 && no >= 20, "both answers must occur: {yes} {no}");
        }
    }

    // ------------------------------------------------------------ races

    #[derive(Clone, Copy, Debug)]
    enum End {
        Revoked,
        Replaced,
        Removed,
        Downgraded,
        IssuerRevoked,
    }

    fn operation(key: &str) -> OperationRecord {
        OperationRecord {
            key: OperationKey {
                principal: PrincipalRef::Operator(OP.parse().unwrap()),
                method: "test",
                operation_id: key.parse().unwrap(),
            },
            params_digest: [0; 32],
            request_digest: None,
            result: b"{}".to_vec(),
            at: WallMs(NOW),
            auth: None,
        }
    }

    /// Ends alice's credential on a connection of its own.
    fn end(
        dir: &Path,
        clock: Arc<ManualClock>,
        node: swarm_kernel_core::ids::NodeId,
        how: End,
        id: CredentialId,
    ) {
        let mut store = SqliteStore::open(dir, Arc::new(NoFaults)).unwrap();
        let swarm = SWARM.parse().unwrap();
        match how {
            End::Revoked => {
                let audit = |_: &swarm_kernel_core::credential::Credential| AuditEvent {
                    kind: "credential.revoked",
                    detail: String::new(),
                };
                let done = store.revoke_credentials(&swarm, Revoke::One(id), WallMs(NOW), &audit);
                assert_eq!(done.unwrap(), [id]);
            }
            End::Replaced => {
                let mut s = store
                    .current_session(&swarm, &"alice".parse().unwrap())
                    .unwrap()
                    .unwrap();
                s.epoch = s.epoch.next().unwrap();
                s.session_id = "sess_7123456789ABCDEFGHJKMNPQRS".parse().unwrap();
                swarm_kernel_testkit::backend::bind_session(&mut store, s, operation("bind"))
                    .unwrap();
            }
            End::Removed => {
                let old = store.policy(&swarm).unwrap().unwrap();
                let mut wire: Value = serde_json::from_slice(&old.policy).unwrap();
                wire["members"]
                    .as_array_mut()
                    .unwrap()
                    .retain(|m| m["member_id"] != json!("alice"));
                let policy = serde_json::to_vec(&wire).unwrap();
                let next = PolicyRecord {
                    revision: old.revision.saturating_add(1),
                    policy_digest: policy_digest(&policy),
                    policy,
                    ..old
                };
                swarm_kernel_testkit::backend::commit_policy(&mut store, next, operation("policy"))
                    .unwrap();
            }
            End::Downgraded | End::IssuerRevoked => {
                let mut cfg = Config::new(node);
                cfg.kernel_instance = Some(INSTANCE.parse().unwrap());
                let random = Arc::new(SeededRandom::new(77));
                let mut s = Service::new(store, clock, random, Arc::new(NoFaults), cfg).unwrap();
                if matches!(how, End::IssuerRevoked) {
                    s.revoke_principal(&PrincipalRef::Driver(DRV_A.parse().unwrap()))
                        .unwrap();
                    return;
                }
                let record = s.store().authority(&swarm).unwrap().unwrap();
                let params = json!({"swarm_id": SWARM, "operation_id": "down",
                    "native_mode": "off", "expected_mode_revision": record.ext.mode_revision,
                    "expected_policy_revision": 1,
                    "expected_lineage_revision": record.lineage_revision,
                    "expected_placement_revision": record.placement_revision,
                    "expected_driver_epoch": record.driver_epoch});
                let request = OfflineRequest {
                    operator: OP.parse().unwrap(),
                    params: serde_json::from_value(params).unwrap(),
                    request_digest: [1; 32],
                };
                let who = PrincipalRef::Operator(request.operator);
                let epoch = s.store().principal(&who).unwrap().unwrap().epoch;
                swarm_kernel_testkit::harness::offline_downgrade(&mut s, &request, epoch).unwrap();
            }
        }
    }

    /// The end commits on another connection after every check of the request and
    /// right before its first write: nothing of the request is stored.
    #[test]
    fn any_end_that_commits_first_refuses_the_write() {
        for how in [
            End::Revoked,
            End::Replaced,
            End::Removed,
            End::Downgraded,
            End::IssuerRevoked,
        ] {
            for (method, point, p) in [
                ("message.send", points::ADMIT, send("bob", "k")),
                (
                    "capability.check",
                    points::AUTHORITY_AUDIT,
                    json!({"capability": "shell", "purpose": "p"}),
                ),
            ] {
                let mut h = attached::<SqliteStore>(&fixture(2));
                let (alice, id) = try_credential(&mut h, ALICE, None).unwrap();
                let dir = h.service.store().dir().unwrap().to_owned();
                let (clock, node) = (h.clock.clone(), h.node);
                let ran = Arc::new(Mutex::new(false));
                let flag = ran.clone();
                h.faults.hook(point, move || {
                    end(&dir, clock, node, how, id);
                    *flag.lock().unwrap() = true;
                });
                let r = act(&mut h, &alice, method, &p);
                assert!(*ran.lock().unwrap(), "{how:?} {method}");
                assert_eq!(r.code(), Some("unauthenticated"), "{how:?} {method}: {r:?}");
                assert!(r.events.is_empty(), "{how:?} {method}");
                let audit = FixtureStore::audit_details(h.service.store());
                let wrote = |k: &str| {
                    k == "capability.checked"
                        || k.starts_with("message.")
                        || k.starts_with("delivery.")
                };
                assert!(
                    !audit.iter().any(|(k, _)| wrote(k)),
                    "{how:?} {method}: {audit:?}"
                );
                let list = json!({"swarm_id": SWARM});
                let r = ok(&call(&mut h, "operator", "message.list", &list));
                assert_eq!(r["messages"], json!([]), "{how:?} {method}");
            }
        }
    }
}
