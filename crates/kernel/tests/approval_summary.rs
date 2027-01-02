//! What a human reads before the passphrase (SPEC §12.4 "Summary"): every gated operation
//! shows every field of its request, and what it is about in the ledger. Without Paseo.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel::{operator, summary};
    use swarm_kernel_core::traits::{ControlStore as _, PolicyRecord};
    use swarm_kernel_proto::ext_paseo::switch::manifest_digest;
    use swarm_kernel_proto::wire::PolicyWire;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::session_rows::reopened;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const NODE: &str = "node_0123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const KID: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    /// Never switched: the comparison windows need one.
    const NATIVE: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const INTENT: &str = "int_0123456789ABCDEFGHJKMNPQRS";
    const DELIVERY: &str = "dlv_0123456789ABCDEFGHJKMNPQRS";
    const PROPOSAL: &str = "prop_0123456789ABCDEFGHJKMNPQRS";
    const OBSERVER: &str = "obs_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    fn digest(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    fn role(id: &str, grants: Value) -> Value {
        json!({"role_id": id, "grants": grants})
    }

    fn member(id: &str, role: &str) -> Value {
        json!({"member_id": id, "role_id": role})
    }

    fn committed() -> Value {
        json!({"format": 2,
            "roles": [{"role_id": "plain"}, role("mute", json!([])),
                role("spawner", json!([{"capability": "swarm.spawn"},
                    {"capability": "web.search"}])),
                role("spare", json!([{"capability": "shell"}]))],
            "members": [member("lead", "spawner"), member("bob", "mute"), member("carol", "plain"),
                member("dave", "mute")],
            "concurrency": {"pools": {"fast": 2}, "expiry_minutes": 30}})
    }

    /// `lead` spawned `kid`, which has a session and a credential without a ceiling, `wait`,
    /// which has none yet, and `old`, which has ended and still has two messages; `asked` waits
    /// for an approval. Below `kid` is `grandkid`. The spawned members were given `shell`, but
    /// `lead` does not have it any more, so they do not have it either.
    fn world() -> Harness<SqliteStore> {
        asked_by("lead")
    }

    /// The same, where `parent` asked for `asked`.
    fn asked_by(parent: &str) -> Harness<SqliteStore> {
        asked_by_with_recipient(parent, false)
    }

    fn asked_by_with_recipient(parent: &str, requeueable: bool) -> Harness<SqliteStore> {
        // A pool that has a cap in the next policy only.
        let in_slow = |mut m: Value| {
            m["pool"] = json!("slow");
            m
        };
        let spawned = |id: &str, parent: &str, state: &str, depth: u8| {
            json!({"member_id": id, "parent_member_id": parent, "state": state, "depth": depth,
                "pool": "fast", "grants": [{"capability": "web.search"}, {"capability": "shell"}],
                "generation": 1,
                "activated_epoch": if state == "admitted" {Value::Null} else {json!(1)}})
        };
        let message = |seq: u64, from: &str, to: &str| {
            json!({"message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": seq},
                "thread_id": "t1", "summary": "SECRET", "body": "SECRET",
                "from_member_id": from, "to_member_id": to, "admitted_at_utc_ms": NOW})
        };
        let delivery = |id: &str, seq: u64, state: &str| {
            json!({"delivery_id": id, "message_id": {"swarm_id": SWARM, "origin_node": NODE,
                "origin_seq": seq}, "state": state, "outcome_unknown": state == "uncertain",
                "lease_epoch": 1, "lease_open": false, "lease_holder": "driver",
                "expires_at_utc_ms": NOW + 1_800_000})
        };
        let mut sessions = vec![
            json!({"session_id": LEAD, "member_id": "lead", "driver_id": DRV, "epoch": 1}),
            json!({"session_id": KID, "member_id": "kid", "driver_id": DRV, "epoch": 1}),
        ];
        if requeueable {
            // The attempt belonged to the recipient's current driver domain.
            sessions.push(json!({"session_id": "sess_2123456789ABCDEFGHJKMNPQRS",
                "member_id": "bob", "driver_id": DRV, "epoch": 1}));
        }
        authority_harness(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": committed(),
            "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM, NATIVE], "capabilities": ["ext.paseo"]},
                "observer": {"kind": "observer", "id": OBSERVER, "scopes": [NATIVE],
                    "operator": OP, "capabilities": ["ext.paseo"]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["lifecycle"]}},
            "authority": {SWARM: {"origin": "created", "created_title": "Release",
                    "authority": "kernel", "native_mode": "off",
                    "created_placement": "w-old"},
                NATIVE: {"authority": "native", "native_mode": "off"}},
            "sessions": sessions,
            "lineage": [in_slow(spawned("kid", "lead", "active", 1)), spawned("wait", "lead", "admitted", 1),
                spawned("grandkid", "kid", "active", 2), spawned("old", "lead", "terminated", 1)],
            "proposals": [{"proposal_id": PROPOSAL, "parent_member_id": parent,
                "member_id": "asked", "binding_kind": "paseo", "pool": "slow", "replay_key": "rk-asked",
                "grants": [{"capability": "files.read", "scope": ["src/**"]}],
                "request_digest": digest("aa"), "launch_digest": digest("bb"),
                "prompt_digest": digest("cc"), "reasons": ["disabled", "pool"]}],
            "messages": [message(1, "carol", "bob"), message(2, "lead", "old"), message(3, "lead", "old")],
            "deliveries": [delivery(DELIVERY, 1, "uncertain"),
                delivery("dlv_1123456789ABCDEFGHJKMNPQRS", 2, "uncertain"),
                delivery("dlv_2123456789ABCDEFGHJKMNPQRS", 3, "handed_off")],
            "intents": [{"intent_id": INTENT, "kind": "create", "member_id": "wait",
                "generation": 1, "origin": "spawn", "replay_key": "rk-wait",
                "launch_digest": digest("dd"), "prompt_digest": digest("ee"),
                "state": "uncertain", "lease_epoch": 3, "driver_epoch": 1, "driver_id": DRV,
                "outcome_unknown": true}],
        }))
        .unwrap()
    }

    fn request(method: &str, params: &Value) -> Result<operator::Request, String> {
        let file = json!({"format": 1, "operator": OP, "kind": "operation",
            "method": method, "params": params});
        operator::parse_request(file.to_string().as_bytes())
    }

    fn text(h: &Harness<SqliteStore>, method: &str, params: &Value) -> Result<String, String> {
        let said = operator::summary_of(&h.service, &request(method, params)?);
        // The record of hidden work in a stored result never leaves the kernel.
        let (Ok(told) | Err(told)) = &said;
        assert!(!told.contains("ext_paseo"), "{told}");
        said
    }

    /// Without what differs for every request.
    fn told(text: &str) -> String {
        let own =
            |l: &&str| !l.starts_with("  request digest:") && !l.starts_with("  operation_id:");
        text.lines().filter(own).collect::<Vec<_>>().join("\n")
    }

    fn plan() -> Value {
        json!([
            {"action": "create", "member_id": "new", "launch_digest": digest("11"),
                "prompt_digest": digest("12"), "binding_kind": "acme.chat", "replay_key": "rk-1"},
            {"action": "reset", "binding_kind": "paseo", "member_id": "bob", "launch_digest": digest("13"),
                "prompt_digest": digest("14"), "replay_key": "rk-2",
                "expected_session": {"session_id": LEAD, "epoch": 7}},
            {"action": "archive", "member_id": "lead", "replay_key": "rk-3",
                "expected_session": {"session_id": LEAD, "epoch": 1}}])
    }

    fn commit() -> Value {
        json!({"swarm_id": SWARM, "expected_revision": 1, "digest": digest("dd"),
            "operation_id": "o", "plan": plan(),
            "publication": {"publication_digest": digest("15"), "binding_kind": "paseo", "replay_key": "rk-4"},
            "workspace": {"project_ref": "p-new", "binding_kind": "paseo", "replay_key": "rk-5"},
            "policy": {"format": 2, "orchestrator_member_id": "bob", "contact_members": ["bob"],
                "roles": [role("plain", json!([{"capability": "team.message", "scope": ["bob"]},
                        {"capability": "acme:tools", "scope": ["grep", "ls"]}])),
                    role("mute", json!([])), role("unused", json!([{"capability": "shell"}]))],
                "members": [member("bob", "mute"), member("carol", "plain"),
                    member("kid", "plain"), member("old", "plain"), member("new", "mute"),
                    {"member_id": "dave", "role_id": "mute", "pool": "fast"}],
                "concurrency": {"pools": {"fast": 3, "slow": 1}, "expiry_minutes": 31},
                "spawn_policy": {"auto_approve": true, "max_generated_members": 5, "max_depth": 3,
                    "allowed_pools": ["fast", "slow"], "out_of_policy": "propose",
                    "rate": {"window_minutes": 9, "max_spawns": 2}}}})
    }

    /// One request of every gated operation, with every field it can have.
    fn requests(h: &mut Harness<SqliteStore>) -> Vec<(&'static str, Value)> {
        // The comparison is about the same policy as the kernel Swarm has.
        let store = h.service.store_mut();
        let policy = store.policy(&SWARM.parse().unwrap()).unwrap().unwrap();
        store
            .seed_policy(&PolicyRecord {
                swarm: NATIVE.parse().unwrap(),
                ..policy
            })
            .unwrap();
        let open = json!({"swarm_id": NATIVE, "observer": OBSERVER, "operation_id": "w",
            "policy_revision": 1, "control_revision": 4, "mode_revision": 0,
            "trust": {"host": "sandboxed", "operator_approved_baseline": true,
                "members_sandboxed": true},
            "scope": {"project_ref": "p", "workspace_ref": "w"}, "observed_from": NOW - 1});
        let mut call = |method: &str, p: Value| {
            h.approve("operator", method, &p).unwrap();
            let c = h.caller("operator").unwrap().on(ConnectionId(1));
            let r = h.call(&c, method, &p);
            r.ok()
                .unwrap_or_else(|| panic!("{method}: {}", r.code().unwrap_or_default()))
                .clone()
        };
        // One closed window and an open one.
        let ids = [true, false].map(|closed| {
            let mut p = open.clone();
            p["operation_id"] = json!(format!("open-{closed}"));
            let id = call("paseo.shadow.window.open", p)["window_id"].clone();
            if closed {
                let p = json!({"window_id": id, "operation_id": "close", "reason": "done"});
                call("paseo.shadow.window.close", p);
            }
            id
        });
        let refs = json!({"project_ref": "p", "workspace_ref": "w"});
        let no_items = manifest_digest(std::iter::empty()).unwrap();
        let wire: PolicyWire = serde_json::from_value(committed()).unwrap();
        let ceiling = json!([{"capability": "web.fetch", "scope": ["a.example", "b.example"]}]);
        let mut create = commit()["policy"].clone();
        create["members"][0]["pool"] = json!("fast");
        vec![
            (
                "paseo.swarm.register",
                json!({"locator": "l", "team_id": "t", "operation_id": "o",
                "registration": {"project_ref": "p", "workspace_ref": "w", "team_title": "T"}}),
            ),
            (
                "swarm.create",
                json!({"operation_id": "o", "policy": create, "plan": [plan()[0]],
                "registration": {"locator": "l", "team_id": "t", "title": "T", "placement": "p"}}),
            ),
            ("policy.commit", commit()),
            (
                "member.approve",
                json!({"swarm_id": SWARM, "proposal_id": PROPOSAL,
                "proposal_digest": proposal_digest(h), "operation_id": "o"}),
            ),
            (
                "intent.resolve",
                json!({"intent_id": INTENT, "action": "retry",
                "accept_duplicate": true, "operation_id": "o"}),
            ),
            (
                "delivery.resolve",
                json!({"swarm_id": SWARM, "delivery_id": DELIVERY,
                "action": "requeue", "accept_duplicate": true, "operation_id": "o"}),
            ),
            (
                "paseo.placement.change",
                json!({"swarm_id": SWARM, "expected_placement_revision": 1,
                "placement": refs, "operation_id": "o", "rebind": [{"member_id": "lead",
                    "expected_session": {"session_id": LEAD, "epoch": 1}, "replay_key": "rk"}]}),
            ),
            ("paseo.shadow.window.open", open),
            (
                "paseo.shadow.window.close",
                json!({"window_id": ids[1], "operation_id": "o",
                "reason": "done"}),
            ),
            (
                "paseo.shadow.window.discard",
                json!({"window_id": ids[0], "operation_id": "o"}),
            ),
            (
                "paseo.swarm.mode.begin",
                json!({"swarm_id": NATIVE, "operation_id": "o", "to": "kernel",
                "expected_mode_revision": 0, "expected_policy_revision": 1,
                "expected_lineage_revision": 0, "expected_placement_revision": 0,
                "expected_driver_epoch": 0, "drain_timeout_ms": 5_000, "manifest_count": 0,
                "host": {"control_revision": 1, "worker_ref": "wk", "barrier": {
                    "closed_at_ms": 5, "last_admission_ms": 4, "workers_quiesced": true}},
                "manifest_digest": no_items.as_str(), "placement": refs, "import": [],
                "parentless_generated": [], "resulting_policy_digest": wire.digest().unwrap().as_str(),
                "confirmed_differences": [], "drivers": [DRV], "last_native_seq": 3}),
            ),
            (
                "session.open",
                json!({"swarm_id": SWARM, "member_id": "kid", "operation_id": "o",
                "expected_session": {"session_id": KID, "epoch": 1},
                "credential": {"ceiling": ceiling, "ttl_ms": 600_000}}),
            ),
            (
                "session.credential.issue",
                json!({"swarm_id": SWARM, "operation_id": "o",
                "session": {"session_id": KID, "epoch": 1}, "ceiling": ceiling,
                "ttl_ms": 600_000}),
            ),
        ]
    }

    fn proposal_digest(h: &Harness<SqliteStore>) -> String {
        use swarm_kernel_core::lineage::LifecycleStore as _;
        let p = h
            .service
            .store()
            .proposal(&PROPOSAL.parse().unwrap())
            .unwrap();
        let hex = p.unwrap().proposal_digest.map(|b| format!("{b:02x}"));
        format!("sha256:{}", hex.concat())
    }

    /// Every value and every entry in `v`, as a JSON pointer.
    fn places(v: &Value, at: &str, out: &mut Vec<String>) {
        if !at.is_empty() {
            out.push(at.to_owned());
        }
        match v {
            Value::Object(o) => {
                for (k, v) in o {
                    places(v, &format!("{at}/{k}"), out);
                }
            }
            Value::Array(a) => {
                for (n, v) in a.iter().enumerate() {
                    places(v, &format!("{at}/{n}"), out);
                }
            }
            _ => {}
        }
    }

    /// Other values for the one at `at`, and the request without it.
    fn others(p: &Value, at: &str) -> Vec<(String, Value)> {
        let mut out = Vec::new();
        let old = p.pointer(at).unwrap();
        let new = match old {
            Value::Bool(b) => vec![json!(!b)],
            Value::Number(n) => vec![json!(n.as_u64().unwrap().saturating_add(1))],
            Value::String(s) => {
                let mut new = vec![
                    json!(format!("{s}x")),
                    json!(s.replacen(['1', '0'], "7", 1)),
                    json!(format!("{}77", s.get(..s.len().saturating_sub(2)).unwrap())),
                ];
                new.extend(
                    [
                        "bob",
                        "mute",
                        "plain",
                        "slow",
                        "create",
                        "archive",
                        "abandon",
                        "refuse",
                        "native",
                        "isolated",
                        "web.search",
                        "acme.other",
                    ]
                    .map(|w| json!(w)),
                );
                new
            }
            _ => Vec::new(),
        };
        for v in new.into_iter().filter(|v| v != old) {
            let mut q = p.clone();
            *q.pointer_mut(at).unwrap() = v.clone();
            out.push((v.to_string(), q));
        }
        let (parent, key) = at.rsplit_once('/').unwrap();
        let mut q = p.clone();
        match q.pointer_mut(parent).unwrap() {
            Value::Object(o) => drop(o.remove(key)),
            Value::Array(a) => drop(a.remove(key.parse().unwrap())),
            _ => unreachable!(),
        }
        out.push(("left out".into(), q));
        out
    }

    /// Whatever somebody changes in a request, the human sees another text, or there is
    /// nothing to approve.
    #[test]
    fn every_field_of_every_operation_is_shown() {
        let mut h = asked_by_with_recipient("lead", true);
        let requests = requests(&mut h);
        let gated: Vec<&str> = requests.iter().map(|(m, _)| *m).collect();
        for m in swarm_kernel_proto::envelope::Method::ALL {
            let gate = swarm_kernel_core::operator::gate_kind(m.as_str());
            let operation = gate == Some(swarm_kernel_core::operator::GateKind::Operation);
            assert_eq!(operation, gated.contains(&m.as_str()), "{}", m.as_str());
        }
        let mut silent = Vec::new();
        for (method, p) in &requests {
            let base = text(&h, method, p).unwrap_or_else(|e| panic!("{method}: {e}"));
            assert!(!base.contains("bytes of JSON"), "{base}");
            assert!(!base.contains("NOT SHOWN"), "{base}");
            let mut all = Vec::new();
            places(p, "", &mut all);
            for at in all.iter().filter(|at| *at != "/operation_id") {
                for (what, q) in others(p, at) {
                    match text(&h, method, &q) {
                        Ok(t) if told(&t) == told(&base) => {
                            silent.push(format!("{method} {at}: {what}"));
                        }
                        Ok(_) => {}
                        Err(e) => assert!(!e.is_empty()),
                    }
                }
            }
        }
        assert!(silent.is_empty(), "{silent:#?}");
    }

    /// A field that no operation has is refused before anybody is asked for a passphrase, in
    /// every object of every request, and the refusal names it, so that nothing in the name
    /// acts on the terminal.
    #[test]
    fn a_field_that_nobody_knows_is_refused_by_name() {
        let mut h = world();
        let long = "n".repeat(10_000);
        let names = [
            ("odd", "\"odd\"".to_owned()),
            ("", "\"\"".to_owned()),
            (
                "a`, expected `b\u{1b}[2J\r\nswarm: other \u{202e}\u{2066}",
                "\"a`, expected `b\\u001b[2J\\r\\nswarm: other \\u{202e}\\u{2066}\"".to_owned(),
            ),
            (
                &long,
                format!("\"{}\" and 9936 more characters", "n".repeat(64)),
            ),
        ];
        let mut tried = 0;
        for (method, p) in requests(&mut h) {
            // One that begins like a field of the request has its own name in the refusal.
            let mut q = p.clone();
            q["operation_id`, x"] = json!(1);
            let e = request(method, &q).unwrap_err();
            let want = "request file: params: unknown field \"operation_id`, x\"";
            assert_eq!(e, want, "{method}");
            let mut all = vec![String::new()];
            places(&p, "", &mut all);
            for at in all.iter().filter(|at| p.pointer(at).unwrap().is_object()) {
                // The names in `pools` are those of the pools.
                if at.ends_with("/pools") {
                    continue;
                }
                for (name, told) in &names {
                    let mut q = p.clone();
                    q.pointer_mut(at).unwrap()[*name] = json!(1);
                    let e = request(method, &q).err();
                    let want = format!("request file: params: unknown field {told}");
                    assert_eq!(e.as_ref(), Some(&want), "{method} {at}");
                }
                tried += 1;
            }
        }
        assert!(tried > 30, "{tried}");
    }

    /// Nobody is asked for a passphrase to end a waiting message (SPEC §12.4).
    #[test]
    fn a_cancel_is_not_approved() {
        let h = world();
        let p = json!({"swarm_id": SWARM, "delivery_id": DELIVERY, "action": "cancel",
            "operation_id": "o"});
        let e = text(&h, "delivery.resolve", &p).unwrap_err();
        assert!(e.contains("a cancel needs no approval"), "{e}");
    }

    /// The kind that the text gives for a plan entry which names none is the one of the intent
    /// that the commit writes, whatever the drivers serve, or the commit refuses.
    #[test]
    fn the_kind_of_a_plan_entry_is_the_one_that_the_commit_takes() {
        const OTHER: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
        let driver = |id: &str| {
            json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                "capabilities": ["lifecycle"]})
        };
        let policy = json!({"format": 2, "roles": [{"role_id": "r"}],
            "members": [member("lead", "r"), member("bob", "r"), member("carol", "r")],
            "concurrency": {"pools": {}, "expiry_minutes": 30}});
        // `bob` was launched as `paseo`, and works in a session of another kind.
        let world = |attached: &[(&str, &[&str])]| -> Harness<SqliteStore> {
            let mut h: Harness<SqliteStore> = authority_harness(&json!({
                "clock": {"now_utc_ms": NOW}, "policy": policy,
                "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM],
                        "capabilities": ["ext.paseo"]},
                    "one": driver(DRV), "two": driver(OTHER)},
                "authority": {SWARM: {"origin": "created", "created_title": "T",
                    "authority": "kernel", "native_mode": "off", "created_placement": "w"}},
                "sessions": [
                    {"session_id": LEAD, "member_id": "lead", "driver_id": DRV, "epoch": 1},
                    {"session_id": KID, "member_id": "bob", "driver_id": DRV, "epoch": 4,
                        "binding": {"kind": "acme.chat", "handle": "h"}}],
                "launches": [{"member_id": "bob", "launch_digest": digest("bb"),
                    "prompt_digest": digest("cc"), "binding_kind": "paseo"}]}))
            .unwrap();
            for (n, (who, kinds)) in attached.iter().enumerate() {
                attach(&mut h, who, 10 + n as u64, kinds);
            }
            h
        };
        fn attach(h: &mut Harness<SqliteStore>, who: &str, at: u64, kinds: &[&str]) {
            let c = h.caller(who).unwrap().on(ConnectionId(at));
            let p = json!({"swarm_id": SWARM, "worker_generation": at, "binding_kinds": kinds,
                "operation_id": format!("attach-{at}")});
            let r = h.call(&c, "driver.attach", &p);
            assert!(r.ok().is_some(), "{}", String::from_utf8_lossy(&r.raw));
        }
        let entry = |action: &str, member: &str, session: Value, kind: Option<&str>| {
            let mut e = json!({"action": action, "member_id": member, "replay_key": "rk"});
            if action != "archive" {
                e["launch_digest"] = digest("11").into();
                e["prompt_digest"] = digest("12").into();
            }
            if !session.is_null() {
                e["expected_session"] = session;
            }
            if let Some(k) = kind {
                e["binding_kind"] = k.into();
            }
            e
        };
        let pin = |id: &str, epoch: u64| json!({"session_id": id, "epoch": epoch});
        let none: &[(&str, &[&str])] = &[];
        let drivers: [&[(&str, &[&str])]; 5] = [
            none,
            &[("one", &["paseo"])],
            &[("one", &["acme.chat"])],
            &[("one", &["acme.chat", "paseo", "acme.other"])],
            &[("one", &["paseo"]), ("two", &["acme.chat"])],
        ];
        let mut done = 0;
        for attached in drivers {
            for (action, who, session, kind, issued) in [
                ("create", "carol", Value::Null, Some("paseo"), true),
                ("reset", "lead", pin(LEAD, 1), Some("paseo"), true),
                ("reset", "bob", pin(KID, 4), Some("acme.chat"), true),
                ("reset", "bob", pin(KID, 4), Some("paseo"), true),
                ("reset", "bob", pin(KID, 3), Some("acme.chat"), false),
                ("reset", "bob", pin(LEAD, 4), Some("acme.chat"), false),
                ("reset", "carol", pin(KID, 4), Some("acme.chat"), false),
                ("archive", "bob", pin(KID, 4), None, true),
            ] {
                // The drivers that serve the Swarm may change after the approval.
                for later in [false, true] {
                    let mut h = world(attached);
                    let p = json!({"swarm_id": SWARM, "expected_revision": 1,
                        "digest": digest("dd"), "operation_id": "o", "policy": policy,
                        "plan": [entry(action, who, session.clone(), kind)]});
                    let told = text(&h, "policy.commit", &p).unwrap();
                    let line = told
                        .lines()
                        .find(|l| l.contains("replay_key \"rk\""))
                        .unwrap();
                    match kind {
                        Some(k) => {
                            assert!(line.contains(&format!("binding_kind \"{k}\" ")), "{line}");
                        }
                        None => assert!(!line.contains("binding_kind"), "{line}"),
                    }
                    h.approve("operator", "policy.commit", &p).unwrap();
                    if later {
                        attach(&mut h, "two", 20, &["acme.late", "paseo"]);
                    }
                    let c = h.caller("operator").unwrap().on(ConnectionId(1));
                    let r = h.call(&c, "policy.commit", &p);
                    let raw = String::from_utf8_lossy(&r.raw);
                    let db = h.service.store().dir().unwrap().join("ledger.sqlite3");
                    let db = rusqlite::Connection::open(db).unwrap();
                    let mut q = db.prepare("SELECT binding_kind FROM intents").unwrap();
                    let kinds: Vec<Option<String>> = q
                        .query_map([], |r| r.get(0))
                        .unwrap()
                        .map(Result::unwrap)
                        .collect();
                    assert_eq!(r.ok().is_some(), issued, "{action} {who}: {raw}");
                    if !issued {
                        assert!(kinds.is_empty(), "{kinds:?}");
                    } else if kind.is_some() {
                        assert_eq!(kinds[0].as_deref(), kind);
                        done += 1;
                    }
                }
            }
        }
        assert_eq!(done, 40);
        // Without a kind there is nothing to approve.
        let h = world(none);
        for (action, session) in [("create", Value::Null), ("reset", pin(KID, 4))] {
            let p = json!({"swarm_id": SWARM, "expected_revision": 1, "digest": digest("dd"),
                "operation_id": "o", "policy": policy, "plan": [entry(action, "bob", session, None)]});
            assert!(text(&h, "policy.commit", &p).is_err(), "{action}");
        }
        // Another session after the approval: the commit refuses.
        let mut h = world(&[("one", &["paseo", "acme.chat"])]);
        let p = json!({"swarm_id": SWARM, "expected_revision": 1, "digest": digest("dd"),
            "operation_id": "o", "policy": policy, "plan": [entry("reset", "bob", pin(KID, 4), Some("acme.chat"))]});
        h.approve("operator", "policy.commit", &p).unwrap();
        let open = json!({"swarm_id": SWARM, "member_id": "bob",
            "expected_session": pin(KID, 4), "operation_id": "o-2"});
        h.approve("operator", "session.open", &open).unwrap();
        let c = h.caller("operator").unwrap().on(ConnectionId(1));
        let r = h.call(&c, "session.open", &open);
        assert!(r.ok().is_some(), "{}", String::from_utf8_lossy(&r.raw));
        let r = h.call(&c, "policy.commit", &p);
        assert!(r.ok().is_none(), "{}", String::from_utf8_lossy(&r.raw));
    }

    /// The whole text of a commit in which every part changes.
    #[test]
    fn a_commit_says_what_happens_to_whom() {
        let h = world();
        let shown = text(&h, "policy.commit", &commit()).unwrap();
        let own = |l: &&str| !l.starts_with("  request digest:");
        let got: Vec<&str> = shown.lines().filter(own).collect();
        let want = include_str!("summary/policy-commit.txt");
        assert_eq!(got, want.lines().collect::<Vec<_>>(), "{shown}");
    }

    /// The first policy of a Swarm on the native path, and one that takes its Orchestrator
    /// away. There are no generated members and no plan.
    #[test]
    fn a_commit_on_a_native_swarm() {
        let with_lead = |lead: Value| {
            json!({"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "o", "grants": lead}, {"role_id": "r"}],
                "members": [{"member_id": "lead", "role_id": "o", "pool": "claude"},
                    {"member_id": "bob", "role_id": "r", "pool": "codex"}],
                "concurrency": {"pools": {"claude": 2}, "expiry_minutes": 30}})
        };
        let second = json!({"format": 2, "roles": [role("r", json!([]))],
            "members": [{"member_id": "bob", "role_id": "r", "pool": "codex"}],
            "concurrency": {"pools": {"claude": 2}, "expiry_minutes": 30}});
        let first = with_lead(json!([{"capability": "team.message"}]));
        for (revision, before, next, want) in [
            (0, Value::Null, &first, include_str!("summary/first.txt")),
            (
                1,
                first.clone(),
                &second,
                include_str!("summary/second.txt"),
            ),
        ] {
            let h: Harness<SqliteStore> = authority_harness(&json!({
                "clock": {"now_utc_ms": NOW}, "policy": before,
                "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM], "capabilities": ["ext.paseo"]}},
                "authority": {SWARM: {"authority": "native", "native_mode": "off"}}}))
            .unwrap();
            let p = json!({"swarm_id": SWARM, "expected_revision": revision,
                "digest": digest("dd"), "operation_id": "o", "policy": next});
            let shown = text(&h, "policy.commit", &p).unwrap();
            assert_eq!(told(&shown), told(want), "{shown}");
        }
    }

    /// A commit closes the pending proposals when its policy no longer asks the human.
    #[test]
    fn a_commit_says_how_many_proposals_it_closes() {
        // The one proposal is of `lead`, or of `wait`, which ends with `lead`.
        for (parent, rule, closes) in [
            ("lead", "propose", 0),
            ("lead", "refuse", 1),
            ("wait", "propose", 1),
            ("wait", "refuse", 1),
        ] {
            let h = asked_by(parent);
            let mut p = commit();
            p["policy"]["spawn_policy"]["out_of_policy"] = json!(rule);
            let shown = text(&h, "policy.commit", &p).unwrap();
            let line = format!("\n  closes:         {closes} pending proposals\n");
            assert!(shown.contains(&line), "{parent} {rule}: {shown}");
        }
    }

    /// The text of a request, and the member of each intent that `reason` ended with the call.
    fn then_ended(
        h: &mut Harness<SqliteStore>,
        method: &str,
        p: &Value,
        reason: &str,
    ) -> (String, usize) {
        let shown = text(h, method, p).unwrap();
        h.approve("operator", method, p).unwrap();
        let c = h.caller("operator").unwrap().on(ConnectionId(1));
        let r = h.call(&c, method, p);
        assert!(r.ok().is_some(), "{}", String::from_utf8_lossy(&r.raw));
        let db = h.service.store().dir().unwrap().join("ledger.sqlite3");
        let db = rusqlite::Connection::open(db).unwrap();
        let count = "SELECT count(*) FROM intents WHERE reason = ?1 AND state = 'cancelled'";
        let ended: i64 = db.query_row(count, [reason], |r| r.get(0)).unwrap();
        (shown, usize::try_from(ended).unwrap())
    }

    fn abandon(id: &str) -> Value {
        json!({"intent_id": id, "action": "abandon", "operation_id": "o"})
    }

    /// A `workspace` ends with everything that waits for it, also through the `publish`; a
    /// `create` ends alone.
    #[test]
    fn an_abandoned_intent_is_shown_with_what_waits_for_it() {
        const FIRST: &str = "int_1123456789ABCDEFGHJKMNPQRS";
        const SECOND: &str = "int_2123456789ABCDEFGHJKMNPQRS";
        const THIRD: &str = "int_3123456789ABCDEFGHJKMNPQRS";
        const LAST: &str = "int_4123456789ABCDEFGHJKMNPQRS";
        let create = |id: &str, member: &str, on: Value| {
            json!({"intent_id": id, "kind": "create", "member_id": member, "origin": "restore",
                "replay_key": id, "launch_digest": digest("dd"), "prompt_digest": digest("ee"),
                "state": "pending", "depends_on": on})
        };
        for (id, want) in [
            (
                FIRST,
                &[
                    "publish for member (none)",
                    "create for member \"bob\"",
                    "create for member \"carol\"",
                ][..],
            ),
            (
                SECOND,
                &["create for member \"bob\"", "create for member \"carol\""],
            ),
            (THIRD, &[]),
        ] {
            let mut h: Harness<SqliteStore> = authority_harness(&json!({
                "clock": {"now_utc_ms": NOW}, "policy": committed(),
                "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM], "capabilities": ["ext.paseo"]}},
                "authority": {SWARM: {"origin": "created", "authority": "kernel",
                    "native_mode": "off"}},
                "intents": [
                    {"intent_id": FIRST, "kind": "workspace", "origin": "restore",
                        "replay_key": "w", "project_ref": "p", "state": "pending"},
                    {"intent_id": SECOND, "kind": "publish", "origin": "restore",
                        "replay_key": "p", "publication_digest": digest("cc"),
                        "state": "pending", "depends_on": [FIRST]},
                    create(THIRD, "bob", json!([SECOND])),
                    create(LAST, "carol", json!([SECOND]))]}))
            .unwrap();
            let (shown, ended) =
                then_ended(&mut h, "intent.resolve", &abandon(id), "dependency_failed");
            let list = shown.split("  ends with it:").nth(1).unwrap();
            let told: Vec<&str> = list.lines().skip(1).map(str::trim).collect();
            assert_eq!(told.get(..want.len()).unwrap(), want, "{shown}");
            assert!(
                list.trim_start().starts_with(&want.len().to_string()),
                "{shown}"
            );
            assert_eq!(ended, want.len(), "{shown}");
            assert!(shown.contains("  binding kind:   \""), "{shown}");
            // The stored result records that the work was hidden. No text of a later request
            // has the record: `text` looks for it.
            let db = h.service.store().dir().unwrap().join("ledger.sqlite3");
            let db = rusqlite::Connection::open(db).unwrap();
            let marked =
                "SELECT count(*) FROM operations WHERE CAST(result AS TEXT) GLOB '*ext_paseo*'";
            let marked: u32 = db.query_row(marked, [], |r| r.get(0)).unwrap();
            assert_eq!(marked, u32::from(id != THIRD));
            for later in [FIRST, SECOND, THIRD, LAST] {
                let _ = text(&h, "intent.resolve", &abandon(later));
            }
        }
    }

    /// When a driver may have begun with the `create` of the member, the kernel refuses the
    /// call, and the text says so.
    #[test]
    fn a_new_session_is_shown_with_the_work_that_keeps_it_from_being_opened() {
        let open = json!({"swarm_id": SWARM, "member_id": "wait", "expected_session": null,
            "operation_id": "o"});
        let mut h = world();
        let shown = text(&h, "session.open", &open).unwrap();
        let begun = format!(
            "open work:      create {INTENT}, now uncertain, attempt 3, its outcome \
            is not known; the call is refused until it is settled\n"
        );
        assert!(shown.contains(&begun), "{shown}");
        h.approve("operator", "session.open", &open).unwrap();
        let c = h.caller("operator").unwrap().on(ConnectionId(1));
        let r = h.call(&c, "session.open", &open);
        let raw = String::from_utf8_lossy(&r.raw);
        assert!(raw.contains("member_busy"), "{raw}");
    }

    /// An older kernel ended no session when a member of a `native` Swarm was removed: a member
    /// that comes back may be running.
    #[test]
    fn a_member_that_comes_back_is_shown_with_its_session() {
        // A `native` Swarm takes only the old format from a 0.3 connection.
        let without = |gone: &str| {
            let all = ["lead", "bob", "carol"].into_iter().filter(|m| *m != gone);
            let members: Vec<Value> = all
                .map(|m| json!({"member_id": m, "role_id": "r", "pool": "codex"}))
                .collect();
            json!({"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "r", "grants": []}], "members": members,
                "concurrency": {"pools": {}, "expiry_minutes": 30}})
        };
        let mut h: Harness<SqliteStore> = authority_harness(&json!({
            "clock": {"now_utc_ms": NOW}, "policy": without("none"),
            "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM], "capabilities": ["ext.paseo"]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["lifecycle"]}},
            "authority": {SWARM: {"authority": "native", "native_mode": "off"}},
            "sessions": [{"session_id": LEAD, "member_id": "bob", "driver_id": DRV,
                "epoch": 1}]}))
        .unwrap();
        let mut shown = String::new();
        for (n, gone) in ["bob", "carol", "none"].into_iter().enumerate() {
            let p = json!({"swarm_id": SWARM, "expected_revision": n + 1, "digest": digest("dd"),
                "operation_id": format!("o-{n}"), "policy": without(gone)});
            shown.push_str(&then_ended(&mut h, "policy.commit", &p, "-").0);
            if gone == "bob" {
                let db = h.service.store().dir().unwrap().join("ledger.sqlite3");
                let db = rusqlite::Connection::open(db).unwrap();
                db.execute_batch(&reopened("member = 'bob' AND end_reason = 'terminated'"))
                    .unwrap();
                let open = "SELECT count(*) FROM sessions WHERE member = 'bob'";
                assert_eq!(db.query_row(open, [], |r| r.get(0)), Ok(1));
            }
        }
        let had = "had this name before and keeps its history; open mail: 0\n";
        let kept = format!(
            "{had}      keeps session {LEAD} epoch 1 owner {DRV} and 0 live \
            credentials, 0 of them without a ceiling\n"
        );
        assert_eq!(shown.matches(&kept).count(), 1, "{shown}");
        // `carol` comes back without a session.
        assert_eq!(shown.matches(had).count(), 2, "{shown}");
    }

    /// A long value goes on in marked rows, and none of its parts begins a row unmarked, at
    /// any width. Too narrow a terminal shows nothing.
    #[test]
    fn no_part_of_a_value_begins_a_row() {
        let scope = "x ".repeat(20)
            + &" ".repeat(200)
            + "  removed:        0"
            + "\u{5d0}\u{4f60}\u{1f600}\u{301}";
        let mut p = commit();
        p["policy"]["roles"][0]["grants"][1]["scope"] = json!([scope]);
        let shown = text(&world(), "policy.commit", &p).unwrap();
        assert!(
            shown.contains("\\u{5d0}\u{4f60}\\u{1f600}\\u{301}"),
            "{shown}"
        );
        let lines: Vec<&str> = shown.lines().collect();
        for width in 40..300 {
            let rows = summary::fitted(&shown, Some(width)).unwrap();
            let mut starts = Vec::new();
            for row in rows.lines() {
                let wide = row.chars().filter(|c| !c.is_ascii()).count();
                assert!(
                    row.chars().count() + wide < usize::from(width),
                    "{width}: {row}"
                );
                if let Some(rest) = row.strip_prefix("\u{21b3} ") {
                    assert!(!rest.is_empty());
                } else {
                    starts.push(row);
                }
            }
            assert_eq!(starts.len(), lines.len(), "{width}");
            assert!(starts.iter().zip(&lines).all(|(s, l)| l.starts_with(s)));
            // Nothing is lost.
            assert_eq!(rows.replace("\n\u{21b3} ", ""), shown);
        }
        assert!(!lines.iter().any(|l| l.contains("x   ")), "{shown}");
        assert_eq!(
            summary::fitted(&shown, None),
            summary::fitted(&shown, Some(80))
        );
        for width in [0, 1, 39] {
            assert!(
                summary::fitted(&shown, Some(width))
                    .unwrap_err()
                    .contains("40")
            );
        }
    }
}
