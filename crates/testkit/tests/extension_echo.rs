//! Who gets which method, for every method of the wire (SPEC §15.12, §15.14 area 8): role,
//! `ext.paseo` echo, session version, kind of Swarm and params. The list of methods comes from
//! the schemas, so a new one fails here until somebody says who may call it. Both store
//! backends, without Paseo.

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::Path;

    use serde_json::{Value, json};
    use swarm_kernel_proto::handshake::Version;
    use swarm_kernel_server::Caller;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, Response, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const KERNEL: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const OUTSIDE: &str = "swarm_2123456789ABCDEFGHJKMNPQRS";
    const UNKNOWN: &str = "swarm_7123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const OBS: &str = "obs_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    const VERSIONS: [Version; 3] = [Version::V0_1, Version::V0_2, Version::V0_3];
    const ROLES: [&str; 4] = ["operator", "driver", "observer", "session"];

    /// Every method: who may call it, and the first version that has it.
    const METHODS: [(&str, &str, Version); 56] = [
        ("capability.check", "driver session", Version::V0_3),
        ("delivery.resolve", "operator", Version::V0_1),
        ("driver.attach", "driver", Version::V0_3),
        ("driver.availability", "driver", Version::V0_3),
        ("driver.detach", "driver", Version::V0_3),
        ("driver.intent_report", "driver", Version::V0_3),
        ("driver.intents", "driver", Version::V0_3),
        ("driver.lease", "driver", Version::V0_1),
        ("driver.occupancy", "driver", Version::V0_1),
        ("driver.reconcile", "driver", Version::V0_1),
        ("driver.report", "driver", Version::V0_1),
        ("intent.list", "operator driver", Version::V0_3),
        ("intent.resolve", "operator", Version::V0_3),
        ("lineage.get", "operator driver", Version::V0_3),
        ("member.approve", "operator", Version::V0_3),
        ("member.proposals", "operator driver", Version::V0_3),
        ("member.reject", "operator", Version::V0_3),
        ("member.release", "operator", Version::V0_3),
        ("member.reset", "operator", Version::V0_3),
        ("member.spawn", "driver", Version::V0_3),
        ("member.terminate", "operator driver", Version::V0_3),
        ("message.ack", "session", Version::V0_3),
        ("message.get", "operator driver session", Version::V0_1),
        ("message.inbox", "session", Version::V0_3),
        ("message.list", "operator driver session", Version::V0_1),
        ("message.send", "driver session", Version::V0_1),
        ("operation.lookup", "operator driver", Version::V0_3),
        ("paseo.placement.change", "operator", Version::V0_3),
        ("paseo.shadow.gap", "observer", Version::V0_3),
        ("paseo.shadow.report", "operator", Version::V0_3),
        ("paseo.shadow.stages", "operator", Version::V0_3),
        ("paseo.shadow.submit", "observer", Version::V0_3),
        ("paseo.shadow.window.close", "operator", Version::V0_3),
        ("paseo.shadow.window.discard", "operator", Version::V0_3),
        ("paseo.shadow.window.open", "operator", Version::V0_3),
        ("paseo.shadow.windows", "operator", Version::V0_3),
        ("paseo.swarm.handback.consume", "operator", Version::V0_3),
        ("paseo.swarm.handback.get", "operator", Version::V0_3),
        ("paseo.swarm.mode.abort", "operator", Version::V0_3),
        ("paseo.swarm.mode.begin", "operator", Version::V0_3),
        ("paseo.swarm.mode.commit", "operator", Version::V0_3),
        ("paseo.swarm.mode.get", "operator driver", Version::V0_3),
        ("paseo.swarm.mode.manifest", "operator", Version::V0_3),
        ("paseo.swarm.mode.settle", "operator", Version::V0_3),
        ("paseo.swarm.register", "operator", Version::V0_3),
        ("policy.commit", "operator", Version::V0_1),
        ("policy.get", "operator", Version::V0_1),
        ("session.bind", "driver", Version::V0_1),
        ("session.credential.issue", "operator driver", Version::V0_3),
        (
            "session.credential.revoke",
            "operator driver",
            Version::V0_3,
        ),
        ("session.end", "operator driver", Version::V0_3),
        ("session.info", "session", Version::V0_3),
        ("session.open", "operator", Version::V0_3),
        ("swarm.create", "operator", Version::V0_3),
        ("swarm.list", "operator", Version::V0_3),
        ("swarm.status", "operator driver", Version::V0_3),
    ];

    /// The names of 0.3 that the extension replaced, and the method that nothing replaces.
    const GONE: [&str; 19] = [
        "swarm.register",
        "swarm.mode.get",
        "swarm.mode.begin",
        "swarm.mode.settle",
        "swarm.mode.commit",
        "swarm.mode.abort",
        "swarm.mode.manifest",
        "swarm.handback.get",
        "swarm.handback.consume",
        "shadow.window.open",
        "shadow.window.close",
        "shadow.window.discard",
        "shadow.submit",
        "shadow.gap",
        "shadow.report",
        "shadow.stages",
        "shadow.windows",
        "placement.change",
        "swarm.reconcile",
    ];

    fn create_params() -> Value {
        json!({"operation_id": "op-c",
            "registration": {"locator": "loc-1", "team_id": "team-a"},
            "policy": {"format": 2, "roles": [{"role_id": "plain"}],
                "members": [{"member_id": "lead", "role_id": "plain"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "plan": []})
    }

    fn policy() -> Value {
        json!({"format": 1, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "worker"}],
            "members": [{"member_id": "lead", "role_id": "worker", "provider": "codex"}],
            "concurrency": {"per_provider": {"codex": 4}, "expiry_minutes": 30}})
    }

    /// This needs an approval on every Swarm, whoever calls.
    const ASKS_FIRST: &str = "paseo.swarm.mode.begin";

    /// A kernel with a registered `native` Swarm, a registered `kernel` Swarm, a created one
    /// (its ID is returned) and one outside the scopes of everybody asked here.
    fn world<S: FixtureStore>(passphrase: bool) -> (Harness<S>, String) {
        let all = [SWARM, KERNEL];
        let ext = json!(["ext.paseo"]);
        let mut f = json!({
            "clock": {"now_utc_ms": NOW},
            "policy": policy(),
            "authority": {
                SWARM: {"authority": "native", "native_mode": "off"},
                KERNEL: {"authority": "kernel", "native_mode": "off", "mode_revision": 1},
                OUTSIDE: {"authority": "native", "native_mode": "off"}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": all, "capabilities": ext},
                "driver": {"kind": "driver", "id": DRV, "scopes": all, "operator": OP,
                    "capabilities": ext},
                "observer": {"kind": "observer", "id": OBS, "scopes": all, "operator": OP,
                    "capabilities": ext},
                "stranger": {"kind": "operator", "id": "op_1123456789ABCDEFGHJKMNPQRS",
                    "scopes": [OUTSIDE]}},
            "grants": [{"operator": "operator", "kind": "operation", "method": "swarm.create",
                "operation_id": "op-c",
                "request": {"method": "swarm.create", "params": create_params()}}]
        });
        if passphrase {
            f["passphrases"] = json!(["operator"]);
        }
        let mut h = authority_harness::<S>(&f).unwrap();
        let op = h.caller("operator").unwrap();
        let r = h.call(&op, "swarm.create", &create_params());
        let made = r.ok().unwrap_or_else(|| panic!("{r:?}"))["swarm_id"].clone();
        (h, made.as_str().unwrap().to_owned())
    }

    /// A connection of `role`. The kernel gives the echo to no session principal and to no
    /// session below 0.3 (`negotiate_capabilities`); here a caller can have it all the same,
    /// so that the tests see that it changes nothing.
    fn who<S: FixtureStore>(h: &Harness<S>, role: &str, echo: bool, version: Version) -> Caller {
        let caller = match role {
            "session" => Caller::session(
                "cred_0123456789ABCDEFGHJKMNPQRS".parse().unwrap(),
                SWARM.parse().unwrap(),
            ),
            _ => h.caller(role).unwrap(),
        };
        caller.on(ConnectionId(3)).at(version).with_extension(echo)
    }

    /// Params that the schema accepts, for the Swarm `swarm`. A method that names no Swarm
    /// gets IDs that name nothing, and `register` a natural key that is free.
    fn valid(method: &str, swarm: &str) -> Value {
        let trn = "trn_0123456789ABCDEFGHJKMNPQRS";
        let win = "win_0123456789ABCDEFGHJKMNPQRS";
        let hnd = "hbk_0123456789ABCDEFGHJKMNPQRS";
        let digest = format!("sha256:{}", "ab".repeat(32));
        match method {
            "paseo.swarm.register" => json!({"locator": "loc-9", "team_id": "team-z",
                "operation_id": "op-x"}),
            "paseo.swarm.mode.get"
            | "paseo.shadow.windows"
            | "paseo.shadow.report"
            | "paseo.shadow.stages" => json!({"swarm_id": swarm}),
            "paseo.swarm.mode.begin" => json!({"swarm_id": swarm, "operation_id": "op-x",
                "to": "native", "native_mode": "off", "expected_mode_revision": 0,
                "expected_policy_revision": 1, "expected_lineage_revision": 0,
                "expected_placement_revision": 0, "expected_driver_epoch": 0,
                "drain_timeout_ms": 60_000, "host": {"control_revision": 1, "worker_ref": "w",
                    "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}}}),
            "paseo.swarm.mode.settle" => json!({"transition_id": trn, "operation_id": "op-x",
                "items": [{"item_ref": "m1", "kind": "message", "disposition": "delivered"}]}),
            "paseo.swarm.mode.commit" => json!({"transition_id": trn, "operation_id": "op-x"}),
            "paseo.swarm.mode.abort" => json!({"transition_id": trn, "operation_id": "op-x",
                "reason": "r"}),
            "paseo.swarm.mode.manifest" => json!({"swarm_id": swarm, "transition_id": trn}),
            "paseo.swarm.handback.get" => json!({"swarm_id": swarm, "handback_id": hnd,
                "part": "header"}),
            "paseo.swarm.handback.consume" => json!({"swarm_id": swarm, "handback_id": hnd,
                "handback_digest": digest, "consumer_operation_id": "op-x"}),
            "paseo.placement.change" => json!({"swarm_id": swarm, "operation_id": "op-x",
                "expected_placement_revision": 0,
                "placement": {"project_ref": "p", "workspace_ref": "w"}, "rebind": []}),
            "paseo.shadow.window.open" => json!({"swarm_id": swarm, "observer": OBS,
                "operation_id": "op-x", "policy_revision": 1, "control_revision": 0,
                "mode_revision": 0, "trust": {"host": "sandboxed",
                    "operator_approved_baseline": true, "members_sandboxed": true}}),
            "paseo.shadow.window.close" => json!({"window_id": win, "operation_id": "op-x",
                "reason": "r"}),
            "paseo.shadow.window.discard" => json!({"window_id": win, "operation_id": "op-x"}),
            "paseo.shadow.submit" => json!({"window_id": win, "observations": [
                {"observation_id": "o-1", "observed_at": NOW,
                 "capture": {"run_id": "r", "ordinal": 1}, "kind": "fact", "fact": "occupancy",
                 "data": {"member_id": "lead", "agent_ref": "a", "state": "idle",
                    "reserved": false}}]}),
            "paseo.shadow.gap" => json!({"window_id": win, "gap_id": "g", "reason": "restart",
                "count": 1, "from": 1, "to": 2}),
            other => panic!("no params for {other}"),
        }
    }

    /// The methods of the extension that name their Swarm by its ID.
    fn names_a_swarm(method: &str) -> bool {
        valid(method, SWARM).get("swarm_id").is_some()
    }

    /// The answer without the ID of the request.
    fn answer(r: &Response) -> Value {
        let mut body: Value = serde_json::from_slice(&r.raw).unwrap();
        body.as_object_mut().unwrap().remove("id").unwrap();
        body
    }

    fn error(r: &Response) -> (Option<&'static str>, Option<String>) {
        let body: Value = serde_json::from_slice(&r.raw).unwrap_or_default();
        let reason = body["error"]["data"]["reason"].as_str().map(str::to_owned);
        (r.code(), reason)
    }

    /// The methods that a 0.1 frame may name are those that a 0.1 session has.
    #[test]
    fn the_envelope_lists_the_methods_of_0_1() {
        let envelope: Value =
            serde_json::from_str(include_str!("../../../protocol/schema/envelope.json")).unwrap();
        let listed: BTreeSet<&str> = envelope["$defs"]["method"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m.as_str().unwrap())
            .collect();
        let first = METHODS.iter().filter(|(_, _, v)| *v == Version::V0_1);
        let served = first.map(|(m, _, _)| *m).chain(["hello", "auth"]).collect();
        assert_eq!(listed, served);
    }

    /// Every method of the schemas has a row, and every row a method.
    #[test]
    fn the_table_has_every_method_of_the_schemas() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../protocol/schema");
        let mut named = BTreeSet::new();
        for file in std::fs::read_dir(dir).unwrap() {
            let path = file.unwrap().path();
            // The handshake is not called on a connection, and an event is no method.
            if path.ends_with("handshake.json") || path.ends_with("events.json") {
                continue;
            }
            let schema: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            let defs = schema["$defs"].as_object().cloned().unwrap_or_default();
            named.extend(
                defs.keys()
                    .filter_map(|k| Some(k.split_once(".params")?.0.to_owned())),
            );
            let listed = schema["x-methods"].as_object().cloned().unwrap_or_default();
            for (method, says) in listed {
                let row = METHODS.iter().find(|m| m.0 == method);
                let row = row.unwrap_or_else(|| panic!("{method} has no row"));
                if method != "capability.check" {
                    let roles: BTreeSet<&str> = says["roles"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|r| r.as_str().unwrap())
                        .collect();
                    assert_eq!(roles, row.1.split(' ').collect(), "{method}");
                }
                named.insert(method);
            }
        }
        let rows: BTreeSet<String> = METHODS.iter().map(|m| m.0.to_owned()).collect();
        assert_eq!(rows, named);
        for gone in GONE {
            assert!(!rows.contains(gone), "{gone}");
        }
    }

    /// Role × echo × version, with params that no method accepts. Whoever may call the method
    /// gets `invalid_params`, so nothing else refused it before its params were read.
    fn who_may_call_what<S: FixtureStore>() {
        let (mut h, _) = world::<S>(false);
        let broken = json!({"zz": 1});
        for (method, roles, since) in METHODS {
            for role in ROLES {
                for version in VERSIONS {
                    for echo in [true, false] {
                        let c = who(&h, role, echo, version);
                        let r = h.call(&c, method, &broken);
                        let case = format!("{method} {role} {version} echo {echo}: {r:?}");
                        let extension = method.starts_with("paseo.");
                        let may = roles.split(' ').any(|r| r == role) && (echo || !extension);
                        let (want, closed) = if version < since {
                            ("protocol_error", true)
                        } else if may {
                            ("invalid_params", false)
                        } else {
                            ("forbidden", false)
                        };
                        assert_eq!(r.code(), Some(want), "{case}");
                        assert_eq!(r.closed, closed, "{case}");
                    }
                }
            }
        }
    }

    /// The old names are unknown for everybody, with and without the echo.
    fn an_old_name_is_an_unknown_method<S: FixtureStore>() {
        let (mut h, _) = world::<S>(false);
        for method in GONE {
            for role in ROLES {
                for version in VERSIONS {
                    for echo in [true, false] {
                        let c = who(&h, role, echo, version);
                        let r = h.call(&c, method, &json!({"swarm_id": SWARM}));
                        let case = format!("{method} {role} {version} echo {echo}: {r:?}");
                        assert_eq!(r.code(), Some("protocol_error"), "{case}");
                        assert!(r.closed, "{case}");
                    }
                }
            }
        }
    }

    /// Without the echo, and for the wrong role with or without it, an extension method gives
    /// one answer, whatever the params say and name. Nothing is written.
    fn a_refusal_does_not_depend_on_the_params<S: FixtureStore>() {
        let (mut h, made) = world::<S>(true);
        let free = h.call(
            &who(&h, "session", false, Version::V0_3),
            "policy.get",
            &json!({}),
        );
        assert_eq!(free.code(), Some("forbidden"));
        let audited = h.service.store().audit_len();
        for (method, roles, _) in METHODS.iter().filter(|m| m.0.starts_with("paseo.")) {
            for role in ROLES {
                for echo in [true, false] {
                    if echo && roles.split(' ').any(|r| r == role) {
                        continue;
                    }
                    let c = who(&h, role, echo, Version::V0_3);
                    let mut params = vec![json!({}), json!({"zz": 1}), json!({"swarm_id": 7})];
                    for swarm in [SWARM, KERNEL, OUTSIDE, UNKNOWN, &made] {
                        params.push(valid(method, swarm));
                    }
                    for p in params {
                        let r = h.call(&c, method, &p);
                        assert_eq!(
                            answer(&r),
                            answer(&free),
                            "{method} {role} echo {echo}: {p}"
                        );
                        assert!(!r.closed);
                    }
                }
            }
        }
        assert_eq!(h.service.store().audit_len(), audited);
    }

    /// With the echo: a created Swarm is no Swarm of the extension, one outside the scopes
    /// and one that does not exist look the same, and a registered one is acted on.
    fn the_kind_of_swarm_decides<S: FixtureStore>() {
        for (method, roles, _) in METHODS.iter().filter(|m| m.0.starts_with("paseo.")) {
            let (mut h, made) = world::<S>(false);
            let role = roles.split(' ').next().unwrap();
            let c = who(&h, role, true, Version::V0_3);
            if !names_a_swarm(method) {
                continue;
            }
            let r = h.call(&c, method, &valid(method, &made));
            let want = (Some("conflict"), Some("not_extension_swarm".to_owned()));
            assert_eq!(error(&r), want, "{method}: {r:?}");
            let outside = h.call(&c, method, &valid(method, OUTSIDE));
            let unknown = h.call(&c, method, &valid(method, UNKNOWN));
            // The method that always needs an approval asks for it before it looks for the
            // Swarm (SPEC §12.4), so that answer tells nothing either.
            let (code, reason) = error(&outside);
            let asked = reason.as_deref() == Some("approval_required");
            assert_eq!(asked, *method == ASKS_FIRST, "{method}: {outside:?}");
            assert!(asked || code == Some("not_found"), "{method}: {outside:?}");
            assert_eq!(answer(&outside), answer(&unknown), "{method}");
            for swarm in [SWARM, KERNEL] {
                let r = h.call(&c, method, &valid(method, swarm));
                let (code, reason) = error(&r);
                // Whoever has a passphrase to give gets as far as the approval.
                let approval = reason.as_deref() == Some("approval_required");
                let early = ["forbidden", "protocol_error", "invalid_params", "internal"];
                assert!(
                    approval || code.is_none_or(|c| !early.contains(&c)),
                    "{method} {swarm}: {r:?}"
                );
                assert_ne!(reason.as_deref(), Some("not_extension_swarm"), "{method}");
            }
        }
    }

    /// The natural key of a created Swarm, with the echo.
    fn a_created_swarm_is_not_registered<S: FixtureStore>() {
        let (mut h, _) = world::<S>(false);
        let c = who(&h, "operator", true, Version::V0_3);
        let p = json!({"locator": "loc-1", "team_id": "team-a", "operation_id": "op-r"});
        let r = h.call(&c, "paseo.swarm.register", &p);
        let want = (Some("conflict"), Some("not_extension_swarm".to_owned()));
        assert_eq!(error(&r), want);
    }

    fn open_grants<S: FixtureStore>(h: &Harness<S>) -> usize {
        let all = h.service.store().all_grants().unwrap();
        all.iter().filter(|g| g.consumed_at.is_none()).count()
    }

    /// `not_extension_swarm` stands before the approval: with an open approval for exactly
    /// this request the answer is the same, and the approval is still open.
    fn a_created_swarm_costs_no_approval<S: FixtureStore>() {
        for method in [
            "paseo.swarm.mode.begin",
            "paseo.placement.change",
            "paseo.shadow.window.open",
            "paseo.swarm.handback.consume",
        ] {
            let (mut h, made) = world::<S>(true);
            let c = who(&h, "operator", true, Version::V0_3);
            let p = valid(method, &made);
            let without = h.call(&c, method, &p);
            h.approve("operator", method, &p).unwrap();
            let open = open_grants(&h);
            assert!(open >= 1, "{method}");
            let with = h.call(&c, method, &p);
            assert_eq!(answer(&with), answer(&without), "{method}");
            let want = (Some("conflict"), Some("not_extension_swarm".to_owned()));
            assert_eq!(error(&with), want, "{method}");
            assert_eq!(open_grants(&h), open, "{method}");
        }
    }

    /// The policy of a `native` Swarm belongs to the other orchestrator. Without the echo it
    /// is refused before a stored result is given out and before an approval is spent. With
    /// the echo both still work. 0.1 and 0.2 sessions keep their rules until H1-7.
    fn the_policy_of_a_native_swarm_needs_the_echo<S: FixtureStore>() {
        let (mut h, _) = world::<S>(true);
        let commit = |id: &str, expected: u64| {
            json!({"swarm_id": SWARM, "operation_id": id, "expected_revision": expected,
                "digest": format!("sha256:{}", "aa".repeat(32)), "policy": policy()})
        };
        let with = who(&h, "operator", true, Version::V0_3);
        let without = who(&h, "operator", false, Version::V0_3);
        let get = json!({"swarm_id": SWARM});
        h.approve("operator", "policy.commit", &commit("p-1", 1))
            .unwrap();
        let done = h.call(&with, "policy.commit", &commit("p-1", 1));
        assert!(done.ok().is_some(), "{done:?}");
        let next = commit("p-2", 2);
        h.approve("operator", "policy.commit", &next).unwrap();
        let (open, audited) = (open_grants(&h), h.service.store().audit_len());
        let want = (Some("conflict"), Some("not_kernel_authority".to_owned()));
        for (method, p) in [
            ("policy.commit", &commit("p-1", 1)),
            ("policy.commit", &next),
            ("policy.commit", &commit("p-3", 9)),
            ("policy.get", &get),
        ] {
            let r = h.call(&without, method, p);
            assert_eq!(error(&r), want, "{method} {p}: {r:?}");
        }
        assert_eq!(open_grants(&h), open);
        assert_eq!(h.service.store().audit_len(), audited);
        // Outside the scopes the authority of the Swarm is not told.
        let r = h.call(&without, "policy.get", &json!({"swarm_id": OUTSIDE}));
        assert_eq!(error(&r), (Some("not_found"), None));

        let again = h.call(&with, "policy.commit", &commit("p-1", 1));
        assert_eq!(again.ok(), done.ok());
        assert!(h.call(&with, "policy.get", &get).ok().is_some());
        assert!(h.call(&with, "policy.commit", &next).ok().is_some());
        for version in [Version::V0_1, Version::V0_2] {
            let old = who(&h, "operator", false, version);
            assert!(h.call(&old, "policy.get", &get).ok().is_some(), "{version}");
        }
        // A `kernel` Swarm needs no echo.
        let r = h.call(&without, "policy.get", &json!({"swarm_id": KERNEL}));
        assert_ne!(r.code(), Some("conflict"), "{r:?}");
    }

    macro_rules! on_both {
        ($($test:ident),* $(,)?) => {
            mod memory {
                $(#[test] fn $test() { super::$test::<super::MemoryStore>(); })*
            }
            mod sqlite {
                $(#[test] fn $test() { super::$test::<super::SqliteStore>(); })*
            }
        };
    }

    on_both!(
        who_may_call_what,
        an_old_name_is_an_unknown_method,
        a_refusal_does_not_depend_on_the_params,
        the_kind_of_swarm_decides,
        a_created_swarm_is_not_registered,
        a_created_swarm_costs_no_approval,
        the_policy_of_a_native_swarm_needs_the_echo,
    );
}
