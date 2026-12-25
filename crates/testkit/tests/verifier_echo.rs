//! Verifier, H1-6 part 2 (Lead #1122): sessions of 0.1 and 0.2 open nothing on a `native`
//! Swarm that 0.3 with the echo keeps shut, a refusal without the echo costs nothing, and the
//! old name of `pool_counts` is no field any more. Both store backends, without Paseo.

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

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

    /// How a connection can come: 0.1, 0.2, 0.3 with the echo, 0.3 without it.
    const WITH: (Version, bool) = (Version::V0_3, true);
    const WITHOUT: (Version, bool) = (Version::V0_3, false);
    const OLDER: [(Version, bool); 2] = [(Version::V0_1, false), (Version::V0_2, false)];

    fn policy(cap: u64) -> Value {
        json!({"format": 1, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "worker"}],
            "members": [{"member_id": "lead", "role_id": "worker", "provider": "codex"}],
            "concurrency": {"per_provider": {"codex": cap}, "expiry_minutes": 30}})
    }

    /// SWARM is `native`, switched before or never; every principal may ask for the echo.
    fn world<S: FixtureStore>(passphrase: bool, switched: bool) -> Harness<S> {
        let ext = json!(["ext.paseo"]);
        let revision = if switched { 2 } else { 0 };
        let scopes = json!([SWARM, KERNEL]);
        let mut f = json!({
            "clock": {"now_utc_ms": NOW},
            "policy": policy(4),
            "authority": {
                SWARM: {"authority": "native", "native_mode": "shadow",
                    "mode_revision": revision},
                KERNEL: {"authority": "kernel", "native_mode": "off", "mode_revision": 1},
                OUTSIDE: {"authority": "native", "native_mode": "off"}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": scopes,
                    "capabilities": ext},
                "driver": {"kind": "driver", "id": DRV, "scopes": scopes, "operator": OP,
                    "capabilities": ext},
                "observer": {"kind": "observer", "id": OBS, "scopes": scopes, "operator": OP,
                    "capabilities": ext},
                "stranger": {"kind": "operator", "id": "op_1123456789ABCDEFGHJKMNPQRS",
                    "scopes": [OUTSIDE]}}});
        if passphrase {
            f["passphrases"] = json!(["operator"]);
        }
        authority_harness::<S>(&f).unwrap()
    }

    fn who<S: FixtureStore>(h: &Harness<S>, role: &str, how: (Version, bool)) -> Caller {
        let caller = h.caller(role).unwrap();
        caller.on(ConnectionId(3)).at(how.0).with_extension(how.1)
    }

    fn commit(swarm: &str, id: &str, expected: u64, cap: u64) -> Value {
        json!({"swarm_id": swarm, "operation_id": id, "expected_revision": expected,
            "digest": format!("sha256:{}", "aa".repeat(32)), "policy": policy(cap)})
    }

    fn reason(r: &Response) -> Option<String> {
        let body: Value = serde_json::from_slice(&r.raw).unwrap();
        body["error"]["data"]["reason"].as_str().map(str::to_owned)
    }

    /// The approval is missing. Sessions below 0.3 are not told the reason.
    fn asks(r: &Response, version: Version) -> bool {
        r.code() == Some("forbidden")
            && (version < Version::V0_3 || reason(r).as_deref() == Some("approval_required"))
    }

    fn places(v: &Value, at: &str, out: &mut BTreeSet<String>) {
        out.insert(at.to_owned());
        match v {
            Value::Object(o) => o
                .iter()
                .for_each(|(k, v)| places(v, &format!("{at}/{k}"), out)),
            Value::Array(a) => a.iter().for_each(|v| places(v, &format!("{at}/*"), out)),
            _ => {}
        }
    }

    /// V1, V2, V3: each request on a ledger of its own, in every version. An older session gets
    /// what 0.3 with the echo gets, or less: no success more, no field more, and it needs the
    /// approval in the same cases.
    fn an_older_session_opens_nothing<S: FixtureStore>() {
        let requests = || {
            let mut out = Vec::new();
            for swarm in [SWARM, OUTSIDE, UNKNOWN] {
                out.push(("policy.get", json!({"swarm_id": swarm})));
                for (id, expected, cap) in [("new", 1, 9), ("same", 1, 4), ("stale", 0, 9)] {
                    out.push(("policy.commit", commit(swarm, id, expected, cap)));
                }
            }
            out
        };
        // Drivers and observers have neither method, on any Swarm.
        let mut h = world::<S>(false, false);
        for role in ["driver", "observer"] {
            for how in [OLDER[0], OLDER[1], WITH, WITHOUT] {
                let c = who(&h, role, how);
                for (method, p) in requests() {
                    let r = h.call(&c, method, &p);
                    let case = format!("{role} {} {method}: {r:?}", how.0);
                    assert_eq!((r.code(), reason(&r)), (Some("forbidden"), None), "{case}");
                }
            }
        }
        for (passphrase, switched) in [(true, true), (true, false), (false, true), (false, false)] {
            // Only without an approval does a commit change the ledger, so the others share it.
            let mut shared = world::<S>(passphrase, switched);
            let mut succeeded = Vec::new();
            for (method, p) in requests() {
                let mut run = |how: (Version, bool)| {
                    if !passphrase && !switched {
                        shared = world::<S>(passphrase, switched);
                    }
                    let c = who(&shared, "operator", how);
                    shared.call(&c, method, &p)
                };
                let new = run(WITH);
                for how in OLDER {
                    let old = run(how);
                    let case = format!(
                        "{} passphrase {passphrase} switched {switched} {method} {p}: {old:?} {new:?}",
                        how.0
                    );
                    assert_eq!(asks(&old, how.0), asks(&new, WITH.0), "{case}");
                    let Some(got) = old.ok() else {
                        continue;
                    };
                    let want = new.ok().unwrap_or_else(|| panic!("{case}"));
                    let (mut a, mut b) = (BTreeSet::new(), BTreeSet::new());
                    places(&Value::Object(got.clone()), "", &mut a);
                    places(&Value::Object(want.clone()), "", &mut b);
                    assert!(a.is_subset(&b), "{case}");
                    succeeded.push(case);
                }
            }
            // `get`; and where no approval is needed, the two commits that fit.
            let want = if passphrase || switched { 2 } else { 6 };
            assert_eq!(
                succeeded.len(),
                want,
                "passphrase {passphrase} switched {switched}"
            );
        }
    }

    /// V2, V4: three refusals without the echo write nothing. Then the approval works once,
    /// for its own request only, whichever version uses it. The stored answer goes to every
    /// connection but the one without the echo.
    fn a_refusal_costs_nothing_and_an_approval_works_once<S: FixtureStore>() {
        for first in [OLDER[0], OLDER[1], WITH] {
            let mut h = world::<S>(true, true);
            let p = commit(SWARM, "one", 1, 9);
            h.approve("operator", "policy.commit", &p).unwrap();
            let state = |h: &Harness<S>| {
                let grants = h.service.store().all_grants().unwrap();
                let open = grants.iter().filter(|g| g.consumed_at.is_none()).count();
                (open, h.service.store().audit_len())
            };
            let before = state(&h);
            let without = who(&h, "operator", WITHOUT);
            for _ in 0..3 {
                let r = h.call(&without, "policy.commit", &p);
                assert_eq!(reason(&r).as_deref(), Some("not_kernel_authority"), "{r:?}");
            }
            assert_eq!(state(&h), before);
            let c = who(&h, "operator", first);
            let r = h.call(&c, "policy.commit", &commit(SWARM, "two", 1, 9));
            assert!(asks(&r, first.0), "{r:?}");
            let done = h.call(&c, "policy.commit", &p);
            assert!(done.ok().is_some(), "{done:?}");
            assert_eq!(state(&h).0.checked_add(1), Some(before.0));
            for how in [OLDER[0], OLDER[1], WITH] {
                let c = who(&h, "operator", how);
                let r = h.call(&c, "policy.commit", &commit(SWARM, "three", 2, 5));
                assert!(asks(&r, how.0), "{} {r:?}", how.0);
                let r = h.call(&c, "policy.commit", &p);
                assert!(r.ok().is_some(), "{} {r:?}", how.0);
            }
            let r = h.call(&without, "policy.commit", &p);
            assert_eq!(reason(&r).as_deref(), Some("not_kernel_authority"), "{r:?}");
        }
    }

    /// N2: the old name, alone or beside the new one, is no field. The whole batch is refused
    /// and nothing of it is stored; the same batch with the new name is.
    fn the_old_name_of_the_counts_is_no_field<S: FixtureStore>() {
        let mut h = world::<S>(false, false);
        let op = who(&h, "operator", WITH);
        let open = json!({"swarm_id": SWARM, "observer": OBS, "operation_id": "w",
            "policy_revision": 1, "control_revision": 0, "mode_revision": 0,
            "trust": {"host": "sandboxed", "operator_approved_baseline": true,
                "members_sandboxed": true},
            "scope": {"project_ref": "p", "workspace_ref": "w"}});
        let r = h.call(&op, "paseo.shadow.window.open", &open);
        let window = r.ok().unwrap_or_else(|| panic!("{r:?}"))["window_id"].clone();
        let stage = |id: &str, n: u64, names: &[&str]| {
            let mut data = json!({"source": "available", "rows": 1, "project_ref": "p",
                "workspace_ref": "w", "placement": "matched"});
            for name in names {
                data[*name] = json!([{"provider": "codex", "running": 0, "queued": 0, "cap": 4}]);
            }
            json!({"observation_id": id, "observed_at": NOW, "kind": "stage",
                "capture": {"run_id": "r", "ordinal": n}, "attempt_id": id,
                "operation": "status", "stage": "outcome", "policy_revision": 1,
                "native": {"outcome": "allow"}, "data": data})
        };
        let obs = who(&h, "observer", WITH);
        for (names, taken) in [
            (&["provider_counts"][..], false),
            (&["provider_counts", "pool_counts"], false),
            (&["pool_counts"], true),
        ] {
            let batch = [stage("good", 1, &[]), stage("other", 2, names)];
            let p = json!({"window_id": window, "observations": batch});
            let r = h.call(&obs, "paseo.shadow.submit", &p);
            let want = if taken { None } else { Some("invalid_params") };
            assert_eq!(r.code(), want, "{names:?} {r:?}");
            let seen = h.call(&op, "paseo.shadow.stages", &json!({"swarm_id": SWARM}));
            let seen = seen.ok().unwrap()["stages"].as_array().unwrap().len();
            assert_eq!(seen, if taken { 2 } else { 0 }, "{names:?}");
        }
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
        an_older_session_opens_nothing,
        a_refusal_costs_nothing_and_an_approval_works_once,
        the_old_name_of_the_counts_is_no_field,
    );
}
