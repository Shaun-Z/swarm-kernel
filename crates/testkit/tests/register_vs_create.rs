//! H1-3-VC B1 (Lead #334): `swarm.register` against a concurrent `swarm.create` of the
//! same natural key, forced on two SQLite connections. Two orders: the create commits
//! while the register's write waits (a store conflict, then the retry), and it commits
//! after the register's gate and before its first look at the key (no conflict at all).

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use serde_json::{Value, json};
    use swarm_kernel_core::traits::{ControlStore, NoFaults};
    use swarm_kernel_proto::envelope::{Method, parse_params};
    use swarm_kernel_proto::handshake::Version;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_server::{Config, Service};
    use swarm_kernel_store::{SqliteStore, points};
    use swarm_kernel_testkit::fakes::SeededRandom;
    use swarm_kernel_testkit::harness::{Harness, INSTANCE};
    use swarm_kernel_testkit::vectors::authority_harness;

    const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const OP2: &str = "op_1123456789ABCDEFGHJKMNPQRS";

    fn create_params() -> Value {
        json!({"operation_id": "op-c",
            "registration": {"locator": "loc-1", "team_id": "team-a"},
            "policy": {"format": 2,
                "roles": [{"role_id": "worker"}],
                "members": [{"member_id": "alice", "role_id": "worker"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "plan": []})
    }

    fn register_params() -> Value {
        json!({"locator": "loc-1", "team_id": "team-a", "operation_id": "op-reg"})
    }

    /// `creator` commits a `swarm.create` at the first check of `at`, inside the
    /// `swarm.register` of `operator`. Returns the register's error and the harness.
    fn race(at: &'static str, version: Version, creator: &str) -> (Value, Harness<SqliteStore>) {
        let grant = |who: &str, method: &str, op: &str, p: Value| {
            json!({"operator": who, "kind": "operation", "method": method,
                "operation_id": op, "request": {"method": method, "params": p}})
        };
        let f = json!({
            "authority": {SWARM: {"authority": "native", "native_mode": "off"}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "other": {"kind": "operator", "id": OP2, "scopes": []}
            },
            "passphrases": ["operator", "other"],
            "grants": [
                grant("operator", "swarm.register", "op-reg", register_params()),
                grant(creator, "swarm.create", "op-c", create_params())
            ]
        });
        let mut h = authority_harness::<SqliteStore>(&f).unwrap();
        let dir = h.service.store().dir().unwrap().to_owned();
        let (node, clock) = (h.node, h.clock.clone());
        let c2 = h
            .caller(creator)
            .unwrap()
            .on(ConnectionId(2))
            .at(Version::V0_3);
        let created: Arc<Mutex<Option<Result<Value, String>>>> = Arc::default();
        let out = created.clone();
        h.faults.hook(at, move || {
            let store = SqliteStore::open(&dir, Arc::new(NoFaults)).unwrap();
            let mut cfg = Config::new(node);
            cfg.kernel_instance = Some(INSTANCE.parse().unwrap());
            let random = Arc::new(SeededRandom::new(9));
            let mut other = Service::new(store, clock, random, Arc::new(NoFaults), cfg).unwrap();
            let p = parse_params(
                Method::SwarmCreate,
                create_params().as_object().unwrap().clone(),
            );
            let reply = other.handle_request(&c2, Method::SwarmCreate, p.unwrap(), None);
            *out.lock().unwrap() = Some(
                reply
                    .result
                    .map(Value::Object)
                    .map_err(|e| format!("{e:?}")),
            );
        });
        let c = h.caller("operator").unwrap().on(ConnectionId(1));
        let r = h.call_at(&c, version, "swarm.register", &register_params());
        let done = created.lock().unwrap().take();
        done.expect("the create ran").expect("the create committed");
        let answer: Value = serde_json::from_slice(&r.raw).unwrap();
        (answer, h)
    }

    /// Nothing of the register stays: no operation record, and the created Swarm is
    /// still the only one besides the fixture's.
    fn check(at: &'static str, version: Version, creator: &str, code: &str, reason: Option<&str>) {
        let case = format!("{at} {version:?} created by {creator}");
        let (answer, h) = race(at, version, creator);
        let e = &answer["error"];
        assert_eq!(e["code"], json!(code), "{case}: {answer}");
        match reason {
            Some(r) => assert_eq!(e["data"]["reason"], json!(r), "{case}: {answer}"),
            None => assert!(e.get("data").is_none(), "{case}: {answer}"),
        }
        let store = h.service.store();
        let key = swarm_kernel_core::traits::OperationKey {
            principal: swarm_kernel_core::traits::PrincipalRef::Operator(OP.parse().unwrap()),
            method: "swarm.register",
            operation_id: "op-reg".parse().unwrap(),
        };
        assert!(store.operation(&key).unwrap().is_none(), "{case}: recorded");
        assert_eq!(store.swarms().unwrap().len(), 2, "{case}");
        let team = "team-a".parse().unwrap();
        let made = store.swarm_by_key("loc-1", &team).unwrap().unwrap();
        use swarm_kernel_core::traits::AuthorityStore;
        let record = store.authority(&made.swarm_id).unwrap().unwrap();
        assert!(
            record.is_created() && record.is_kernel(),
            "{case}: {record:?}"
        );
        assert_eq!(record.mode_revision, 0, "{case}");
    }

    const NOT_EXT: Option<&str> = Some("not_extension_swarm");

    #[test]
    fn create_commits_while_the_register_write_waits() {
        check(
            points::REGISTER_SWARM,
            Version::V0_3,
            "operator",
            "conflict",
            NOT_EXT,
        );
    }

    #[test]
    fn create_commits_while_the_register_write_waits_lower_session() {
        check(
            points::REGISTER_SWARM,
            Version::V0_2,
            "operator",
            "forbidden",
            None,
        );
    }

    #[test]
    fn create_commits_between_the_register_gate_and_its_first_look() {
        check(
            points::GRANT_CONSUME,
            Version::V0_3,
            "operator",
            "conflict",
            NOT_EXT,
        );
    }

    #[test]
    fn create_commits_between_the_register_gate_and_its_first_look_lower_session() {
        check(
            points::GRANT_CONSUME,
            Version::V0_2,
            "operator",
            "forbidden",
            None,
        );
    }

    #[test]
    fn a_create_by_another_operator_is_not_revealed() {
        for at in [points::REGISTER_SWARM, points::GRANT_CONSUME] {
            check(at, Version::V0_3, "other", "not_found", None);
            check(at, Version::V0_2, "other", "not_found", None);
        }
    }
}
