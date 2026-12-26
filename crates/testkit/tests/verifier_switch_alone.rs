//! Two Swarms under one kernel, one `native` after a hand-back and one `kernel` with mail that
//! waits (SPEC §14.9, §12.2): the mail of the second does not stop the switch of the first, and a
//! leaked token names only the first as `native`. On both stores and without Paseo.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_core::binding::SessionOwner;
    use swarm_kernel_core::ids::{Epoch, SwarmId};
    use swarm_kernel_core::traits::{Clock, PrincipalRef, SessionRecord, WallMs};
    use swarm_kernel_proto::ext_paseo::switch::manifest_digest;
    use swarm_kernel_proto::wire::PolicyWire;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_server::conn::{Connection, Step};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::fakes::{SeededRandom, forms};
    use swarm_kernel_testkit::harness::{Harness, NoTokens, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    /// `SWARM` is the busy one under the kernel; this one is with its host.
    const HOST: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const HOSTS: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    fn policy() -> Value {
        json!({"format": 2,
            "roles": [{"role_id": "w", "grants": [{"capability": "team.message", "scope": "*"}]}],
            "members": [{"member_id": "lead", "role_id": "w"}, {"member_id": "bob", "role_id": "w"}],
            "concurrency": {"pools": {}, "expiry_minutes": 30}})
    }

    struct World<S: FixtureStore> {
        h: Harness<S>,
        operator: Caller,
        driver: Caller,
    }

    impl<S: FixtureStore> World<S> {
        fn new() -> Self {
            let both = [SWARM, HOST];
            let session = |id: &str, member: &str| json!({"session_id": id, "member_id": member, "driver_id": DRV, "epoch": 1});
            let mut h = authority_harness::<S>(&json!({
                "clock": {"now_utc_ms": NOW},
                "policy": policy(),
                "authority": {
                    SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1},
                    HOST: {"authority": "native", "native_mode": "off", "mode_revision": 2}},
                "principals": {
                    "operator": {"kind": "operator", "id": OP, "scopes": both,
                        "capabilities": ["ext.paseo"]},
                    "driver": {"kind": "driver", "id": DRV, "scopes": both, "operator": OP,
                        "capabilities": ["ack", "lifecycle"]}},
                "passphrases": ["operator"],
                "sessions": [session(LEAD, "lead"), session(BOB, "bob")],
                "grants": []
            }))
            .unwrap();
            let store = h.service.store_mut();
            let mut policy = store.policy(&SWARM.parse().unwrap()).unwrap().unwrap();
            policy.swarm = HOST.parse().unwrap();
            store.seed_policy(policy).unwrap();
            let operator = h.caller("operator").unwrap().on(ConnectionId(1));
            let driver = h.caller("driver").unwrap().on(ConnectionId(2));
            Self {
                h,
                operator,
                driver,
            }
        }

        fn ask(&mut self, caller: &Caller, name: &str, params: &Value) -> Result<Value, Value> {
            let mut conn = Connection::authenticated(caller.clone());
            let payload = json!({"id": 1, "method": name, "params": params}).to_string();
            let Step::Execute { id, method, params } =
                conn.on_payload(payload.as_bytes(), &SeededRandom::new(1), &NoTokens)
            else {
                panic!("{name} was not executed");
            };
            let digest = conn.request_digest(id);
            let service = &mut self.h.service;
            let reply = service.handle_request(caller, method, params, digest);
            let raw = conn.complete(id, &reply).unwrap();
            let body: Value = serde_json::from_slice(&raw).unwrap();
            match body.get("result") {
                Some(result) => Ok(result.clone()),
                None => Err(body["error"].clone()),
            }
        }

        fn drive(&mut self, name: &str, params: &Value) -> Value {
            let driver = self.driver.clone();
            self.ask(&driver, name, params).unwrap()
        }

        /// One message under the kernel that a driver has leased, and one that waits.
        fn mail(&mut self) {
            let p = json!({"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": "attach"});
            self.drive("driver.attach", &p);
            for n in ["one", "two"] {
                let p = json!({"swarm_id": SWARM, "from": {"session_id": LEAD, "epoch": 1},
                    "to": "bob", "thread_id": "t", "summary": n, "body": n,
                    "idempotency_key": n});
                self.drive("message.send", &p);
            }
            let got = self.drive("driver.lease", &json!({"max": 1}));
            assert_eq!(got["leases"].as_array().unwrap().len(), 1, "{got}");
        }

        fn states(&mut self) -> Vec<Value> {
            let operator = self.operator.clone();
            let got = self.ask(&operator, "message.list", &json!({"swarm_id": SWARM}));
            let got = got.unwrap();
            let all = got["messages"].as_array().unwrap().iter();
            all.map(|m| m["delivery"]["state"].clone()).collect()
        }
    }

    fn begin() -> Value {
        let wire: PolicyWire = serde_json::from_value(policy()).unwrap();
        json!({"swarm_id": HOST, "operation_id": "begin", "to": "kernel",
            "expected_mode_revision": 2, "expected_policy_revision": 1,
            "expected_lineage_revision": 0, "expected_placement_revision": 0,
            "expected_driver_epoch": 0, "drain_timeout_ms": 60_000,
            "host": {"control_revision": 7, "worker_ref": "worker-1",
                "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}},
            "manifest_digest": manifest_digest(std::iter::empty()).unwrap().as_str(),
            "manifest_count": 0,
            "placement": {"project_ref": "proj-1", "workspace_ref": "ws-1"},
            "import": [], "parentless_generated": [],
            "resulting_policy_digest": wire.digest().unwrap().as_str(),
            "confirmed_differences": [], "drivers": [DRV], "last_native_seq": 0})
    }

    /// Open mail of a Swarm that works under the kernel is what every busy kernel has. It stops
    /// no switch of another Swarm, at begin and at the commit, and the switch leaves it alone.
    fn mail_of_another_swarm<S: FixtureStore>() {
        for late in [false, true] {
            let mut w = World::<S>::new();
            if !late {
                w.mail();
            }
            let (operator, p) = (w.operator.clone(), begin());
            let method = "paseo.swarm.mode.begin";
            w.h.approve("operator", method, &p).unwrap();
            let begun = w.ask(&operator, method, &p).unwrap();
            if late {
                w.mail();
            }
            let before = w.states();
            assert!(before.contains(&json!("queued")), "{before:?}");
            assert!(before.contains(&json!("dispatching")), "{before:?}");
            let p = json!({"transition_id": begun["transition_id"], "operation_id": "commit",
                "bindings": [{"member_id": "lead", "driver_id": DRV,
                    "binding": {"kind": "paseo", "handle": "lead-of-the-host"}}]});
            let done = w.ask(&operator, "paseo.swarm.mode.commit", &p).unwrap();
            assert_eq!(done["mode_revision"], 3, "late {late}");
            assert_eq!(w.states(), before, "late {late}");
        }
    }

    /// The driver has a session in each of the two. The answer names the `native` one, where a
    /// session is a sign of damage, and not the other.
    fn a_leak_beside_a_kernel_swarm<S: FixtureStore>() {
        let mut w = World::<S>::new();
        let host: SwarmId = HOST.parse().unwrap();
        let row = SessionRecord {
            session_id: HOSTS.parse().unwrap(),
            swarm: host,
            member: "lead".parse().unwrap(),
            epoch: Epoch::new(1).unwrap(),
            owner: SessionOwner::Driver(DRV.parse().unwrap()),
            binding: br#"{"kind":"paseo","handle":"left-over"}"#.to_vec(),
            ended: None,
            suspended: None,
        };
        let store = w.h.service.store_mut();
        store.seed_session(row).unwrap();
        let id = PrincipalRef::Driver(DRV.parse().unwrap());
        let now = WallMs(w.h.clock.wall().0);
        let store = w.h.service.store_mut();
        let done = store.rotate_leaked(&id, [9; 32], now, &forms());
        let done = done.unwrap().unwrap();
        assert_eq!(done.total.sessions_suspended, 3);
        assert_eq!(done.native_suspended, [host].into());
    }

    macro_rules! both_stores {
        ($($name:ident),+ $(,)?) => {
            mod memory {
                $(#[test] fn $name() { super::$name::<super::MemoryStore>(); })+
            }
            mod sqlite {
                $(#[test] fn $name() { super::$name::<super::SqliteStore>(); })+
            }
        };
    }

    both_stores!(mail_of_another_swarm, a_leak_beside_a_kernel_swarm);
}
