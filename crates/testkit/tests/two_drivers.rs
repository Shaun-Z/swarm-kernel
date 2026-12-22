//! H1-2f: two fake drivers of different binding kinds in one `kernel` Swarm, on both
//! store backends, without Paseo or vectors (Lead's H1-2 plan, area 3). Each fake
//! driver is a small client that sends JSON requests through a protocol connection
//! (frame parsing included) in the 0.4 input shape: `binding_kinds` at attach and
//! `{kind, handle}` bindings. Driver A declares `paseo`, driver B `acme.chat`, a kind
//! no part of the kernel knows. Messages route by session ownership; each driver
//! leases only its own sessions' deliveries and sees its own native binding.
//!
//! Then B is revoked (a stored principal, as `principal revoke` finds it): B's
//! session ends, A is untouched and keeps delivering, and B's pinned `archive` stays
//! pinned to B, invisible to A, until the operator abandons it (SPEC §15.4, §15.8).

#[cfg(test)]
mod tests {
    use serde_json::{Map, Value, json};
    use swarm_kernel_core::binding::SessionEndReason;
    use swarm_kernel_core::delivery::DeliveryState;
    use swarm_kernel_core::ids::{IntentId, MemberId, SwarmId};
    use swarm_kernel_core::lineage::IntentState;
    use swarm_kernel_proto::handshake::Version;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const ARCHIVE: &str = "int_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    /// A `kernel` Swarm: A (`paseo`) owns lead's and alice's sessions, B (`acme.chat`)
    /// owns bob's; every binding has the 0.4 `{kind, handle}` shape. B leased an
    /// `archive` of bob's session whose outcome is unknown, so it is pinned to B. The
    /// operator holds an approval to abandon it.
    fn fixture() -> Value {
        let driver = |id: &str| {
            json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                "capabilities": ["ack", "lifecycle"]})
        };
        let session = |id: &str, member: &str, drv: &str, kind: &str| {
            json!({"session_id": id, "member_id": member, "driver_id": drv, "epoch": 1,
                "binding": {"kind": kind, "handle": format!("{kind}-{member}")}})
        };
        json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 1, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "worker", "grants": [
                    {"capability": "team.message", "scope": "*"}]}],
                "members": [
                    {"member_id": "lead", "role_id": "worker", "provider": "claude"},
                    {"member_id": "alice", "role_id": "worker", "provider": "codex"},
                    {"member_id": "bob", "role_id": "worker", "provider": "codex"}],
                "concurrency": {"per_provider": {"claude": 2, "codex": 4}, "expiry_minutes": 30}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver_a": driver(DRV_A),
                "driver_b": driver(DRV_B)},
            "passphrases": ["operator"],
            "sessions": [
                session(LEAD, "lead", DRV_A, "paseo"),
                session(ALICE, "alice", DRV_A, "paseo"),
                session(BOB, "bob", DRV_B, "acme.chat")],
            "intents": [{"intent_id": ARCHIVE, "kind": "archive", "member_id": "bob",
                "origin": "apply", "replay_key": "rk-archive", "binding_kind": "acme.chat",
                "expected_session": {"session_id": BOB, "epoch": 1},
                "state": "uncertain", "lease_epoch": 1, "driver_epoch": 1,
                "outcome_unknown": true, "leased_by": "driver_b"}],
            "grants": [{"operator": "operator", "kind": "operation", "method": "intent.resolve",
                "operation_id": "abandon-1",
                "request": {"method": "intent.resolve", "params": abandon_params()}}]
        })
    }

    fn abandon_params() -> Value {
        json!({"intent_id": ARCHIVE, "action": "abandon", "operation_id": "abandon-1"})
    }

    /// A driver as a harness would run one: its principal on one connection, the kind
    /// it declares, and the requests it sends.
    struct FakeDriver {
        caller: Caller,
        kind: &'static str,
        ops: u64,
    }

    impl FakeDriver {
        fn new<S: FixtureStore>(
            h: &Harness<S>,
            label: &str,
            conn: u64,
            kind: &'static str,
        ) -> Self {
            Self {
                caller: h.caller(label).unwrap().on(ConnectionId(conn)),
                kind,
                ops: 0,
            }
        }

        fn request<S: FixtureStore>(
            &mut self,
            h: &mut Harness<S>,
            method: &str,
            params: Value,
        ) -> Result<Map<String, Value>, &'static str> {
            let r = h.call_at(&self.caller, Version::V0_3, method, &params);
            match r.ok() {
                Some(ok) => Ok(ok.clone()),
                None => Err(r.code().unwrap_or("none")),
            }
        }

        fn operation(&mut self) -> String {
            self.ops = self.ops.saturating_add(1);
            format!("{}-{}", self.kind, self.ops)
        }

        fn attach<S: FixtureStore>(&mut self, h: &mut Harness<S>) {
            let op = self.operation();
            let params = json!({"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": [self.kind], "operation_id": op});
            let attached = self.request(h, "driver.attach", params).unwrap();
            assert!(attached.contains_key("driver_epoch"), "{}", self.kind);
        }

        /// Sends from a session this driver owns; returns the delivery ID.
        fn send<S: FixtureStore>(&mut self, h: &mut Harness<S>, from: &str, to: &str) -> String {
            let key = self.operation();
            let params = json!({"swarm_id": SWARM, "from": {"session_id": from, "epoch": 1},
                "to": to, "thread_id": "t", "summary": "s", "body": format!("to {to}"),
                "idempotency_key": key});
            let sent = self.request(h, "message.send", params).unwrap();
            sent["delivery_id"].as_str().unwrap().to_owned()
        }

        /// Leases and returns `(delivery_id, lease_epoch, member_id, binding)` per lease.
        fn lease<S: FixtureStore>(
            &mut self,
            h: &mut Harness<S>,
        ) -> Vec<(String, u64, String, Value)> {
            let leased = self.request(h, "driver.lease", json!({"max": 8})).unwrap();
            leased["leases"]
                .as_array()
                .unwrap()
                .iter()
                .map(|l| {
                    (
                        l["delivery_id"].as_str().unwrap().to_owned(),
                        l["lease_epoch"].as_u64().unwrap(),
                        l["recipient"]["member_id"].as_str().unwrap().to_owned(),
                        l["recipient"]["binding"].clone(),
                    )
                })
                .collect()
        }

        fn report<S: FixtureStore>(
            &mut self,
            h: &mut Harness<S>,
            delivery: &str,
            epoch: u64,
        ) -> Result<Map<String, Value>, &'static str> {
            let params = json!({"delivery_id": delivery, "lease_epoch": epoch,
                "outcome": {"kind": "handed_off"}});
            self.request(h, "driver.report", params)
        }

        fn intents<S: FixtureStore>(&mut self, h: &mut Harness<S>) -> Vec<Value> {
            let got = self
                .request(h, "driver.intents", json!({"swarm_id": SWARM}))
                .unwrap();
            got["intents"].as_array().unwrap().clone()
        }
    }

    fn two_drivers_of_different_kinds<S: FixtureStore>(store: &str) {
        let mut h = authority_harness::<S>(&fixture()).unwrap();
        let swarm: SwarmId = SWARM.parse().unwrap();
        let member = |m: &str| -> MemberId { m.parse().unwrap() };
        let mut a = FakeDriver::new(&h, "driver_a", 1, "paseo");
        let mut b = FakeDriver::new(&h, "driver_b", 2, "acme.chat");
        a.attach(&mut h);
        b.attach(&mut h);

        // Each driver sends from its own session to a member of the other driver.
        let to_bob = a.send(&mut h, LEAD, "bob");
        let to_alice = b.send(&mut h, BOB, "alice");

        // Each leases only the delivery to its own session, with its own binding.
        let leased_a = a.lease(&mut h);
        let leased_b = b.lease(&mut h);
        assert_eq!(leased_a.len(), 1, "{store}: {leased_a:?}");
        assert_eq!(leased_b.len(), 1, "{store}: {leased_b:?}");
        let (id_a, epoch_a, member_a, binding_a) = &leased_a[0];
        let (id_b, epoch_b, member_b, binding_b) = &leased_b[0];
        assert_eq!((id_a, member_a.as_str()), (&to_alice, "alice"), "{store}");
        assert_eq!((id_b, member_b.as_str()), (&to_bob, "bob"), "{store}");
        // A 0.3 session renders a `paseo` binding in its 0.3 form; the 0.4 output shape
        // comes with negotiation (H1-7). Any other kind is `{kind, handle}`.
        assert_eq!(
            *binding_a,
            json!({"kind": "paseo", "agent_id": "paseo-alice"})
        );
        assert_eq!(
            *binding_b,
            json!({"kind": "acme.chat", "handle": "acme.chat-bob"})
        );

        // A report on the other driver's lease is `not_found`; on its own it settles.
        assert_eq!(
            b.report(&mut h, id_a, *epoch_a),
            Err("not_found"),
            "{store}"
        );
        for (d, id, epoch) in [(&mut a, id_a, *epoch_a), (&mut b, id_b, *epoch_b)] {
            let settled = d.report(&mut h, id, epoch).unwrap();
            assert_eq!(settled["state"], json!("handed_off"), "{store}");
        }

        // B's `archive` is pinned to B: A never sees it.
        assert!(a.intents(&mut h).is_empty(), "{store}");

        // B holds an open lease when it is revoked.
        let held = a.send(&mut h, ALICE, "bob");
        let leased = b.lease(&mut h);
        assert_eq!(leased.iter().map(|l| &l.0).collect::<Vec<_>>(), [&held]);

        // B is revoked.
        let b_id = h.principal_ref("driver_b").unwrap();
        h.service.revoke_principal(&b_id).unwrap();
        // Its lease lapses at once, without a timer pass: the delivery may have been
        // handed off, and its recipient's session ended, so it strands (SPEC §15.9).
        let lapsed = h
            .service
            .store()
            .delivery(&held.parse().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(lapsed.status.state, DeliveryState::Uncertain, "{store}");
        assert!(lapsed.domain.stranded, "{store}");
        let s = h.service.store();
        assert!(s.current_session(&swarm, &member("bob")).unwrap().is_none());
        let ended = s
            .latest_session(&swarm, &member("bob"))
            .unwrap()
            .unwrap()
            .ended;
        assert_eq!(ended.map(|e| e.reason), Some(SessionEndReason::Revoked));
        for m in ["lead", "alice"] {
            assert!(
                s.current_session(&swarm, &member(m)).unwrap().is_some(),
                "{store}: {m}"
            );
        }
        let b_driver = h.caller("driver_b").unwrap().driver_id().unwrap();
        let a_driver = h.caller("driver_a").unwrap().driver_id().unwrap();
        assert!(
            s.attachment(&swarm, &b_driver).unwrap().is_none(),
            "{store}"
        );
        assert!(
            s.attachment(&swarm, &a_driver).unwrap().is_some(),
            "{store}"
        );

        // A is untouched: it still sends and delivers on its attachment.
        let to_lead = a.send(&mut h, ALICE, "lead");
        let leased = a.lease(&mut h);
        assert_eq!(
            leased.iter().map(|l| &l.0).collect::<Vec<_>>(),
            [&to_lead],
            "{store}"
        );
        // A message to bob waits: bob has no session, and A does not own one for him.
        let to_bob_later = a.send(&mut h, LEAD, "bob");
        assert!(a.lease(&mut h).is_empty(), "{store}");
        let waiting = h
            .service
            .store()
            .delivery(&to_bob_later.parse().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(waiting.status.state, DeliveryState::Queued, "{store}");

        // B's pinned `archive` stays open and pinned to B, still invisible to A.
        let archive: IntentId = ARCHIVE.parse().unwrap();
        let open = h.service.store().intent(&archive).unwrap().unwrap();
        assert_eq!(open.state, IntentState::Uncertain, "{store}");
        assert_eq!(
            open.pin.as_ref().map(|p| (p.principal, p.kind.as_str())),
            Some((b_driver, "acme.chat")),
            "{store}"
        );
        assert!(a.intents(&mut h).is_empty(), "{store}");

        // Until the operator abandons it.
        let operator = h.caller("operator").unwrap();
        let resolved = h.call_at(
            &operator,
            Version::V0_3,
            "intent.resolve",
            &abandon_params(),
        );
        let resolved = resolved.ok().cloned().unwrap_or_default();
        assert_eq!(resolved.get("state"), Some(&json!("failed")), "{store}");
        let closed = h.service.store().intent(&archive).unwrap().unwrap();
        assert_eq!(closed.state, IntentState::Failed, "{store}");
    }

    #[test]
    fn two_fake_drivers_of_different_kinds_share_a_swarm() {
        two_drivers_of_different_kinds::<MemoryStore>("memory");
        two_drivers_of_different_kinds::<SqliteStore>("sqlite");
    }
}
