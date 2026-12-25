//! The kernel never drops the only intent that ends a leftover native session (SPEC
//! §14.7, P3-26): a `create`, `reset` or `rebind` that may have run and can no longer be
//! bound leaves a `cleanup`, and an `archive` or `cleanup` outlives a Driver that stays
//! away. Intents of an earlier kernel period end when the Swarm returns to `kernel`
//! (§14.9, P3-27). On both store backends; `idempotent` is the driver's `idempotent_lifecycle`.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_core::lineage::Intent;
    use swarm_kernel_core::operator::{Grant, GrantId, GrantKind};
    use swarm_kernel_core::traits::{AuthorityStore, Clock, PrincipalRef, WallMs};
    use swarm_kernel_proto::canonical::request_digest_bytes;
    use swarm_kernel_proto::ext_paseo::handback::DOWNGRADE_METHOD;
    use swarm_kernel_proto::ext_paseo::switch::manifest_digest;
    use swarm_kernel_proto::handshake::Version;
    use swarm_kernel_proto::wire::PolicyWire;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_server::conn::{Connection, Step};
    use swarm_kernel_server::{Caller, OfflineCheck, OfflineRequest};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::fakes::SeededRandom;
    use swarm_kernel_testkit::harness::{Harness, INSTANCE, NoTokens, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const KID: &str = "sess_3123456789ABCDEFGHJKMNPQRS";
    const I1: &str = "int_1123456789ABCDEFGHJKMNPQRS";
    const I2: &str = "int_2123456789ABCDEFGHJKMNPQRS";
    const I3: &str = "int_3123456789ABCDEFGHJKMNPQRS";
    const I4: &str = "int_4123456789ABCDEFGHJKMNPQRS";
    const I5: &str = "int_5123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    /// The admission deadline and the lifetime of most other intents.
    const QUARTER_HOUR: u64 = 900_000;
    const ALMOST_A_QUARTER: u64 = QUARTER_HOUR - 1;
    const SIXTEEN_MINUTES: u64 = 960_000;
    const TEN_MINUTES: u64 = 600_000;
    const FIVE_MINUTES: u64 = 300_000;
    const DRAIN: u64 = 60_000;
    /// The lifetime of an `archive` or a `cleanup`.
    const THIRTY_DAYS: u64 = 2_592_000_000;
    const ALMOST_THIRTY_DAYS: u64 = THIRTY_DAYS - 1;

    fn digest(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    /// A `kernel` Swarm whose configured members `lead` (Orchestrator) and `alice` may
    /// spawn `codex` members, and one driver.
    fn fixture(idempotent: bool) -> Value {
        let mut capabilities = vec!["ack", "lifecycle", "ext.paseo"];
        if idempotent {
            capabilities.push("idempotent_lifecycle");
        }
        json!({
            "policy": {"format": 1, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "boss", "grants": [{"capability": "swarm.spawn"},
                    {"capability": "team.message", "scope": "*"}]}],
                "members": [
                    {"member_id": "lead", "role_id": "boss", "provider": "claude"},
                    {"member_id": "alice", "role_id": "boss", "provider": "codex"}],
                "concurrency": {"per_provider": {"codex": 4}, "expiry_minutes": 30},
                "spawn_policy": {"auto_approve": true, "max_generated_members": 6,
                    "max_depth": 2, "allowed_providers": ["codex"]}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM], "capabilities": ["ext.paseo"]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": capabilities}},
            "passphrases": ["operator"],
            "sessions": [
                {"session_id": LEAD, "member_id": "lead", "driver_id": DRV, "epoch": 1},
                {"session_id": ALICE, "member_id": "alice", "driver_id": DRV, "epoch": 1}],
            "grants": []
        })
    }

    /// Adds `kid`, an `active` member of generation 1 on session `KID`.
    fn with_kid(mut f: Value) -> Value {
        f["lineage"] = json!([{"member_id": "kid", "parent_member_id": "lead",
            "provider": "codex", "depth": 1, "state": "active", "activated_epoch": 1,
            "grants": [{"capability": "team.message", "scope": "*"}]}]);
        f["sessions"].as_array_mut().unwrap().push(
            json!({"session_id": KID, "member_id": "kid", "driver_id": DRV, "epoch": 1,
                "binding": {"kind": "paseo", "agent_id": "fixture-agent"}}),
        );
        f
    }

    /// Adds the operator's grant for `method` with `params`.
    fn granted(mut f: Value, method: &str, params: &Value) -> Value {
        let mut grant = json!({"operator": "operator", "kind": "operation", "method": method,
            "operation_id": params["operation_id"],
            "request": {"method": method, "params": params}});
        if let Some(swarm) = params.get("swarm_id") {
            grant["swarm_id"] = swarm.clone();
        }
        f["grants"].as_array_mut().unwrap().push(grant);
        f
    }

    fn kid_session() -> Value {
        json!({"session_id": KID, "epoch": 1})
    }

    /// A seeded intent of `kid`'s generation 1 pinned to session `KID`.
    fn pinned(id: &str, kind: &str, origin: &str, key: &str) -> Value {
        let mut i = json!({"intent_id": id, "kind": kind, "member_id": "kid", "generation": 1,
            "origin": origin, "replay_key": key, "expected_session": kid_session(),
            "expires_at_ms": NOW + QUARTER_HOUR});
        if kind == "archive" {
            i["binding"] = json!({"kind": "paseo", "agent_id": "fixture-agent"});
            i["exempt"] = json!(true);
        }
        i
    }

    struct Kit<S: FixtureStore> {
        h: Harness<S>,
        driver: u64,
        grants: u8,
    }

    /// The revisions a switch compares.
    struct Now {
        mode: u64,
        policy: u64,
        lineage: u64,
        placement: u64,
        driver_epoch: u64,
    }

    impl<S: FixtureStore> Kit<S> {
        fn new(f: &Value) -> Self {
            Self {
                h: authority_harness::<S>(f).unwrap(),
                driver: 0,
                grants: 0x80,
            }
        }

        fn request(&mut self, caller: &Caller, name: &str, params: &Value) -> Value {
            let body = self.answer(caller, name, params);
            assert!(body.get("result").is_some(), "{name}: {body}");
            body["result"].clone()
        }

        /// The whole answer, result or error.
        fn answer(&mut self, caller: &Caller, name: &str, params: &Value) -> Value {
            let mut conn = Connection::authenticated_at(caller.clone(), Version::V0_3);
            let payload = json!({"id": 1, "method": name, "params": params}).to_string();
            let Step::Execute { id, method, params } =
                conn.on_payload(payload.as_bytes(), &SeededRandom::new(1), &NoTokens)
            else {
                panic!("{name} was not executed");
            };
            let digest = conn.request_digest(id);
            let reply = self
                .h
                .service
                .handle_request(caller, method, params, digest);
            let raw = conn.complete(id, &reply).unwrap();
            serde_json::from_slice(&raw).unwrap()
        }

        fn operator(&mut self, name: &str, params: &Value) -> Value {
            let caller = self.h.caller("operator").unwrap();
            let caller = caller.on(ConnectionId(1_000)).at(Version::V0_3);
            self.request(&caller, name, params)
        }

        /// The operator's `intent.resolve` of `id` comes too late.
        fn resolve_is_closed(&mut self, id: &str) {
            self.resolve_is_refused(id, "intent_closed");
        }

        fn resolve_is_refused(&mut self, id: &str, reason: &str) {
            let caller = self.h.caller("operator").unwrap();
            let caller = caller.on(ConnectionId(1_000)).at(Version::V0_3);
            let body = self.answer(&caller, "intent.resolve", &retry(id));
            assert_eq!(body["error"]["code"], json!("conflict"), "{body}");
            assert_eq!(body["error"]["data"]["reason"], json!(reason), "{body}");
        }

        fn driver(&mut self, name: &str, params: &Value) -> Value {
            let caller = self.h.caller("driver").unwrap();
            let caller = caller.on(ConnectionId(self.driver)).at(Version::V0_3);
            self.request(&caller, name, params)
        }

        /// The driver connects and attaches.
        fn attach(&mut self) {
            self.driver = self.driver.saturating_add(1);
            let (n, mode) = (self.driver, self.now().mode);
            self.driver(
                "driver.attach",
                &json!({"swarm_id": SWARM, "worker_generation": n, "expected_mode_revision": mode,
                    "operation_id": format!("attach-{n}")}),
            );
        }

        /// The driver's connection closes: its leases lapse.
        fn disconnect(&mut self) {
            self.h.service.connection_closed(ConnectionId(self.driver));
        }

        /// The lease of the intent under `key` lapses before its bind, and a new driver
        /// attaches.
        fn lapse(&mut self, key: &str) {
            self.disconnect();
            let i = self.intent(key, "");
            let idempotent = i.lease.unwrap().idempotent;
            let state = if idempotent { "pending" } else { "uncertain" };
            assert_eq!((i.state.as_str(), i.outcome_unknown), (state, true));
            self.attach();
        }

        fn now(&self) -> Now {
            let store = self.h.service.store();
            let record = AuthorityStore::authority(store, &self.h.swarm)
                .unwrap()
                .unwrap();
            Now {
                mode: record.ext.mode_revision,
                policy: store.policy(&self.h.swarm).unwrap().unwrap().revision,
                lineage: record.lineage_revision,
                placement: record.placement_revision,
                driver_epoch: record.driver_epoch,
            }
        }

        /// The operator's `name`, with a grant issued now.
        fn operator_granted(&mut self, name: &str, params: &Value) -> Value {
            self.grant_now(name, params);
            self.operator(name, params)
        }

        fn grant_now(&mut self, name: &str, params: &Value) {
            let PrincipalRef::Operator(principal) = self.h.caller("operator").unwrap().principal
            else {
                panic!("not an operator");
            };
            self.grants = self.grants.saturating_add(1);
            let issued = self.h.clock.wall().0;
            let swarm = params.get("swarm_id").map(|_| self.h.swarm);
            let grant = Grant {
                grant_id: GrantId::from_bytes([self.grants; 32]),
                principal,
                node: self.h.node,
                instance: INSTANCE.parse().unwrap(),
                kind: GrantKind::Operation,
                method: name.to_owned(),
                swarm,
                operation_id: Some(params["operation_id"].as_str().unwrap().parse().unwrap()),
                request_digest: Some(
                    request_digest_bytes(name, params.as_object().unwrap()).unwrap(),
                ),
                facts_digest: Some(self.h.facts_digest(name, params)),
                issued_at: WallMs(issued),
                expires_at: WallMs(issued.saturating_add(FIVE_MINUTES)),
                consumed_at: None,
            };
            self.h.service.store_mut().seed_grant(&grant).unwrap();
        }

        /// The online downgrade: begin, the drain deadline, commit.
        fn downgrade_online(&mut self) {
            let n = self.now();
            let closed_at = self.h.clock.wall().0;
            let begin = self.operator_granted(
                "paseo.swarm.mode.begin",
                &json!({"swarm_id": SWARM, "operation_id": "op-out", "to": "native",
                    "native_mode": "off", "expected_mode_revision": n.mode,
                    "expected_policy_revision": n.policy,
                    "drain_timeout_ms": DRAIN,
                    "host": {"control_revision": 7, "worker_ref": "worker-1",
                        "barrier": {"closed_at_ms": closed_at, "workers_quiesced": true}}}),
            );
            self.wait(DRAIN);
            self.operator(
                "paseo.swarm.mode.commit",
                &json!({"transition_id": begin["transition_id"], "operation_id": "op-out-2"}),
            );
        }

        /// The offline downgrade (SPEC §12.5).
        fn downgrade_offline(&mut self) {
            let n = self.now();
            let params = json!({"swarm_id": SWARM, "operation_id": "op-out", "native_mode": "off",
                "expected_mode_revision": n.mode, "expected_policy_revision": n.policy,
                "expected_lineage_revision": n.lineage,
                "expected_placement_revision": n.placement,
                "expected_driver_epoch": n.driver_epoch});
            let PrincipalRef::Operator(operator) = self.h.caller("operator").unwrap().principal
            else {
                panic!("not an operator");
            };
            let request = OfflineRequest {
                operator,
                request_digest: request_digest_bytes(DOWNGRADE_METHOD, params.as_object().unwrap())
                    .unwrap(),
                params: serde_json::from_value(params).unwrap(),
            };
            let OfflineCheck::Proceed { operator_epoch } =
                self.h.service.offline_check(&request).unwrap()
            else {
                panic!("a replay");
            };
            self.h
                .service
                .offline_downgrade(&request, operator_epoch)
                .unwrap();
        }

        /// The native path commits the policy with `kid` as a generated member, and the
        /// switch to `kernel` begins with `kid` as its import. Returns the transition.
        fn begin_return(&mut self, policy: &Value) -> Value {
            self.begin_return_of(policy, &["kid"])
        }

        /// The same with these generated members, all below `lead`.
        fn begin_return_of(&mut self, policy: &Value, import: &[&str]) -> Value {
            let resulting: PolicyWire = serde_json::from_value(policy.clone()).unwrap();
            let mut generated = policy.clone();
            for id in import {
                generated["members"].as_array_mut().unwrap().push(
                    json!({"member_id": id, "role_id": "boss", "provider": "codex",
                        "parent_member_id": "lead"}),
                );
            }
            let n = self.now();
            self.operator_granted(
                "policy.commit",
                &json!({"swarm_id": SWARM, "expected_revision": n.policy, "digest": digest("ee"),
                    "policy": generated, "operation_id": "op-mirror"}),
            );
            let n = self.now();
            let closed_at = self.h.clock.wall().0;
            let none = manifest_digest(std::iter::empty()).unwrap();
            let begin = self.operator_granted(
                "paseo.swarm.mode.begin",
                &json!({"swarm_id": SWARM, "operation_id": "op-back", "to": "kernel",
                    "expected_mode_revision": n.mode, "expected_policy_revision": n.policy,
                    "expected_lineage_revision": n.lineage,
                    "expected_placement_revision": n.placement,
                    "expected_driver_epoch": n.driver_epoch, "drain_timeout_ms": DRAIN,
                    "host": {"control_revision": 8, "worker_ref": "worker-1",
                        "barrier": {"closed_at_ms": closed_at, "workers_quiesced": true}},
                    "manifest_digest": none.as_str(), "manifest_count": 0,
                    "placement": {"project_ref": "proj-1", "workspace_ref": "ws-1"},
                    "import": import, "parentless_generated": [],
                    "resulting_policy_digest": resulting.digest().unwrap().as_str(),
                    "confirmed_differences": [], "drivers": [DRV],
                    "last_native_seq": 0}),
            );
            begin["transition_id"].clone()
        }

        /// Commits the return; `kid` is bound to the native object of its old session.
        fn commit_return(&mut self, transition: &Value) -> Value {
            let bound = |member: &str, agent: &str| {
                json!({"member_id": member, "driver_id": DRV,
                    "binding": {"kind": "paseo", "agent_id": agent}})
            };
            self.operator(
                "paseo.swarm.mode.commit",
                &json!({"transition_id": transition, "operation_id": "op-back-2",
                    "bindings": [bound("lead", "agent-lead"), bound("alice", "agent-alice"),
                        bound("kid", "fixture-agent")]}),
            )
        }

        fn wait(&mut self, ms: u64) {
            self.h.clock.advance(ms);
            self.h.tick().unwrap();
        }

        /// Leases what is ready and returns the replay keys.
        fn lease(&mut self) -> Vec<String> {
            let leased = self.driver("driver.intents", &json!({"swarm_id": SWARM}));
            let key = |i: &Value| i["replay_key"].as_str().unwrap().to_owned();
            leased["intents"]
                .as_array()
                .unwrap()
                .iter()
                .map(key)
                .collect()
        }

        fn spawn_kid(&mut self, parent: &str) {
            self.spawn("kid", parent, "rk-create");
        }

        fn spawn(&mut self, member: &str, parent: &str, key: &str) {
            let out = self.driver(
                "member.spawn",
                &json!({"swarm_id": SWARM, "parent": {"session_id": parent, "epoch": 1},
                    "member_id": member, "provider": "codex", "grants": [],
                    "request_digest": digest("aa"), "launch_digest": digest("bb"),
                    "prompt_digest": digest("cc"), "replay_key": key,
                    "operation_id": format!("op-{key}")}),
            );
            assert_eq!(out["outcome"], json!("admitted"));
        }

        /// The driver binds `kid` on native session `agent` for the intent under `key`.
        fn bind_kid(&mut self, key: &str, agent: &str) {
            self.bind("kid", key, agent);
        }

        fn bind(&mut self, member: &str, key: &str, agent: &str) {
            let intent = self.intent(key, "").intent_id.to_string();
            self.driver(
                "session.bind",
                &json!({"swarm_id": SWARM, "member_id": member,
                    "binding": {"kind": "paseo", "agent_id": agent},
                    "operation_id": format!("bind-{key}"), "intent_id": intent}),
            );
        }

        /// `kid` is spawned and bound; returns its session.
        fn active_kid(&mut self) -> Value {
            self.spawn_kid(LEAD);
            assert_eq!(self.lease(), ["rk-create"]);
            self.bind_kid("rk-create", "agent-1");
            self.h.session_of("kid").unwrap()
        }

        fn reset_kid(&mut self, session: &Value, key: &str) {
            self.operator(
                "member.reset",
                &json!({"swarm_id": SWARM, "member_id": "kid", "expected_session": session,
                    "replay_key": key, "operation_id": format!("op-{key}")}),
            );
        }

        fn terminate_kid(&mut self) {
            self.driver(
                "member.terminate",
                &json!({"swarm_id": SWARM, "scope": "one",
                    "actor": {"session_id": LEAD, "epoch": 1}, "target_member_id": "kid",
                    "operation_id": "op-terminate"}),
            );
        }

        /// The one intent under `key` whose kind is `kind` (any other than `cleanup`
        /// when empty).
        fn intent(&self, key: &str, kind: &str) -> Intent {
            let all = self.h.service.store().all_intents(&self.h.swarm).unwrap();
            let mut found = all.into_iter().filter(|i| {
                i.replay_key.as_str() == key
                    && (i.kind.as_str() == kind || kind.is_empty() && i.kind.as_str() != "cleanup")
            });
            let first = found.next();
            let first = first.unwrap_or_else(|| panic!("no intent {key} {kind}"));
            assert!(found.next().is_none(), "two intents {key} {kind}");
            first
        }

        fn has(&self, key: &str, kind: &str) -> bool {
            let all = self.h.service.store().all_intents(&self.h.swarm).unwrap();
            all.iter()
                .any(|i| i.replay_key.as_str() == key && i.kind.as_str() == kind)
        }

        /// `(state, reason)` of the intent under `key`.
        fn state(&self, key: &str, kind: &str) -> (&'static str, Option<&'static str>) {
            let i = self.intent(key, kind);
            (i.state.as_str(), i.reason.map(|r| r.as_str()))
        }

        /// The intent under `key` ended as `ended` and left one `cleanup` for its member
        /// and generation, which the driver can lease and complete.
        fn cleaned_up(&mut self, key: &str, ended: (&str, Option<&str>), origin: &str) {
            assert_eq!(self.state(key, ""), ended, "{key}");
            let cleanup = self.intent(key, "cleanup");
            assert_eq!(cleanup.state.as_str(), "pending", "{key}");
            assert_eq!(cleanup.origin.as_str(), origin, "{key}");
            let original = self.intent(key, "");
            assert_eq!(cleanup.member, original.member, "{key}");
            assert_eq!(cleanup.generation, original.generation, "{key}");
            assert!(cleanup.seq > original.seq && cleanup.exempt, "{key}");
            assert!(self.lease().iter().any(|k| k == key), "{key} is leased");
            self.driver(
                "driver.intent_report",
                &json!({"intent_id": cleanup.intent_id.to_string(), "lease_epoch": 1,
                    "outcome": {"kind": "done"}}),
            );
            assert_eq!(self.state(key, "cleanup"), ("done", None), "{key}");
        }
    }

    const SUPERSEDED: (&str, Option<&str>) = ("failed", Some("superseded"));
    const EXPIRED: (&str, Option<&str>) = ("failed", Some("expired"));
    const CANCELLED: (&str, Option<&str>) = ("cancelled", Some("superseded"));
    const PENDING: (&str, Option<&str>) = ("pending", None);

    // ------------------------------------------------------------ terminations

    /// `kid`'s create is leased and its lease lapses before the bind.
    fn with_lapsed_create<S: FixtureStore>(f: &Value, parent: &str) -> Kit<S> {
        let mut k = Kit::<S>::new(f);
        k.attach();
        k.spawn_kid(parent);
        assert_eq!(k.lease(), ["rk-create"]);
        k.lapse("rk-create");
        k
    }

    fn lapsed_create_one<S: FixtureStore>(idempotent: bool) {
        let mut k = with_lapsed_create::<S>(&fixture(idempotent), LEAD);
        k.terminate_kid();
        k.cleaned_up("rk-create", SUPERSEDED, "terminate");
    }

    fn lapsed_create_remove<S: FixtureStore>(idempotent: bool) {
        let remove = json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": "kid",
            "operation_id": "op-remove"});
        let f = granted(fixture(idempotent), "member.terminate", &remove);
        let mut k = with_lapsed_create::<S>(&f, LEAD);
        k.operator("member.terminate", &remove);
        k.cleaned_up("rk-create", SUPERSEDED, "remove");
    }

    fn stop_all() -> Value {
        json!({"swarm_id": SWARM, "scope": "stop_all", "operation_id": "op-stop"})
    }

    fn lapsed_create_stop_all<S: FixtureStore>(idempotent: bool) {
        let f = granted(fixture(idempotent), "member.terminate", &stop_all());
        let mut k = with_lapsed_create::<S>(&f, LEAD);
        let out = k.operator("member.terminate", &stop_all());
        assert_eq!(out["intents"].as_array().unwrap().len(), 1, "{out}");
        k.cleaned_up("rk-create", SUPERSEDED, "stop_all");
    }

    /// The `policy.commit` that removes `alice` and archives its session.
    fn without_alice(f: &Value) -> Value {
        let mut policy = f["policy"].clone();
        policy["members"].as_array_mut().unwrap().pop();
        json!({"swarm_id": SWARM, "expected_revision": 1, "digest": digest("dd"),
            "policy": policy, "operation_id": "op-apply",
            "plan": [{"action": "archive", "member_id": "alice", "replay_key": "rk-alice",
                "expected_session": {"session_id": ALICE, "epoch": 1}}]})
    }

    fn lapsed_create_parent_removed<S: FixtureStore>(idempotent: bool) {
        let f = fixture(idempotent);
        let commit = without_alice(&f);
        let f = granted(f, "policy.commit", &commit);
        let mut k = with_lapsed_create::<S>(&f, ALICE);
        k.operator("policy.commit", &commit);
        k.cleaned_up("rk-create", SUPERSEDED, "parent_removed");
    }

    fn lapsed_create_never_bound<S: FixtureStore>(idempotent: bool) {
        let mut k = with_lapsed_create::<S>(&fixture(idempotent), LEAD);
        k.wait(QUARTER_HOUR);
        let ended = if idempotent { EXPIRED } else { SUPERSEDED };
        k.cleaned_up("rk-create", ended, "never_bound");
    }

    /// A create that never ran leaves nothing behind: `cancelled`, no `cleanup`.
    fn unleased_create<S: FixtureStore>() {
        let mut k = Kit::<S>::new(&fixture(true));
        k.attach();
        k.spawn_kid(LEAD);
        k.terminate_kid();
        assert_eq!(k.state("rk-create", "create"), CANCELLED);
        assert!(!k.has("rk-create", "cleanup"));
    }

    /// At the admission deadline such a create ends as `failed` / `expired`, not as
    /// `cancelled`: the deadline ended it, no decision did.
    fn unleased_create_at_the_deadline<S: FixtureStore>() {
        let mut k = Kit::<S>::new(&fixture(true));
        k.attach();
        k.spawn_kid(LEAD);
        k.wait(QUARTER_HOUR);
        assert_eq!(k.state("rk-create", "create"), EXPIRED);
        assert!(!k.has("rk-create", "cleanup"));
    }

    /// A lapsed `reset` of an active member: its new native session gets a `cleanup`,
    /// the current one an `archive`.
    fn lapsed_reset<S: FixtureStore>(idempotent: bool) {
        let mut k = Kit::<S>::new(&fixture(idempotent));
        k.attach();
        let session = k.active_kid();
        k.reset_kid(&session, "rk-reset");
        assert_eq!(k.lease(), ["rk-reset"]);
        k.lapse("rk-reset");
        k.terminate_kid();
        let archive = format!(
            "kernel-archive:{}:1",
            session["session_id"].as_str().unwrap()
        );
        assert_eq!(k.state(&archive, "archive"), PENDING);
        k.cleaned_up("rk-reset", SUPERSEDED, "terminate");
    }

    /// The operator cannot resolve an `uncertain` reset that the termination ended.
    fn resolve_after_a_termination<S: FixtureStore>() {
        let mut f = with_kid(fixture(false));
        f["intents"] = json!([uncertain(pinned(I1, "reset", "reset", "rk-reset"))]);
        let mut k = Kit::<S>::new(&f);
        k.attach();
        k.terminate_kid();
        k.grant_now("intent.resolve", &retry(I1));
        k.resolve_is_closed(I1);
        k.cleaned_up("rk-reset", SUPERSEDED, "terminate");
    }

    /// Not reachable through the protocol (a live generation never has a pending
    /// `archive` or `cleanup`), so seeded: a termination leaves both open and issues no
    /// second archive of the session.
    fn pending_archive_and_cleanup<S: FixtureStore>() {
        let mut f = with_kid(fixture(true));
        let mut cleanup = pinned(I2, "cleanup", "superseded", "rk-cleanup");
        cleanup.as_object_mut().unwrap().remove("expected_session");
        f["intents"] = json!([pinned(I1, "archive", "terminate", "rk-archive"), cleanup]);
        let mut k = Kit::<S>::new(&f);
        k.attach();
        k.terminate_kid();
        assert_eq!(k.state("rk-archive", "archive"), PENDING);
        assert_eq!(k.state("rk-cleanup", "cleanup"), PENDING);
        assert!(!k.has(&format!("kernel-archive:{KID}:1"), "archive"));
    }

    // ------------------------------------------------------------ removal from the policy

    /// The `policy.commit` from `policy` at `revision` that adds `bob` with a `create`,
    /// or removes it again.
    fn bob(f: &Value, revision: u64, add: bool) -> Value {
        let mut policy = f["policy"].clone();
        let mut plan = json!([]);
        if add {
            policy["members"]
                .as_array_mut()
                .unwrap()
                .push(json!({"member_id": "bob", "role_id": "boss", "provider": "codex"}));
            plan = json!([{"action": "create", "member_id": "bob", "replay_key": "rk-bob",
                "launch_digest": digest("bb"), "prompt_digest": digest("cc")}]);
        }
        json!({"swarm_id": SWARM, "expected_revision": revision, "digest": digest("dd"),
            "policy": policy, "plan": plan, "operation_id": format!("op-bob-{revision}")})
    }

    /// `bob`, a configured member whose `create` is pending.
    fn with_bob<S: FixtureStore>(idempotent: bool) -> (Kit<S>, Value) {
        let f = fixture(idempotent);
        let (add, remove) = (bob(&f, 1, true), bob(&f, 2, false));
        let f = granted(granted(f, "policy.commit", &add), "policy.commit", &remove);
        let mut k = Kit::<S>::new(&f);
        k.attach();
        k.operator("policy.commit", &add);
        (k, remove)
    }

    fn lapsed_create_of_a_removed_member<S: FixtureStore>(idempotent: bool) {
        let (mut k, remove) = with_bob::<S>(idempotent);
        assert_eq!(k.lease(), ["rk-bob"]);
        k.lapse("rk-bob");
        let out = k.operator("policy.commit", &remove);
        let cleanup = k.intent("rk-bob", "cleanup").intent_id.to_string();
        assert_eq!(
            out["intents"],
            json!([{"member_id": "bob", "intent_id": cleanup}])
        );
        k.cleaned_up("rk-bob", SUPERSEDED, "superseded");
    }

    fn unleased_create_of_a_removed_member<S: FixtureStore>() {
        let (mut k, remove) = with_bob::<S>(true);
        k.operator("policy.commit", &remove);
        assert_eq!(k.state("rk-bob", "create"), CANCELLED);
        assert!(!k.has("rk-bob", "cleanup"));
        assert!(k.lease().is_empty());
    }

    // ------------------------------------------------------------ bind supersession

    fn retry(id: &str) -> Value {
        json!({"intent_id": id, "action": "retry", "accept_duplicate": true,
            "operation_id": "op-retry"})
    }

    /// `intent` as a lease without `idempotent_lifecycle` left it when it lapsed.
    fn uncertain(mut intent: Value) -> Value {
        intent["state"] = json!("uncertain");
        intent["outcome_unknown"] = json!(true);
        intent["lease_epoch"] = json!(1);
        intent["driver_epoch"] = json!(0);
        intent
    }

    /// Two resets of one session: the first lapses to `uncertain`, the second binds.
    fn bind_over_an_uncertain_reset<S: FixtureStore>() {
        let mut k = Kit::<S>::new(&fixture(false));
        k.attach();
        let session = k.active_kid();
        k.reset_kid(&session, "rk-first");
        k.reset_kid(&session, "rk-second");
        assert_eq!(k.lease(), ["rk-first"]);
        k.lapse("rk-first");
        assert_eq!(k.lease(), ["rk-second"]);
        k.bind_kid("rk-second", "agent-2");
        k.cleaned_up("rk-first", SUPERSEDED, "superseded");
    }

    /// Two rebinds of one session: the first is `uncertain` while the second is leased
    /// and lapses; the operator retries the first and it binds. The second may have
    /// created a native session, so it leaves a `cleanup`.
    fn bind_over_a_lapsed_rebind<S: FixtureStore>(idempotent: bool) {
        let change = json!({"swarm_id": SWARM, "expected_placement_revision": 0,
            "placement": {"project_ref": "proj-2", "workspace_ref": "ws-2"},
            "rebind": [{"member_id": "kid", "expected_session": kid_session(),
                "replay_key": "rk-second"}],
            "operation_id": "op-place"});
        let mut f = with_kid(fixture(idempotent));
        f["intents"] = json!([uncertain(pinned(I1, "rebind", "placement", "rk-first"))]);
        let f = granted(f, "paseo.placement.change", &change);
        let f = granted(f, "intent.resolve", &retry(I1));
        let mut k = Kit::<S>::new(&f);
        k.operator("paseo.placement.change", &change);
        k.attach();
        assert_eq!(k.lease(), ["rk-second"]);
        k.lapse("rk-second");
        k.operator("intent.resolve", &retry(I1));
        assert_eq!(k.lease(), ["rk-first"]);
        k.bind_kid("rk-first", "agent-1");
        k.cleaned_up("rk-second", SUPERSEDED, "placement");
    }

    /// The archive of a terminated member is `uncertain` while another member is created;
    /// the operator retries it, and then the other member binds on `agent`.
    fn archive_then_bind<S: FixtureStore>(agent: &str) -> Kit<S> {
        let mut f = with_kid(fixture(true));
        f["lineage"][0]["state"] = json!("terminated");
        f["lineage"][0]["terminated_reason"] = json!("terminated");
        f["intents"] = json!([uncertain(pinned(I1, "archive", "terminate", "rk-archive"))]);
        let f = granted(f, "intent.resolve", &retry(I1));
        let mut k = Kit::<S>::new(&f);
        k.attach();
        k.spawn("kid-2", LEAD, "rk-create");
        assert_eq!(k.lease(), ["rk-create"]);
        k.operator("intent.resolve", &retry(I1));
        assert_eq!(k.state("rk-archive", "archive"), PENDING);
        k.bind("kid-2", "rk-create", agent);
        k
    }

    /// The old native session has no other owner: its archive stays open and runs.
    fn bind_keeps_the_archive<S: FixtureStore>() {
        let mut k = archive_then_bind::<S>("agent-2");
        assert_eq!(k.state("rk-archive", "archive"), PENDING);
        assert_eq!(k.lease(), ["rk-archive"]);
    }

    /// The new session uses the native object the archive names: it must not run.
    fn bind_on_the_same_object<S: FixtureStore>() {
        let mut k = archive_then_bind::<S>("fixture-agent");
        assert_eq!(k.state("rk-archive", "archive"), CANCELLED);
        assert!(k.lease().is_empty());
    }

    // ------------------------------------------------------------ expiry

    fn expired_reset<S: FixtureStore>() {
        let mut k = Kit::<S>::new(&fixture(true));
        k.attach();
        let session = k.active_kid();
        k.reset_kid(&session, "rk-reset");
        assert_eq!(k.lease(), ["rk-reset"]);
        k.lapse("rk-reset");
        k.wait(QUARTER_HOUR);
        assert_eq!(k.h.session_of("kid").unwrap(), session);
        k.cleaned_up("rk-reset", EXPIRED, "superseded");
    }

    fn expired_rebind<S: FixtureStore>() {
        let change = json!({"swarm_id": SWARM, "expected_placement_revision": 0,
            "placement": {"project_ref": "proj-2", "workspace_ref": "ws-2"},
            "rebind": [{"member_id": "kid", "expected_session": kid_session(),
                "replay_key": "rk-rebind"}],
            "operation_id": "op-place"});
        let f = granted(with_kid(fixture(true)), "paseo.placement.change", &change);
        let mut k = Kit::<S>::new(&f);
        k.attach();
        k.operator("paseo.placement.change", &change);
        assert_eq!(k.lease(), ["rk-rebind"]);
        k.lapse("rk-rebind");
        k.wait(QUARTER_HOUR);
        k.cleaned_up("rk-rebind", EXPIRED, "placement");
    }

    /// With a `never_bound` member in the same tick: both cleanups get their own place
    /// in the issue order.
    fn expired_create_of_a_configured_member<S: FixtureStore>() {
        let (mut k, _) = with_bob::<S>(true);
        k.spawn_kid(LEAD);
        assert_eq!(k.lease(), ["rk-bob", "rk-create"]);
        k.disconnect();
        k.attach();
        k.wait(QUARTER_HOUR);
        let seq = |key| k.intent(key, "cleanup").seq;
        assert_ne!(seq("rk-bob"), seq("rk-create"));
        assert_eq!(k.state("rk-create", "create"), EXPIRED);
        k.cleaned_up("rk-bob", EXPIRED, "superseded");
    }

    fn expired_reset_that_never_ran<S: FixtureStore>() {
        let mut k = Kit::<S>::new(&fixture(true));
        k.attach();
        let session = k.active_kid();
        k.reset_kid(&session, "rk-reset");
        k.wait(QUARTER_HOUR);
        assert_eq!(k.state("rk-reset", "reset"), EXPIRED);
        assert!(!k.has("rk-reset", "cleanup"));
    }

    // ------------------------------------------------------------ a Driver that stays away

    /// Stop All leaves the `archive` of an active member and the `cleanup` of a lapsed
    /// create, and no Driver is attached afterwards.
    fn stopped_without_a_driver<S: FixtureStore>(idempotent: bool) -> (Kit<S>, String) {
        let f = granted(fixture(idempotent), "member.terminate", &stop_all());
        let mut k = Kit::<S>::new(&f);
        k.attach();
        let session = k.active_kid();
        k.spawn("kid-2", LEAD, "rk-create-2");
        assert_eq!(k.lease(), ["rk-create-2"]);
        k.disconnect();
        k.operator("member.terminate", &stop_all());
        let archive = format!(
            "kernel-archive:{}:1",
            session["session_id"].as_str().unwrap()
        );
        (k, archive)
    }

    fn stop_all_then_16_minutes<S: FixtureStore>(idempotent: bool) {
        let (mut k, archive) = stopped_without_a_driver::<S>(idempotent);
        k.wait(SIXTEEN_MINUTES);
        assert_eq!(k.state(&archive, "archive"), PENDING);
        assert_eq!(k.state("rk-create-2", "cleanup"), PENDING);
        k.attach();
        let mut leased = k.lease();
        leased.sort();
        assert_eq!(leased, [archive, "rk-create-2".to_owned()]);
    }

    fn thirty_days<S: FixtureStore>() {
        let (mut k, archive) = stopped_without_a_driver::<S>(true);
        k.wait(ALMOST_THIRTY_DAYS);
        assert_eq!(k.state(&archive, "archive"), PENDING);
        assert_eq!(k.state("rk-create-2", "cleanup"), PENDING);
        k.wait(1);
        assert_eq!(k.state(&archive, "archive"), EXPIRED);
        assert_eq!(k.state("rk-create-2", "cleanup"), EXPIRED);
    }

    /// The plan's `archive` of a removed configured member, which counts to the caps.
    fn archive_of_a_removed_member<S: FixtureStore>() {
        let f = fixture(true);
        let commit = without_alice(&f);
        let f = granted(f, "policy.commit", &commit);
        let mut k = Kit::<S>::new(&f);
        k.operator("policy.commit", &commit);
        k.wait(SIXTEEN_MINUTES);
        assert_eq!(k.state("rk-alice", "archive"), PENDING);
        k.attach();
        assert_eq!(k.lease(), ["rk-alice"]);
    }

    // ------------------------------------------------------------ the operator's retry

    /// `kid`'s `reset` lapses to `uncertain`, and the operator retries it 16 minutes
    /// after its issue. It is leasable again, for a lifetime that starts now.
    fn retried_reset<S: FixtureStore>() -> Kit<S> {
        let mut k = Kit::<S>::new(&fixture(false));
        k.attach();
        let session = k.active_kid();
        k.reset_kid(&session, "rk-reset");
        assert_eq!(k.lease(), ["rk-reset"]);
        k.lapse("rk-reset");
        k.wait(SIXTEEN_MINUTES);
        let id = k.intent("rk-reset", "reset").intent_id.to_string();
        k.operator_granted("intent.resolve", &retry(&id));
        k.h.tick().unwrap();
        assert_eq!(k.state("rk-reset", "reset"), PENDING);
        k
    }

    fn retry_after_16_minutes<S: FixtureStore>() {
        let mut k = retried_reset::<S>();
        assert_eq!(k.lease(), ["rk-reset"]);
    }

    fn retry_expires_again<S: FixtureStore>() {
        let mut k = retried_reset::<S>();
        k.wait(ALMOST_A_QUARTER);
        assert_eq!(k.state("rk-reset", "reset"), PENDING);
        k.wait(1);
        k.cleaned_up("rk-reset", EXPIRED, "superseded");
    }

    /// The retried `create` of a lineage member still ends at the admission deadline.
    fn retry_keeps_the_admission_deadline<S: FixtureStore>() {
        let mut k = with_lapsed_create::<S>(&fixture(false), LEAD);
        k.wait(TEN_MINUTES);
        let before = k.intent("rk-create", "create");
        k.operator_granted("intent.resolve", &retry(&before.intent_id.to_string()));
        let after = k.intent("rk-create", "create");
        assert_eq!(after.state.as_str(), "pending");
        assert_eq!(after.expires_at, before.expires_at);
        k.wait(FIVE_MINUTES);
        k.cleaned_up("rk-create", EXPIRED, "never_bound");
    }

    // ------------------------------------------------------------ a return to `kernel`

    const ABANDONED: (&str, Option<&str>) = ("failed", Some("switch_abandoned"));
    const UNCERTAIN: (&str, Option<&str>) = ("uncertain", None);
    /// The intents of the earlier kernel period: ID, kind, member, replay key.
    const OLD: [(&str, &str, &str, &str); 5] = [
        (I1, "create", "bob", "rk-old-create"),
        (I2, "reset", "alice", "rk-old-reset"),
        (I3, "rebind", "kid", "rk-old-rebind"),
        (I4, "archive", "kid", "rk-old-archive"),
        (I5, "cleanup", "kid", "rk-old-cleanup"),
    ];

    /// A `kernel` Swarm with `kid`, a configured member `bob` without a session, and
    /// one `uncertain` intent of each kind. Returns the fixture and its policy.
    fn with_old_intents() -> (Value, Value) {
        let mut f = with_kid(fixture(false));
        f["policy"]["members"]
            .as_array_mut()
            .unwrap()
            .push(json!({"member_id": "bob", "role_id": "boss", "provider": "codex"}));
        let intents = OLD.iter().map(|(id, kind, member, key)| {
            let mut i = uncertain(pinned(id, kind, "terminate", key));
            i["member_id"] = json!(member);
            let fields = i.as_object_mut().unwrap();
            if *member != "kid" {
                fields.remove("generation");
            }
            match *kind {
                "create" | "cleanup" => {
                    fields.remove("expected_session");
                }
                "reset" => {
                    i["expected_session"] = json!({"session_id": ALICE, "epoch": 1});
                }
                _ => {}
            }
            i
        });
        f["intents"] = intents.collect();
        let policy = f["policy"].clone();
        (f, policy)
    }

    fn after_a_downgrade<S: FixtureStore>(offline: bool) -> (Kit<S>, Value) {
        let (f, policy) = with_old_intents();
        let mut k = Kit::<S>::new(&f);
        if offline {
            k.downgrade_offline();
        } else {
            k.downgrade_online();
        }
        for (_, kind, _, key) in OLD {
            assert_eq!(k.state(key, kind).0, "uncertain", "{key}");
        }
        (k, policy)
    }

    /// `k` is back on `kernel`: every old intent ended, nothing replaced them, the
    /// commit counts them, and neither the operator nor the Driver reaches them. The
    /// archive names the native object that `kid`'s imported session uses.
    fn old_intents_end<S: FixtureStore>(offline: bool) {
        let (mut k, policy) = after_a_downgrade::<S>(offline);
        let transition = k.begin_return(&policy);
        let out = k.commit_return(&transition);
        assert_eq!(
            out["settled"],
            json!([{"kind": "intent", "state": "failed", "reason": "switch_abandoned",
                "count": 5}])
        );
        let details = k.h.service.store().audit_details();
        assert!(
            details
                .iter()
                .any(|(kind, d)| kind == "swarm.mode.commit" && d.contains(" ended_intents 5 ")),
            "{details:?}"
        );
        for (id, kind, _, key) in OLD {
            assert_eq!(k.state(key, kind), ABANDONED, "{key}");
            assert!(k.intent(key, kind).outcome_unknown, "{key}");
            k.grant_now("intent.resolve", &retry(id));
            k.resolve_is_closed(id);
        }
        let all = k.h.service.store().all_intents(&k.h.swarm).unwrap();
        assert_eq!(all.len(), OLD.len());
        k.attach();
        assert!(k.lease().is_empty());
    }

    /// A stolen token does not end a member that the host brought back and that has no session
    /// yet, when its ID is new: an operator names it (SPEC §12.2). `kid` was there before and
    /// nobody can say who asked for it, so the switch does not spare it.
    fn a_leaked_token_spares_an_import<S: FixtureStore>() {
        let (mut k, policy) = after_a_downgrade::<S>(false);
        let transition = k.begin_return_of(&policy, &["guest", "kid"]);
        let bound = |member: &str, agent: &str| {
            json!({"member_id": member, "driver_id": DRV,
                "binding": {"kind": "paseo", "agent_id": agent}})
        };
        k.operator(
            "paseo.swarm.mode.commit",
            &json!({"transition_id": transition, "operation_id": "op-back-2",
                "bindings": [bound("lead", "agent-lead"), bound("alice", "agent-alice")]}),
        );
        let who = PrincipalRef::Driver(DRV.parse().unwrap());
        let rotate = |k: &mut Kit<S>| {
            let at = k.h.clock.wall();
            let forms = swarm_kernel_testkit::fakes::forms();
            let store = k.h.service.store_mut();
            let done = store.rotate_leaked(&who, [9; 32], at, &forms);
            done.unwrap().unwrap()
        };
        let done = rotate(&mut k);
        assert_eq!((done.total.members_terminated, done.spawned_count), (1, 0));
        assert_eq!(done.total.sessions_suspended, 2);
        let state = |member: &str| {
            let store = k.h.service.store();
            let m = store.latest_lineage(&k.h.swarm, &member.parse().unwrap());
            m.unwrap().unwrap().state
        };
        assert_eq!(
            state("guest"),
            swarm_kernel_core::lineage::LineageState::Admitted
        );
        assert_eq!(
            state("kid"),
            swarm_kernel_core::lineage::LineageState::Terminated
        );
    }

    /// After the return one Apply plan resets `alice` under the old replay key and
    /// removes `bob`: no `member_busy`, no `replay_key_in_use`, and no `cleanup`.
    fn old_intents_block_nothing<S: FixtureStore>(offline: bool) {
        let (mut k, mut policy) = after_a_downgrade::<S>(offline);
        let transition = k.begin_return(&policy);
        k.commit_return(&transition);
        policy["members"].as_array_mut().unwrap().pop();
        let commit = json!({"swarm_id": SWARM, "expected_revision": k.now().policy,
            "digest": digest("dd"), "policy": policy, "operation_id": "op-apply",
            "plan": [{"action": "reset", "member_id": "alice", "replay_key": "rk-old-reset",
                "expected_session": k.h.session_of("alice").unwrap(),
                "launch_digest": digest("bb"), "prompt_digest": digest("cc")}]});
        let out = k.operator_granted("policy.commit", &commit);
        assert_eq!(out["intents"].as_array().unwrap().len(), 1, "{out}");
        assert!(!k.has("rk-old-create", "cleanup"));
        k.attach();
        assert_eq!(k.lease(), ["rk-old-reset"]);
    }

    /// On `native` the operator cannot resolve an old intent either.
    fn resolve_on_native<S: FixtureStore>() {
        let (mut k, _) = after_a_downgrade::<S>(false);
        for (id, kind, _, key) in OLD {
            k.grant_now("intent.resolve", &retry(id));
            k.resolve_is_refused(id, "not_kernel_primary");
            assert_eq!(k.state(key, kind), UNCERTAIN, "{key}");
        }
    }

    /// An aborted return changes no intent.
    fn aborted_return<S: FixtureStore>() {
        let (mut k, policy) = after_a_downgrade::<S>(false);
        let transition = k.begin_return(&policy);
        k.operator(
            "paseo.swarm.mode.abort",
            &json!({"transition_id": transition, "operation_id": "op-abort", "reason": "test"}),
        );
        for (_, kind, _, key) in OLD {
            assert_eq!(k.state(key, kind), UNCERTAIN, "{key}");
        }
    }

    /// The wall clock steps back over a restart between two switches:
    /// `last_transition` is still the later switch (P3-28).
    fn clock_back_between_switches<S: FixtureStore>() {
        let (mut k, policy) = after_a_downgrade::<S>(false);
        let first = k.operator("paseo.swarm.mode.get", &json!({"swarm_id": SWARM}));
        assert_eq!(first["last_transition"]["to"], "native", "{first}");
        k.h.clock.set_wall(WallMs(NOW.saturating_sub(86_400_000)));
        k.h =
            k.h.restart_with(|c| c.kernel_instance = Some(INSTANCE.parse().unwrap()))
                .unwrap();
        let transition = k.begin_return(&policy);
        k.commit_return(&transition);
        let last = k.operator("paseo.swarm.mode.get", &json!({"swarm_id": SWARM}));
        assert!(
            last["last_transition"]["committed_at_ms"].as_u64().unwrap()
                < first["last_transition"]["committed_at_ms"]
                    .as_u64()
                    .unwrap()
        );
        assert_eq!(last["last_transition"]["transition_id"], transition);
        assert_eq!(last["last_transition"]["to"], "kernel");
    }

    /// One test per case and store: a failure never hides another.
    macro_rules! on_both_stores {
        ($($name:ident => $run:ident($($arg:expr)?);)*) => {
            $(mod $name {
                use super::*;

                #[test]
                fn memory() {
                    $run::<MemoryStore>($($arg)?);
                }

                #[test]
                fn sqlite() {
                    $run::<SqliteStore>($($arg)?);
                }
            })*
        };
    }

    on_both_stores! {
        lapsed_create_then_terminate_one => lapsed_create_one(true);
        lapsed_create_then_terminate_one_not_idempotent => lapsed_create_one(false);
        lapsed_create_then_remove => lapsed_create_remove(true);
        lapsed_create_then_remove_not_idempotent => lapsed_create_remove(false);
        lapsed_create_then_stop_all => lapsed_create_stop_all(true);
        lapsed_create_then_stop_all_not_idempotent => lapsed_create_stop_all(false);
        lapsed_create_then_parent_removed => lapsed_create_parent_removed(true);
        lapsed_create_then_parent_removed_not_idempotent => lapsed_create_parent_removed(false);
        lapsed_create_then_never_bound => lapsed_create_never_bound(true);
        lapsed_create_then_never_bound_not_idempotent => lapsed_create_never_bound(false);
        unleased_create_then_terminate_one => unleased_create();
        unleased_create_then_never_bound => unleased_create_at_the_deadline();
        lapsed_reset_then_terminate_one => lapsed_reset(true);
        lapsed_reset_then_terminate_one_not_idempotent => lapsed_reset(false);
        uncertain_reset_then_terminate_then_resolve => resolve_after_a_termination();
        pending_archive_and_cleanup_then_terminate_one => pending_archive_and_cleanup();
        lapsed_create_then_removed_from_the_policy => lapsed_create_of_a_removed_member(true);
        lapsed_create_then_removed_from_the_policy_not_idempotent
            => lapsed_create_of_a_removed_member(false);
        unleased_create_then_removed_from_the_policy => unleased_create_of_a_removed_member();
        supersede_an_uncertain_reset => bind_over_an_uncertain_reset();
        supersede_a_lapsed_rebind => bind_over_a_lapsed_rebind(true);
        supersede_a_lapsed_rebind_not_idempotent => bind_over_a_lapsed_rebind(false);
        supersede_keeps_the_archive_of_the_replaced_session => bind_keeps_the_archive();
        supersede_cancels_the_archive_of_its_own_native_object => bind_on_the_same_object();
        expiry_of_a_lapsed_reset => expired_reset();
        expiry_of_a_lapsed_rebind => expired_rebind();
        expiry_of_a_lapsed_create_of_a_configured_member
            => expired_create_of_a_configured_member();
        expiry_of_a_reset_that_never_ran => expired_reset_that_never_ran();
        stop_all_then_16_minutes_without_a_driver => stop_all_then_16_minutes(true);
        stop_all_then_16_minutes_without_a_driver_not_idempotent
            => stop_all_then_16_minutes(false);
        archive_and_cleanup_expire_after_30_days => thirty_days();
        removed_member_then_16_minutes_without_a_driver => archive_of_a_removed_member();
        retry_16_minutes_after_the_issue_is_leased => retry_after_16_minutes();
        retry_expires_after_its_new_lifetime => retry_expires_again();
        retry_of_a_lineage_create_keeps_its_deadline => retry_keeps_the_admission_deadline();
        return_after_an_online_downgrade_ends_old_intents => old_intents_end(false);
        return_after_an_offline_downgrade_ends_old_intents => old_intents_end(true);
        return_after_an_online_downgrade_frees_members_and_keys => old_intents_block_nothing(false);
        return_after_an_offline_downgrade_frees_members_and_keys => old_intents_block_nothing(true);
        a_leaked_token_spares_what_a_switch_imported => a_leaked_token_spares_an_import();
        aborted_return_changes_no_intent => aborted_return();
        native_refuses_to_resolve_old_intents => resolve_on_native();
        last_transition_ignores_a_clock_step_back => clock_back_between_switches();
    }
}
