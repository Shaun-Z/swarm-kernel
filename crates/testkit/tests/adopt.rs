//! `swarm adopt` (SPEC §12.6, P3-20): a Swarm without a live operator goes to another
//! one, offline, and nothing else changes but an open transition, which is aborted.
//! At any time at most one live operator has a Swarm (§12.2). On both store backends;
//! the passphrase and the lock are covered by the CLI tests.

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use serde_json::{Value, json};
    use swarm_kernel_core::authority::AuthorityRecord;
    use swarm_kernel_core::binding::SessionOwner;
    use swarm_kernel_core::error::{ErrorCode, KernelError, Reason};
    use swarm_kernel_core::ext_paseo::switch::SwitchStore;
    use swarm_kernel_core::ext_paseo::switch::{
        Adoption, SwitchStep, SwitchWrite, TransitionPhase,
    };
    use swarm_kernel_core::ids::{Epoch, IntentId, OperationId, OperatorId, SwarmId};
    use swarm_kernel_core::lineage::{IntentState, SettlementReason};
    use swarm_kernel_core::operator::{Grant, GrantId, GrantKind, Secret, StoredHash};
    use swarm_kernel_core::traits::{
        AuditEvent, AuthorityStore, Clock, PrincipalRef, PrincipalStore, SessionRecord, StoreError,
        WallMs,
    };
    use swarm_kernel_proto::adopt::AdoptRecord;
    use swarm_kernel_proto::canonical::request_digest_bytes;
    use swarm_kernel_proto::envelope::Method;
    use swarm_kernel_proto::ext_paseo::switch::manifest_digest;
    use swarm_kernel_proto::handshake::PrincipalKind;
    use swarm_kernel_proto::wire::PolicyWire;
    use swarm_kernel_server::auth::{create_principal, rotate_principal};
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_server::conn::{Connection, Step};
    use swarm_kernel_server::service::AFTER_COMMIT;
    use swarm_kernel_server::{AdoptCheck, AdoptView, Caller, OfflineCheck, OfflineRequest};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::fakes::SeededRandom;
    use swarm_kernel_testkit::harness::{Harness, NODE, NoTokens, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const DRAIN: u64 = 60_000;

    fn policy() -> Value {
        json!({"format": 2, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "boss"}],
            "members": [{"member_id": "lead", "role_id": "boss", "pool": "claude"}],
            "concurrency": {"pools": {}, "expiry_minutes": 30}})
    }

    /// The `paseo.swarm.mode.begin` that leaves `authority`.
    fn begin(authority: &str) -> Value {
        let mut p = json!({"swarm_id": SWARM, "operation_id": "op-begin",
            "expected_mode_revision": 1, "expected_policy_revision": 1,
            "drain_timeout_ms": DRAIN,
            "host": {"control_revision": 7, "worker_ref": "worker-1",
                "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}}});
        let more = if authority == "kernel" {
            json!({"to": "native", "native_mode": "off"})
        } else {
            let wire: PolicyWire = serde_json::from_value(policy()).unwrap();
            json!({"to": "kernel", "expected_lineage_revision": 0,
                "expected_placement_revision": 0, "expected_driver_epoch": 0,
                "manifest_digest":
                    manifest_digest(std::iter::empty()).unwrap().as_str(),
                "manifest_count": 0,
                "placement": {"project_ref": "proj-1", "workspace_ref": "ws-1"},
                "import": [], "parentless_generated": [],
                "resulting_policy_digest": wire.digest().unwrap().as_str(),
                "confirmed_differences": [], "drivers": [DRV], "last_native_seq": 0})
        };
        p.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        p
    }

    /// A managed Swarm under `authority` that `operator` and its driver have.
    fn fixture(authority: &str) -> Value {
        json!({
            "policy": policy(),
            "authority": {SWARM: {"authority": authority, "native_mode": "off",
                "mode_revision": 1}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM], "capabilities": ["ext.paseo"]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}},
            "passphrases": ["operator"],
            "grants": [{"operator": "operator", "kind": "operation",
                "method": "paseo.swarm.mode.begin", "operation_id": "op-begin", "swarm_id": SWARM,
                "request": {"method": "paseo.swarm.mode.begin", "params": begin(authority)}}]
        })
    }

    fn swarm() -> SwarmId {
        SWARM.parse().unwrap()
    }

    struct Kit<S: FixtureStore> {
        h: Harness<S>,
        random: SeededRandom,
    }

    impl<S: FixtureStore> Kit<S> {
        fn new(authority: &str) -> Self {
            Self::of(&fixture(authority))
        }

        /// As [`Self::new`], and the operator is revoked: the Swarm is orphaned.
        fn orphaned(authority: &str) -> Self {
            let mut k = Self::new(authority);
            k.revoke(OP.parse().unwrap());
            k
        }

        fn create(&mut self, under: Option<OperatorId>, kind: PrincipalKind) -> PrincipalRef {
            create_principal(
                self.h.service.store_mut(),
                &self.random,
                under,
                kind,
                WallMs(NOW),
            )
            .unwrap()
            .principal
        }

        fn operator(&mut self) -> OperatorId {
            let PrincipalRef::Operator(id) = self.create(None, PrincipalKind::Operator) else {
                panic!("not an operator");
            };
            id
        }

        /// The number of Swarms the revocation leaves without an operator. As
        /// `principal revoke` does, through the service: the sessions of its drivers
        /// end in the same transaction (SPEC §15.4, H1-2g).
        fn revoke(&mut self, op: OperatorId) -> u64 {
            let id = PrincipalRef::Operator(op);
            self.h
                .service
                .revoke_principal(&id)
                .unwrap()
                .0
                .orphaned_count
        }

        /// Revokes a driver or an observer.
        fn end(&mut self, who: PrincipalRef) {
            self.h.service.revoke_principal(&who).unwrap();
        }

        fn rotate(&mut self, op: OperatorId) {
            let id = PrincipalRef::Operator(op);
            rotate_principal(self.h.service.store_mut(), &self.random, &id, WallMs(NOW)).unwrap();
        }

        fn view(&self, op: OperatorId, swarm: &SwarmId) -> AdoptView {
            match self.h.service.adopt_check(op, swarm).unwrap() {
                AdoptCheck::Proceed(view) => *view,
                AdoptCheck::Already(_) => panic!("already adopted"),
            }
        }

        /// The whole command after a correct passphrase.
        fn adopt(&mut self, op: OperatorId, swarm: &SwarmId) -> Result<AdoptRecord, KernelError> {
            match self.h.service.adopt_check(op, swarm)? {
                AdoptCheck::Already(record) => Ok(*record),
                AdoptCheck::Proceed(view) => {
                    swarm_kernel_testkit::harness::adopt(&mut self.h.service, &view)
                }
            }
        }

        fn record(&self) -> AuthorityRecord {
            AuthorityStore::authority(self.h.service.store(), &swarm())
                .unwrap()
                .unwrap()
        }

        /// The live principals that have `swarm`, of every kind.
        fn holders(&self, swarm: &SwarmId) -> BTreeSet<PrincipalRef> {
            PrincipalStore::principals(self.h.service.store())
                .unwrap()
                .into_iter()
                .filter(|p| !p.revoked && p.scopes.contains(swarm))
                .map(|p| p.id)
                .collect()
        }

        fn begin(&mut self, authority: &str) {
            let caller = self.h.caller("operator").unwrap();
            let caller = caller.on(ConnectionId(1));
            let mut conn = Connection::authenticated(caller.clone());
            let payload =
                json!({"id": 1, "method": "paseo.swarm.mode.begin", "params": begin(authority)});
            let Step::Execute { id, method, params } = conn.on_payload(
                payload.to_string().as_bytes(),
                &SeededRandom::new(1),
                &NoTokens,
            ) else {
                panic!("not executed");
            };
            let digest = conn.request_digest(id);
            let reply = self
                .h
                .service
                .handle_request(&caller, method, params, digest);
            let raw = conn.complete(id, &reply).unwrap();
            let body: Value = serde_json::from_slice(&raw).unwrap();
            assert!(body.get("result").is_some(), "{body}");
        }

        /// Audit details of `kind`.
        fn audits(&self, kind: &str) -> Vec<String> {
            let rows = self.h.service.store().audit_details();
            rows.into_iter()
                .filter(|(k, _)| k == kind)
                .map(|(_, detail)| detail)
                .collect()
        }

        fn snapshot(&self) -> String {
            self.h.service.store().snapshot_text()
        }
    }

    fn refusal(reason: Reason) -> KernelError {
        KernelError::Refused(reason)
    }

    /// The adopter and its live drivers and observers get the Swarm; nothing else about
    /// it changes. The next run says so and writes nothing.
    fn adoption_gives_the_swarm_and_changes_nothing_else<S: FixtureStore>() {
        for authority in ["native", "kernel"] {
            let mut k = Kit::<S>::orphaned(authority);
            let op = k.operator();
            let driver = k.create(Some(op), PrincipalKind::Driver);
            let observer = k.create(Some(op), PrincipalKind::Observer);
            let gone = k.create(Some(op), PrincipalKind::Driver);
            k.end(gone);
            let other = k.operator();
            k.create(Some(other), PrincipalKind::Driver);
            assert!(k.holders(&swarm()).is_empty());
            let before = k.record();

            let out = serde_json::to_value(k.adopt(op, &swarm()).unwrap()).unwrap();
            let at = out["adopted_at_ms"].clone();
            let expected = json!({"format": 1, "adopted": true, "swarm_id": SWARM,
                "operator": op.to_string(), "previous_operator": OP,
                "granted": [driver.to_string(), observer.to_string()],
                "authority": authority, "mode_revision": 1, "policy_revision": 1,
                "lineage_revision": 0, "placement_revision": 0, "driver_epoch": 0,
                "adopted_at_ms": at});
            assert_eq!(out, expected);
            assert_eq!(k.record(), before);
            let all = [PrincipalRef::Operator(op), driver, observer];
            assert_eq!(k.holders(&swarm()), BTreeSet::from(all));
            let audits = k.audits("swarm.adopted");
            assert_eq!(audits.len(), 1);
            let start =
                format!("operator {op} previous_operator {OP} granted {driver},{observer} ");
            assert!(audits[0].starts_with(&start), "{}", audits[0]);
            let end = "closed_transition - auth_method token+passphrase offline true";
            assert!(audits[0].ends_with(end), "{}", audits[0]);
            assert!(k.audits("swarm.mode.abort").is_empty());

            let snapshot = k.snapshot();
            let again = serde_json::to_value(k.adopt(op, &swarm()).unwrap()).unwrap();
            let mut expected = expected;
            expected["adopted"] = json!(false);
            for absent in ["previous_operator", "granted", "adopted_at_ms"] {
                expected.as_object_mut().unwrap().remove(absent);
            }
            assert_eq!(again, expected);
            assert_eq!(k.snapshot(), snapshot);
        }
    }

    /// The new grants of an adoption are no trace of a time under the kernel (SPEC §14.9).
    fn an_adopted_swarm_that_was_never_under_the_kernel_is_served<S: FixtureStore>() {
        let mut fixture = fixture("native");
        fixture["authority"][SWARM]["mode_revision"] = json!(0);
        let mut k = Kit::<S>::of(&fixture);
        k.revoke(OP.parse().unwrap());
        let op = k.operator();
        let driver = k.create(Some(op), PrincipalKind::Driver);
        k.adopt(op, &swarm()).unwrap();
        k.h = k.h.restart().unwrap();
        assert!(k.h.service.is_served(&swarm()));
        assert_eq!(k.record().ext.mode_revision, 0);
        let all = [PrincipalRef::Operator(op), driver];
        assert_eq!(k.holders(&swarm()), BTreeSet::from(all));
    }

    /// An open transition in either phase is aborted, never committed; the authority
    /// stays and the new operator can begin again.
    fn an_open_transition_is_aborted<S: FixtureStore>() {
        for (authority, to, phase) in [
            ("native", "kernel", TransitionPhase::FencingIn),
            ("kernel", "native", TransitionPhase::DrainingOut),
        ] {
            let mut k = Kit::<S>::new(authority);
            k.begin(authority);
            k.revoke(OP.parse().unwrap());
            let before = k.record();
            let open = before.ext.transition.clone().unwrap();
            assert_eq!(open.phase, phase);
            let op = k.operator();
            let out = serde_json::to_value(k.adopt(op, &swarm()).unwrap()).unwrap();
            assert_eq!(
                out["closed_transition"],
                json!({"transition_id": open.transition_id.to_string(), "to": to,
                    "phase": phase.as_str(), "operation_id": "op-begin"})
            );
            let after = k.record();
            let mut expected = before;
            expected.ext.transition = None;
            assert_eq!(after, expected);
            let store = k.h.service.store();
            let detail = SwitchStore::transition_detail(store, &open.transition_id)
                .unwrap()
                .unwrap();
            assert_eq!(detail.record.phase, TransitionPhase::Aborted);
            assert_eq!(detail.abort_reason.as_deref(), Some("operator_adopted"));
            assert_eq!(SwitchStore::last_transition(store, &swarm()).unwrap(), None);
            let aborted = k.audits("swarm.mode.abort");
            assert_eq!(aborted.len(), 1);
            assert!(aborted[0].contains("reason operator_adopted offline true"));
        }
    }

    /// An adoption that closes a switch to `kernel` does not take over the number its
    /// begin carried: the kernel's own message counter stays (SPEC §14.9).
    fn an_adoption_leaves_the_message_counter<S: FixtureStore>() {
        let mut f = fixture("native");
        f["grants"] = json!([]);
        f["messages"] = json!([{"message_id":
                {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 7},
            "thread_id": "t1", "summary": "s", "body": "b", "from_member_id": "lead",
            "to_member_id": "lead", "admitted_at_utc_ms": NOW}]);
        let mut k = Kit::<S>::of(&f);
        let counter = |k: &Kit<S>| {
            swarm_kernel_core::traits::LedgerStore::last_seq(
                k.h.service.store(),
                &swarm(),
                &NODE.parse().unwrap(),
            )
            .unwrap()
            .map(|s| s.get())
        };
        assert_eq!(counter(&k), Some(7));
        let owner: OperatorId = OP.parse().unwrap();
        let who = Caller::operator(owner, [])
            .on(ConnectionId(1))
            .with_extension(true);
        let mut begun = begin("native");
        begun["last_native_seq"] = json!(41);
        let begun = k.grant(owner, "paseo.swarm.mode.begin", begun);
        k.ask(&who, "paseo.swarm.mode.begin", &begun).unwrap();
        assert_eq!(counter(&k), Some(7));
        k.revoke(owner);
        let op = k.operator();
        assert!(k.adopt(op, &swarm()).unwrap().adopted);
        assert!(k.record().ext.transition.is_none());
        assert_eq!(counter(&k), Some(7));
    }

    /// Every refusal, in order of precedence, changes nothing.
    fn refusals_change_nothing<S: FixtureStore>() {
        let mut k = Kit::<S>::new("kernel");
        let (op, gone) = (k.operator(), k.operator());
        k.revoke(gone);
        let unknown: OperatorId = "op_7123456789ABCDEFGHJKMNPQRS".parse().unwrap();
        let nowhere: SwarmId = "swarm_7123456789ABCDEFGHJKMNPQRS".parse().unwrap();
        let before = k.snapshot();
        for (who, what, expected) in [
            (unknown, nowhere, KernelError::Forbidden),
            (gone, swarm(), KernelError::Forbidden),
            (op, nowhere, KernelError::NotFound),
            (op, swarm(), refusal(Reason::OperatorLive)),
        ] {
            assert_eq!(k.adopt(who, &what).unwrap_err(), expected);
        }
        assert_eq!(k.snapshot(), before);

        // Two live operators cannot arise (below); if a store has them anyway, nobody
        // adopts, not even one of the two.
        k.h.service
            .store_mut()
            .seed_scope(PrincipalRef::Operator(op), swarm())
            .unwrap();
        let third = k.operator();
        let before = k.snapshot();
        for who in [third, op] {
            let refused = k.adopt(who, &swarm()).unwrap_err();
            assert_eq!(refused, refusal(Reason::OperatorLive));
        }
        assert_eq!(k.snapshot(), before);

        let mut k = Kit::<S>::orphaned("kernel");
        let op = k.operator();
        k.h.service.store_mut().corrupt_authority(&swarm()).unwrap();
        assert_eq!(
            k.adopt(op, &swarm()).unwrap_err().code(),
            ErrorCode::CorruptStore
        );
        assert!(k.holders(&swarm()).is_empty());
    }

    /// What another terminal can do while the passphrase prompt is open, and any change
    /// of a compared value: the run is refused and grants nothing. A driver created
    /// meanwhile simply gets the Swarm too.
    fn a_change_while_the_prompt_is_open_is_seen<S: FixtureStore>() {
        type Change<S> = fn(&mut Kit<S>, OperatorId);
        let cases: [(&str, Change<S>, KernelError); 6] = [
            (
                "revoked",
                |k, op| {
                    k.revoke(op);
                },
                KernelError::Forbidden,
            ),
            ("rotated", |k, op| k.rotate(op), KernelError::Forbidden),
            (
                "another operator",
                |k, _| {
                    let other = PrincipalRef::Operator(k.operator());
                    k.h.service.store_mut().seed_scope(other, swarm()).unwrap();
                },
                refusal(Reason::OperatorLive),
            ),
            (
                "driver_epoch",
                |k, _| k.change(|r| r.driver_epoch = 5),
                refusal(Reason::RevisionMismatch),
            ),
            (
                "lineage_revision",
                |k, _| k.change(|r| r.lineage_revision = 5),
                refusal(Reason::RevisionMismatch),
            ),
            (
                "transition",
                |k, _| k.change(|r| r.ext.transition = None),
                refusal(Reason::RevisionMismatch),
            ),
        ];
        for (name, change, expected) in cases {
            let mut k = Kit::<S>::new("kernel");
            if name == "transition" {
                k.begin("kernel");
            }
            k.revoke(OP.parse().unwrap());
            let op = k.operator();
            let shown = k.view(op, &swarm());
            change(&mut k, op);
            // Its passphrase, before the state is compared.
            swarm_kernel_testkit::harness::approval(k.h.service.store_mut(), &op);
            let before = k.snapshot();
            let refused =
                swarm_kernel_testkit::harness::adopt(&mut k.h.service, &shown).unwrap_err();
            assert_eq!(refused, expected, "{name}");
            assert_eq!(k.snapshot(), before, "{name}");
            if matches!(
                name,
                "rotated" | "driver_epoch" | "lineage_revision" | "transition"
            ) {
                let second = k.adopt(op, &swarm()).unwrap();
                assert!(second.adopted, "{name}");
            }
        }

        let mut k = Kit::<S>::orphaned("kernel");
        let op = k.operator();
        let shown = k.view(op, &swarm());
        let driver = k.create(Some(op), PrincipalKind::Driver);
        swarm_kernel_testkit::harness::adopt(&mut k.h.service, &shown).unwrap();
        let both = BTreeSet::from([PrincipalRef::Operator(op), driver]);
        assert_eq!(k.holders(&swarm()), both);
    }

    /// The store repeats the checks on the principals inside its transaction, because
    /// `principal` commands run in other processes without the instance lock: when one
    /// wins the race after the service looked, the write is `Conflict` and changes
    /// nothing. Without this check a Swarm could get two live operators, or a driver or
    /// observer of the adopter could be left out or granted after its revocation.
    fn the_transaction_sees_principals_that_changed_since_the_view<S: FixtureStore>() {
        type Change<S> = fn(&mut Kit<S>, OperatorId, &[PrincipalRef]);
        let cases: [(&str, Change<S>, bool); 8] = [
            ("no change", |_, _, _| {}, true),
            (
                "principals of another operator",
                |k, _, _| {
                    let other = k.operator();
                    k.create(Some(other), PrincipalKind::Driver);
                },
                true,
            ),
            (
                "another live operator has the Swarm",
                |k, _, _| {
                    let other = PrincipalRef::Operator(k.operator());
                    k.h.service.store_mut().seed_scope(other, swarm()).unwrap();
                },
                false,
            ),
            (
                "new driver",
                |k, op, _| {
                    k.create(Some(op), PrincipalKind::Driver);
                },
                false,
            ),
            (
                "new observer",
                |k, op, _| {
                    k.create(Some(op), PrincipalKind::Observer);
                },
                false,
            ),
            ("driver revoked", |k, _, listed| k.end(listed[0]), false),
            ("observer revoked", |k, _, listed| k.end(listed[1]), false),
            (
                "driver replaced",
                |k, op, listed| {
                    k.end(listed[0]);
                    k.create(Some(op), PrincipalKind::Driver);
                },
                false,
            ),
        ];
        for (name, change, adopts) in cases {
            let mut k = Kit::<S>::new("kernel");
            k.begin("kernel");
            k.revoke(OP.parse().unwrap());
            let op = k.operator();
            let listed = [PrincipalKind::Driver, PrincipalKind::Observer]
                .map(|kind| k.create(Some(op), kind));
            let event = |kind| AuditEvent {
                kind,
                detail: "fixture".to_owned(),
            };
            let view = k.view(op, &swarm());
            assert_eq!(view.granted, BTreeSet::from(listed), "{name}");
            let open = view.transition.as_ref().unwrap();
            let open = (open.transition_id, open.phase);
            change(&mut k, op, &listed);

            let by = swarm_kernel_testkit::harness::approval(k.h.service.store_mut(), &op);
            let (before, held, record) = (k.snapshot(), k.holders(&swarm()), k.record());
            let written = k.h.service.store_mut().switch(SwitchWrite {
                swarm: swarm(),
                at: WallMs(NOW),
                step: SwitchStep::Adopt(Box::new(Adoption {
                    operator: op,
                    operator_epoch: view.operator_epoch,
                    by,
                    authority: view.authority,
                    expected: view.revisions,
                    expected_driver_epoch: view.driver_epoch,
                    open: Some(open),
                    granted: view.granted.clone(),
                })),
                audit: vec![event("swarm.adopted")],
                operation: None,
            });
            let after = SwitchStore::transition_detail(k.h.service.store(), &open.0)
                .unwrap()
                .unwrap();
            if adopts {
                assert_eq!(written, Ok(()), "{name}");
                let mut all = BTreeSet::from(listed);
                all.insert(PrincipalRef::Operator(op));
                assert_eq!(k.holders(&swarm()), all, "{name}");
                assert_eq!(after.record.phase, TransitionPhase::Aborted, "{name}");
            } else {
                assert_eq!(written, Err(StoreError::Conflict), "{name}");
                assert_eq!(k.holders(&swarm()), held, "{name}");
                assert_eq!(k.record(), record, "{name}");
                assert_eq!(after.record.phase, open.1, "{name}");
                // The audit, the principals and everything else too.
                assert_eq!(k.snapshot(), before, "{name}");
            }
        }
    }

    /// A crash anywhere before the commit leaves no trace; one after it leaves the
    /// adoption. Either way the same command again ends with one adoption.
    fn a_second_run_recovers_from_a_crash<S: FixtureStore>() {
        for point in [
            "store.switch",
            "store.switch.after_cas",
            "store.switch.after_rows",
            "store.switch.commit",
        ] {
            let mut k = Kit::<S>::new("kernel");
            k.begin("kernel");
            k.revoke(OP.parse().unwrap());
            let op = k.operator();
            // Its passphrase, before the state is compared.
            swarm_kernel_testkit::harness::approval(k.h.service.store_mut(), &op);
            let before = k.snapshot();
            k.h.faults.arm(S::write_point(point).unwrap(), 1);
            assert!(k.adopt(op, &swarm()).is_err(), "{point}");
            assert_eq!(k.snapshot(), before, "{point}");
            let second = k.adopt(op, &swarm()).unwrap();
            assert!(second.adopted && second.closed_transition.is_some());
            assert_eq!(k.audits("swarm.adopted").len(), 1, "{point}");
        }
        let mut k = Kit::<S>::orphaned("kernel");
        let op = k.operator();
        k.h.faults.arm(AFTER_COMMIT, 1);
        assert!(k.adopt(op, &swarm()).is_err());
        assert!(!k.adopt(op, &swarm()).unwrap().adopted);
        assert_eq!(k.audits("swarm.adopted").len(), 1);
    }

    /// SPEC §12.2: whatever is registered, created, rotated, revoked and adopted, at
    /// most one live operator has a Swarm. The records name the operator before.
    fn at_most_one_live_operator_has_a_swarm<S: FixtureStore>() {
        let mut k = Kit::<S>::new("native");
        let (a, b, c) = (k.operator(), k.operator(), k.operator());
        let reg = |k: &mut Kit<S>, op: OperatorId, id: &str| {
            let caller = Caller::operator(op, []).with_extension(true);
            let params = json!({"locator": "loc", "team_id": "team", "operation_id": id});
            if k.h.service.store().has_passphrase(&op).unwrap() {
                // Who has adopted a Swarm has a passphrase, and approves with it.
                k.h.principals.insert("adopter".to_owned(), caller.clone());
                k.h.approve("adopter", "paseo.swarm.register", &params)
                    .unwrap();
            }
            let r = k.h.call(&caller, "paseo.swarm.register", &params);
            r.ok().cloned().ok_or(r.code())
        };
        let live = |k: &Kit<S>, s: &SwarmId| -> Vec<OperatorId> {
            let held: Vec<OperatorId> = k
                .holders(s)
                .into_iter()
                .filter_map(|p| match p {
                    PrincipalRef::Operator(op) => Some(op),
                    _ => None,
                })
                .collect();
            assert!(held.len() <= 1, "{held:?}");
            held
        };
        let made = reg(&mut k, a, "r1").unwrap();
        let s: SwarmId = made["swarm_id"].as_str().unwrap().parse().unwrap();
        assert_eq!(made["created"], json!(true));
        assert_eq!(live(&k, &s), [a]);

        // The same key from outside its scopes, and principals of other operators.
        let outside = reg(&mut k, b, "r2");
        assert_eq!(outside, Err(Some("not_found")));
        assert_eq!(reg(&mut k, a, "r3").unwrap()["created"], json!(false));
        let bd = k.create(Some(b), PrincipalKind::Driver);
        let ad = k.create(Some(a), PrincipalKind::Observer);
        assert_eq!(
            k.holders(&s),
            BTreeSet::from([PrincipalRef::Operator(a), ad])
        );
        k.rotate(a);
        assert_eq!(live(&k, &s), [a]);
        let refused = k.adopt(b, &s).unwrap_err();
        assert_eq!(refused, refusal(Reason::OperatorLive));

        // Revoked with its observer: only an adoption brings an operator back.
        assert_eq!(k.revoke(a), 1);
        assert!(k.holders(&s).is_empty());
        assert_eq!(reg(&mut k, b, "r4"), Err(Some("not_found")));
        assert!(live(&k, &s).is_empty());
        let first = k.adopt(b, &s).unwrap();
        assert_eq!(first.previous_operator.map(|p| p.0), Some(a));
        assert_eq!(
            k.holders(&s),
            BTreeSet::from([PrincipalRef::Operator(b), bd])
        );
        assert_eq!(k.adopt(c, &s).unwrap_err(), refusal(Reason::OperatorLive));
        assert_eq!(reg(&mut k, b, "r5").unwrap()["created"], json!(false));
        assert_eq!(live(&k, &s), [b]);

        // Orphaned again, adopted again: the last adopter is the one before.
        assert_eq!(k.revoke(b), 1);
        assert!(live(&k, &s).is_empty());
        let second = k.adopt(c, &s).unwrap();
        assert_eq!(second.previous_operator.map(|p| p.0), Some(b));
        assert_eq!(live(&k, &s), [c]);
        // The fixture's own Swarm stayed where it was.
        let own: OperatorId = OP.parse().unwrap();
        assert_eq!(live(&k, &swarm()), [own]);
    }

    /// A Swarm that `swarm.create` made for a new operator, who is then revoked.
    fn created_and_orphaned<S: FixtureStore>() -> (Kit<S>, OperatorId, SwarmId) {
        let mut k = Kit::<S>::new("native");
        let maker = k.operator();
        let caller = Caller::operator(maker, []);
        k.h.principals.insert("maker".to_owned(), caller.clone());
        let params = json!({"operation_id": "c1",
            "registration": {"locator": "loc-c", "team_id": "team-c", "title": "A team",
                "placement": "proj-1"},
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "plain"}],
                "members": [{"member_id": "lead", "role_id": "plain"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "plan": []});
        k.h.approve("maker", "swarm.create", &params).unwrap();
        let r = k.h.call(&caller, "swarm.create", &params);
        let made = r.ok().unwrap_or_else(|| panic!("{r:?}"));
        let s = made["swarm_id"].as_str().unwrap().parse().unwrap();
        assert_eq!(k.revoke(maker), 1);
        (k, maker, s)
    }

    /// SPEC §12.6: the record of an adoption also names who made the Swarm.
    fn the_maker_of_a_created_swarm_is_the_previous_operator<S: FixtureStore>() {
        let (mut k, maker, s) = created_and_orphaned::<S>();
        let (b, c) = (k.operator(), k.operator());
        let first = k.adopt(b, &s).unwrap();
        assert_eq!(first.previous_operator.map(|p| p.0), Some(maker));
        assert_eq!(k.revoke(b), 1);
        let second = k.adopt(c, &s).unwrap();
        assert_eq!(second.previous_operator.map(|p| p.0), Some(b));
    }

    /// Runs `sql` in the ledger of `k` as damage does: nothing checks it.
    fn damage(k: &Kit<SqliteStore>, sql: &str) {
        let dir = k.h.service.store().dir().unwrap().to_owned();
        let db = rusqlite::Connection::open(dir.join("ledger.sqlite3")).unwrap();
        let guards: Vec<(String, String)> = db
            .prepare("SELECT name, sql FROM sqlite_master WHERE type = 'trigger'")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        db.execute_batch("PRAGMA ignore_check_constraints = ON; PRAGMA foreign_keys = OFF")
            .unwrap();
        for (name, _) in &guards {
            db.execute_batch(&format!("DROP TRIGGER {name}")).unwrap();
        }
        let before = db.total_changes();
        db.execute_batch(sql).unwrap();
        assert!(db.total_changes() > before, "{sql}");
        for (_, sql) in &guards {
            db.execute_batch(sql).unwrap();
        }
    }

    /// What an adoption by a new operator, who has a driver, says after `sql`: who had the
    /// Swarm, or the error. A refusal gives nothing to anybody.
    fn adopted_after(
        k: &mut Kit<SqliteStore>,
        s: &SwarmId,
        sql: &str,
    ) -> Result<OperatorId, ErrorCode> {
        damage(k, sql);
        let new = k.operator();
        k.create(Some(new), PrincipalKind::Driver);
        let before = k.snapshot();
        let got = k.adopt(new, s);
        if got.is_err() {
            assert_eq!(k.snapshot(), before, "{sql}");
        }
        got.map(|r| r.previous_operator.unwrap().0)
            .map_err(|e| e.code())
    }

    /// The audit says who got the Swarm last, and not the stored operations. When it names
    /// nobody, or a later event that cannot be read may name another one, a live operator may
    /// have lost its grant: nobody adopts (SPEC §12.6).
    #[test]
    fn nobody_adopts_when_the_last_operator_is_not_known() {
        let (mut k, maker, s) = created_and_orphaned::<SqliteStore>();
        let got = adopted_after(&mut k, &s, "DELETE FROM operations");
        assert_eq!(got, Ok(maker));
        let of = |set: &str| format!("UPDATE audit SET {set} WHERE kind = 'swarm.created'");
        // A second event, whose operator is revoked too.
        let later = |swarm: &str, kind: &str| {
            format!(
                "INSERT INTO audit (at, swarm, kind, detail, actor)
                 SELECT at, {swarm}, {kind}, detail, actor FROM audit WHERE kind = 'swarm.created'"
            )
        };
        for sql in [
            of("actor = 'kernel'"),
            of("actor = 'drv_0123456789ABCDEFGHJKMNPQRS'"),
            of("actor = ''"),
            of("actor = CAST(x'ff' AS TEXT)"),
            of("detail = CAST(x'ff' AS TEXT)"),
            of("kind = 'x'"),
            of("swarm = 'x'"),
            of("swarm = NULL"),
            of(&format!("swarm = '{SWARM}'")),
            "DELETE FROM audit WHERE kind = 'swarm.created'".to_owned(),
            later("swarm", "'swarm.adopted'"),
            later("swarm", "CAST(x'ff' AS TEXT)"),
            later("swarm", "'x'"),
            later("swarm", "''"),
            later("NULL", "'x'"),
            later("'x'", "kind"),
            later("NULL", "kind"),
        ] {
            let (mut k, _, s) = created_and_orphaned::<SqliteStore>();
            let got = adopted_after(&mut k, &s, &sql);
            assert_eq!(got, Err(ErrorCode::CorruptStore), "{sql}");
        }
        // An event of another Swarm says nothing about this one, and neither does one of a kind
        // that gives nobody a Swarm.
        let other = format!("'{SWARM}'");
        for sql in [
            later(&other, "kind"),
            later(&other, "'x'"),
            later("swarm", "'policy.committed'"),
            later("NULL", "'principal.created'"),
        ] {
            let (mut k, maker, s) = created_and_orphaned::<SqliteStore>();
            assert_eq!(adopted_after(&mut k, &s, &sql), Ok(maker), "{sql}");
        }
    }

    /// Only a revocation takes a Swarm away from an operator. One that is live has lost its
    /// grant, and nobody else gets the Swarm for it, whether it has a driver or not (SPEC
    /// §12.6). It gets the Swarm back itself.
    #[test]
    fn a_live_operator_keeps_a_swarm_whose_grant_was_lost() {
        let elsewhere = "swarm_7123456789ABCDEFGHJKMNPQRS";
        for driver in [true, false] {
            for (sql, kept) in [
                (format!("DELETE FROM grants WHERE principal = '{OP}'"), true),
                (
                    format!("UPDATE grants SET swarm_id = '{elsewhere}' WHERE principal = '{OP}'"),
                    true,
                ),
                // The driver that is left says so too.
                (
                    format!("DELETE FROM grants WHERE swarm_id = '{SWARM}'"),
                    true,
                ),
                (
                    format!(
                        "DELETE FROM grants WHERE principal = '{OP}';
                         DELETE FROM principals WHERE principal_id = '{OP}'"
                    ),
                    false,
                ),
            ] {
                let mut k = Kit::<SqliteStore>::new("kernel");
                if !driver {
                    damage(
                        &k,
                        &format!(
                            "DELETE FROM grants WHERE principal = '{DRV}';
                             DELETE FROM principals WHERE principal_id = '{DRV}'"
                        ),
                    );
                }
                let got = adopted_after(&mut k, &swarm(), &sql);
                assert_eq!(got, Err(ErrorCode::CorruptStore), "{driver} {sql}");
                let own = k.adopt(OP.parse().unwrap(), &swarm());
                let own = own.map(|r| r.previous_operator.map(|p| p.0.to_string()));
                let expected = if kept {
                    Ok(Some(OP.to_owned()))
                } else {
                    Err(KernelError::Forbidden)
                };
                assert_eq!(own, expected, "{driver} {sql}");
            }
        }
    }

    /// A revocation takes every Swarm away. So an operator that reads as revoked and has one,
    /// this or another, may be live.
    #[test]
    fn a_revoked_operator_that_has_a_swarm_is_doubted() {
        let grant = |who: &str, swarm: &str| {
            format!(
                "INSERT INTO grants (principal, swarm_id, attach_epoch, worker_generation, kinds)
                 VALUES ('{who}', '{swarm}', 0, 0, '')"
            )
        };
        let elsewhere = "swarm_7123456789ABCDEFGHJKMNPQRS";
        for swarm_id in [SWARM, elsewhere] {
            let mut k = Kit::<SqliteStore>::orphaned("kernel");
            let got = adopted_after(&mut k, &swarm(), &grant(OP, swarm_id));
            assert_eq!(got, Err(ErrorCode::CorruptStore), "{swarm_id}");
        }
        // Another revoked operator: only a grant of this Swarm matters.
        for (swarm_id, expected) in [
            (SWARM, Err(ErrorCode::CorruptStore)),
            (elsewhere, Ok(OP.parse().unwrap())),
        ] {
            let mut k = Kit::<SqliteStore>::orphaned("kernel");
            let other = k.operator();
            k.revoke(other);
            let got = adopted_after(&mut k, &swarm(), &grant(&other.to_string(), swarm_id));
            assert_eq!(got, expected, "{swarm_id}");
        }
    }

    /// A `kernel` Swarm of `lead` and `alice`, whose sessions belong to the driver that
    /// goes with its operator. A message and a reset for `alice` are still open.
    fn with_open_work() -> Value {
        let mut f = fixture("kernel");
        f["policy"]["members"]
            .as_array_mut()
            .unwrap()
            .push(json!({"member_id": "alice", "role_id": "boss", "pool": "claude"}));
        f["grants"] = json!([]);
        f["sessions"] = json!([
            {"session_id": LEAD, "member_id": "lead", "driver_id": DRV, "epoch": 1},
            {"session_id": ALICE, "member_id": "alice", "driver_id": DRV, "epoch": 1}]);
        let message = json!({"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 1});
        f["messages"] = json!([{"message_id": message, "thread_id": "t1", "summary": "s",
            "body": "b", "from_member_id": "lead", "to_member_id": "alice",
            "admitted_at_utc_ms": NOW}]);
        f["deliveries"] = json!([{"delivery_id": "dlv_0123456789ABCDEFGHJKMNPQRS",
            "message_id": message, "state": "queued", "outcome_unknown": false,
            "lease_epoch": 0, "lease_open": false, "expires_at_utc_ms": NOW + 1_800_000}]);
        f["intents"] = json!([{"intent_id": "int_1123456789ABCDEFGHJKMNPQRS",
            "kind": "reset", "member_id": "alice", "origin": "reset", "replay_key": "rk-old",
            "expected_session": {"session_id": ALICE, "epoch": 1},
            "expires_at_ms": NOW + 900_000}]);
        f
    }

    /// The recommended recovery (SPEC §12.6 "Sessions"): the operator is revoked with the
    /// driver of every session, another one adopts the Swarm, the kernel starts, and an
    /// ordinary hand-back under the new driver, then a new switch, reach the same native
    /// agents again.
    fn the_recovery_is_a_hand_back_and_a_new_switch<S: FixtureStore>() {
        let mut k = Kit::<S>::of(&with_open_work());
        k.revoke(OP.parse().unwrap());
        let op = k.operator();
        let created = k.create(Some(op), PrincipalKind::Driver);
        let PrincipalRef::Driver(drv) = created else {
            panic!("not a driver");
        };
        assert!(k.adopt(op, &swarm()).unwrap().adopted);
        k.h = k.h.restart().unwrap();
        let on = |c: Caller, n: u64| c.on(ConnectionId(n));
        let operator = on(Caller::operator(op, []), 1).with_extension(true);
        let driver = on(
            Caller::driver(drv, [], false).with_lifecycle(true, false),
            2,
        )
        .with_extension(true);
        let get = json!({"swarm_id": SWARM});

        // The new driver attaches. It is offered the old reset, but no message for a
        // session of the revoked driver, and it cannot speak for one.
        let attach = |n: u64| {
            json!({"swarm_id": SWARM, "worker_generation": n, "binding_kinds": ["paseo"],
                "operation_id": format!("attach-{n}")})
        };
        k.ask(&driver, "driver.attach", &attach(1)).unwrap();
        let idle = json!({"sessions": [{"session": {"session_id": ALICE, "epoch": 1},
            "state": "idle"}]});
        let ignored = k.ask(&driver, "driver.occupancy", &idle).unwrap();
        assert_eq!(ignored, json!({}));
        let leased = k.ask(&driver, "driver.lease", &json!({})).unwrap();
        assert_eq!(leased["leases"], json!([]));
        let send = |from: &Value, key: &str| {
            json!({"swarm_id": SWARM, "from": from, "to": "alice", "thread_id": "t1",
                "summary": "s", "body": "b", "idempotency_key": key})
        };
        let old = json!({"session_id": LEAD, "epoch": 1});
        let refused = k
            .ask(&driver, "message.send", &send(&old, "k1"))
            .unwrap_err();
        assert_eq!(refused["code"], "not_found");

        // The hand-back: the drain waits for the message until the deadline, and then
        // ends it without the driver. It offers no reset: the revocation ended the
        // sessions, and the reset that expected alice's with them (SPEC §15.4 "A
        // session ends").
        let out = k.grant(
            op,
            "paseo.swarm.mode.begin",
            json!({"swarm_id": SWARM, "operation_id": "op-out", "to": "native",
                "native_mode": "off", "drain_timeout_ms": DRAIN,
                "host": {"control_revision": 8, "worker_ref": "worker-2",
                    "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}}}),
        );
        let out = k.ask(&operator, "paseo.swarm.mode.begin", &out).unwrap();
        let intents = k.ask(&driver, "driver.intents", &get).unwrap();
        assert_eq!(intents["intents"], json!([]), "{intents}");
        let reset: IntentId = "int_1123456789ABCDEFGHJKMNPQRS".parse().unwrap();
        let ended = k.h.service.store().intent(&reset).unwrap().unwrap();
        assert_eq!(
            (ended.state, ended.reason),
            (IntentState::Cancelled, Some(SettlementReason::Superseded))
        );
        let commit = json!({"transition_id": out["transition_id"], "operation_id": "op-out-2"});
        let early = k
            .ask(&operator, "paseo.swarm.mode.commit", &commit)
            .unwrap_err();
        assert_eq!(early["data"]["reason"], "drain_pending", "{early}");
        k.h.clock.advance(DRAIN);
        k.h.tick().unwrap();
        let out = k
            .ask(&operator, "paseo.swarm.mode.commit", &commit)
            .unwrap();
        assert_eq!(
            out["settled"],
            json!([{"kind": "delivery", "state": "expired", "reason": "switch_abandoned",
                "count": 1}])
        );
        let native = k.ask(&driver, "paseo.swarm.mode.get", &get).unwrap();
        assert_eq!(
            native["last_handback"],
            json!({"handback_id": out["handback_id"], "handback_digest": out["handback_digest"]})
        );

        // The new switch binds the same native agents to the new driver.
        let wire: PolicyWire = serde_json::from_value(with_open_work()["policy"].clone()).unwrap();
        let back = k.grant(
            op,
            "paseo.swarm.mode.begin",
            json!({"swarm_id": SWARM, "operation_id": "op-back", "to": "kernel",
                "drain_timeout_ms": DRAIN,
                "host": {"control_revision": 9, "worker_ref": "worker-2",
                    "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}},
                "manifest_digest": manifest_digest(std::iter::empty()).unwrap().as_str(),
                "manifest_count": 0,
                "placement": {"project_ref": "proj-1", "workspace_ref": "ws-1"},
                "import": [], "parentless_generated": [],
                "resulting_policy_digest": wire.digest().unwrap().as_str(),
                "confirmed_differences": [], "drivers": [drv.to_string()],
                "last_native_seq": 1}),
        );
        let back = k.ask(&operator, "paseo.swarm.mode.begin", &back).unwrap();
        let bound_to = |member: &str, handle: &str| {
            json!({"member_id": member, "driver_id": drv.to_string(),
                "binding": {"kind": "paseo", "handle": handle}})
        };
        // One `(kind, handle)` per Driver (SPEC §15.4 `binding_in_use`, §15.12): a
        // commit that binds two members to one handle is refused before any effect.
        let shared = json!({"transition_id": back["transition_id"],
            "operation_id": "op-back-shared",
            "bindings": [bound_to("lead", "fixture-agent"), bound_to("alice", "fixture-agent")]});
        let refused = k
            .ask(&operator, "paseo.swarm.mode.commit", &shared)
            .unwrap_err();
        assert_eq!(refused["data"]["reason"], "binding_in_use", "{refused}");
        let bound = |member: &str| bound_to(member, &format!("fixture-agent-{member}"));
        let commit = json!({"transition_id": back["transition_id"], "operation_id": "op-back-2",
            "bindings": [bound("lead"), bound("alice")]});
        let back = k
            .ask(&operator, "paseo.swarm.mode.commit", &commit)
            .unwrap();
        assert_eq!(back["mode_revision"], 3);
        let kernel = k.ask(&driver, "paseo.swarm.mode.get", &get).unwrap();
        assert!(kernel.get("last_handback").is_none(), "{kernel}");

        // Messages flow again, at the next epoch of each member.
        k.ask(&driver, "driver.attach", &attach(2)).unwrap();
        let lead = k.h.session_of("lead").unwrap();
        assert_eq!(lead["epoch"], 2);
        k.ask(&driver, "message.send", &send(&lead, "k2")).unwrap();
        let idle = json!({"sessions": [{"session": k.h.session_of("alice").unwrap(),
            "state": "idle"}]});
        k.ask(&driver, "driver.occupancy", &idle).unwrap();
        let leased = k.ask(&driver, "driver.lease", &json!({})).unwrap();
        assert_eq!(leased["leases"].as_array().unwrap().len(), 1, "{leased}");
    }

    /// A managed `native` Swarm always has the hand-back record that made it `native`
    /// (SPEC §14.2); without it `paseo.swarm.mode.get` says so instead of leaving it out, and
    /// names no number, which nothing proves.
    fn a_managed_native_swarm_without_its_hand_back_is_damaged<S: FixtureStore>() {
        let mut k = Kit::<S>::new("native");
        let operator = Caller::operator(OP.parse().unwrap(), []).with_extension(true);
        let get = json!({"swarm_id": SWARM});
        let got = k.ask(&operator, "paseo.swarm.mode.get", &get).unwrap();
        assert_eq!(got["handback_damaged"], true);
        assert!(got.get("last_handback").is_none() && got.get("last_origin_seq").is_none());
    }

    /// Adoption has no wire form.
    #[test]
    fn no_method_adopts() {
        assert!(Method::parse("swarm.adopt").is_none());
    }

    /// `adopt_record` in `schema/authority.json` names exactly the record's members.
    #[test]
    fn the_schema_matches_the_record() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../protocol/schema/authority.json"
        );
        let schema: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let def = &schema["$defs"]["adopt_record"];
        let names = |v: &Value| -> BTreeSet<String> {
            match v {
                Value::Object(map) => map.keys().cloned().collect(),
                Value::Array(list) => list
                    .iter()
                    .map(|n| n.as_str().unwrap().to_owned())
                    .collect(),
                _ => panic!("no names"),
            }
        };
        let mut k = Kit::<MemoryStore>::new("kernel");
        let a = k.operator();
        let params = json!({"locator": "loc", "team_id": "team", "operation_id": "r"});
        let caller = Caller::operator(a, []).with_extension(true);
        let made = k.h.call(&caller, "paseo.swarm.register", &params);
        let other: SwarmId = made.ok().unwrap()["swarm_id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        k.revoke(a);
        k.begin("kernel");
        k.revoke(OP.parse().unwrap());
        let op = k.operator();
        // One record has the closed transition, the other the earlier operator.
        let mut all = serde_json::to_value(k.adopt(op, &swarm()).unwrap()).unwrap();
        let closed = names(&all["closed_transition"]);
        let named = serde_json::to_value(k.adopt(op, &other).unwrap()).unwrap();
        all["previous_operator"] = named["previous_operator"].clone();
        assert_eq!(names(&all), names(&def["properties"]));
        let transition = &def["properties"]["closed_transition"];
        assert_eq!(closed, names(&transition["properties"]));
        assert_eq!(closed, names(&transition["required"]));
        let again = serde_json::to_value(k.adopt(op, &swarm()).unwrap()).unwrap();
        assert_eq!(names(&again), names(&def["required"]));
    }

    impl<S: FixtureStore> Kit<S> {
        fn of(fixture: &Value) -> Self {
            let mut h = authority_harness::<S>(fixture).unwrap();
            let store = h.service.store_mut();
            store.seed_given(&swarm(), OP.parse().unwrap()).unwrap();
            Self {
                h,
                random: SeededRandom::new(91),
            }
        }

        /// The result or the error of one request.
        fn ask(&mut self, caller: &Caller, name: &str, params: &Value) -> Result<Value, Value> {
            let mut conn = Connection::authenticated(caller.clone());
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
            let body: Value = serde_json::from_slice(&raw).unwrap();
            match body.get("result") {
                Some(result) => Ok(result.clone()),
                None => Err(body["error"].clone()),
            }
        }

        /// `params` with the revisions of now, which `op` approved in this kernel.
        fn grant(&mut self, op: OperatorId, method: &str, mut params: Value) -> Value {
            let r = self.record();
            let store = self.h.service.store();
            let policy = store.policy(&swarm()).unwrap().unwrap().revision;
            let now = json!({"expected_mode_revision": r.ext.mode_revision,
                "expected_policy_revision": policy,
                "expected_lineage_revision": r.lineage_revision,
                "expected_placement_revision": r.placement_revision,
                "expected_driver_epoch": r.driver_epoch});
            let fields = params.as_object_mut().unwrap();
            fields.extend(now.as_object().unwrap().clone());
            if fields.get("to") == Some(&json!("native")) {
                // Members and drivers change both, so the request does not name them.
                fields.remove("expected_lineage_revision");
                fields.remove("expected_placement_revision");
                fields.remove("expected_driver_epoch");
            }
            let issued = self.h.clock.wall();
            let operation: OperationId = fields["operation_id"].as_str().unwrap().parse().unwrap();
            let grant = Grant {
                grant_id: GrantId::from_bytes(request_digest_bytes(method, fields).unwrap()),
                principal: op,
                node: self.h.node,
                instance: self.h.service.config().kernel_instance.unwrap(),
                kind: GrantKind::Operation,
                method: method.to_owned(),
                swarm: Some(swarm()),
                operation_id: Some(operation),
                request_digest: Some(request_digest_bytes(method, fields).unwrap()),
                facts_digest: Some(self.h.facts_digest(method, &json!(fields))),
                issued_at: issued,
                expires_at: WallMs(issued.0.saturating_add(300_000)),
                consumed_at: None,
            };
            self.h.service.store_mut().seed_grant(&grant).unwrap();
            params
        }

        /// Rewrites the authority record.
        fn change(&mut self, by: impl FnOnce(&mut AuthorityRecord)) {
            let mut r = self.record();
            by(&mut r);
            self.h.service.store_mut().seed_authority(r).unwrap();
        }
    }

    /// The switch asks its look for traces of a time under the kernel about its own Swarm only
    /// (SPEC §15.11): damage of another one does not hold it up, and its own does. One store and
    /// two Swarms that were never under the kernel; only the first has a row that only a kernel
    /// writes, from the start or only after both began.
    fn only_its_own_traces_stop_a_switch<S: FixtureStore>() {
        const SOUND: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
        let swarms = [SWARM, SOUND];
        for late in [false, true] {
            let mut f = fixture("native");
            f["grants"] = json!([]);
            f["authority"] = json!({});
            for swarm in swarms {
                f["authority"][swarm] =
                    json!({"authority": "native", "native_mode": "off", "mode_revision": 0});
            }
            for who in ["operator", "driver"] {
                f["principals"][who]["scopes"] = json!(swarms);
            }
            let mut k = Kit::<S>::of(&f);
            let store = k.h.service.store_mut();
            let mut policy = store.policy(&swarm()).unwrap().unwrap();
            policy.swarm = SOUND.parse().unwrap();
            store.seed_policy(policy).unwrap();
            let caller = k.h.caller("operator").unwrap().on(ConnectionId(1));
            let damage = |k: &mut Kit<S>| {
                let row = SessionRecord {
                    session_id: ALICE.parse().unwrap(),
                    swarm: swarm(),
                    member: "lead".parse().unwrap(),
                    epoch: Epoch::new(1).unwrap(),
                    owner: SessionOwner::Driver(DRV.parse().unwrap()),
                    binding: br#"{"kind":"fixture"}"#.to_vec(),
                    ended: None,
                    suspended: None,
                };
                k.h.service.store_mut().seed_session(row).unwrap();
            };
            if !late {
                damage(&mut k);
            }
            let begun = swarms.map(|swarm| {
                let mut p = begin("native");
                p["swarm_id"] = json!(swarm);
                p["operation_id"] = json!(format!("begin-{swarm}"));
                p["expected_mode_revision"] = json!(0);
                k.h.approve("operator", "paseo.swarm.mode.begin", &p)
                    .unwrap();
                k.ask(&caller, "paseo.swarm.mode.begin", &p)
            });
            assert!(begun[1].is_ok(), "{begun:?}");
            if late {
                assert!(begun[0].is_ok(), "{begun:?}");
                damage(&mut k);
            } else {
                assert_eq!(begun[0].as_ref().unwrap_err()["code"], "corrupt_store");
            }
            for (swarm, begun) in swarms.iter().zip(&begun) {
                let Ok(begun) = begun else { continue };
                let p = json!({"transition_id": begun["transition_id"],
                    "operation_id": format!("commit-{swarm}"),
                    "bindings": [{"member_id": "lead", "driver_id": DRV,
                        "binding": {"kind": "paseo", "handle": format!("agent-{swarm}")}}]});
                let r = k.ask(&caller, "paseo.swarm.mode.commit", &p);
                if *swarm == SOUND {
                    assert_eq!(r.unwrap()["mode_revision"], 1);
                } else {
                    assert_eq!(r.unwrap_err()["code"], "corrupt_store");
                }
            }
        }
    }

    /// SPEC §12.4: an adoption and an offline downgrade are approved with the passphrase. The
    /// recovery code of the same operator, which is right, approves neither.
    fn a_recovery_code_adopts_and_downgrades_nothing<S: FixtureStore>() {
        let recovery = |k: &mut Kit<S>, op| {
            let mut by = swarm_kernel_testkit::harness::approval(k.h.service.store_mut(), &op);
            let record = k.h.service.store().passphrase(&op).unwrap().unwrap();
            assert_ne!(record.recovery_phc, record.phc);
            by.secret = Secret::Recovery;
            by.hash = StoredHash(record.recovery_phc);
            by
        };
        let refused = KernelError::from(StoreError::SecretChanged);
        let mut k = Kit::<S>::orphaned("kernel");
        let op = k.operator();
        let shown = k.view(op, &swarm());
        let by = recovery(&mut k, op);
        let before = k.snapshot();
        assert_eq!(k.h.service.adopt(&shown, by), Err(refused.clone()));
        assert_eq!(k.snapshot(), before);
        assert!(k.adopt(op, &swarm()).unwrap().adopted);

        let mut k = Kit::<S>::new("kernel");
        let op = OP.parse().unwrap();
        let now = k.record();
        let params = json!({"swarm_id": SWARM, "operation_id": "down", "native_mode": "off",
            "expected_mode_revision": 1, "expected_policy_revision": 1,
            "expected_lineage_revision": now.lineage_revision,
            "expected_placement_revision": now.placement_revision,
            "expected_driver_epoch": now.driver_epoch});
        let request = OfflineRequest {
            operator: op,
            params: serde_json::from_value(params).unwrap(),
            request_digest: [1; 32],
        };
        let OfflineCheck::Proceed { operator_epoch } = k.h.service.offline_check(&request).unwrap()
        else {
            panic!("a replay");
        };
        let by = recovery(&mut k, op);
        let before = k.snapshot();
        let got = k.h.service.offline_downgrade(&request, operator_epoch, by);
        assert_eq!(got.unwrap_err(), refused);
        assert_eq!(k.snapshot(), before);
        let done = &mut k.h.service;
        swarm_kernel_testkit::harness::offline_downgrade(done, &request, operator_epoch).unwrap();
        assert_ne!(k.record().authority, now.authority);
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

    both_stores!(
        adoption_gives_the_swarm_and_changes_nothing_else,
        an_adopted_swarm_that_was_never_under_the_kernel_is_served,
        an_open_transition_is_aborted,
        an_adoption_leaves_the_message_counter,
        refusals_change_nothing,
        a_change_while_the_prompt_is_open_is_seen,
        the_transaction_sees_principals_that_changed_since_the_view,
        a_second_run_recovers_from_a_crash,
        at_most_one_live_operator_has_a_swarm,
        the_maker_of_a_created_swarm_is_the_previous_operator,
        the_recovery_is_a_hand_back_and_a_new_switch,
        a_managed_native_swarm_without_its_hand_back_is_damaged,
        only_its_own_traces_stop_a_switch,
        a_recovery_code_adopts_and_downgrades_nothing,
    );
}
