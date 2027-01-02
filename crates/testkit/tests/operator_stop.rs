//! Remove and Stop All run with the operator token alone (SPEC §12.4, §14.6; P3-29): no
//! grant is looked up, `token` is recorded, nothing of the policy but `auto_approve`
//! changes, and the call never makes an untrusted baseline trusted. On both store
//! backends.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_core::authority::AuthMethod;
    use swarm_kernel_core::traits::{ControlStore, OperationKey, PrincipalRef};
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_server::conn::{Connection, Step};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::fakes::SeededRandom;
    use swarm_kernel_testkit::harness::{Harness, NoTokens, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const PLAIN: &str = "op_1123456789ABCDEFGHJKMNPQRS";
    const STRANGER: &str = "op_2123456789ABCDEFGHJKMNPQRS";
    const OTHER_SWARM: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const OBS: &str = "obs_0123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const KID: &str = "sess_3123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const DRAIN: u64 = 60_000;

    fn digest(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    /// A `kernel` Swarm with the active generated member `kid`. `operator` has a
    /// passphrase, `plain` has none, and `stranger` does not have the Swarm.
    fn fixture() -> Value {
        json!({
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "boss", "grants": [{"capability": "swarm.spawn"},
                    {"capability": "team.message", "scope": "*"}]}],
                "members": [{"member_id": "lead", "role_id": "boss", "pool": "claude"}],
                "concurrency": {"pools": {"codex": 4}, "expiry_minutes": 30},
                "spawn_policy": {"auto_approve": true, "max_generated_members": 6,
                    "max_depth": 2, "allowed_pools": ["codex"], "out_of_policy": "propose"}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM], "capabilities": ["ext.paseo"]},
                "plain": {"kind": "operator", "id": PLAIN, "scopes": [SWARM], "capabilities": ["ext.paseo"]},
                "stranger": {"kind": "operator", "id": STRANGER, "scopes": [OTHER_SWARM], "capabilities": ["ext.paseo"]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]},
                "observer": {"kind": "observer", "id": OBS, "operator": PLAIN, "scopes": [SWARM], "capabilities": ["ext.paseo"]}},
            "passphrases": ["operator"],
            "sessions": [
                {"session_id": LEAD, "member_id": "lead", "driver_id": DRV, "epoch": 1},
                {"session_id": KID, "member_id": "kid", "driver_id": DRV, "epoch": 1}],
            "lineage": [{"member_id": "kid", "parent_member_id": "lead", "pool": "codex",
                "depth": 1, "state": "active", "activated_epoch": 1}],
            "grants": []
        })
    }

    /// Adds `operator`'s grant for `method` with `params`.
    fn grant(f: &mut Value, method: &str, params: &Value) {
        f["grants"].as_array_mut().unwrap().push(
            json!({"operator": "operator", "kind": "operation", "method": method,
                "swarm_id": SWARM, "operation_id": params["operation_id"],
                "request": {"method": method, "params": params}}),
        );
    }

    fn remove(operation: &str) -> Value {
        json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": "kid",
            "operation_id": operation})
    }

    fn stop_all(operation: &str) -> Value {
        json!({"swarm_id": SWARM, "scope": "stop_all", "operation_id": operation})
    }

    struct Kit<S: FixtureStore> {
        h: Harness<S>,
    }

    impl<S: FixtureStore> Kit<S> {
        fn new(f: &Value) -> Self {
            Self {
                h: authority_harness::<S>(f).unwrap(),
            }
        }

        /// The whole answer, result or error. The driver keeps one connection.
        fn answer(&mut self, who: &str, method: &str, params: &Value) -> Value {
            let caller = self.h.caller(who).unwrap();
            let connection = ConnectionId(if who == "driver" { 1 } else { 1_000 });
            let caller = caller.on(connection);
            let mut conn = Connection::authenticated(caller.clone());
            let payload = json!({"id": 1, "method": method, "params": params}).to_string();
            let Step::Execute { id, method, params } =
                conn.on_payload(payload.as_bytes(), &SeededRandom::new(1), &NoTokens)
            else {
                panic!("{method} was not executed");
            };
            let digest = conn.request_digest(id);
            let reply = self
                .h
                .service
                .handle_request(&caller, method, params, digest);
            serde_json::from_slice(&conn.complete(id, &reply).unwrap()).unwrap()
        }

        fn ok(&mut self, who: &str, method: &str, params: &Value) -> Value {
            let body = self.answer(who, method, params);
            assert!(body.get("result").is_some(), "{who} {method}: {body}");
            body["result"].clone()
        }

        /// The call is refused with `code` and `reason`, and no row changes.
        fn refused(&mut self, who: &str, method: &str, params: &Value, want: (&str, Value)) {
            let before = self.h.service.store().snapshot_text();
            let body = self.answer(who, method, params);
            let error = &body["error"];
            let got = (error["code"].as_str().unwrap(), &error["data"]["reason"]);
            assert_eq!(got, (want.0, &want.1), "{who} {method}: {body}");
            assert!(
                self.h.service.store().snapshot_text() == before,
                "{who} {method} changed a row"
            );
        }

        fn policy(&mut self) -> Value {
            self.ok("plain", "policy.get", &json!({"swarm_id": SWARM}))
        }

        /// The details of the audit events of `kind`.
        fn audit(&self, kind: &str) -> Vec<String> {
            let all = self.h.service.store().audit_details();
            all.into_iter()
                .filter_map(|(k, detail)| (k == kind).then_some(detail))
                .collect()
        }

        /// How the committed `member.terminate` of `who` is recorded: the method and
        /// whether a grant is named.
        fn recorded(&self, who: &str, operation: &str) -> (AuthMethod, bool) {
            let key = OperationKey {
                principal: self.h.caller(who).unwrap().principal,
                method: "member.terminate",
                operation_id: operation.parse().unwrap(),
            };
            let stored = ControlStore::operation(self.h.service.store(), &key).unwrap();
            let auth = stored.unwrap().auth.unwrap();
            (auth.method, auth.grant.is_some())
        }

        fn committer(&self) -> Option<PrincipalRef> {
            let store = self.h.service.store();
            store.policy_committer(&self.h.swarm).unwrap()
        }
    }

    /// Both scopes, for an operator with and one without a passphrase. `operator` also
    /// holds a usable grant for exactly this request, which stays unconsumed.
    fn the_token_is_enough<S: FixtureStore>() {
        for (who, id) in [("operator", OP), ("plain", PLAIN)] {
            for params in [remove("op-x"), stop_all("op-x")] {
                let mut f = fixture();
                grant(&mut f, "member.terminate", &params);
                let mut k = Kit::<S>::new(&f);
                let out = k.ok(who, "member.terminate", &params);
                assert_eq!(out["terminated"][0]["member_id"], json!("kid"), "{out}");
                assert_eq!(k.recorded(who, "op-x"), (AuthMethod::Token, false));
                // A retry returns the stored result and records nothing more.
                assert_eq!(k.ok(who, "member.terminate", &params), out);
                let audit = k.audit("member.terminate");
                assert_eq!(audit.len(), 1, "{audit:?}");
                let want = format!(" by {id} auth_method token ");
                assert!(audit[0].contains(&want), "{audit:?}");
                assert!(k.audit("operator.grant.consumed").is_empty());
                let grants = k.h.service.store().all_grants().unwrap();
                assert!(grants.len() == 1 && grants[0].consumed_at.is_none());
            }
        }
    }

    /// The role and the scope of the Swarm are still checked.
    fn who_may_not_stop<S: FixtureStore>() {
        let mut k = Kit::<S>::new(&fixture());
        for params in [remove("op-x"), stop_all("op-x")] {
            let forbidden = ("forbidden", Value::Null);
            k.refused("driver", "member.terminate", &params, forbidden);
            let not_found = ("not_found", Value::Null);
            k.refused("stranger", "member.terminate", &params, not_found);
        }
    }

    /// Stop All turns automatic spawning off and changes nothing else of the policy.
    /// Turning it on again needs a grant, for every operator.
    fn only_automatic_spawning_changes<S: FixtureStore>() {
        let before = fixture()["policy"].clone();
        let on = json!({"swarm_id": SWARM, "expected_revision": 2, "digest": digest("dd"),
            "policy": before, "operation_id": "op-on", "plan": []});
        let mut f = fixture();
        grant(&mut f, "policy.commit", &on);
        let mut k = Kit::<S>::new(&f);
        let old = k.policy();
        let out = k.ok("plain", "member.terminate", &stop_all("op-x"));
        assert_eq!(out["policy_revision"], json!(2));
        let new = k.policy();
        let mut want = old["policy"].clone();
        want["spawn_policy"]["auto_approve"] = json!(false);
        assert_eq!(new["policy"], want);
        assert_eq!(new["digest"], old["digest"]);
        assert_ne!(new["policy_digest"], old["policy_digest"]);

        let mut ungranted = on.clone();
        ungranted["operation_id"] = json!("op-on-2");
        for who in ["plain", "operator"] {
            let refused = ("forbidden", json!("approval_required"));
            k.refused(who, "policy.commit", &ungranted, refused);
        }
        k.ok("operator", "policy.commit", &on);
        let spawn = &k.policy()["policy"]["spawn_policy"];
        assert_eq!(spawn["auto_approve"], json!(true));
    }

    /// An approve and a commit that were asked for before a Stop All, and that the kernel comes
    /// to only after it, change nothing (SPEC §14.6). What is asked for after it works.
    fn what_was_asked_before_a_stop_has_no_effect_after_it<S: FixtureStore>() {
        let mut f = fixture();
        f["policy"]["spawn_policy"]["auto_approve"] = json!(false);
        let spawn = |k: &mut Kit<S>, name: &str| {
            let p = json!({"swarm_id": SWARM, "parent": {"session_id": LEAD, "epoch": 1},
                "member_id": name, "binding_kind": "paseo", "pool": "codex", "grants": [],
                "request_digest": digest("aa"), "launch_digest": digest("bb"),
                "prompt_digest": digest("cc"), "replay_key": name, "operation_id": name});
            let made = k.ok("driver", "member.spawn", &p);
            assert_eq!(made["outcome"], json!("pending"));
            let p = json!({"swarm_id": SWARM, "proposal_id": made["proposal"]["proposal_id"],
                "proposal_digest": made["proposal"]["proposal_digest"],
                "operation_id": format!("approve-{name}")});
            k.h.approve("operator", "member.approve", &p)
                .expect("grant");
            p
        };
        let on = |k: &mut Kit<S>, revision: u64, operation: &str| {
            let p = json!({"swarm_id": SWARM, "expected_revision": revision,
                "digest": digest("dd"), "policy": fixture()["policy"], "plan": [],
                "operation_id": operation});
            k.h.approve("operator", "policy.commit", &p).expect("grant");
            p
        };
        let left = |k: &mut Kit<S>| {
            let all = k.ok("plain", "lineage.get", &json!({"swarm_id": SWARM}));
            let live = |m: &&Value| m["state"] != json!("terminated");
            let live = all["members"].as_array().unwrap().iter().filter(live);
            let spawn = &k.policy()["policy"]["spawn_policy"];
            (live.count(), spawn["auto_approve"].clone())
        };
        for stop_first in [false, true] {
            let mut k = Kit::<S>::new(&f);
            k.ok(
                "driver",
                "driver.attach",
                &json!({"swarm_id": SWARM, "worker_generation": 1, "binding_kinds": ["paseo"],
                    "operation_id": "op-attach"}),
            );
            let approve = spawn(&mut k, "new");
            let commit = on(&mut k, 1, "op-on");
            if !stop_first {
                k.ok("operator", "member.approve", &approve);
                k.ok("operator", "policy.commit", &commit);
                assert_eq!(left(&mut k), (2, json!(true)));
                k.ok("plain", "member.terminate", &stop_all("op-x"));
                assert_eq!(left(&mut k), (0, json!(false)));
                continue;
            }
            // Another operator than the one who approves.
            k.ok("plain", "member.terminate", &stop_all("op-x"));
            // Each uses up its approval, and that is all.
            for (method, params, reason) in [
                ("member.approve", &approve, json!("proposal_closed")),
                ("policy.commit", &commit, Value::Null),
            ] {
                let error = k.answer("operator", method, params)["error"].clone();
                assert_eq!(error["code"], json!("conflict"), "{method}: {error}");
                assert_eq!(error["data"]["reason"], reason, "{method}: {error}");
            }
            for (method, id) in [
                ("member.approve", "approve-new"),
                ("policy.commit", "op-on"),
            ] {
                let ask = json!({"method": method, "operation_id": id});
                let found = k.ok("operator", "operation.lookup", &ask);
                assert_eq!(found, json!({"status": "absent"}), "{method}");
            }
            assert_eq!(left(&mut k), (0, json!(false)));
            let said = k.audit("member.proposal_superseded");
            assert!(
                said.len() == 1 && said[0].ends_with(" member new stop_all"),
                "{said:?}"
            );
            let later = spawn(&mut k, "later");
            k.ok("operator", "member.approve", &later);
            let commit = on(&mut k, 2, "op-on-2");
            k.ok("operator", "policy.commit", &commit);
            assert_eq!(left(&mut k), (1, json!(true)));
        }
    }

    /// Each Stop All writes a new revision, also when it has nothing to turn off, and then the
    /// policy and its digests stay the same. The same operation again does nothing.
    fn every_stop_is_a_new_revision<S: FixtureStore>() {
        let mut off = fixture();
        off["policy"]["spawn_policy"]["auto_approve"] = json!(false);
        let mut none = fixture();
        none["policy"]
            .as_object_mut()
            .unwrap()
            .remove("spawn_policy");
        for f in [off, none] {
            let mut k = Kit::<S>::new(&f);
            let (mut old, by) = (k.policy(), k.committer());
            let out = k.ok("plain", "member.terminate", &stop_all("op-x"));
            assert_eq!(out["policy_revision"], json!(2));
            assert_eq!(k.ok("plain", "member.terminate", &stop_all("op-x")), out);
            let new = k.policy();
            old["revision"] = json!(2);
            assert_eq!(new, old);
            assert_eq!(k.committer(), by);
            // It is what its digest says, also for the next start.
            let mut k = Kit {
                h: k.h.restart().unwrap(),
            };
            assert_eq!(k.policy(), old);
        }
    }

    /// Calls that change nothing but the revision are committed and audited each time, without a
    /// limit (the known property of §14.6): the call itself and the new revision.
    fn repeated_stops_are_not_limited<S: FixtureStore>() {
        let mut k = Kit::<S>::new(&fixture());
        k.ok("plain", "member.terminate", &stop_all("op-first"));
        let (policy, events) = (k.policy(), k.h.service.store().audit_len());
        for i in 1..=50_usize {
            let operation = format!("op-{i}");
            let out = k.ok("plain", "member.terminate", &stop_all(&operation));
            assert_eq!(out["terminated"], json!([]));
            assert_eq!(out["policy_revision"], json!(i.checked_add(2)));
            assert_eq!(k.recorded("plain", &operation), (AuthMethod::Token, false));
            let now = k.h.service.store().audit_len();
            let two = i.checked_mul(2);
            assert_eq!(now.checked_sub(events), two, "two events for each call");
            assert_eq!(k.audit("member.terminate").len(), i.saturating_add(1));
        }
        let mut last = policy;
        last["revision"] = json!(52);
        assert_eq!(k.policy(), last);
    }

    /// The revision of a Stop All keeps the committer of the one it replaces; the audit event names the caller.
    fn the_committer_is_kept<S: FixtureStore>() {
        for committer in [OP, PLAIN] {
            let committer = PrincipalRef::Operator(committer.parse().unwrap());
            let mut k = Kit::<S>::new(&fixture());
            let swarm = k.h.swarm;
            let store = k.h.service.store_mut();
            store.seed_policy_committer(&swarm, committer).unwrap();
            let out = k.ok("plain", "member.terminate", &stop_all("op-x"));
            assert_eq!(out["policy_revision"], json!(2));
            assert_eq!(k.committer(), Some(committer));
            assert!(k.audit("member.terminate")[0].contains(&format!(" by {PLAIN} ")));
        }
    }

    /// Stop All during the drain of a hand-back, by an operator without a passphrase: the
    /// record has automatic spawning off, whether it was on before or not. That operator's
    /// window over the revision is trusted only if it had committed the policy before.
    fn a_stop_during_the_hand_back<S: FixtureStore>() {
        for (committer, trusted, on) in [
            (None, false, true),
            (Some(OP), false, true),
            (Some(PLAIN), true, true),
            (Some(PLAIN), true, false),
        ] {
            let begin = json!({"swarm_id": SWARM, "operation_id": "op-b", "to": "native",
                "native_mode": "shadow", "expected_mode_revision": 1,
                "expected_policy_revision": 1,
                "drain_timeout_ms": DRAIN,
                "host": {"control_revision": 7, "worker_ref": "worker-1",
                    "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}}});
            let mut f = fixture();
            f["policy"]["spawn_policy"]["auto_approve"] = json!(on);
            grant(&mut f, "paseo.swarm.mode.begin", &begin);
            let mut k = Kit::<S>::new(&f);
            if let Some(id) = committer {
                let (swarm, who) = (k.h.swarm, PrincipalRef::Operator(id.parse().unwrap()));
                let store = k.h.service.store_mut();
                store.seed_policy_committer(&swarm, who).unwrap();
            }
            k.ok(
                "driver",
                "driver.attach",
                &json!({"swarm_id": SWARM, "worker_generation": 1, "binding_kinds": ["paseo"],
                    "operation_id": "op-attach"}),
            );
            let begun = k.ok("operator", "paseo.swarm.mode.begin", &begin);
            let out = k.ok("plain", "member.terminate", &stop_all("op-x"));
            assert_eq!(out["terminated"][0]["member_id"], json!("kid"), "{out}");
            k.h.clock.advance(DRAIN.saturating_add(1));
            k.h.tick().unwrap();
            let done = k.ok(
                "operator",
                "paseo.swarm.mode.commit",
                &json!({"transition_id": begun["transition_id"], "operation_id": "op-c"}),
            );
            assert_eq!(done["policy_revision"], json!(2), "{done}");
            let record = k.ok(
                "plain",
                "paseo.swarm.handback.get",
                &json!({"swarm_id": SWARM, "handback_id": done["handback_id"], "part": "policy"}),
            );
            let spawn = &record["policy"]["spawn_policy"];
            assert_eq!(spawn["auto_approve"], json!(false), "{record}");

            k.ok(
                "plain",
                "paseo.shadow.window.open",
                &json!({"swarm_id": SWARM, "observer": OBS, "operation_id": "op-w",
                    "policy_revision": 2, "control_revision": 1, "mode_revision": 2,
                    "trust": {"host": "sandboxed", "operator_approved_baseline": true,
                        "members_sandboxed": true}}),
            );
            let windows = k.ok("plain", "paseo.shadow.windows", &json!({"swarm_id": SWARM}));
            let window = &windows["windows"][0];
            assert_eq!(
                window["baseline_trusted"],
                json!(trusted),
                "{committer:?}: {window}"
            );
        }
    }

    macro_rules! on_both_stores {
        ($($name:ident => $check:ident;)*) => {$(
            #[test]
            fn $name() {
                $check::<MemoryStore>();
                $check::<SqliteStore>();
            }
        )*};
    }

    on_both_stores! {
        remove_and_stop_all_need_only_the_token => the_token_is_enough;
        a_driver_or_a_foreign_operator_cannot_stop => who_may_not_stop;
        stop_all_changes_only_automatic_spawning => only_automatic_spawning_changes;
        stops_that_change_nothing_are_recorded_without_a_limit => repeated_stops_are_not_limited;
        a_stop_all_revision_keeps_its_committer => the_committer_is_kept;
        what_waited_for_a_stop_all_has_no_effect =>
            what_was_asked_before_a_stop_has_no_effect_after_it;
        every_stop_all_is_a_new_revision => every_stop_is_a_new_revision;
        a_stop_all_during_a_hand_back_trusts_no_baseline => a_stop_during_the_hand_back;
    }
}
