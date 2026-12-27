//! SPEC §12.6: the record of an adoption names who had this Swarm before. With several
//! Swarms in one ledger, whose events stand between each other, each names its own: one
//! that was registered, one that was created, and each after one and two adoptions. On
//! both store backends (ADOPT-PREV, verifier).

#[cfg(test)]
mod tests {
    use serde_json::json;
    use swarm_kernel_core::error::{KernelError, Reason};
    use swarm_kernel_core::ids::{OperatorId, SwarmId};
    use swarm_kernel_core::traits::{PrincipalRef, WallMs};
    use swarm_kernel_proto::adopt::AdoptRecord;
    use swarm_kernel_proto::handshake::PrincipalKind;
    use swarm_kernel_server::auth::create_principal;
    use swarm_kernel_server::{AdoptCheck, Caller};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::fakes::SeededRandom;
    use swarm_kernel_testkit::harness::{self, Harness};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    struct Kit<S: FixtureStore> {
        h: Harness<S>,
        random: SeededRandom,
    }

    impl<S: FixtureStore> Kit<S> {
        fn operator(&mut self) -> OperatorId {
            let made = create_principal(
                self.h.service.store_mut(),
                &self.random,
                None,
                PrincipalKind::Operator,
                WallMs(1_700_000_000_000),
            );
            match made.unwrap().principal {
                PrincipalRef::Operator(id) => id,
                other => panic!("not an operator: {other}"),
            }
        }

        /// A Swarm of `op`: created with `swarm.create`, or registered through the extension.
        fn swarm(&mut self, op: OperatorId, name: &str, create: bool) -> SwarmId {
            let caller = Caller::operator(op, []).with_extension(!create);
            let (method, params) = if create {
                let params = json!({"operation_id": name,
                    "registration": {"locator": name, "team_id": name, "title": name,
                        "placement": "proj-1"},
                    "policy": {"format": 2, "orchestrator_member_id": "lead",
                        "roles": [{"role_id": "plain"}],
                        "members": [{"member_id": "lead", "role_id": "plain"}],
                        "concurrency": {"pools": {}, "expiry_minutes": 30}},
                    "plan": []});
                self.h.principals.insert(name.to_owned(), caller.clone());
                self.h.approve(name, "swarm.create", &params).unwrap();
                ("swarm.create", params)
            } else {
                let params = json!({"locator": name, "team_id": name, "operation_id": name});
                ("paseo.swarm.register", params)
            };
            let r = self.h.call(&caller, method, &params);
            let made = r.ok().unwrap_or_else(|| panic!("{method}: {r:?}"));
            made["swarm_id"].as_str().unwrap().parse().unwrap()
        }

        fn revoke(&mut self, op: OperatorId) {
            let id = PrincipalRef::Operator(op);
            self.h.service.revoke_principal(&id).unwrap();
        }

        fn adopt(&mut self, op: OperatorId, swarm: &SwarmId) -> Result<AdoptRecord, KernelError> {
            match self.h.service.adopt_check(op, swarm)? {
                AdoptCheck::Already(record) => Ok(*record),
                AdoptCheck::Proceed(view) => harness::adopt(&mut self.h.service, &view),
            }
        }
    }

    /// Four Swarms of four operators. All operators are revoked, then other operators adopt
    /// the Swarms in the order `order`, twice.
    fn each_swarm_names_its_own<S: FixtureStore>() {
        for order in [[0, 1, 2, 3], [3, 2, 1, 0], [2, 0, 3, 1]] {
            let mut k = Kit::<S> {
                h: authority_harness(&json!({})).unwrap(),
                random: SeededRandom::new(7),
            };
            let mut has: Vec<(SwarmId, OperatorId)> = Vec::new();
            for (at, create) in [false, true, false, true].into_iter().enumerate() {
                let op = k.operator();
                has.push((k.swarm(op, &format!("team-{at}"), create), op));
            }
            for round in 1..=2 {
                for (_, op) in &has {
                    k.revoke(*op);
                }
                for at in order {
                    let (swarm, before) = has[at];
                    let (next, late) = (k.operator(), k.operator());
                    let record = k.adopt(next, &swarm).unwrap();
                    let named = record.previous_operator.map(|p| p.0);
                    assert_eq!(named, Some(before), "Swarm {at}, adoption {round}");
                    // Neither a repeat nor a refused adoption is one more.
                    let again = k.adopt(next, &swarm).unwrap();
                    assert_eq!(again.previous_operator.map(|p| p.0), None, "{at} {round}");
                    let refused = k.adopt(late, &swarm).unwrap_err();
                    assert_eq!(refused, KernelError::Refused(Reason::OperatorLive));
                    has[at].1 = next;
                }
            }
        }
    }

    #[test]
    fn each_swarm_names_its_own_memory() {
        each_swarm_names_its_own::<MemoryStore>();
    }

    #[test]
    fn each_swarm_names_its_own_sqlite() {
        each_swarm_names_its_own::<SqliteStore>();
    }
}
