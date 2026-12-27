//! SPEC-TABLES (kernel-dev): tables of the specification that say what follows from an event:
//! the evidence of a driver for its intents (§14.7). Each test reads the cells of its table. A
//! word that it does not know is an error.

#[cfg(test)]
mod spec;

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use serde_json::json;
    use swarm_kernel_core::lineage::{Intent, IntentKind, IntentState};
    use swarm_kernel_testkit::harness::SWARM;

    use super::spec::{ALICE, BOB, DRV, LEASE, World, codes, evidence, table};

    const IT: &str = "int_1123456789ABCDEFGHJKMNPQRS";

    /// The kinds of the core (SPEC §14.7 **Kinds**).
    const KINDS: [IntentKind; 4] = [
        IntentKind::Create,
        IntentKind::Reset,
        IntentKind::Archive,
        IntentKind::Cleanup,
    ];

    /// An intent that the driver leased.
    struct Leased {
        w: World,
        epoch: u64,
    }

    impl Leased {
        /// The intent of `kind` in the state `from`. With `again`, it is leased for the second
        /// time, and the first lease may have run. Nothing when it cannot get there.
        fn new(kind: IntentKind, idempotent: bool, from: &str, again: bool) -> Option<Self> {
            let session = |id| json!({"session_id": id, "epoch": 1});
            let mut it = match kind {
                IntentKind::Create => json!({"member_id": "carol", "origin": "apply"}),
                IntentKind::Reset => json!({"member_id": "alice", "origin": "apply",
                    "expected_session": session(ALICE)}),
                IntentKind::Archive => json!({"member_id": "bob", "origin": "apply",
                    "expected_session": session(BOB)}),
                _ => json!({"member_id": "bob", "origin": "superseded", "driver_id": DRV}),
            };
            it["intent_id"] = json!(IT);
            it["kind"] = json!(kind.as_str());
            it["replay_key"] = json!("k");
            let mut can = vec!["ack", "lifecycle"];
            can.extend(idempotent.then_some("idempotent_lifecycle"));
            let mut w = Self {
                w: World::new(&can, &json!({"intents": [it]})),
                epoch: 0,
            };
            w.lease();
            if again {
                w.w.after(LEASE);
                if w.intent().state == IntentState::Uncertain {
                    let p = json!({"intent_id": IT, "action": "retry",
                        "accept_duplicate": true});
                    w.w.operator("intent.resolve", p);
                }
                w.lease();
            }
            if from == "uncertain" {
                w.w.after(LEASE);
            }
            let now = w.intent();
            assert_eq!(now.outcome_unknown, again || from == "uncertain");
            (now.state.as_str() == from).then_some(w)
        }

        fn lease(&mut self) {
            let p = json!({"swarm_id": SWARM});
            let all = self.w.done("driver", 1, "driver.intents", &p);
            let one = &all["intents"][0];
            assert_eq!(one["intent_id"], IT, "{all}");
            self.epoch = one["lease_epoch"].as_u64().expect("a number");
        }

        fn all(&self) -> Vec<Intent> {
            let all = self.w.h.service.store().all_intents(&self.w.h.swarm);
            all.expect("read")
        }

        fn intent(&self) -> Intent {
            let mut all = self.all().into_iter();
            all.find(|i| i.intent_id.to_string() == IT).expect("it")
        }

        fn reconcile(&mut self, epoch: u64, evidence: &str) {
            let p = json!({"sessions": [], "deliveries": [], "intents": [{"intent_id": IT,
                "lease_epoch": epoch, "evidence": evidence}]});
            self.w.done("driver", 1, "driver.reconcile", &p);
        }

        fn audited(&self) -> usize {
            self.w.h.service.store().audit().len()
        }
    }

    /// §14.7 "driver.reconcile": what each evidence does to an intent of each kind of the core.
    /// A lease of an earlier attachment ends with that attachment (§14.2), so `dispatching` is
    /// always of the current one.
    #[test]
    fn the_table_of_evidence_is_what_a_driver_can_prove_of_an_intent() {
        const HEADER: &str = "| Evidence | From `dispatching`, leased to the current attachment |";
        let rows = table(HEADER, 5);
        let said: BTreeSet<_> = rows.iter().map(|r| codes(r[0])[0].to_owned()).collect();
        assert_eq!(said, evidence("intents"));
        let mut met = 0_u32;
        for kind in KINDS {
            let ends_by_report = matches!(kind, IntentKind::Archive | IntentKind::Cleanup);
            let rows: Vec<_> = rows
                .iter()
                .filter(|row| match row[0] {
                    "`done` for an `archive` or `cleanup`" => ends_by_report,
                    "`done` for any other kind (the bind is missing)" => !ends_by_report,
                    other => other == format!("`{}`", codes(other)[0]),
                })
                .collect();
            assert_eq!(rows.len(), 4, "{kind:?}");
            for row in rows {
                for from in ["dispatching", "uncertain"] {
                    let cell = match (from, row[2]) {
                        ("dispatching", _) | (_, "The same") => row[1],
                        (_, other) => other,
                    };
                    for bits in 0..4_u8 {
                        let (idempotent, again) = (bits & 1 != 0, bits & 2 != 0);
                        let Some(it) = Leased::new(kind, idempotent, from, again) else {
                            assert!(idempotent && from == "uncertain", "{kind:?} {from}");
                            continue;
                        };
                        met = met.saturating_add(1);
                        proves(it, codes(row[0])[0], cell, [idempotent, again]);
                    }
                }
            }
        }
        assert_eq!(met, 96);
    }

    /// `proof` does to the intent what `cell` says.
    #[track_caller]
    fn proves(mut it: Leased, proof: &str, cell: &str, [idempotent, again]: [bool; 2]) {
        let before = it.intent();
        let from = before.state;
        let at = format!("{:?} {proof} {from:?} {idempotent} {again}", before.kind);
        it.reconcile(if again { 1 } else { 2 }, proof);
        assert_eq!(it.intent(), before, "{at}: another lease");
        let audited = it.audited();
        it.reconcile(it.epoch, proof);
        let after = it.intent();
        let is = |state: &str, unknown: bool| {
            let now = (after.state.as_str(), after.outcome_unknown);
            assert_eq!(now, (state, unknown), "{at}");
        };
        let mut cleanup = false;
        match cell {
            "No change" | "Stays `uncertain`" => assert_eq!(after, before, "{at}"),
            "Ignored, audited" => {
                assert_eq!(after, before, "{at}");
                assert_eq!(it.audited(), audited.saturating_add(1), "{at}");
            }
            "`done`" => assert_eq!(after.state.as_str(), "done", "{at}"),
            "`failed`, with a `cleanup` where the one rule above asks for it" => {
                assert_eq!(after.state.as_str(), "failed", "{at}");
                // **One rule**: an earlier lease of a `create` or a `reset` may have run.
                cleanup = matches!(before.kind, IntentKind::Create | IntentKind::Reset) && again;
            }
            "`pending`, `outcome_unknown` unchanged" => is("pending", before.outcome_unknown),
            // As for a report `uncertain` and a lapsed lease.
            "The lapse rule of `driver.intent_report`" => {
                is(if idempotent { "pending" } else { "uncertain" }, true);
            }
            other => panic!("{other}"),
        }
        let new: Vec<_> = it
            .all()
            .into_iter()
            .filter(|i| i.intent_id != before.intent_id)
            .collect();
        assert_eq!(new.len(), usize::from(cleanup), "{at}");
        for i in new {
            assert_eq!(i.kind, IntentKind::Cleanup, "{at}");
            assert_eq!(i.replay_key, before.replay_key, "{at}");
        }
    }
}
