//! SPEC-ONE-TEXT and SPEC-TABLES (kernel-dev): tables of the specification say what the kernel
//! does: the methods and their callers (§7), the evidence of a driver for its deliveries (§7.1),
//! and the transitions of a delivery (§8). The contents name every section. Each test reads the
//! cells of its table. A word that it does not know is an error.

#[cfg(test)]
mod spec;

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use swarm_kernel_core::delivery::{
        DeliveryEvent, DeliveryState, DeliveryStatus, DriverTraits, transition,
    };
    use swarm_kernel_proto::envelope::Method;
    use swarm_kernel_proto::handshake::ClientRole;

    use serde_json::json;
    use swarm_kernel_core::traits::{DeliveryRecord, OutboxStore as _};
    use swarm_kernel_testkit::harness::SWARM;

    use super::spec::{ALICE, LEASE, SPEC, World, codes, evidence, outside, table};

    #[test]
    fn the_table_of_methods_is_what_the_kernel_allows() {
        const ROLES: [(&str, ClientRole); 4] = [
            ("operator", ClientRole::Operator),
            ("driver", ClientRole::Driver),
            ("session", ClientRole::Session),
            ("observer", ClientRole::Observer),
        ];
        let mut said = BTreeMap::new();
        for row in table("| Method | Caller | Purpose | Schema family | Rules |", 31) {
            let callers = outside(row[1]);
            let callers: BTreeSet<&str> = (ROLES.iter().map(|r| r.0))
                .filter(|r| callers.split([' ', ',', ';']).any(|w| w == *r))
                .collect();
            for method in codes(row[0]) {
                assert!(said.insert(method, callers.clone()).is_none(), "{method}");
            }
        }
        let is: BTreeMap<&str, BTreeSet<&str>> = Method::ALL
            .into_iter()
            .filter(|m| !m.is_extension())
            .map(|m| {
                let roles = ROLES.into_iter().filter(|r| m.allowed(r.1));
                (m.as_str(), roles.map(|r| r.0).collect())
            })
            .collect();
        assert_eq!(said, is);
    }

    #[test]
    fn the_table_of_states_is_what_a_delivery_does() {
        let mut said = BTreeSet::new();
        for row in table("| From | What happens | To | `outcome_unknown` |", 20) {
            let to = codes(row[2])[0];
            said.extend(codes(row[0]).into_iter().map(|from| (from, to)));
        }
        let states: BTreeSet<&str> = table("| State | Meaning | Over |", 7)
            .iter()
            .map(|row| codes(row[0])[0])
            .collect();
        let all: BTreeSet<&str> = DeliveryState::ALL.iter().map(|s| s.as_str()).collect();
        assert_eq!(states, all);

        // What `--leaked` ends is no event of one delivery (SPEC §12.2). The tests of the
        // plan in `leaked.rs` and `verifier_spec_text.rs` check it with its flag.
        let mut is: BTreeSet<(&str, &str)> = ["queued", "dispatching", "uncertain"]
            .map(|from| (from, "expired"))
            .into();
        for from in DeliveryState::ALL {
            for unknown in [false, true] {
                for idempotent_deliver in [false, true] {
                    for event in DeliveryEvent::ALL {
                        let now = DeliveryStatus::new(from, unknown);
                        let driver = DriverTraits { idempotent_deliver };
                        if let Ok(t) = transition(now, event, driver)
                            && t.next.state != from
                        {
                            is.insert((from.as_str(), t.next.state.as_str()));
                        }
                    }
                }
            }
        }
        assert_eq!(said, is);
    }

    /// A message to `bob` that the driver leased, and its lease.
    struct Leased {
        w: World,
        id: String,
        epoch: u64,
    }

    impl Leased {
        /// The delivery in the state `from`. With `again`, it is leased for the second time, and
        /// the first lease may have run. Nothing when a driver of this kind gets none there.
        fn new(idempotent: bool, from: &str, again: bool) -> Option<Self> {
            let mut can = vec!["ack"];
            can.extend(idempotent.then_some("idempotent_deliver"));
            let mut w = World::new(&can, &json!({}));
            let p = json!({"swarm_id": SWARM, "from": {"session_id": ALICE, "epoch": 1},
                "to": "bob", "thread_id": "t", "summary": "s", "body": "b",
                "idempotency_key": "k"});
            w.done("driver", 1, "message.send", &p);
            let mut it = Self {
                w,
                id: String::new(),
                epoch: 0,
            };
            it.lease();
            if again {
                it.w.after(LEASE);
                if it.record().status.state == DeliveryState::Uncertain {
                    let p = json!({"swarm_id": SWARM, "delivery_id": it.id,
                        "action": "requeue", "accept_duplicate": true});
                    it.w.operator("delivery.resolve", p);
                }
                it.lease();
            }
            if from == "uncertain" {
                it.w.after(LEASE);
            }
            let now = it.record();
            assert_eq!(now.status.outcome_unknown, again || from == "uncertain");
            (now.status.state.as_str() == from).then_some(it)
        }

        fn lease(&mut self) {
            let all = self.w.done("driver", 1, "driver.lease", &json!({"max": 1}));
            let one = &all["leases"][0];
            self.id = one["delivery_id"].as_str().expect("a lease").to_owned();
            self.epoch = one["lease_epoch"].as_u64().expect("a number");
        }

        fn record(&self) -> DeliveryRecord {
            let id = self.id.parse().expect("an ID");
            let all = self.w.h.service.store().delivery(&id);
            all.expect("read").expect("a delivery")
        }

        fn reconcile(&mut self, epoch: u64, evidence: &str) {
            let p = json!({"sessions": [], "deliveries": [{"delivery_id": self.id,
                "lease_epoch": epoch, "evidence": evidence}]});
            self.w.done("driver", 1, "driver.reconcile", &p);
        }
    }

    /// §7.1 "driver.reconcile": what each evidence does to a delivery. The schema names the
    /// evidence that a driver can send.
    #[test]
    fn the_table_of_evidence_is_what_a_driver_can_prove() {
        let rows = table("| Evidence | From `dispatching` | From `uncertain` |", 4);
        let said: BTreeSet<_> = rows.iter().map(|r| codes(r[0])[0].to_owned()).collect();
        assert_eq!(said, evidence("deliveries"));
        let mut met = 0_u32;
        for row in rows {
            let proof = codes(row[0])[0];
            for (from, cell) in [("dispatching", row[1]), ("uncertain", row[2])] {
                for (idempotent, again) in
                    [(false, false), (false, true), (true, false), (true, true)]
                {
                    let Some(mut it) = Leased::new(idempotent, from, again) else {
                        assert!(idempotent && from == "uncertain", "{from}");
                        continue;
                    };
                    met = met.saturating_add(1);
                    let at = format!("{proof} {from} {idempotent} {again}");
                    let before = it.record();
                    let other = if again { 1 } else { 2 };
                    it.reconcile(other, proof);
                    assert_eq!(it.record(), before, "{at}: another lease");
                    it.reconcile(it.epoch, proof);
                    let after = it.record();
                    let words = outside(cell);
                    match words.trim() {
                        "No change" | "Stays `uncertain`" => assert_eq!(after, before, "{at}"),
                        "No change; the lease keeps its TTL" => {
                            assert_eq!(after, before, "{at}");
                            it.w.after(LEASE.saturating_sub(1));
                            assert_eq!(it.record(), before, "{at}");
                            it.w.after(1);
                            assert_ne!(it.record(), before, "{at}");
                        }
                        to => {
                            let (state, rest) = (codes(to)[0], to.split_once("`,"));
                            assert_eq!(after.status.state.as_str(), state, "{at}");
                            match rest.map(|r| r.1.trim()) {
                                None => assert_eq!(to, format!("`{state}`")),
                                Some("`outcome_unknown` unchanged") => assert_eq!(
                                    after.status.outcome_unknown, before.status.outcome_unknown,
                                    "{at}"
                                ),
                                Some(other) => panic!("{other}"),
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(met, 24);
    }

    /// The contents name every section with its heading, once, or say that it is a pointer.
    #[test]
    fn the_contents_name_every_section_once() {
        let headings: BTreeMap<&str, &str> = SPEC
            .lines()
            .filter(|l| l.starts_with('#'))
            .filter_map(|l| l.trim_start_matches('#').trim_start().split_once(' '))
            .filter(|(n, _)| n.starts_with(|c: char| c.is_ascii_digit()))
            .map(|(n, title)| (n.trim_end_matches('.'), title))
            .collect();
        let contents = SPEC.split_once("## Contents").expect("contents").1;
        let contents = contents.split_once("\n## ").expect("an end").0;
        let (listed, pointers) = contents.split_once("**Only a pointer").expect("pointers");
        let mut found = BTreeMap::new();
        for l in listed.lines().filter_map(|l| l.strip_prefix("- §")) {
            let (n, title) = l.split_once(' ').expect("a title");
            assert_eq!(found.insert(n, title), None, "§{n} twice");
        }
        for n in pointers.split('§').skip(1) {
            let n = n.trim().trim_end_matches([',', '.']);
            let title = headings.get(n).copied().unwrap_or_default();
            assert_eq!(found.insert(n, title), None, "§{n} twice");
        }
        assert!(found.len() > 50, "the walk finds sections");
        assert_eq!(found, headings);
    }
}
