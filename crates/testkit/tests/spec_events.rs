//! SPEC-TABLES (kernel-dev): tables of the specification that say what follows from an event:
//! the evidence of a driver for its intents (§14.7). Each test reads the cells of its table. A
//! word that it does not know is an error.

#[cfg(test)]
mod spec;

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use serde_json::{Value, json};
    use swarm_kernel_core::availability::{AvailabilityRecord, AvailabilityStore};
    use swarm_kernel_core::lineage::{Intent, IntentKind, IntentState};
    use swarm_kernel_core::traits::Clock as _;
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

    // ------------------------------------------------------------ §14.15 availability

    const KID: &str = "sess_3123456789ABCDEFGHJKMNPQRS";
    const WAIT: u64 = 60_000;

    /// A member with a session, and what the kernel knows of its availability.
    struct Outage {
        w: World,
        member: &'static str,
        session: &'static str,
    }

    impl Outage {
        /// The configured `bob` or the generated `kid`, in the state `from`. In `probing`,
        /// `open` says whether a probe is open. With `reset`, a reset of the member waits.
        fn new(generated: bool, from: &str, open: bool, reset: bool) -> Self {
            let (member, session_id) = if generated {
                ("kid", KID)
            } else {
                ("bob", BOB)
            };
            let session = |m, id| {
                json!({"session_id": id, "member_id": m, "driver_id": DRV, "epoch": 1,
                    "binding": {"kind": "paseo", "handle": format!("object-{m}")}})
            };
            let more = json!({
            "sessions": [session("alice", ALICE), session("bob", BOB), session("kid", KID)],
            "lineage": [{"member_id": "kid", "parent_member_id": "alice", "pool": "p",
                "depth": 1, "state": "active", "activated_epoch": 1,
                "grants": [{"capability": "team.message", "scope": "*"}]}],
            "intents": if reset {
                json!([{"intent_id": IT, "kind": "reset", "origin": "reset",
                    "member_id": member, "replay_key": "k",
                        "generation": generated.then_some(1),
                    "expected_session": {"session_id": session_id, "epoch": 1}}])
            } else {
                json!([])
            }});
            let mut o = Self {
                w: World::new(&["ack", "lifecycle", "availability"], &more),
                member,
                session: session_id,
            };
            // A message waits, so a probe can open.
            let p = json!({"swarm_id": SWARM, "from": {"session_id": ALICE, "epoch": 1},
                "to": member, "thread_id": "t", "summary": "s", "body": "b",
                "idempotency_key": "k"});
            o.w.done("driver", 1, "message.send", &p);
            if from != "available" {
                o.report("first", "unavailable", Some(WAIT));
            }
            if from == "probing" {
                // Over exactly at its end, and not before.
                o.w.after(WAIT.saturating_sub(1));
                assert_eq!(o.state(), "unavailable");
                o.w.after(1);
            }
            if open {
                let p = json!({"sessions": [{"session": o.now(), "state": "idle"}]});
                o.w.done("driver", 1, "driver.occupancy", &p);
                let leased = o.w.done("driver", 1, "driver.lease", &json!({"max": 4}));
                assert_eq!(
                    leased["leases"].as_array().map(Vec::len),
                    Some(1),
                    "{leased}"
                );
            }
            assert_eq!(o.state(), from);
            assert_eq!(o.record().is_some_and(|r| r.probe.is_some()), open);
            o
        }

        fn now(&self) -> Value {
            json!({"session_id": self.session, "epoch": 1})
        }

        fn record(&self) -> Option<AvailabilityRecord> {
            let member = self.member.parse().expect("an ID");
            let store = self.w.h.service.store();
            store.availability(&self.w.h.swarm, &member).expect("read")
        }

        fn state(&self) -> &'static str {
            self.record().map_or("available", |r| r.state.as_str())
        }

        fn report(&mut self, id: &str, state: &str, wait: Option<u64>) {
            let mut p = json!({"swarm_id": SWARM, "session": self.now(), "report_id": id,
                "state": state});
            if state == "unavailable" {
                p["reason"] = json!("network");
            }
            if let Some(ms) = wait {
                p["retry_after_ms"] = json!(ms);
            }
            self.w.done("driver", 1, "driver.availability", &p);
        }

        /// What the row with these code words in "Event" says that happens.
        fn happens(&mut self, event: &str, words: &[&str]) {
            let one = json!({"swarm_id": SWARM, "member_id": self.member});
            match words {
                ["unavailable"] => self.report("second", "unavailable", None),
                ["available"] => self.report("second", "available", None),
                ["retry_after_ms"] => self.w.after(WAIT),
                ["member.release"] => {
                    self.w.operator("member.release", one);
                }
                ["session.bind"] => {
                    let p = json!({"swarm_id": SWARM});
                    let all = self.w.done("driver", 1, "driver.intents", &p);
                    assert_eq!(all["intents"][0]["intent_id"], IT, "{} {all}", self.member);
                    let p = json!({"swarm_id": SWARM, "member_id": self.member, "intent_id": IT,
                        "binding": {"kind": "paseo", "handle": "new"}, "operation_id": "bind"});
                    let bound = self.w.done("driver", 1, "session.bind", &p);
                    assert_eq!(bound["session"]["epoch"], 2);
                }
                ["driver.attach", "availability"] => self.w.attach_as("lesser", 5),
                [] if event == "the member is terminated or removed from the policy" => {
                    if self.member == "kid" {
                        let p = json!({"swarm_id": SWARM, "scope": "remove",
                            "target_member_id": "kid"});
                        self.w.operator("member.terminate", p);
                    } else {
                        self.w.remove_bob();
                    }
                }
                _ => panic!("{event}"),
            }
        }
    }

    /// §14.15 "Changes of state": what each event does in each state, for a configured and for a
    /// generated member. An event that no row names for a state changes nothing.
    #[test]
    fn the_table_of_changes_is_how_a_member_goes_out_and_comes_back() {
        let rows = table("| From | Event | To |", 7);
        let states = table("| State | Meaning | Leases to the member |", 3);
        let states: BTreeSet<&str> = states.iter().map(|r| codes(r[0])[0]).collect();
        let events: BTreeSet<&str> = rows.iter().map(|r| r[1]).collect();
        assert_eq!(events.len(), rows.len(), "each event has one row");
        let mut met = 0_u32;
        for generated in [false, true] {
            for row in &rows {
                let from: BTreeSet<&str> = match row[0] {
                    "any" => states.clone(),
                    cell => codes(cell).into_iter().collect(),
                };
                assert!(!from.is_empty() && from.is_subset(&states), "{}", row[0]);
                for (state, open) in [
                    ("available", false),
                    ("unavailable", false),
                    ("probing", false),
                    ("probing", true),
                ] {
                    let resets = codes(row[1]) == ["session.bind"];
                    let mut o = Outage::new(generated, state, open, resets);
                    let before = o.record();
                    o.w.h.clock.advance(1);
                    o.happens(row[1], &codes(row[1]));
                    met = met.saturating_add(1);
                    let at = format!("{generated} {state} {open}: {}", row[1]);
                    if from.contains(state) {
                        becomes(&o, before.as_ref(), row[2], &at);
                    } else {
                        assert_eq!(o.record(), before, "{at}");
                    }
                }
            }
        }
        assert_eq!(met, 56);
    }

    /// §14.15, the column "Leases to the member": two messages wait and the session is idle.
    #[test]
    fn the_table_of_states_says_what_a_member_is_leased() {
        for row in table("| State | Meaning | Leases to the member |", 3) {
            let mut o = Outage::new(false, codes(row[0])[0], false, false);
            let p = json!({"swarm_id": SWARM, "from": {"session_id": ALICE, "epoch": 1},
                "to": "bob", "thread_id": "t", "summary": "s", "body": "b",
                "idempotency_key": "k2"});
            o.w.done("driver", 1, "message.send", &p);
            let p = json!({"sessions": [{"session": o.now(), "state": "idle"}]});
            o.w.done("driver", 1, "driver.occupancy", &p);
            let leased = o.w.done("driver", 1, "driver.lease", &json!({"max": 4}));
            let probe = o.record().is_some_and(|r| r.probe.is_some());
            let want = match row[2] {
                "§7.1" => (1, false),
                "None" => (0, false),
                "One delivery, see **Probe**" => (1, true),
                cell => panic!("{cell}"),
            };
            let got = leased["leases"].as_array().expect("a list").len();
            assert_eq!((got, probe), want, "{}: {leased}", row[0]);
        }
    }

    /// The record is now what `cell` says.
    #[track_caller]
    fn becomes(o: &Outage, before: Option<&AvailabilityRecord>, cell: &str, at: &str) {
        let now = o.record();
        let same = |r: &AvailabilityRecord| {
            let before = before.expect("a record");
            assert_eq!((r.reason, r.since), (before.reason, before.since), "{at}");
        };
        match (cell, now) {
            (
                "`available`"
                | "record deleted; its deliveries follow §14.3. A later member with \
               the same ID starts without a record",
                None,
            ) => {}
            ("`probing`", Some(r)) => {
                assert_eq!(
                    (r.state.as_str(), r.epoch, r.probe),
                    ("probing", 1, None),
                    "{at}"
                );
                same(&r);
            }
            ("`probing` for the new session, with no probe open", Some(r)) => {
                assert_eq!(
                    (r.state.as_str(), r.epoch, r.probe),
                    ("probing", 2, None),
                    "{at}"
                );
                same(&r);
            }
            (
                "`unavailable`, with the new reason, time and `report_id`. `since` keeps its value \
                 when a record exists",
                Some(r),
            ) => {
                let now = o.w.h.clock.wall();
                assert_eq!(
                    (r.state.as_str(), r.reason.as_str()),
                    ("unavailable", "network")
                );
                assert_eq!(
                    (r.reported_at, r.retry_after_ms, r.wait_end),
                    (now, None, None)
                );
                assert_eq!(r.report.expect("a report").id.as_str(), "second", "{at}");
                assert_eq!(r.since, before.map_or(now, |b| b.since), "{at}");
            }
            (cell, now) => panic!("{at}: {cell}: {now:?}"),
        }
    }
}
