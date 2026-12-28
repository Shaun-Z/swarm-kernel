//! `drivers` of `paseo.swarm.mode.get` (EXT-PASEO §14.2): the rows of `swarm.status`, also where
//! `swarm.status` does not answer. A host reads there, before a switch to the kernel, which
//! worker number its driver needs.

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

    use serde_json::{Value, json};
    use swarm_kernel_core::error::KernelError;
    use swarm_kernel_core::traits::{PrincipalRef, WallMs};
    use swarm_kernel_proto::wire::PolicyWire;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, Response, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const MODE: &str = "paseo.swarm.mode.get";

    fn drv(n: usize) -> String {
        let n = char::from(b"0123456789ABCDEFGHJKMNPQRSTVWXYZ"[n]);
        format!("drv_0{n}23456789ABCDEFGHJKMNPQRS")
    }

    fn policy() -> Value {
        json!({"format": 2, "roles": [{"role_id": "r", "grants": []}],
            "members": [{"member_id": "a", "role_id": "r"}],
            "concurrency": {"pools": {}, "expiry_minutes": 30}})
    }

    struct World<S: FixtureStore> {
        h: Harness<S>,
    }

    impl<S: FixtureStore> World<S> {
        /// A Swarm under the kernel, with `drivers` that have not attached.
        fn new(drivers: usize) -> Self {
            let caps = json!(["ack", "lifecycle", "ext.paseo"]);
            let mut principals = json!({
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM],
                    "capabilities": ["ext.paseo"]},
                "stranger": {"kind": "operator", "id": "op_1123456789ABCDEFGHJKMNPQRS",
                    "scopes": [], "capabilities": ["ext.paseo"]}});
            for n in 0..drivers {
                principals[format!("d{n}")] = json!({"kind": "driver", "id": drv(n),
                    "scopes": [SWARM], "operator": OP, "capabilities": caps});
            }
            let f = json!({
                "clock": {"now_utc_ms": NOW},
                "policy": policy(),
                "principals": principals,
                "passphrases": ["operator"],
                "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                    "mode_revision": 1}}});
            let h = authority_harness::<S>(&f).unwrap();
            Self { h }
        }

        fn ask(&mut self, who: &str, method: &str, p: &Value) -> Response {
            let on = who.strip_prefix('d').and_then(|n| n.parse::<u64>().ok());
            let c = self.h.caller(who).unwrap();
            let c = c.on(ConnectionId(on.map_or(100, |n: u64| n.saturating_add(1))));
            self.h.call(&c, method, p)
        }

        fn done(&mut self, who: &str, method: &str, p: &Value) -> Value {
            let r = self.ask(who, method, p);
            Value::Object(r.ok().unwrap_or_else(|| panic!("{method}: {r:?}")).clone())
        }

        fn attach(&mut self, n: usize, worker: u64, kinds: &Value) -> Response {
            let p = json!({"swarm_id": SWARM, "worker_generation": worker,
                "binding_kinds": kinds, "operation_id": format!("attach-{n}-{worker}")});
            self.ask(&format!("d{n}"), "driver.attach", &p)
        }

        fn mode(&mut self, who: &str) -> Value {
            self.done(who, MODE, &json!({"swarm_id": SWARM}))["drivers"].clone()
        }

        /// The rows, the same ones for everybody who may ask and in `swarm.status`.
        fn rows(&mut self) -> Value {
            let rows = self.mode("operator");
            for who in ["operator", "d0", "d1", "d2"] {
                assert_eq!(self.mode(who), rows, "{who}");
                let status = self.done(who, "swarm.status", &json!({"swarm_id": SWARM}));
                assert_eq!(status["drivers"], rows, "{who}");
            }
            rows
        }

        fn gated(&mut self, method: &str, p: &Value) -> Value {
            self.h.approve("operator", method, p).unwrap();
            self.done("operator", method, p)
        }

        /// The whole switch to Paseo.
        fn away(&mut self) {
            let open = self.gated("paseo.swarm.mode.begin", &to_native());
            let p = json!({"operation_id": "away-2", "transition_id": open["transition_id"]});
            self.done("operator", "paseo.swarm.mode.commit", &p);
        }
    }

    fn to_native() -> Value {
        json!({"swarm_id": SWARM, "operation_id": "away", "to": "native", "native_mode": "off",
            "expected_mode_revision": 1, "expected_policy_revision": 1,
            "drain_timeout_ms": 600_000, "host": host()})
    }

    fn host() -> Value {
        json!({"control_revision": 7, "worker_ref": "worker-1",
            "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}})
    }

    /// The switch back, with the first driver.
    fn to_kernel<S: FixtureStore>(w: &mut World<S>) -> Value {
        let record = w.done("operator", MODE, &json!({"swarm_id": SWARM}));
        let wire: PolicyWire = serde_json::from_value(policy()).unwrap();
        json!({"swarm_id": SWARM, "operation_id": "back", "to": "kernel",
            "expected_mode_revision": 2, "expected_policy_revision": record["policy_revision"],
            "expected_lineage_revision": record["lineage_revision"],
            "expected_placement_revision": record["record"]["placement_revision"],
            "expected_driver_epoch": record["record"]["driver_epoch"],
            "drain_timeout_ms": 600_000, "host": host(),
            "manifest_digest": swarm_kernel_proto::ext_paseo::switch::manifest_digest([]).unwrap(),
            "manifest_count": 0,
            "placement": {"project_ref": "proj-1", "workspace_ref": "ws-1"},
            "import": [], "parentless_generated": [], "confirmed_differences": [],
            "resulting_policy_digest": wire.digest().unwrap().as_str(),
            "drivers": [drv(0)], "last_native_seq": 0})
    }

    fn under_every_authority<S: FixtureStore>() {
        let mut w = World::<S>::new(3);
        assert_eq!(w.rows(), json!([]));

        assert!(w.attach(0, 5, &json!(["paseo"])).ok().is_some());
        assert!(
            w.attach(1, 9, &json!(["org.example", "paseo"]))
                .ok()
                .is_some()
        );
        let rows = w.rows();
        let short = |rows: &Value| -> Vec<Value> {
            let short = |r: &Value| json!([r["driver_id"], r["attached"], r["worker_generation"]]);
            rows.as_array().unwrap().iter().map(short).collect()
        };
        let (a, b) = (drv(0), drv(1));
        assert_eq!(short(&rows), [json!([a, true, 5]), json!([b, true, 9])]);
        assert_eq!(rows[1]["binding_kinds"], json!(["org.example", "paseo"]));

        // `principal rotate --leaked` sets the number back (SPEC §12.2).
        let id = PrincipalRef::Driver(drv(1).parse().unwrap());
        let forms = swarm_kernel_testkit::fakes::forms();
        let store = self::store(&mut w.h);
        let done = store.rotate_leaked(&id, [9; 32], WallMs(NOW + 1), &forms);
        done.expect("rotate").expect("stored");
        let after = w.rows();
        assert_eq!(after[1]["worker_generation"], 0, "{after}");
        assert_eq!(after[0], rows[0]);

        // Nobody reads more here than in `swarm.status`.
        let of = json!({"swarm_id": SWARM});
        let status = w.ask("stranger", "swarm.status", &of);
        let mode = w.ask("stranger", MODE, &of);
        assert!(mode.code().is_some());
        assert_eq!(mode.code(), status.code());

        // A switch away, while it is open and after it.
        let open = w.gated("paseo.swarm.mode.begin", &to_native());
        let during = w.rows();
        assert_eq!(during[0]["worker_generation"], 5);
        let p = json!({"operation_id": "away-2", "transition_id": open["transition_id"]});
        w.done("operator", "paseo.swarm.mode.commit", &p);
        let status = w.ask("operator", "swarm.status", &of);
        assert!(status.ok().is_none(), "{status:?}");
        let native = [json!([a, false, 5]), json!([b, false, 0])];
        for who in ["operator", "d0", "d1", "d2"] {
            assert_eq!(short(&w.mode(who)), native, "{who}");
        }

        // A switch back, also while it is open.
        let p = to_kernel(&mut w);
        let open = w.gated("paseo.swarm.mode.begin", &p);
        assert_eq!(short(&w.mode("operator")), native);
        let p = json!({"operation_id": "back-2", "transition_id": open["transition_id"],
            "bindings": []});
        w.done("operator", "paseo.swarm.mode.commit", &p);
        assert_eq!(short(&w.rows()), native);

        // The row says who is refused now, and who is not.
        let late = w.attach(0, 4, &json!(["paseo"]));
        assert_eq!(late.code(), Some("conflict"), "{late:?}");
        assert!(w.attach(0, 5, &json!(["paseo"])).ok().is_some());
        assert!(w.attach(1, 1, &json!(["paseo"])).ok().is_some());
        let rows = [json!([a, true, 5]), json!([b, true, 1])];
        assert_eq!(short(&w.rows()), rows);
    }

    fn store<S: FixtureStore>(h: &mut Harness<S>) -> &mut S {
        h.service.store_mut()
    }

    #[test]
    fn a_host_finds_the_worker_numbers_under_every_authority() {
        under_every_authority::<MemoryStore>();
        under_every_authority::<SqliteStore>();
    }

    const DAMAGE: [&str; 4] = [
        "worker_generation = -1",
        "attach_epoch = -1",
        "kinds = ''",
        "kinds = 'no kind'",
    ];

    /// Two drivers that have attached, under the kernel or under Paseo. The row of the second
    /// one has the `change`.
    fn damaged(native: bool, change: &str) -> World<SqliteStore> {
        let mut w = World::<SqliteStore>::new(2);
        assert!(w.attach(0, 5, &json!(["paseo"])).ok().is_some());
        assert!(w.attach(1, 9, &json!(["paseo"])).ok().is_some());
        if native {
            w.away();
        }
        let sql = format!("UPDATE grants SET {change} WHERE principal = '{}'", drv(1));
        assert_eq!(store(&mut w.h).change_silently(&sql).unwrap(), 1);
        w.h.take_notes();
        w
    }

    /// The log lines since the last call that name a damaged row.
    fn told(w: &mut World<SqliteStore>) -> Vec<String> {
        let mut notes = w.h.take_notes();
        notes.retain(|n| n.contains("damaged"));
        notes
    }

    /// A row that does not read is no missing row, and no 0: the answer has no rows then and says
    /// so. The rest of it is there, the Swarm is not marked, and the log names it once.
    #[test]
    fn a_damaged_row_is_refused() {
        let of = json!({"swarm_id": SWARM});
        for native in [false, true] {
            for change in DAMAGE {
                let mut w = damaged(native, change);
                let mut sound = World::<SqliteStore>::new(2);
                sound.attach(0, 5, &json!(["paseo"]));
                sound.attach(1, 9, &json!(["paseo"]));
                if native {
                    sound.away();
                }
                let mut wanted = sound.done("operator", MODE, &of);
                wanted.as_object_mut().unwrap().remove("drivers").unwrap();
                wanted["drivers_damaged"] = json!(true);
                for who in ["operator", "d0", "d1", "operator"] {
                    let r = w.done(who, MODE, &of);
                    if native {
                        // The hand-back has an ID and a digest of its own.
                        assert_eq!(r["record"], wanted["record"]);
                        assert_eq!(r["drivers_damaged"], json!(true));
                        assert!(r.get("drivers").is_none(), "{r}");
                        assert!(r["last_handback"].is_object(), "{r}");
                    } else {
                        assert_eq!(r, wanted, "{change}, {who}");
                    }
                }
                let line = format!(
                    "swarm {SWARM}: a stored attachment row is damaged; that record is not \
                     shown, and the swarm is served"
                );
                assert_eq!(told(&mut w), [line], "{change}, native {native}");

                w.done("operator", "policy.get", &of);
                w.done("operator", "message.list", &of);
                if native {
                    let h = w.done("operator", MODE, &of)["last_handback"].clone();
                    let p = json!({"swarm_id": SWARM, "handback_id": h["handback_id"],
                        "part": "policy"});
                    w.done("operator", "paseo.swarm.handback.get", &p);
                    let p = json!({"swarm_id": SWARM, "handback_id": h["handback_id"],
                        "handback_digest": h["handback_digest"],
                        "consumer_operation_id": "take"});
                    w.done("operator", "paseo.swarm.handback.consume", &p);
                } else {
                    let open = w.gated("paseo.swarm.mode.begin", &to_native());
                    assert_eq!(
                        w.done("operator", MODE, &of)["drivers_damaged"],
                        json!(true)
                    );
                    let p = json!({"operation_id": "stay", "transition_id": open["transition_id"],
                        "reason": "r"});
                    w.done("operator", "paseo.swarm.mode.abort", &p);
                    let mut again = to_native();
                    again["operation_id"] = json!("away-3");
                    again["expected_mode_revision"] =
                        w.done("operator", MODE, &of)["record"]["mode_revision"].clone();
                    let open = w.gated("paseo.swarm.mode.begin", &again);
                    w.done("operator", MODE, &of);
                    let p =
                        json!({"operation_id": "away-4", "transition_id": open["transition_id"]});
                    w.done("operator", "paseo.swarm.mode.commit", &p);
                    let r = w.done("operator", MODE, &of);
                    assert_eq!(r["record"]["authority"], json!("native"));
                }
                assert_eq!(
                    told(&mut w),
                    Vec::<String>::new(),
                    "{change}, native {native}"
                );
            }
        }
    }

    /// `swarm.status` and `driver.attach` still mark the Swarm, and then nobody gets the record.
    #[test]
    fn who_needs_the_row_still_marks_the_swarm() {
        let of = json!({"swarm_id": SWARM});
        for change in DAMAGE {
            for attach in [false, true] {
                let mut w = damaged(false, change);
                assert_eq!(
                    w.done("operator", MODE, &of)["drivers_damaged"],
                    json!(true)
                );
                let r = if attach {
                    w.attach(1, 10, &json!(["paseo"]))
                } else {
                    w.ask("operator", "swarm.status", &of)
                };
                assert_eq!(r.code(), Some("corrupt_store"), "{change}: {r:?}");
                let r = w.ask("operator", MODE, &of);
                assert_eq!(r.code(), Some("corrupt_store"), "{change}: {r:?}");
                assert_eq!(told(&mut w).len(), 2, "{change}");
            }
        }
    }

    /// A read that only failed is an error. Whatever read fails: the answer is the right one of
    /// the two, or none, and no Swarm is marked.
    #[test]
    fn a_failed_read_is_no_damaged_row() {
        let of = json!({"swarm_id": SWARM});
        for bad in [false, true] {
            for from_then_on in [false, true] {
                let mut failed = 0;
                let mut w = damaged(true, if bad { DAMAGE[0] } else { "kinds = 'paseo'" });
                let whole = w.done("operator", MODE, &of);
                assert_eq!(whole.get("drivers_damaged").is_some(), bad);
                w.h.take_notes();
                for at in 1.. {
                    let step = Arc::new(AtomicU64::new(0));
                    let here = Arc::clone(&step);
                    let stop = move || {
                        let n = here.fetch_add(1, Relaxed).saturating_add(1);
                        n == at || from_then_on && n > at
                    };
                    store(&mut w.h).at_each_step(stop).unwrap();
                    let r = w.ask("operator", MODE, &of);
                    let reached = step.load(Relaxed) >= at;
                    store(&mut w.h).at_each_step(|| false).unwrap();
                    if let Some(r) = r.ok() {
                        assert_eq!(Value::Object(r.clone()), whole, "{at}");
                    } else {
                        failed += 1;
                        assert_ne!(r.code(), Some("corrupt_store"), "{at}: {r:?}");
                    }
                    assert_eq!(told(&mut w), Vec::<String>::new(), "{at}");
                    assert_eq!(w.done("operator", MODE, &of), whole, "{at}");
                    if !reached {
                        break;
                    }
                }
                assert!(failed > 0);
            }
        }
    }

    const BEGIN: &str = "paseo.swarm.mode.begin";
    const COMMIT: &str = "paseo.swarm.mode.commit";

    fn change(w: &mut World<SqliteStore>, sql: &str) {
        let sql = format!("UPDATE grants SET {sql} WHERE principal = '{}'", drv(1));
        assert_eq!(store(&mut w.h).change_silently(&sql).unwrap(), 1);
    }

    /// SPEC §15.11 "To repair a lost grant".
    const REPAIR: &str = "attach_epoch = 0, worker_generation = 0, kinds = ''";

    /// The ledger without the approvals and the audit lines about them: a call that needs an
    /// approval uses it up in a commit of its own, whatever the answer is (SPEC §12.4).
    fn ledger(w: &mut World<SqliteStore>) -> Vec<String> {
        let all = store(&mut w.h).snapshot().unwrap();
        let of_an_approval =
            |l: &&str| l.contains("operator.grant.") || l.contains(r#"Text("inst_"#);
        let lines = all.lines().filter(|l| !of_an_approval(l));
        lines.map(str::to_owned).collect()
    }

    /// Refused, with nothing written and the Swarm served.
    fn refused(w: &mut World<SqliteStore>, method: &str, p: &Value) {
        let of = json!({"swarm_id": SWARM});
        let before = ledger(w);
        let r = w.ask("operator", method, p);
        assert_eq!(r.code(), Some("corrupt_store"), "{method}: {r:?}");
        assert_eq!(ledger(w), before, "{method}");
        let r = w.done("operator", MODE, &of);
        assert_eq!(r["record"]["authority"], json!("native"));
        assert_eq!(r["drivers_damaged"], json!(true));
    }

    /// Under `kernel` nobody could attach beside a damaged row, so the kernel refuses the switch
    /// while the way back is not needed yet.
    #[test]
    fn no_switch_to_the_kernel_begins_beside_a_damaged_row() {
        for bad in DAMAGE {
            let mut w = damaged(true, "kinds = kinds");
            let p = to_kernel(&mut w);
            change(&mut w, bad);
            // `operator approve` asks this before the passphrase.
            let asked = serde_json::from_value(p.clone()).unwrap();
            let early = w.h.service.check_begin(&OP.parse().unwrap(), &asked);
            assert!(
                matches!(early, Err(KernelError::CorruptStore(_))),
                "{early:?}"
            );
            w.h.approve("operator", BEGIN, &p).unwrap();
            refused(&mut w, BEGIN, &p);
            assert_eq!(told(&mut w).len(), 1, "{bad}");
            change(&mut w, REPAIR);
            w.gated(BEGIN, &p);
        }
    }

    #[test]
    fn no_switch_to_the_kernel_commits_beside_a_damaged_row() {
        for bad in DAMAGE {
            for repaired in [false, true] {
                let mut w = damaged(true, "kinds = kinds");
                let p = to_kernel(&mut w);
                let open = w.gated(BEGIN, &p);
                let commit = json!({"operation_id": "back-2",
                    "transition_id": open["transition_id"], "bindings": []});
                change(&mut w, bad);
                refused(&mut w, COMMIT, &commit);
                refused(&mut w, COMMIT, &commit);
                assert_eq!(told(&mut w).len(), 1, "{bad}");
                if repaired {
                    change(&mut w, REPAIR);
                    let first = w.done("operator", COMMIT, &commit);
                    assert!(w.attach(0, 5, &json!(["paseo"])).ok().is_some());
                    // What was committed stays the answer, whatever is damaged later.
                    change(&mut w, bad);
                    assert_eq!(w.done("operator", COMMIT, &commit), first);
                } else {
                    let abort = json!({"operation_id": "stay",
                        "transition_id": open["transition_id"], "reason": "r"});
                    w.done("operator", "paseo.swarm.mode.abort", &abort);
                    let r = w.done("operator", MODE, &json!({"swarm_id": SWARM}));
                    assert_eq!(r["record"]["authority"], json!("native"));
                }
            }
        }
    }

    /// Whatever read fails: a sound row is never called damaged, a damaged one never passes, and
    /// neither marks the Swarm.
    fn at_each_failed_read(method: &str, bad: bool) {
        let mut w = damaged(true, "kinds = kinds");
        let mut p = to_kernel(&mut w);
        if method == BEGIN {
            w.h.approve("operator", BEGIN, &p).unwrap();
        } else {
            let open = w.gated(BEGIN, &p);
            p = json!({"operation_id": "back-2",
                        "transition_id": open["transition_id"], "bindings": []});
        }
        if bad {
            change(&mut w, DAMAGE[3]);
        }
        let ready = w.h.prepared().unwrap();
        let mut failed = false;
        for at in 1.. {
            let mut w = World {
                h: ready.copy().unwrap(),
            };
            let left = store(&mut w.h).stop_at_step().unwrap();
            left.store(at, Relaxed);
            let r = w.ask("operator", method, &p);
            let reached = left.swap(0, Relaxed) == 0;
            let served = w.ask("operator", "policy.get", &json!({"swarm_id": SWARM}));
            assert!(served.ok().is_some(), "{method} {at}: {served:?}");
            if bad {
                assert!(r.ok().is_none(), "{method} {at}");
            } else {
                assert_ne!(r.code(), Some("corrupt_store"), "{method} {at}");
            }
            failed |= r.ok().is_none();
            if !reached {
                let code = bad.then_some("corrupt_store");
                assert_eq!(r.code(), code, "{method}: {r:?}");
                break;
            }
        }
        assert!(failed);
    }

    #[test]
    fn a_failed_read_does_not_call_a_sound_row_damaged_at_begin() {
        at_each_failed_read(BEGIN, false);
    }

    #[test]
    fn a_failed_read_does_not_pass_a_damaged_row_at_begin() {
        at_each_failed_read(BEGIN, true);
    }

    #[test]
    fn a_failed_read_does_not_call_a_sound_row_damaged_at_commit() {
        at_each_failed_read(COMMIT, false);
    }

    #[test]
    fn a_failed_read_does_not_pass_a_damaged_row_at_commit() {
        at_each_failed_read(COMMIT, true);
    }

    /// The most and longest rows fit into the smallest frame of 16,384 bytes. All else in the
    /// result is short: the record, two references of a switch and a hand-back.
    #[test]
    fn the_longest_rows_fit_into_the_smallest_frame() {
        let kinds: Vec<String> = (0..8).map(|n| format!("k{n}.{}", "x".repeat(61))).collect();
        let mut w = World::<MemoryStore>::new(16);
        for n in 0..16 {
            let r = w.attach(n, (1 << 53) - 1, &json!(kinds));
            assert!(r.ok().is_some(), "{r:?}");
        }
        let r = w.ask("operator", MODE, &json!({"swarm_id": SWARM}));
        assert_eq!(r.ok().unwrap()["drivers"].as_array().unwrap().len(), 16);
        println!("{} bytes", r.raw.len());
        assert!(r.raw.len() < 12_000, "{}", r.raw.len());
    }
}
