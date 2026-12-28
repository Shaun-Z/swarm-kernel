//! By the verifier (H1-MODE-DRIVERS, #2752): one damaged row of a driver must not take away the
//! way out. Whoever reads the authority record beside such a row changes nothing: every other
//! method then answers as it does without that read.

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

    use serde_json::{Value, json};
    use swarm_kernel_proto::ext_paseo::switch::manifest_digest;
    use swarm_kernel_proto::wire::PolicyWire;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{Harness, Response, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const MODE: &str = "paseo.swarm.mode.get";
    const DAMAGE: [&str; 5] = [
        "worker_generation = -1",
        "attach_epoch = -1",
        "attach_epoch = 0",
        "kinds = ''",
        "kinds = 'no kind'",
    ];

    fn drv(n: usize) -> String {
        format!("drv_0{n}23456789ABCDEFGHJKMNPQRS")
    }

    fn policy() -> Value {
        json!({"format": 2, "roles": [{"role_id": "r", "grants": []}],
            "members": [{"member_id": "a", "role_id": "r"}],
            "concurrency": {"pools": {}, "expiry_minutes": 30}})
    }

    fn host() -> Value {
        json!({"control_revision": 7, "worker_ref": "worker-1",
            "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}})
    }

    struct World {
        h: Harness<SqliteStore>,
        /// The open switch, if any.
        open: String,
        /// The hand-back that Paseo still has to take, if any.
        handback: Value,
    }

    impl World {
        fn ask(&mut self, who: &str, method: &str, p: &Value) -> Response {
            let on = match who {
                "d0" => 1,
                "d1" => 2,
                _ => 100,
            };
            let c = self.h.caller(who).unwrap().on(ConnectionId(on));
            self.h.call(&c, method, p)
        }

        fn done(&mut self, who: &str, method: &str, p: &Value) -> Value {
            let r = self.ask(who, method, p);
            Value::Object(r.ok().unwrap_or_else(|| panic!("{method}: {r:?}")).clone())
        }

        fn begin(&mut self, p: &Value) {
            let method = "paseo.swarm.mode.begin";
            self.h.approve("operator", method, p).unwrap();
            let open = self.done("operator", method, p);
            self.open = open["transition_id"].as_str().unwrap().to_owned();
        }

        fn commit(&self) -> Value {
            json!({"operation_id": format!("end-{}", self.open), "transition_id": self.open})
        }
    }

    fn away() -> Value {
        json!({"swarm_id": SWARM, "operation_id": "away", "to": "native", "native_mode": "off",
            "expected_mode_revision": 1, "expected_policy_revision": 1,
            "drain_timeout_ms": 600_000, "host": host()})
    }

    /// The switch back to the kernel, from the record as it is before any damage.
    fn back(w: &mut World) -> Value {
        let record = w.done("operator", MODE, &json!({"swarm_id": SWARM}));
        let wire: PolicyWire = serde_json::from_value(policy()).unwrap();
        json!({"swarm_id": SWARM, "operation_id": "back", "to": "kernel",
            "expected_mode_revision": 2, "expected_policy_revision": record["policy_revision"],
            "expected_lineage_revision": record["lineage_revision"],
            "expected_placement_revision": record["record"]["placement_revision"],
            "expected_driver_epoch": record["record"]["driver_epoch"],
            "drain_timeout_ms": 600_000, "host": host(),
            "manifest_digest": manifest_digest([]).unwrap(), "manifest_count": 0,
            "placement": {"project_ref": "proj-1", "workspace_ref": "ws-1"},
            "import": [], "parentless_generated": [], "confirmed_differences": [],
            "resulting_policy_digest": wire.digest().unwrap().as_str(),
            "drivers": [drv(0)], "last_native_seq": 0})
    }

    /// A Swarm with two drivers that have both attached: under the kernel, on its way to Paseo,
    /// under Paseo, or on its way back.
    fn at(state: &str) -> World {
        let caps = json!(["ack", "lifecycle", "ext.paseo"]);
        let driver = |n| {
            json!({"kind": "driver", "id": drv(n), "scopes": [SWARM], "operator": OP,
                "capabilities": caps})
        };
        let f = json!({
            "clock": {"now_utc_ms": NOW},
            "policy": policy(),
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM],
                    "capabilities": ["ext.paseo"]},
                "d0": driver(0), "d1": driver(1)},
            "passphrases": ["operator"],
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}}});
        let h = authority_harness::<SqliteStore>(&f).unwrap();
        let mut w = World {
            h,
            open: String::new(),
            handback: Value::Null,
        };
        for (who, worker) in [("d0", 5), ("d1", 9)] {
            let p = json!({"swarm_id": SWARM, "worker_generation": worker,
                "binding_kinds": ["paseo"], "operation_id": format!("attach-{who}")});
            w.done(who, "driver.attach", &p);
        }
        if state != "kernel" {
            w.begin(&away());
        }
        if ["native", "back"].contains(&state) {
            let p = w.commit();
            w.done("operator", "paseo.swarm.mode.commit", &p);
            w.handback =
                w.done("operator", MODE, &json!({"swarm_id": SWARM}))["last_handback"].clone();
        }
        if state == "back" {
            let p = back(&mut w);
            w.begin(&p);
        }
        w
    }

    /// What somebody may still have to do with this Swarm.
    fn requests(w: &World, back: &Value) -> Vec<(&'static str, &'static str, Value)> {
        let of = json!({"swarm_id": SWARM});
        let attach = json!({"swarm_id": SWARM, "worker_generation": 6, "binding_kinds": ["paseo"],
            "operation_id": "again"});
        let commit = w.commit();
        let mut all = vec![
            ("operator", "policy.get", of.clone()),
            ("operator", "lineage.get", of.clone()),
            ("operator", "message.list", of.clone()),
            ("operator", "swarm.status", of),
            ("d0", "driver.attach", attach),
            ("operator", "paseo.swarm.mode.begin", away()),
        ];
        if !w.handback.is_null() {
            let id = &w.handback["handback_id"];
            let part = json!({"swarm_id": SWARM, "handback_id": id, "part": "policy"});
            all.push(("operator", "paseo.swarm.handback.get", part));
            let take = json!({"swarm_id": SWARM, "handback_id": id,
                "handback_digest": w.handback["handback_digest"], "consumer_operation_id": "take"});
            all.push(("operator", "paseo.swarm.handback.consume", take));
        }
        if !back.is_null() {
            all.push(("operator", "paseo.swarm.mode.begin", back.clone()));
        }
        if !w.open.is_empty() {
            let mut abort = commit.clone();
            abort["reason"] = json!("not now");
            all.push(("operator", "paseo.swarm.mode.abort", abort));
            let mut to_kernel = commit.clone();
            to_kernel["bindings"] = json!([]);
            all.push(("operator", "paseo.swarm.mode.commit", commit));
            all.push(("operator", "paseo.swarm.mode.commit", to_kernel));
        }
        all
    }

    /// One Swarm for each request, so that none of them stands beside the mark of another.
    fn answer(
        state: &str,
        damage: Option<&str>,
        look: bool,
        nth: usize,
    ) -> Option<(String, String)> {
        let mut w = at(state);
        let back = if state == "native" {
            back(&mut w)
        } else {
            Value::Null
        };
        let (who, method, p) = requests(&w, &back).into_iter().nth(nth)?;
        if let Some(change) = damage {
            let sql = format!("UPDATE grants SET {change} WHERE principal = '{}'", drv(1));
            assert_eq!(w.h.service.store_mut().change_silently(&sql).unwrap(), 1);
        }
        if look {
            w.ask("operator", MODE, &json!({"swarm_id": SWARM}));
        }
        if method == "paseo.swarm.mode.begin" {
            // Without the approval the refusal would only be about that.
            let _ = w.h.approve("operator", method, &p);
        }
        let r = w.ask(who, method, &p);
        let said = r.code().map_or_else(|| "ok".to_owned(), str::to_owned);
        Some((
            format!("{method} {}", p["to"].as_str().unwrap_or_default()),
            said,
        ))
    }

    #[test]
    fn to_read_the_record_beside_a_damaged_driver_takes_nothing_away() {
        let mut lost = Vec::new();
        let mut good = 0;
        for state in ["kernel", "away", "native", "back"] {
            for nth in 0.. {
                let Some((method, sound)) = answer(state, None, true, nth) else {
                    break;
                };
                good += usize::from(sound == "ok");
                println!("{state} {method}: {sound}");
                for change in DAMAGE {
                    let (_, before) = answer(state, Some(change), false, nth).unwrap();
                    let (_, after) = answer(state, Some(change), true, nth).unwrap();
                    if before != after {
                        lost.push(format!("{state}, {change}, {method}: {before} -> {after}"));
                    }
                }
            }
        }
        // Without this the requests could all be refused for a reason of their own.
        println!("{good} requests succeed in a sound Swarm");
        assert!(good >= 20, "{good}");
        assert!(lost.is_empty(), "{} lost:\n{}", lost.len(), lost.join("\n"));
    }

    /// Beside a damaged row each read of the ledger fails, once or from then on. Whoever asks gets
    /// the right answer or an error that names no damage. Nothing is marked: the next request, and
    /// one that does not read these rows, get what they got before.
    #[test]
    fn a_failed_read_beside_a_damaged_driver_marks_nothing() {
        let of = json!({"swarm_id": SWARM});
        let mut failed = 0;
        let states = ["kernel", "away", "native", "back"];
        for (state, change) in states.into_iter().zip(DAMAGE) {
            let mut w = at(state);
            let sql = format!("UPDATE grants SET {change} WHERE principal = '{}'", drv(1));
            assert_eq!(w.h.service.store_mut().change_silently(&sql).unwrap(), 1);
            let whole = w.done("operator", MODE, &of);
            assert_eq!(whole["drivers_damaged"], json!(true), "{whole}");
            let policy = w.done("operator", "policy.get", &of);
            for (at, on) in (1..).flat_map(|at| [(at, false), (at, true)]) {
                let step = Arc::new(AtomicU64::new(0));
                let here = Arc::clone(&step);
                let stop = move || {
                    let n = here.fetch_add(1, Relaxed).saturating_add(1);
                    n == at || on && n > at
                };
                w.h.service.store_mut().at_each_step(stop).unwrap();
                let r = w.ask(if on { "operator" } else { "d1" }, MODE, &of);
                let met = step.load(Relaxed) >= at;
                w.h.service.store_mut().at_each_step(|| false).unwrap();
                let said = format!("{state}, {change}, {at}, {on}");
                if let Some(r) = r.ok() {
                    assert_eq!(Value::Object(r.clone()), whole, "{said}");
                } else {
                    failed += 1;
                    assert_eq!(r.code(), Some("internal"), "{said}");
                }
                assert_eq!(w.done("operator", MODE, &of), whole, "{said}");
                assert_eq!(w.done("operator", "policy.get", &of), policy, "{said}");
                if !met {
                    break;
                }
            }
        }
        println!("{failed} requests failed");
        assert!(failed > 100, "{failed}");
    }

    /// The record of the hand-back and a driver row are both damaged: the answer says so twice, and
    /// takes no more away than the damage of the hand-back alone.
    #[test]
    fn a_damaged_driver_beside_a_damaged_handback_takes_no_more_away() {
        let of = json!({"swarm_id": SWARM});
        for change in DAMAGE {
            let mut said = Vec::new();
            for driver_too in [false, true] {
                let mut w = at("native");
                let back = back(&mut w);
                let s = w.h.service.store_mut();
                let sql = "UPDATE paseo_handbacks SET digest = 'x'";
                assert_eq!(s.change_silently(sql).unwrap(), 1);
                if driver_too {
                    let sql = format!("UPDATE grants SET {change} WHERE principal = '{}'", drv(1));
                    assert_eq!(s.change_silently(&sql).unwrap(), 1);
                }
                w.h.take_notes();
                let mut r = w.done("operator", MODE, &of);
                let notes = w.h.take_notes().join(" ");
                assert!(notes.contains("a stored handback row"), "{notes}");
                assert_eq!(
                    notes.contains("a stored attachment row"),
                    driver_too,
                    "{notes}"
                );
                assert_eq!(r["handback_damaged"], json!(true), "{r}");
                // Each world has an ID of its own for the switch.
                let id = r["last_transition"]["transition_id"].take();
                assert!(id.is_string(), "{r}");
                let r = r.as_object_mut().unwrap();
                let rows = r.remove("drivers");
                let damaged = r.remove("drivers_damaged");
                assert_eq!(rows.is_none(), driver_too, "{change}: {rows:?}");
                assert_eq!(rows.is_none(), damaged == Some(json!(true)));
                let method = "paseo.swarm.mode.begin";
                w.h.approve("operator", method, &back).unwrap();
                let mut codes: Vec<_> = [
                    ("policy.get", &of),
                    ("message.list", &of),
                    ("paseo.swarm.mode.begin", &back),
                    (MODE, &of),
                ]
                .map(|(m, p)| w.ask("operator", m, p).code().map(str::to_owned))
                .into();
                if driver_too {
                    // Only this one asks for the rows: no driver could attach after it (#2773).
                    assert_eq!(codes[2].take().as_deref(), Some("corrupt_store"));
                }
                said.push((r.clone(), codes));
            }
            assert_eq!(said[0], said[1], "{change}");
            println!("{:?}", said[0].1);
        }
    }
}
