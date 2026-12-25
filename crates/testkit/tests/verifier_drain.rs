//! H1-6 part 4 (verifier): `session.open` while a switch is open, and a `rebind` of a
//! pull-only session (SPEC §14.2, §15.4, §15.12; rulings #1180), and the kind that a plan
//! names. Both store backends,
//! without Paseo.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_core::operator::gate_kind;
    use swarm_kernel_core::traits::Clock as _;
    use swarm_kernel_proto::handshake::Version;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, Response, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV2: &str = "drv_1123456789ABCDEFGHJKMNPQRS";

    macro_rules! on_both_stores {
        ($($name:ident)*) => {$(
            mod $name {
                #[test]
                fn memory() {
                    super::$name::<super::MemoryStore>();
                }
                #[test]
                fn sqlite() {
                    super::$name::<super::SqliteStore>();
                }
            }
        )*};
    }

    fn digest(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    fn policy(members: &[&str]) -> Value {
        let members: Vec<Value> = members
            .iter()
            .map(|m| json!({"member_id": m, "role_id": "boss", "pool": "p1"}))
            .collect();
        json!({"format": 2, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "boss",
                "grants": [{"capability": "team.message", "scope": "*"}]}],
            "members": members, "concurrency": {"pools": {"p1": 8}, "expiry_minutes": 30}})
    }

    struct World<S: FixtureStore> {
        h: Harness<S>,
        next: u32,
    }

    impl<S: FixtureStore> World<S> {
        /// A registered Swarm that the kernel decides about, at `placement`, with a session
        /// of `lead` and `bob`.
        fn new(placement: Option<(&str, &str)>) -> Self {
            let mut on = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
            if let Some((project, workspace)) = placement {
                on["placement"] = json!({"project_ref": project, "workspace_ref": workspace});
            }
            Self::with(&on, "paseo")
        }

        /// The Swarm of the fixture `on`, whose sessions have the `kind`.
        fn with(on: &Value, kind: &str) -> Self {
            let driver = |id: &str| {
                json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["lifecycle", "ext.paseo"]})
            };
            let session = |n: u32, member: &str| {
                json!({"session_id": format!("sess_{n}123456789ABCDEFGHJKMNPQRS"),
                    "member_id": member, "driver_id": DRV, "epoch": 1,
                    "binding": {"kind": kind, "handle": member}})
            };
            let launch = |member: &str| {
                json!({"member_id": member, "binding_kind": kind,
                    "launch_digest": digest("bb"), "prompt_digest": digest("cc")})
            };
            let h = authority_harness::<S>(&json!({
                "clock": {"now_utc_ms": 1_700_000_000_000_u64},
                "policy": policy(&["lead", "bob"]),
                "authority": {SWARM: on},
                "principals": {
                    "operator": {"kind": "operator", "id": OP, "scopes": [SWARM],
                        "capabilities": ["ext.paseo"]},
                    "driver": driver(DRV), "driver2": driver(DRV2)},
                "sessions": [session(0, "lead"), session(1, "bob")],
                "launches": [launch("lead"), launch("bob")],
                "passphrases": ["operator"],
                "grants": []}))
            .unwrap();
            Self { h, next: 0 }
        }

        fn op_id(&mut self) -> String {
            self.next = self.next.checked_add(1).unwrap();
            format!("op-{}", self.next)
        }

        fn call(&mut self, who: &str, echo: bool, method: &str, p: &Value) -> Response {
            let connection = match (who, echo) {
                ("driver2", true) => 5,
                ("driver2", false) => 6,
                (_, true) => 3,
                (_, false) => 4,
            };
            let connection = ConnectionId(connection);
            let c = self.h.caller(who).unwrap().on(connection);
            let c = c.at(Version::V0_3).with_extension(echo);
            self.h.call(&c, method, p)
        }

        /// A call that has to work: its result.
        fn done(&mut self, who: &str, echo: bool, method: &str, p: &Value) -> Value {
            if who == "operator" && gate_kind(method).is_some() {
                self.h.approve(who, method, p).unwrap();
            }
            let r = self.call(who, echo, method, p);
            let whole = r.ok().cloned();
            Value::Object(whole.unwrap_or_else(|| panic!("{method} {p}: {r:?}")))
        }

        fn attach(&mut self, who: &str, echo: bool, kinds: &Value) {
            let mut p = json!({"swarm_id": SWARM, "binding_kinds": kinds,
                "worker_generation": self.next.checked_add(1).unwrap()});
            p["operation_id"] = json!(self.op_id());
            self.done(who, echo, "driver.attach", &p);
        }

        fn intents(&mut self, echo: bool) -> Vec<Value> {
            let ask = json!({"swarm_id": SWARM});
            let all = self.done("operator", echo, "intent.list", &ask);
            all["intents"].as_array().unwrap().clone()
        }

        fn leased(&mut self, who: &str, echo: bool) -> Vec<Value> {
            let ask = json!({"swarm_id": SWARM});
            let r = self.done(who, echo, "driver.intents", &ask);
            r["intents"].as_array().unwrap().clone()
        }

        fn status(&mut self, echo: bool) -> Value {
            self.done(
                "operator",
                echo,
                "swarm.status",
                &json!({"swarm_id": SWARM}),
            )
        }
    }

    /// Code and reason of a refusal.
    fn refused(r: &Response) -> (String, String) {
        assert!(r.ok().is_none(), "{r:?}");
        let body: Value = serde_json::from_slice(&r.raw).unwrap();
        let word = |v: &Value| v.as_str().unwrap_or("none").to_owned();
        let e = &body["error"];
        (word(&e["code"]), word(&e["data"]["reason"]))
    }

    fn conflict(reason: &str) -> (String, String) {
        ("conflict".to_owned(), reason.to_owned())
    }

    impl<S: FixtureStore> World<S> {
        fn at_home() -> Self {
            let mut w = Self::new(Some(("p", "w")));
            w.attach("driver", true, &json!(["paseo"]));
            w
        }

        /// A new approval, then the call.
        fn gated(&mut self, method: &str, p: &Value) -> Response {
            self.h.approve("operator", method, p).unwrap();
            self.call("operator", true, method, p)
        }

        fn open(&mut self, member: &str) -> Value {
            let session = self.h.session_of(member).unwrap();
            json!({"swarm_id": SWARM, "member_id": member, "expected_session": session,
                "operation_id": self.op_id()})
        }

        fn move_of(&mut self, members: &[&str]) -> Value {
            let revision = self.status(true)["as_of"]["placement_revision"].clone();
            let rebind: Vec<Value> = members
                .iter()
                .map(|m| {
                    json!({"member_id": m, "expected_session": self.h.session_of(m).unwrap(),
                        "replay_key": format!("rk-move-{m}")})
                })
                .collect();
            json!({"swarm_id": SWARM, "operation_id": self.op_id(),
                "expected_placement_revision": revision,
                "placement": {"project_ref": "q", "workspace_ref": "w"}, "rebind": rebind})
        }

        fn begin_native(&mut self) -> Value {
            let record = self.h.service.store().authority(&self.h.swarm);
            let lineage = record.unwrap().unwrap().lineage_revision;
            let of = self.status(true)["as_of"].clone();
            let now = self.h.clock.wall().0;
            let p = json!({"swarm_id": SWARM, "operation_id": self.op_id(), "to": "native",
                "native_mode": "off", "expected_mode_revision": of["mode_revision"],
                "expected_policy_revision": of["policy_revision"],
                "expected_lineage_revision": lineage,
                "expected_placement_revision": of["placement_revision"],
                "expected_driver_epoch": of["driver_epoch"], "drain_timeout_ms": 60_000,
                "host": {"control_revision": 1, "worker_ref": "w",
                    "barrier": {"closed_at_ms": now, "workers_quiesced": true}}});
            self.done("operator", true, "paseo.swarm.mode.begin", &p)["transition_id"].clone()
        }

        fn consumed(&self) -> usize {
            let all = self.h.service.store().audit_details();
            all.iter()
                .filter(|a| a.0 == "operator.grant.consumed")
                .count()
        }

        /// All that an open could change.
        fn state(&mut self) -> Value {
            let of = self.status(true);
            let sessions = ["lead", "bob"].map(|m| self.h.session_of(m).unwrap());
            json!({"sessions": sessions,
                "intents": self.intents(true), "as_of": of["as_of"], "members": of["members"]})
        }
    }

    /// While a switch is open, `session.open` takes no member from its driver: refused, with
    /// nothing written but the spent approval. A repeat of an open from before the switch
    /// still gets its result, and without the echo the answer stays `forbidden`.
    fn no_open_while_a_switch_is_open<S: FixtureStore>() {
        let mut w = World::<S>::at_home();
        let before = w.open("lead");
        let first = w.done("operator", true, "session.open", &before);
        let id = w.begin_native();
        let was = w.state();
        let spent = w.consumed();

        let p = w.open("bob");
        assert_eq!(
            refused(&w.call("operator", false, "session.open", &p)),
            ("forbidden".to_owned(), "none".to_owned())
        );
        assert_eq!(w.consumed(), spent);
        let r = w.gated("session.open", &p);
        assert_eq!(refused(&r), conflict("transition_in_progress"));
        assert!(r.events.is_empty(), "{:?}", r.events);
        assert_eq!(w.consumed(), spent.checked_add(1).unwrap());
        assert_eq!(w.state(), was);
        // Nor against an expected session that is wrong: the switch is looked at first.
        let mut wrong = w.open("bob");
        wrong["expected_session"] = Value::Null;
        let r = w.gated("session.open", &wrong);
        assert_eq!(refused(&r), conflict("transition_in_progress"));
        assert_eq!(w.state(), was);

        let again = w.call("operator", true, "session.open", &before);
        let again = again.ok().expect("the repeat").clone();
        assert_eq!(again["session"], first["session"]);

        // After the abort the same call works with a new approval.
        let abort = json!({"transition_id": id, "reason": "r", "operation_id": w.op_id()});
        w.done("operator", true, "paseo.swarm.mode.abort", &abort);
        assert_eq!(w.state()["sessions"], was["sessions"]);
        w.done("operator", true, "session.open", &p);
        assert_ne!(w.state()["sessions"][1], was["sessions"][1]);
        let archives = w.intents(true);
        let of_bob = |i: &&Value| i["kind"] == "archive" && i["member_id"] == "bob";
        assert_eq!(archives.iter().filter(of_bob).count(), 1, "{archives:?}");
    }

    /// Nobody could ever lease the `rebind` of a session without a driver. The whole move is
    /// refused, also when another member of it could follow, and nothing is written.
    fn no_rebind_of_a_pull_only_session<S: FixtureStore>() {
        for members in [&["bob"][..], &["lead", "bob"], &["bob", "lead"]] {
            let mut w = World::<S>::at_home();
            let p = w.open("bob");
            w.done("operator", true, "session.open", &p);
            let was = w.state();
            let placement = w.status(true)["record"].clone();
            let p = w.move_of(members);
            let r = w.gated("paseo.placement.change", &p);
            assert_eq!(refused(&r), conflict("kind_change_gated"), "{members:?}");
            assert_eq!(w.state(), was, "{members:?}");
            assert_eq!(w.status(true)["record"], placement);
            assert_eq!(
                w.leased("driver", true)
                    .iter()
                    .filter(|i| i["kind"] == "rebind")
                    .count(),
                0
            );
            // Without that member the move works, and the member is not busy.
            let p = w.move_of(&["lead"]);
            w.done("operator", true, "paseo.placement.change", &p);
            let p = w.open("bob");
            w.done("operator", true, "session.open", &p);
        }
    }

    /// The kind of the extension's work is the one that the plan names, whatever it is: no
    /// kind is built in.
    fn the_plan_names_the_kind<S: FixtureStore>() {
        for (field, kind) in [("publication", "publish"), ("workspace", "workspace")] {
            for (named, declared) in [("other", "paseo"), ("paseo", "other")] {
                let mut w = World::<S>::new(Some(("p", "w")));
                let mut part = json!({"binding_kind": named, "replay_key": "rk-x"});
                if field == "publication" {
                    part["publication_digest"] = json!(digest("ee"));
                } else {
                    part["project_ref"] = json!("p");
                }
                let p = json!({"swarm_id": SWARM, "operation_id": w.op_id(),
                    "digest": digest("dd"), "expected_revision": 1,
                    "policy": policy(&["lead", "bob"]), "plan": [], field: part});
                w.done("operator", true, "policy.commit", &p);
                w.attach("driver", true, &json!([declared]));
                assert_eq!(
                    w.leased("driver", true),
                    Vec::<Value>::new(),
                    "{field} {named}"
                );
                w.attach("driver2", true, &json!([named]));
                let got = w.leased("driver2", true);
                assert_eq!(got.len(), 1, "{field} {named}");
                assert_eq!(got[0]["kind"], kind);
            }
        }
    }

    on_both_stores!(no_open_while_a_switch_is_open no_rebind_of_a_pull_only_session
        the_plan_names_the_kind);
}
