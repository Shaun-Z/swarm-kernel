//! The placement of a registered Swarm, and the intents of the migration extension that
//! name no session (H1-6 part 4, SPEC §15.8, §15.12). The core shows one opaque text, with
//! and without the `ext.paseo` echo; the pair stands beside it only with the echo. Both
//! store backends, without Paseo.

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_core::operator::gate_kind;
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

    /// `sha256:` and the hex SHA-256 of the canonical JSON of the pair, computed outside the
    /// kernel: `printf '{"project_ref":"p","workspace_ref":"w"}' | sha256sum`.
    const P_W: &str = "sha256:142c684d0c348d5bc55ab1eb1e6165cbf576b9e0e1b834c03218f6e330bc0594";
    const Q_W: &str = "sha256:e82fc2d5e7ef9720c08d5595db595532ffd92bcc909fc66cf3e06d322c2c3bc7";
    /// `ab` with `c`, and `a` with `bc`.
    const AB_C: &str = "sha256:10b8e498e4949501d7b64ff423f5c5f057ede6743b1b6582aff98da3df798522";
    const A_BC: &str = "sha256:cb51c47f3c4f85d2e293dbf06c08a117c75eaa1a3b6f9a35ff4d947cbabed003";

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

        /// A commit that creates `carol`, with `more` beside the plan.
        fn plan(&mut self, more: &Value) -> Value {
            let mut p = json!({"swarm_id": SWARM, "operation_id": self.op_id(),
                "digest": digest("dd"), "expected_revision": 1,
                "policy": policy(&["lead", "bob", "carol"]),
                "plan": [{"action": "create", "member_id": "carol", "binding_kind": "paseo",
                    "launch_digest": digest("bb"), "prompt_digest": digest("cc"),
                    "replay_key": "rk-carol"}]});
            let more = more.as_object().unwrap().clone();
            p.as_object_mut().unwrap().extend(more);
            p
        }

        fn intents(&mut self, echo: bool) -> Vec<Value> {
            let ask = json!({"swarm_id": SWARM});
            let all = self.done("operator", echo, "intent.list", &ask);
            all["intents"].as_array().unwrap().clone()
        }

        fn of(&mut self, echo: bool, kind: &str) -> Value {
            let all = self.intents(echo);
            all.iter().find(|i| i["kind"] == kind).unwrap().clone()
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

        fn move_to(&mut self, project: &str, workspace: &str, rebind: &[&str]) {
            let revision = self.status(true)["as_of"]["placement_revision"].clone();
            let rebind: Vec<Value> = rebind
                .iter()
                .map(|m| {
                    json!({"member_id": m, "expected_session": self.h.session_of(m).unwrap(),
                        "replay_key": format!("rk-move-{m}")})
                })
                .collect();
            let p = json!({"swarm_id": SWARM, "operation_id": self.op_id(),
                "expected_placement_revision": revision,
                "placement": {"project_ref": project, "workspace_ref": workspace},
                "rebind": rebind});
            self.done("operator", true, "paseo.placement.change", &p);
        }
    }

    fn error(r: &Response) -> String {
        assert!(r.ok().is_none(), "{r:?}");
        let body: Value = serde_json::from_slice(&r.raw).unwrap();
        body["error"].to_string()
    }

    fn pair(project: &str, workspace: &str) -> Value {
        json!({"project_ref": project, "workspace_ref": workspace})
    }

    /// Without a kind, or with the one that no driver can declare, nobody could ever lease
    /// the intent. The plan is refused whole, and the approval is still there.
    fn a_kind_is_required<S: FixtureStore>() {
        for (field, whole) in [
            (
                "publication",
                json!({"publication_digest": digest("ee"), "replay_key": "rk-x"}),
            ),
            (
                "workspace",
                json!({"project_ref": "p", "replay_key": "rk-x"}),
            ),
        ] {
            let mut w = World::<S>::new(None);
            for kind in [None, Some("none"), Some("No Kind")] {
                let mut whole = whole.clone();
                if let Some(kind) = kind {
                    whole["binding_kind"] = json!(kind);
                }
                let p = w.plan(&json!({field: whole}));
                // The approval of a request that nobody can make cannot even be written.
                let _ = w.h.approve("operator", "policy.commit", &p);
                let r = w.call("operator", true, "policy.commit", &p);
                assert!(error(&r).contains("invalid_params"), "{field} {kind:?}");
            }
            assert_eq!(w.intents(true), Vec::<Value>::new());
            assert_eq!(w.status(true)["as_of"]["policy_revision"], 1);
            let used = w.h.service.store().audit_details();
            let used = used.iter().filter(|a| a.0 == "operator.grant.consumed");
            assert_eq!(used.count(), 0);
        }
    }

    /// The extension's work goes to an attachment with the echo that declared its kind.
    fn who_leases<S: FixtureStore>() {
        for work in ["publish", "workspace", "rebind"] {
            for (echo, kinds) in [
                (false, json!(["other"])),
                (false, json!(["paseo"])),
                (true, json!(["other"])),
                (true, json!(["other", "paseo"])),
            ] {
                let mut w = World::<S>::new(Some(("p", "w")));
                match work {
                    "publish" => {
                        let p = w.plan(&json!({"publication": {"binding_kind": "paseo",
                            "publication_digest": digest("ee"), "replay_key": "rk-x"}}));
                        w.done("operator", true, "policy.commit", &p);
                    }
                    "workspace" => {
                        let p = w.plan(&json!({"workspace": {"binding_kind": "paseo",
                            "project_ref": "p", "replay_key": "rk-x"}}));
                        w.done("operator", true, "policy.commit", &p);
                    }
                    _ => w.move_to("q", "w", &["bob"]),
                }
                w.attach("driver", echo, &kinds);
                let got = w.leased("driver", echo);
                let gets = echo && kinds.as_array().unwrap().len() == 2;
                assert_eq!(
                    got.len(),
                    usize::from(gets),
                    "{work} {echo} {kinds}: {got:?}"
                );
                assert!(got.iter().all(|i| i["kind"] == work), "{got:?}");
            }
        }
    }

    /// Work that may have run stays with the driver that ran it, also when another one could
    /// do it.
    fn it_stays_with_its_driver<S: FixtureStore>() {
        let mut w = World::<S>::new(None);
        let p = w.plan(&json!({"publication": {"binding_kind": "paseo",
            "publication_digest": digest("ee"), "replay_key": "rk-x"}}));
        w.done("operator", true, "policy.commit", &p);
        w.attach("driver", true, &json!(["paseo"]));
        w.attach("driver2", true, &json!(["paseo"]));
        let first = w.leased("driver", true)[0].clone();
        let p = json!({"intent_id": first["intent_id"], "lease_epoch": first["lease_epoch"],
            "outcome": {"kind": "uncertain"}});
        w.done("driver", true, "driver.intent_report", &p);
        let p = json!({"intent_id": first["intent_id"], "action": "retry",
            "accept_duplicate": true, "operation_id": w.op_id()});
        w.done("operator", true, "intent.resolve", &p);
        assert_eq!(w.leased("driver2", true), Vec::<Value>::new());
        let again = w.leased("driver", true);
        assert_eq!(again[0]["intent_id"], first["intent_id"]);
    }

    /// The core shows the digest of the pair to everyone, and the pair beside it only with
    /// the echo. An intent keeps the placement of its issue.
    fn placement_of_the_issue<S: FixtureStore>() {
        let mut w = World::<S>::new(Some(("p", "w")));
        for echo in [false, true] {
            let r = w.status(echo)["record"].clone();
            assert_eq!(r["placement"], P_W, "{echo}: {r}");
            let beside = r.get("paseo_placement");
            assert_eq!(beside.cloned(), echo.then(|| pair("p", "w")));
        }
        let p = w.plan(&json!({}));
        w.done("operator", true, "policy.commit", &p);
        w.move_to("q", "w", &[]);
        let p = json!({"swarm_id": SWARM, "member_id": "bob", "operation_id": w.op_id(),
            "expected_session": w.h.session_of("bob").unwrap(), "replay_key": "rk-bob"});
        w.done("operator", true, "member.reset", &p);
        w.attach("driver", false, &json!(["paseo"]));
        let leased = w.leased("driver", false);
        for (kind, core, project) in [("create", P_W, "p"), ("reset", Q_W, "q")] {
            let shown = w.of(false, kind);
            assert_eq!(shown["placement"], core, "{shown}");
            assert!(shown.get("paseo_placement").is_none(), "{shown}");
            let whole = w.of(true, kind);
            assert_eq!(whole["placement"], core, "{whole}");
            assert_eq!(whole["paseo_placement"], pair(project, "w"), "{whole}");
            let mine = leased.iter().find(|i| i["kind"] == kind).unwrap();
            assert_eq!(mine["placement"], core, "{mine}");
            assert!(mine.get("paseo_placement").is_none(), "{mine}");
        }
        assert_eq!(w.status(false)["record"]["placement"], Q_W);
    }

    /// A Swarm without a placement, and an intent that was issued there.
    fn no_placement<S: FixtureStore>() {
        let mut w = World::<S>::new(None);
        let p = w.plan(&json!({}));
        w.done("operator", true, "policy.commit", &p);
        w.move_to("p", "w", &[]);
        for echo in [false, true] {
            let i = w.of(echo, "create");
            assert!(i.get("placement").is_none(), "{i}");
            assert!(i.get("paseo_placement").is_none(), "{i}");
        }
    }

    /// The opaque placement of a created Swarm is that of its intents too, for everyone.
    fn placement_of_a_created_swarm<S: FixtureStore>() {
        let on = json!({"origin": "created", "created_title": "t", "created_placement": "w-old",
            "authority": "kernel", "native_mode": "off"});
        let mut w = World::<S>::with(&on, "paseo");
        let p = json!({"swarm_id": SWARM, "member_id": "bob", "operation_id": w.op_id(),
            "expected_session": w.h.session_of("bob").unwrap(), "replay_key": "rk-bob"});
        w.done("operator", false, "member.reset", &p);
        for echo in [false, true] {
            let status = w.status(echo)["record"].clone();
            for shown in [status, w.of(echo, "reset")] {
                assert_eq!(shown["placement"], "w-old", "{shown}");
                assert!(shown.get("paseo_placement").is_none(), "{shown}");
            }
        }
        w.attach("driver", false, &json!(["paseo"]));
        assert_eq!(w.leased("driver", false)[0]["placement"], "w-old");
    }

    /// A `rebind` carries the pair that the Swarm moves to, and the kind of the session that
    /// it moves.
    fn a_rebind_names_where_to<S: FixtureStore>() {
        let on = json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1,
            "placement": pair("p", "w")});
        for kind in ["paseo", "other"] {
            let mut w = World::<S>::with(&on, kind);
            w.move_to("q", "w", &["bob"]);
            let wrong = if kind == "paseo" { "other" } else { "paseo" };
            w.attach("driver", true, &json!([wrong]));
            assert_eq!(w.leased("driver", true), Vec::<Value>::new());
            w.attach("driver", true, &json!([kind]));
            let got = w.leased("driver", true);
            assert_eq!((got.len(), &got[0]["kind"]), (1, &json!("rebind")));
            assert_eq!(got[0]["placement"], Q_W);
            assert_eq!(got[0]["paseo_placement"], pair("q", "w"));
        }
    }

    /// The `publish` of a plan waits for its `workspace` and then has the new pair. Work that
    /// does not wait for it keeps its own.
    fn only_what_waits_gets_it<S: FixtureStore>() {
        let mut w = World::<S>::new(Some(("p", "w")));
        let p = json!({"swarm_id": SWARM, "member_id": "bob", "operation_id": w.op_id(),
            "expected_session": w.h.session_of("bob").unwrap(), "replay_key": "rk-bob"});
        w.done("operator", true, "member.reset", &p);
        let p = w.plan(&json!({
            "workspace": {"binding_kind": "paseo", "project_ref": "q", "replay_key": "rk-x"},
            "publication": {"binding_kind": "paseo", "publication_digest": digest("ee"),
                "replay_key": "rk-y"}}));
        w.done("operator", true, "policy.commit", &p);
        let work = w.of(true, "workspace")["intent_id"].clone();
        assert_eq!(w.of(true, "publish")["depends_on"], json!([work]));
        // Driver 2 does the work of the plan; the session of `bob` is the other one's.
        w.attach("driver2", true, &json!(["paseo"]));
        let got = w.leased("driver2", true);
        assert_eq!((got.len(), &got[0]["intent_id"]), (1, &work), "{got:?}");
        let p = json!({"intent_id": work, "lease_epoch": got[0]["lease_epoch"],
            "outcome": {"kind": "done", "placement": pair("q", "w")}});
        w.done("driver2", true, "driver.intent_report", &p);
        assert_eq!(w.of(true, "publish")["placement"], Q_W);
        assert_eq!(w.of(true, "publish")["paseo_placement"], pair("q", "w"));
        assert_eq!(w.of(true, "reset")["placement"], P_W);
        assert_eq!(w.of(true, "reset")["paseo_placement"], pair("p", "w"));
        let got = w.leased("driver2", true);
        assert_eq!((got.len(), &got[0]["kind"]), (1, &json!("publish")));
    }

    /// Where the two references meet counts.
    fn the_split_counts<S: FixtureStore>() {
        for (project, workspace, core) in [("ab", "c", AB_C), ("a", "bc", A_BC)] {
            let mut w = World::<S>::new(Some((project, workspace)));
            assert_eq!(w.status(false)["record"]["placement"], core);
        }
        assert_ne!(AB_C, A_BC);
    }

    /// What waited for a `workspace` intent gets the pair that its driver reported.
    fn after_a_new_workspace<S: FixtureStore>() {
        let mut w = World::<S>::new(None);
        let p = w.plan(
            &json!({"workspace": {"binding_kind": "paseo", "project_ref": "p",
            "replay_key": "rk-x"}}),
        );
        w.done("operator", true, "policy.commit", &p);
        assert!(w.of(true, "create").get("placement").is_none());
        w.attach("driver", true, &json!(["paseo"]));
        let work = w.leased("driver", true)[0].clone();
        let p = json!({"intent_id": work["intent_id"], "lease_epoch": work["lease_epoch"],
            "outcome": {"kind": "done", "placement": pair("p", "w")}});
        w.done("driver", true, "driver.intent_report", &p);
        assert_eq!(w.of(false, "create")["placement"], P_W);
        assert_eq!(w.of(true, "create")["paseo_placement"], pair("p", "w"));
        assert_eq!(w.leased("driver", true)[0]["placement"], P_W);
        assert_eq!(w.status(false)["record"]["placement"], P_W);
    }

    /// A stored value that cannot be read, and what the core answers then. The answer is the
    /// same with and without the echo, and as for any other value of the row.
    #[test]
    fn an_unreadable_pair_does_not_say_so() {
        let long = "x".repeat(300);
        for (table, columns) in [
            (
                "paseo_intents",
                [
                    "placement_project",
                    "placement_workspace",
                    "publication_digest",
                ],
            ),
            (
                "paseo_swarms",
                ["placement_project", "placement_workspace", "mode_revision"],
            ),
        ] {
            let mut answers = Vec::new();
            for (n, column) in columns.into_iter().enumerate() {
                for value in ["'a b'", &format!("'{long}'"), "''"] {
                    if n == 2 && value != "'a b'" {
                        continue;
                    }
                    let value = match column {
                        "mode_revision" => "-1",
                        "publication_digest" => "x'00'",
                        _ => value,
                    };
                    for echo in [false, true] {
                        let mut w = World::<SqliteStore>::new(Some(("p", "w")));
                        let p = w.plan(&json!({}));
                        w.done("operator", true, "policy.commit", &p);
                        let file = w.h.service.store().dir().unwrap().join("ledger.sqlite3");
                        let sql = format!("UPDATE {table} SET {column} = {value}");
                        let db = Connection::open(file).unwrap();
                        db.execute_batch("PRAGMA ignore_check_constraints = 1")
                            .unwrap();
                        db.execute_batch(&sql).unwrap();
                        let method = if table == "paseo_intents" {
                            "intent.list"
                        } else {
                            "swarm.status"
                        };
                        let r = w.call("operator", echo, method, &json!({"swarm_id": SWARM}));
                        let said = error(&r);
                        for word in ["placement", "project", "workspace", "a b", "xx"] {
                            assert!(!said.contains(word), "{column} {value}: {said}");
                        }
                        answers.push(said);
                    }
                }
            }
            answers.dedup();
            assert_eq!(answers.len(), 1, "{table}: {answers:#?}");
        }
    }

    /// An intent and the Swarm keep their own placement in the ledger.
    #[test]
    fn a_restart_keeps_both() {
        let mut w = World::<SqliteStore>::new(Some(("p", "w")));
        let p = w.plan(&json!({}));
        w.done("operator", true, "policy.commit", &p);
        w.move_to("q", "w", &[]);
        let mut w = World {
            h: w.h.restart().unwrap(),
            next: w.next,
        };
        assert_eq!(w.of(false, "create")["placement"], P_W);
        assert_eq!(w.of(true, "create")["paseo_placement"], pair("p", "w"));
        assert_eq!(w.status(false)["record"]["placement"], Q_W);
    }

    on_both_stores!(a_kind_is_required who_leases it_stays_with_its_driver placement_of_the_issue no_placement
        the_split_counts after_a_new_workspace placement_of_a_created_swarm
        a_rebind_names_where_to only_what_waits_gets_it);
}
