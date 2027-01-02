//! SPEC-ONE-TEXT-2 and -3 (verifier): lists of the specification against the answers of the
//! kernel: what a driver may do only on its attached connection (§14.2), what a `native` Swarm
//! refuses (§14.2 of both files), and what an operator needs an approval for and what uses one
//! up (§12.4). No method is left out by name: one that a list does not have is asked for. Beside
//! them what the text says in a sentence of its own: the methods that name no Swarm, and a
//! requeue (§8).

const SPEC: &str = include_str!("../../../protocol/SPEC.md");
const EXT: &str = include_str!("../../../protocol/EXT-PASEO.md");

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use serde_json::{Value, json};
    use swarm_kernel_core::authority::{
        Authority, AuthorityRecord, CreatedRegistration, SwarmOrigin,
    };
    use swarm_kernel_core::ids::SwarmId;
    use swarm_kernel_core::operator::{gate_kind, needs_grant};
    use swarm_kernel_core::traits::{AuthorityStore, WallMs};
    use swarm_kernel_proto::envelope::Method;
    use swarm_kernel_proto::handshake::ClientRole;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, Response, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    use super::{EXT, SPEC};

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const OBS: &str = "obs_0123456789ABCDEFGHJKMNPQRS";
    const WINDOW: &str = "win_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    /// A Swarm with authority `kernel` in which the driver has a message and an intent.
    struct World {
        h: Harness<MemoryStore>,
        ops: u32,
        delivery: String,
        /// An intent that the driver leased, and one that nobody leased.
        intent: String,
        never_leased: String,
    }

    /// The code of an error and its reason; nothing for a result.
    fn reason(r: &Response) -> (String, String) {
        let v: Value = serde_json::from_slice(&r.raw).expect("json");
        let get = |v: &Value| v.as_str().unwrap_or_default().to_owned();
        (get(&v["error"]["code"]), get(&v["error"]["data"]["reason"]))
    }

    fn id(v: &Value) -> String {
        v.as_str().expect("an ID").to_owned()
    }

    impl World {
        fn new() -> Self {
            let member = |m| json!({"member_id": m, "role_id": "boss", "pool": "p"});
            let session =
                |m, s| json!({"session_id": s, "member_id": m, "driver_id": DRV, "epoch": 1});
            let f = json!({
                "clock": {"now_utc_ms": NOW},
                "policy": {"format": 2,
                    "roles": [{"role_id": "boss", "grants": [
                        {"capability": "team.message", "scope": "*"},
                        {"capability": "swarm.spawn"}]}],
                    "members": [member("alice"), member("bob")],
                    "spawn_policy": {"auto_approve": true, "max_generated_members": 4,
                        "max_depth": 2, "allowed_pools": ["p"]},
                    "concurrency": {"pools": {"p": 32}, "expiry_minutes": 30}},
                "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                    "mode_revision": 1}},
                "principals": {
                    "operator": {"kind": "operator", "id": OP, "scopes": [SWARM],
                        "capabilities": ["availability", "ext.paseo"]},
                    "core": {"kind": "operator", "id": OP, "scopes": [SWARM],
                        "capabilities": ["availability"]},
                    "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                        "capabilities": ["ack", "lifecycle", "availability", "ext.paseo"]}},
                "passphrases": ["operator"],
                "sessions": [session("alice", ALICE), session("bob", BOB)],
            });
            let mut w = Self {
                h: authority_harness::<MemoryStore>(&f).expect("harness"),
                ops: 0,
                delivery: String::new(),
                intent: String::new(),
                never_leased: String::new(),
            };
            for method in ["driver.attach", "message.send", "member.spawn"] {
                let p = w.valid("driver", method);
                w.done(1, method, &p);
            }
            let all = w.done(1, "driver.lease", &json!({"max": 16}));
            w.delivery = id(&all["leases"][0]["delivery_id"]);
            let all = w.done(1, "driver.intents", &json!({"swarm_id": SWARM}));
            w.intent = id(&all["intents"][0]["intent_id"]);
            let mut p = w.valid("driver", "member.spawn");
            p["member_id"] = json!("kid-2");
            p["replay_key"] = json!("k-3");
            w.done(1, "member.spawn", &p);
            let all = w.h.service.store().all_intents(&w.h.swarm).expect("read");
            let ids = all.iter().map(|i| i.intent_id.to_string());
            let new: Vec<_> = ids.filter(|id| *id != w.intent).collect();
            w.never_leased = new.concat();
            // Mail that waits: whoever may lease gets it.
            let p = w.valid("driver", "message.send");
            w.done(1, "message.send", &p);
            w
        }

        /// The same with the authority as a row of §12.4 calls it.
        fn of(name: &str) -> Self {
            Self::new().becomes(name)
        }

        fn becomes(self, name: &str) -> Self {
            let mut w = self;
            let revision = match name {
                "`kernel`" => return w,
                "Managed `native`" => 3,
                "Never-switched `native`" => 0,
                other => panic!("{other}"),
            };
            let row = w.h.service.store().authority(&w.h.swarm).expect("read");
            let mut row = row.expect("a row");
            row.authority = Authority::Native;
            row.ext.mode_revision = revision;
            FixtureStore::seed_authority(w.h.service.store_mut(), row).expect("seed");
            w
        }

        fn ask(&mut self, who: &str, connection: u64, method: &str, p: &Value) -> Response {
            let c = match who {
                "core driver" => self.h.caller("driver").map(|c| c.with_extension(false)),
                _ => self.h.caller(who),
            }
            .expect("caller");
            self.h.call(&c.on(ConnectionId(connection)), method, p)
        }

        /// The driver has handed the first message over, so nothing but the connection and the
        /// Swarm holds the next one back.
        fn with_free_mail() -> Self {
            let mut w = Self::new();
            let p = w.valid("driver", "driver.report");
            w.done(1, "driver.report", &p);
            w
        }

        /// The reason of the error that `who` gets, or its code when it has no reason.
        fn why(&mut self, who: &str, connection: u64, method: &str, p: &Value) -> String {
            let (code, reason) = reason(&self.ask(who, connection, method, p));
            if reason.is_empty() { code } else { reason }
        }

        /// The answers of `driver.intent_report` for the two intents.
        fn reports(&mut self, connection: u64) -> [String; 2] {
            [self.intent.clone(), self.never_leased.clone()].map(|it| {
                let p = json!({"intent_id": it, "lease_epoch": 1,
                    "outcome": {"kind": "uncertain"}});
                self.why("driver", connection, "driver.intent_report", &p)
            })
        }

        /// `attached` and `attach_epoch` of the driver's row in `swarm.status`.
        fn row(&mut self, connection: u64) -> (bool, Value) {
            let status = self.done(connection, "swarm.status", &json!({"swarm_id": SWARM}));
            let row = &status["drivers"][0];
            assert_eq!(row["driver_id"], json!(DRV), "{status}");
            let attached = row["attached"].as_bool().expect("a bool");
            (attached, row["attach_epoch"].clone())
        }

        /// How many sessions `driver.reconcile` calls stale when the driver sends one, and when
        /// it sends none.
        fn stale(&mut self, connection: u64) -> [usize; 2] {
            let one = self.valid("driver", "driver.reconcile");
            [one, json!({"sessions": [], "deliveries": []})].map(|p| {
                let r = self.done(connection, "driver.reconcile", &p);
                r["stale_sessions"].as_array().expect("a list").len()
            })
        }

        /// How many deliveries `driver.lease` gives.
        fn leases(&mut self, connection: u64) -> usize {
            let all = self.done(connection, "driver.lease", &json!({"max": 16}));
            all["leases"].as_array().expect("a list").len()
        }

        fn done(&mut self, connection: u64, method: &str, p: &Value) -> Value {
            let r = self.ask("driver", connection, method, p);
            let r = r.ok().unwrap_or_else(|| panic!("{method}: {r:?}"));
            Value::Object(r.clone())
        }

        /// Params with which `who` can call the method. They name what there is.
        fn valid(&mut self, who: &str, method: &str) -> Value {
            self.ops = self.ops.saturating_add(1);
            let op = format!("op-{}", self.ops);
            let sw = json!(SWARM);
            let alice = json!({"session_id": ALICE, "epoch": 1});
            let digest = format!("sha256:{}", "aa".repeat(32));
            let message = json!({"swarm_id": sw, "origin_node": self.h.node.to_string(),
                "origin_seq": 1});
            let driver = who.ends_with("driver");
            match method {
                "swarm.create" => json!({"operation_id": op,
                    "registration": {"locator": "l", "team_id": "t"},
                    "policy": {"format": 2, "roles": [{"role_id": "r"}],
                        "members": [{"member_id": "m", "role_id": "r"}],
                        "concurrency": {"pools": {}, "expiry_minutes": 30}}}),
                "swarm.list" => json!({}),
                "swarm.status" | "lineage.get" | "member.proposals" | "intent.list"
                | "approval.list" | "audit.list" | "credential.list" | "policy.get"
                | "driver.intents" => json!({"swarm_id": sw}),
                "policy.commit" => json!({"swarm_id": sw, "operation_id": op,
                    "expected_revision": 1, "digest": digest,
                    "policy": {"format": 2, "roles": [{"role_id": "boss"}],
                        "members": [{"member_id": "alice", "role_id": "boss"}],
                        "concurrency": {"pools": {}, "expiry_minutes": 30}}}),
                "operation.lookup" => json!({"method": "session.bind", "operation_id": "none"}),
                "driver.attach" => json!({"swarm_id": sw, "worker_generation": 1,
                    "binding_kinds": ["paseo"], "operation_id": op}),
                "driver.detach" => json!({"swarm_id": sw, "end_sessions": false,
                    "operation_id": op}),
                "driver.lease" => json!({"max": 16}),
                "driver.report" => json!({"delivery_id": self.delivery, "lease_epoch": 1,
                    "outcome": {"kind": "handed_off"}}),
                "driver.reconcile" => json!({"sessions": [{"session": alice, "state": "running"}],
                    "deliveries": []}),
                "driver.occupancy" => json!({"sessions": [
                    {"session": alice, "state": "running"}]}),
                "driver.availability" => json!({"swarm_id": sw, "session": alice,
                    "state": "unavailable", "reason": "signed_out", "report_id": op}),
                "driver.intent_report" => json!({"intent_id": self.intent, "lease_epoch": 1,
                    "outcome": {"kind": "uncertain"}}),
                "session.bind" => json!({"swarm_id": sw, "member_id": "kid",
                    "binding": {"kind": "paseo", "handle": "x"}, "intent_id": self.intent,
                    "operation_id": op}),
                "session.open" => json!({"swarm_id": sw, "member_id": "alice",
                    "expected_session": alice, "operation_id": op}),
                "session.end" => json!({"swarm_id": sw, "session": alice, "reason": "lost",
                    "operation_id": op}),
                "session.credential.issue" if driver => json!({"swarm_id": sw, "session": alice}),
                "session.credential.issue" => json!({"swarm_id": sw, "session": alice,
                    "operation_id": op}),
                "session.credential.revoke" => json!({"swarm_id": sw,
                    "credential_id": "cred_0123456789ABCDEFGHJKMNPQRS"}),
                "message.send" => json!({"swarm_id": sw, "from": alice, "to": "bob",
                    "thread_id": "t", "summary": "s", "body": "x", "idempotency_key": op}),
                "message.get" if driver => json!({"message_id": message, "viewer": alice}),
                "message.get" => json!({"message_id": message}),
                "message.list" if driver => json!({"swarm_id": sw, "viewer": alice}),
                "message.list" => json!({"swarm_id": sw}),
                "delivery.resolve" => json!({"swarm_id": sw, "delivery_id": self.delivery,
                    "action": "abandon", "operation_id": op}),
                "member.spawn" => json!({"swarm_id": sw, "parent": alice, "member_id": "kid",
                    "binding_kind": "paseo", "pool": "p", "grants": [], "request_digest": digest,
                    "launch_digest": digest, "prompt_digest": digest, "replay_key": "k",
                    "operation_id": op}),
                "member.approve" => json!({"swarm_id": sw,
                    "proposal_id": "prop_0123456789ABCDEFGHJKMNPQRS",
                    "proposal_digest": digest, "operation_id": op}),
                "member.reject" => json!({"swarm_id": sw,
                    "proposal_id": "prop_0123456789ABCDEFGHJKMNPQRS", "operation_id": op}),
                "member.terminate" if driver => json!({"swarm_id": sw, "scope": "one",
                    "actor": alice, "target_member_id": "bob", "operation_id": op}),
                "member.terminate" => json!({"swarm_id": sw, "scope": "stop_all",
                    "operation_id": op}),
                "member.reset" => json!({"swarm_id": sw, "member_id": "alice",
                    "expected_session": alice, "replay_key": "k-2",
                    "operation_id": op}),
                "member.release" => json!({"swarm_id": sw, "member_id": "alice",
                    "operation_id": op}),
                "intent.resolve" => json!({"intent_id": self.intent, "action": "abandon",
                    "operation_id": op}),
                "capability.check" => json!({"swarm_id": sw, "actor": alice,
                    "capability": "web.search", "purpose": "p"}),
                "paseo.placement.change" => json!({"swarm_id": sw, "operation_id": op,
                    "expected_placement_revision": 0,
                    "placement": {"project_ref": "p", "workspace_ref": "w"}, "rebind": []}),
                "paseo.shadow.windows" | "paseo.shadow.report" | "paseo.shadow.stages" => {
                    json!({"swarm_id": sw})
                }
                "paseo.shadow.window.open" => json!({"swarm_id": sw, "observer": OBS,
                    "operation_id": op, "policy_revision": 1, "control_revision": 0,
                    "mode_revision": 0, "trust": {"host": "sandboxed",
                        "operator_approved_baseline": true, "members_sandboxed": true}}),
                "paseo.shadow.window.close" => json!({"window_id": WINDOW, "operation_id": op,
                    "reason": "r"}),
                "paseo.shadow.window.discard" => json!({"window_id": WINDOW,
                    "operation_id": op}),
                other => panic!("no params for {other}"),
            }
        }
    }

    /// The methods of the core that `role` may call.
    fn methods(role: ClientRole) -> Vec<&'static str> {
        let all = Method::ALL.into_iter();
        let all = all.filter(|m| !m.is_extension() && m.allowed(role));
        all.map(Method::as_str).collect()
    }

    /// The methods that `text` names between two of its phrases; `member.*` is all of these.
    fn named(text: &'static str, from: &str, to: &str) -> BTreeSet<&'static str> {
        let (_, part) = text.split_once(from).expect("the start");
        let (part, _) = part.split_once(to).expect("the end");
        let words: Vec<&str> = codes(part);
        let all = Method::ALL.into_iter().map(Method::as_str);
        all.filter(|m| {
            let family = m.starts_with("member.") && words.contains(&"member.*");
            family || words.contains(m)
        })
        .collect()
    }

    /// The methods of `role` that get `conflict` with the reason `why`, each in a new world. An
    /// operator has the approval for exactly this call.
    fn refused(who: &str, why: &str, world: impl Fn() -> World) -> BTreeSet<&'static str> {
        let role = match who {
            "driver" | "core driver" => ClientRole::Driver,
            _ => ClientRole::Operator,
        };
        let get = |method: &&'static str| {
            let mut w = world();
            let p = w.valid(who, method);
            if role == ClientRole::Operator && gate_kind(method).is_some() {
                w.h.approve(who, method, &p).expect("approve");
            }
            let r = w.ask(who, 2, method, &p);
            let (code, reason) = reason(&r);
            assert_ne!(code, "invalid_params", "{method}: {r:?}");
            assert_ne!(reason, "approval_required", "{method}: {r:?}");
            code == "conflict" && reason == why
        };
        methods(role).into_iter().filter(get).collect()
    }

    /// The cells of the table of `file` below the line that holds `header`.
    fn table(file: &'static str, header: &str) -> Vec<Vec<&'static str>> {
        let mut parts = file.split(header);
        let rows = parts.nth(1).expect("the table is there");
        assert!(parts.next().is_none(), "one table has the head {header}");
        rows.lines()
            .skip(2)
            .map(str::trim)
            .take_while(|l| l.starts_with('|'))
            .map(|l| l.trim_matches('|').split('|').map(str::trim).collect())
            .collect()
    }

    /// The code words of a text.
    fn codes(text: &str) -> Vec<&str> {
        text.split('`').skip(1).step_by(2).collect()
    }

    /// `text` without what stands in brackets.
    fn outside(text: &str) -> String {
        let mut depth = 0_u32;
        let mut out = String::new();
        for c in text.chars() {
            match c {
                '(' => depth = depth.saturating_add(1),
                ')' => depth = depth.saturating_sub(1),
                _ if depth == 0 => out.push(c),
                _ => {}
            }
        }
        out
    }

    fn records() -> [(&'static str, AuthorityRecord); 4] {
        let swarm: SwarmId = "swarm_0123456789ABCDEFGHJKMNPQRS".parse().unwrap();
        let created = AuthorityRecord::created(swarm, WallMs(1), CreatedRegistration::default());
        let mut native = AuthorityRecord::registered(swarm, WallMs(1), None);
        native.origin = SwarmOrigin::Registered;
        let mut kernel = native.clone();
        kernel.authority = Authority::Kernel;
        kernel.ext.mode_revision = 1;
        let mut managed = native.clone();
        managed.ext.mode_revision = 2;
        [
            ("`kernel`", created),
            ("`kernel`", kernel),
            ("Managed `native`", managed),
            ("Never-switched `native`", native),
        ]
    }

    /// The methods of a cell, with the names that they have on the wire.
    fn wired(cell: &str) -> BTreeSet<&'static str> {
        let text = outside(cell);
        codes(&text)
            .into_iter()
            .filter(|w| w.contains('.'))
            .map(|w| {
                let of = |m: &Method| m.as_str() == w || m.as_str() == format!("paseo.{w}");
                let method = Method::ALL.into_iter().find(of);
                method.unwrap_or_else(|| panic!("no method {w}")).as_str()
            })
            .collect()
    }

    /// The two tables of §12.4 name what an operator needs an approval for, by the authority
    /// of the Swarm and with or without a passphrase.
    #[test]
    fn the_tables_of_approvals_are_what_the_kernel_gates() {
        let head = "| Swarm authority (§14.2) | Gated methods | Applies to |";
        // (authority, method) → every operator, or only one with a passphrase.
        let mut said: BTreeMap<(&str, &str), bool> = BTreeMap::new();
        for row in table(SPEC, head).into_iter().chain(table(EXT, head)) {
            let every = !row[2].starts_with("Only operators that have a passphrase");
            assert!(!every || row[2].starts_with("Every operator") || row[2] == "As for `kernel`");
            let authorities: &[&str] = match outside(row[0]).trim() {
                "None yet" => &["none"],
                "Any" => &["`kernel`", "Managed `native`", "Never-switched `native`"],
                "`kernel`" => &["`kernel`"],
                "`native`" => &["Managed `native`", "Never-switched `native`"],
                "Managed `native`" => &["Managed `native`"],
                "Never-switched `native`" => &["Never-switched `native`"],
                other => panic!("{other}"),
            };
            for a in authorities {
                for method in wired(row[1]) {
                    assert!(said.insert((a, method), every).is_none(), "{a} {method}");
                }
            }
        }
        assert_eq!(said.remove(&("none", "swarm.create")), Some(true));
        assert!(needs_grant("swarm.create", None, false));
        // A new Swarm of the extension stands in the row of the Swarms that it makes.
        let register = said.remove(&("Never-switched `native`", "paseo.swarm.register"));
        assert_eq!(register, Some(false));
        assert!(needs_grant("paseo.swarm.register", None, true));
        assert!(!needs_grant("paseo.swarm.register", None, false));
        // "The shadow methods as for never-switched `native`."
        let shadow: Vec<&str> = said
            .keys()
            .filter(|(a, m)| *a == "Never-switched `native`" && m.starts_with("paseo.shadow."))
            .map(|(_, m)| *m)
            .collect();
        assert_eq!(shadow.len(), 6);
        for m in shadow {
            assert!(said.insert(("Managed `native`", m), false).is_none());
        }

        let mut unlisted = BTreeSet::new();
        for (name, record) in records() {
            for method in Method::ALL.map(Method::as_str) {
                if ["swarm.create", "paseo.swarm.register"].contains(&method) {
                    continue;
                }
                let every = needs_grant(method, Some(&record), false);
                let some = needs_grant(method, Some(&record), true);
                assert!(
                    some || !every,
                    "{method}: a passphrase takes no approval away"
                );
                let is = some.then_some(every);
                let row = said.get(&(name, method)).copied();
                if row.is_none() && some {
                    // Then the kernel has to say no before it asks for one.
                    unlisted.insert((name, method));
                    continue;
                }
                assert_eq!(row, is, "{method} on {name}");
            }
        }
        let asked: Vec<_> = unlisted
            .into_iter()
            .filter(|(name, method)| {
                let mut w = World::of(name);
                let p = w.valid("operator", method);
                let r = w.ask("operator", 2, method, &p);
                assert!(r.ok().is_none(), "{method} on {name}: {r:?}");
                reason(&r).1 == "approval_required"
            })
            .collect();
        assert_eq!(asked, [], "it asks for an approval, and no row says so");
        let named: BTreeSet<&str> = said.keys().map(|(_, m)| *m).collect();
        let gated: BTreeSet<&str> = Method::ALL
            .map(Method::as_str)
            .into_iter()
            .filter(|m| gate_kind(m).is_some())
            .filter(|m| !["swarm.create", "paseo.swarm.register"].contains(m))
            .collect();
        assert_eq!(named, gated);
    }

    /// §14.2 "Attached-only methods": exactly these get `not_attached` on a connection that
    /// never attached, and `attachment_revoked` on one that another has superseded.
    #[test]
    fn the_list_of_attached_only_methods_is_what_needs_an_attachment() {
        let said = named(
            SPEC,
            "**Attached-only methods.**",
            "On any other connection",
        );
        assert_eq!(refused("driver", "not_attached", World::new), said);
        let superseded = refused("driver", "attachment_revoked", || {
            let mut w = World::new();
            for connection in [2, 3] {
                let p = w.valid("driver", "driver.attach");
                w.done(connection, "driver.attach", &p);
            }
            w
        });
        assert_eq!(superseded, said);
    }

    /// §14.2 of both files: exactly these get `not_kernel_authority` on a `native` Swarm,
    /// whoever may call them and with every approval that they need.
    #[test]
    fn the_lists_of_a_native_swarm_are_what_it_refuses() {
        let extension = named(EXT, "The refused methods are", "`driver.lease` returns");
        // The core speaks of those who have not agreed on the extension: first what a driver
        // calls, then what whoever may call it.
        let part = (
            "(`EXT-PASEO.md` §14.2). A driver's",
            "`not_kernel_authority` there, and so do",
        );
        let drivers = named(SPEC, part.0, part.1);
        let all = named(SPEC, part.1, "The operator can still");
        let of = |role| -> BTreeSet<_> {
            let may = methods(role);
            all.iter().copied().filter(|m| may.contains(m)).collect()
        };
        let mut drivers = drivers;
        drivers.extend(of(ClientRole::Driver));
        for name in ["Managed `native`", "Never-switched `native`"] {
            let why = "not_kernel_authority";
            let driver = refused("driver", why, || World::of(name));
            let operator = refused("operator", why, || World::of(name));
            let both: BTreeSet<_> = driver.union(&operator).copied().collect();
            assert_eq!(both, extension, "{name}");
            let core = of(ClientRole::Operator);
            assert_eq!(refused("core", why, || World::of(name)), core, "{name}");
            assert_eq!(
                refused("core driver", why, || World::of(name)),
                drivers,
                "{name}"
            );
            for who in ["core", "core driver"] {
                for method in ["swarm.list", "operation.lookup"] {
                    let mut w = World::of(name);
                    let p = w.valid(who, method);
                    let code = reason(&w.ask(who, 2, method, &p)).0;
                    // It looked: there is no operation of this name.
                    assert!(
                        ["", "not_found"].contains(&code.as_str()),
                        "{method}: {code}"
                    );
                }
            }
        }
        for said in [
            "`swarm.list` and `operation.lookup` answer, and `session.credential.revoke` is not \
             refused for the authority.",
            "The operator can still read its messages and settle what waits, with `message.get`, \
             `message.list` and `delivery.resolve`.",
        ] {
            assert_eq!(SPEC.matches(said).count(), 1, "{said}");
        }
    }

    /// §14.2 of both files on the two methods of a driver that name no Swarm, in the words that
    /// the kernel keeps to: on a connection that is not attached, or no longer, and on a
    /// `native` Swarm.
    #[test]
    fn a_method_that_names_no_swarm_answers_as_the_text_says() {
        const PINNED: &str = "`driver.intent_report` gets `not_found` for an intent that is \
            pinned to a driver (§15.8), and else";
        let attached = [
            "`driver.lease` names no Swarm: it returns nothing of a `kernel` Swarm that the \
             connection is not attached to. So an empty answer does not say that the connection \
             is still attached.",
            "It is attached only when its row in `swarm.status` has `attached: true` and its own \
             `attach_epoch`. `stale_sessions` of `driver.reconcile` shows it too, but only to a \
             driver that sends a session.",
        ];
        let native = [
            (SPEC, "`driver.lease` returns nothing of it."),
            (EXT, "`driver.lease` returns nothing of such a Swarm."),
        ];
        for (file, said) in attached.map(|t| (SPEC, t)).into_iter().chain(native) {
            assert_eq!(file.matches(said).count(), 1, "{said}");
        }
        let same = format!("{PINNED} the same error.");
        let authority = format!("{PINNED} `not_kernel_authority`.");
        for (file, said) in [(SPEC, &same), (SPEC, &authority), (EXT, &authority)] {
            assert_eq!(file.matches(said.as_str()).count(), 1, "{said}");
        }
        // "Old epochs", on the connection that is attached now.
        let old = "it is no longer `dispatching`, so `driver.intent_report` gets `stale_lease`";
        assert_eq!(SPEC.matches(old).count(), 1);
        for (file, others) in [(SPEC, 1), (EXT, 0)] {
            let all = file.matches("`driver.intent_report` gets").count();
            let these = file.matches(PINNED).count();
            assert_eq!(all, these + others, "one says something else");
        }

        let not_found = "not_found".to_owned();
        let mut w = World::with_free_mail();
        assert_eq!(w.leases(2), 0, "never attached");
        assert_eq!(w.reports(2), [not_found.clone(), "not_attached".into()]);
        assert_eq!(w.leases(1), 1, "mail waits");

        let mut w = World::with_free_mail();
        let (attached, own) = w.row(1);
        assert!(attached);
        let p = w.valid("driver", "driver.attach");
        let new = w.done(2, "driver.attach", &p);
        assert_eq!(w.leases(1), 0, "superseded");
        assert_eq!(w.leases(2), 1, "mail waits");
        assert_eq!(
            w.reports(1),
            [not_found.clone(), "attachment_revoked".into()]
        );
        assert_eq!(w.reports(2)[0], "stale_lease");
        // `attached: true` is said of the new connection. Only the number tells the old one.
        assert_eq!(w.row(1), (true, new["attach_epoch"].clone()));
        assert_ne!(new["attach_epoch"], own);
        assert_eq!(w.stale(1), [1, 0]);
        assert_eq!(w.stale(2), [0, 0]);

        // After a switch away and back the number is still the own one, and only `attached`
        // tells it. A switch raises `driver_epoch`.
        let mut w = World::with_free_mail();
        let (_, own) = w.row(1);
        let row = w.h.service.store().authority(&w.h.swarm).expect("read");
        let mut row = row.expect("a row");
        row.driver_epoch = row.driver_epoch.saturating_add(1);
        FixtureStore::seed_authority(w.h.service.store_mut(), row).expect("seed");
        assert_eq!(w.leases(1), 0, "after a switch");
        assert_eq!(w.row(1), (false, own));
        assert_eq!(w.stale(1), [1, 0]);

        for name in ["Managed `native`", "Never-switched `native`"] {
            let mut w = World::with_free_mail().becomes(name);
            assert_eq!(w.leases(1), 0, "{name}");
            let why = [not_found.clone(), "not_kernel_authority".into()];
            assert_eq!(w.reports(1), why, "{name}");
        }
    }

    /// The paragraph below the table of the extension in §12.4: of what a `native` Swarm
    /// refuses, exactly these methods use up the approval.
    #[test]
    fn a_refused_call_uses_up_its_approval_where_the_text_says_so() {
        let after = "It does so after the gate, so the refused call uses up its approval.";
        assert_eq!(EXT.matches(after).count(), 1);
        let said = named(EXT, "  A `native` Swarm refuses", after);
        for name in ["Managed `native`", "Never-switched `native`"] {
            let mut used = BTreeSet::new();
            let gated = methods(ClientRole::Operator);
            for method in gated.into_iter().filter(|m| gate_kind(m).is_some()) {
                let mut w = World::of(name);
                let p = w.valid("operator", method);
                w.h.approve("operator", method, &p).expect("approve");
                if w.why("operator", 2, method, &p) != "not_kernel_authority" {
                    continue;
                }
                match w.why("operator", 2, method, &p).as_str() {
                    "approval_required" => assert!(used.insert(method)),
                    "not_kernel_authority" => {}
                    other => panic!("{method} on {name}: {other}"),
                }
            }
            assert_eq!(used, said, "{name}");
        }
    }

    /// §8: when an operator may requeue a delivery whose last driver did not declare
    /// `idempotent_deliver`. The row is compared word for word in `verifier_spec_text.rs`.
    #[test]
    fn an_operator_requeues_as_the_table_of_states_says() {
        let uncertain = || {
            let mut w = World::new();
            let p = json!({"delivery_id": w.delivery, "lease_epoch": 1,
                "outcome": {"kind": "uncertain"}});
            w.done(1, "driver.report", &p);
            w
        };
        let requeue = |w: &mut World, accept: bool| {
            let mut p = w.valid("operator", "delivery.resolve");
            p["action"] = json!("requeue");
            if accept {
                p["accept_duplicate"] = json!(true);
            }
            w.h.approve("operator", "delivery.resolve", &p)
                .expect("approve");
            let mark = w.h.service.store().audit_mark();
            let why = w.why("operator", 2, "delivery.resolve", &p);
            let events = w.h.service.store().audit_after(mark).into_iter();
            let told = events.filter(|(kind, who, detail)| {
                kind == "delivery.resolved" && who == OP && detail.contains(" Requeue ")
            });
            (why, told.count())
        };
        let mut w = uncertain();
        assert_eq!(requeue(&mut w, false), ("conflict".into(), 0));
        assert_eq!(requeue(&mut w, true), (String::new(), 1));

        let mut w = uncertain();
        let p = json!({"swarm_id": SWARM, "member_id": "bob",
            "expected_session": {"session_id": BOB, "epoch": 1}, "operation_id": "opens"});
        w.h.approve("operator", "session.open", &p)
            .expect("approve");
        assert_eq!(w.why("operator", 2, "session.open", &p), "", "bob moves");
        assert_eq!(
            requeue(&mut w, true),
            ("owner_changed".into(), 0),
            "stranded"
        );
    }
}
