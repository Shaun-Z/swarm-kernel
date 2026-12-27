//! SPEC-ONE-TEXT-2 (verifier): lists of the specification against the answers of the kernel:
//! what a driver may do only on its attached connection (§14.2), what a `native` Swarm refuses
//! (§14.2 of both files), and what an operator needs an approval for (§12.4). No method is
//! left out by name: one that a list does not have is asked for.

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
        intent: String,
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
            };
            for method in ["driver.attach", "message.send", "member.spawn"] {
                let p = w.valid("driver", method);
                w.done(1, method, &p);
            }
            let all = w.done(1, "driver.lease", &json!({"max": 16}));
            w.delivery = id(&all["leases"][0]["delivery_id"]);
            let all = w.done(1, "driver.intents", &json!({"swarm_id": SWARM}));
            w.intent = id(&all["intents"][0]["intent_id"]);
            // Mail that waits: whoever may lease gets it.
            let p = w.valid("driver", "message.send");
            w.done(1, "message.send", &p);
            w
        }

        /// The same with the authority as a row of §12.4 calls it.
        fn of(name: &str) -> Self {
            let mut w = Self::new();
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
            let c = self.h.caller(who).expect("caller");
            self.h.call(&c.on(ConnectionId(connection)), method, p)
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
            let driver = who == "driver";
            match method {
                "swarm.create" => json!({"operation_id": op,
                    "registration": {"locator": "l", "team_id": "t"},
                    "policy": {"format": 2, "roles": [{"role_id": "r"}],
                        "members": [{"member_id": "m", "role_id": "r"}],
                        "concurrency": {"pools": {}, "expiry_minutes": 30}}}),
                "swarm.list" => json!({}),
                "swarm.status" | "lineage.get" | "member.proposals" | "intent.list"
                | "policy.get" | "driver.intents" => json!({"swarm_id": sw}),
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
            "driver" => ClientRole::Driver,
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
        let core = named(SPEC, "there, and so do", "The operator can still");
        let operators = methods(ClientRole::Operator);
        let core: BTreeSet<_> = core.into_iter().filter(|m| operators.contains(m)).collect();
        for name in ["Managed `native`", "Never-switched `native`"] {
            let why = "not_kernel_authority";
            let driver = refused("driver", why, || World::of(name));
            let operator = refused("operator", why, || World::of(name));
            let both: BTreeSet<_> = driver.union(&operator).copied().collect();
            assert_eq!(both, extension, "{name}");
            // The core speaks of an operator that has not agreed on the extension.
            let without = refused("core", why, || World::of(name));
            assert_eq!(without, core, "{name}, without the extension");
        }
    }
}
