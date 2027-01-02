//! SPEC-TABLES (kernel-dev): who gets which event (SPEC §9), read from the table of the
//! specification. The real program, with one connection for each role. Without Paseo.

#![cfg(unix)]

#[cfg(test)]
mod common;

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::time::Instant;

    use serde_json::{Value, json};
    use swarm_kernel_testkit::spec_text::{codes, table};

    use super::common::driver::FakeDriver;
    use super::common::mcp::private;
    use super::common::terminal::at_terminal;
    use super::common::{Client, HANG_LIMIT, Home, Kernel, text};

    const PASSPHRASE: &str = "a passphrase of the audience test";

    fn digest(c: &str) -> String {
        format!("sha256:{}", c.repeat(64))
    }

    /// `alice` belongs to driver `a` and `bob` to driver `b`. Everybody is connected.
    struct World {
        a: FakeDriver,
        b: FakeDriver,
        /// The others, by their role.
        others: BTreeMap<&'static str, Client>,
        swarm: String,
        _kernel: Kernel,
        _home: Home,
    }

    impl World {
        fn new() -> Self {
            let home = Home::new(None);
            let kernel = home.serve();
            let (op, op_token) = home.principal("operator", None);
            let set = ["operator", "passphrase", "set", "--id", &op];
            assert!(at_terminal(&home, &set, PASSPHRASE).ok);
            let connect = |role: &str, token: &str| {
                Client::connect_at(&home, role, token, "0.4").expect("connect")
            };
            let driver = |kind: &str| {
                let (id, token) = home.principal("driver", Some(&op));
                FakeDriver::connect(&home, &id, &token, &[kind])
            };
            let create = |member: &str, kind: &str| {
                json!({"action": "create", "member_id": member, "binding_kind": kind,
                    "launch_digest": digest("b"), "prompt_digest": digest("c"),
                    "replay_key": member})
            };
            let params = json!({"operation_id": "create",
                "registration": {"locator": "audience", "team_id": "t"},
                "policy": {"format": 2,
                    "roles": [{"role_id": "boss", "grants": [
                        {"capability": "team.message", "scope": "*"},
                        {"capability": "swarm.spawn"}]}],
                    "members": [
                        {"member_id": "alice", "role_id": "boss", "pool": "p"},
                        {"member_id": "bob", "role_id": "boss", "pool": "p"}],
                    "spawn_policy": {"auto_approve": true, "max_generated_members": 4,
                        "max_depth": 1, "allowed_pools": ["p"]},
                    "concurrency": {"pools": {"p": 8}, "expiry_minutes": 30}},
                "plan": [create("alice", "fake-a"), create("bob", "fake-b")]});
            let (request, receipt) = (home.root.join("request"), home.root.join("receipt"));
            let body = json!({"format": 1, "operator": op, "kind": "operation",
                "method": "swarm.create", "params": params});
            private(&request, body.to_string().as_bytes());
            let args = [
                "operator",
                "approve",
                "--request",
                request.to_str().unwrap(),
                "--receipt",
                receipt.to_str().unwrap(),
            ];
            assert!(at_terminal(&home, &args, PASSPHRASE).ok);
            // `idle` has the Swarm and declared its kind, and no member is its.
            let (mut a, mut b, mut idle) = (driver("fake-a"), driver("fake-b"), driver("fake-c"));
            let mut operator = connect("operator", &op_token);
            let made = operator.call("swarm.create", params).unwrap();
            let swarm = text(&made["swarm_id"]).to_owned();
            for d in [&mut a, &mut b, &mut idle] {
                d.attach(&swarm).unwrap();
            }
            let mut others =
                BTreeMap::from([("operator", operator), ("another driver", idle.client)]);
            for (name, driver) in [("alice", &mut a), ("bob", &mut b)] {
                let work = driver.intents(&swarm);
                driver.start(&work[0]);
                let issued = driver.credential(&swarm, name, &json!({})).unwrap();
                others.insert(name, connect("session", text(&issued["token"])));
            }
            let (_, token) = home.principal("observer", Some(&op));
            others.insert("observer", connect("observer", &token));
            let (stranger, token) = home.principal("operator", None);
            others.insert("another operator", connect("operator", &token));
            let (_, token) = home.principal("driver", Some(&stranger));
            others.insert("the driver of another operator", connect("driver", &token));
            let mut w = Self {
                a,
                b,
                others,
                swarm,
                _kernel: kernel,
                _home: home,
            };
            // What the start itself caused is over.
            w.seen();
            w
        }

        /// The events that each connection got since the last look. The kernel sends an event
        /// before the answer to a request that comes later.
        fn seen(&mut self) -> Vec<(&'static str, Value)> {
            let drivers = [
                ("driver a", &mut self.a.client),
                ("driver b", &mut self.b.client),
            ];
            let others = self.others.iter_mut().map(|(name, c)| (*name, c));
            let mut all = Vec::new();
            for (name, c) in drivers.into_iter().chain(others) {
                let (method, p) = match name {
                    "alice" | "bob" => ("message.list", json!({"swarm_id": self.swarm})),
                    _ => ("swarm.list", json!({})),
                };
                c.call(method, p).unwrap();
                all.extend(c.events.drain(..).map(|e| (name, e)));
            }
            all
        }

        /// Who gets `event`, and its params, once everybody of `expected` has it.
        fn audience(&mut self, event: &str, expected: &BTreeSet<&'static str>) -> Vec<Value> {
            let start = Instant::now();
            let mut got = BTreeSet::new();
            let mut params = Vec::new();
            // One more look after the last one: nobody else has it.
            loop {
                let over = got.is_superset(expected);
                for (name, e) in self.seen() {
                    if e["event"] == event {
                        got.insert(name);
                        params.push(e["params"].clone());
                    }
                }
                if over {
                    break;
                }
                assert!(start.elapsed() < HANG_LIMIT, "{event}: {got:?}");
            }
            assert_eq!(got, *expected, "{event}");
            params
        }

        fn mail(&self, key: &str) -> Value {
            json!({"to": "bob", "thread_id": "t", "summary": "marked summary",
                "body": "marked body", "idempotency_key": key, "swarm_id": self.swarm,
                "from": self.a.sessions["alice"]})
        }
    }

    /// Whom the cell "Recipient" names. `attested`: a driver spoke for the sender.
    fn recipients(cell: &str, attested: bool) -> BTreeSet<&'static str> {
        match cell {
            // The one that has the work (§7.1, §14.7).
            "driver" => BTreeSet::from(["driver b"]),
            // The one of the recipient (§15.9).
            "session" => BTreeSet::from(["bob"]),
            "operator, the driver that attested the sender (none for a message sent with a \
             session credential, §7.1)" => {
                let mut all = BTreeSet::from(["operator"]);
                all.extend(attested.then_some("driver a"));
                all
            }
            _ => panic!("{cell}"),
        }
    }

    #[test]
    fn the_table_of_events_is_who_gets_them() {
        let rows = table("| Event | Recipient | Params |", 4);
        let row = |event: &str| {
            let mut named = rows.iter().filter(|r| codes(r[0]) == [event]);
            let row = named.next().expect("a row");
            assert!(named.next().is_none(), "{event}");
            row
        };
        let mut met = BTreeSet::new();
        let mut hears = |w: &mut World, event: &'static str, attested: bool| {
            met.insert(event);
            let got = w.audience(event, &recipients(row(event)[1], attested));
            for p in got {
                let p = p.as_object().unwrap();
                let words = codes(row(event)[2]);
                if words[0].starts_with('{') {
                    let named = words[0].trim_matches(['{', '}']).split(", ");
                    let (may, must): (Vec<&str>, Vec<&str>) = named.partition(|n| n.ends_with('?'));
                    assert!(must.iter().all(|n| p.contains_key(*n)), "{event}: {p:?}");
                    let all: BTreeSet<&str> = may
                        .iter()
                        .map(|n| n.trim_end_matches('?'))
                        .chain(must)
                        .collect();
                    assert!(p.keys().all(|n| all.contains(n.as_str())), "{event}: {p:?}");
                } else {
                    // A hint. It says at most which Swarm.
                    assert!(p.keys().all(|n| n == "swarm_id"), "{event}: {p:?}");
                }
            }
        };

        for attested in [true, false] {
            // A new kernel each time: `delivery.available` is sent once in a while only.
            let mut w = World::new();
            let mut mail = w.mail("one");
            if attested {
                w.a.client.call("message.send", mail).unwrap();
            } else {
                for own in ["from", "swarm_id"] {
                    mail.as_object_mut().unwrap().remove(own);
                }
                let alice = w.others.get_mut("alice").unwrap();
                alice.call("message.send", mail).unwrap();
            }
            // Two events of one cause, so the second is asked of a second message.
            if attested {
                hears(&mut w, "delivery.available", attested);
            } else {
                hears(&mut w, "inbox.available", attested);
            }
            let leased = w.b.lease();
            assert_eq!(leased.len(), 1, "{leased:?}");
            w.b.report(&leased[0], "handed_off").unwrap();
            hears(&mut w, "message.state", attested);
        }

        let mut w = World::new();
        let spawn = json!({"swarm_id": w.swarm, "parent": w.a.sessions["alice"],
            "member_id": "helper", "binding_kind": "fake-b", "pool": "p", "grants": [],
            "request_digest": digest("d"), "launch_digest": digest("e"),
            "prompt_digest": digest("f"), "replay_key": "helper", "operation_id": "spawn"});
        let asked = w.a.client.call("member.spawn", spawn).unwrap();
        assert_eq!(asked["outcome"], "admitted", "{asked:?}");
        hears(&mut w, "lifecycle.available", true);

        let said: BTreeSet<&str> = rows.iter().map(|r| codes(r[0])[0]).collect();
        assert_eq!(met, said, "every event was caused");
    }
}
