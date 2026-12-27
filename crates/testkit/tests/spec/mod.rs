//! What the tests of the tables of the specification share: the text, and a kernel with two
//! sessions, a driver and two operators.
#![allow(dead_code, reason = "each test binary uses a part")]

use std::collections::BTreeSet;

use serde_json::{Value, json};
use swarm_kernel_core::operator::gate_kind;
use swarm_kernel_server::caller::ConnectionId;
use swarm_kernel_testkit::harness::{Harness, Response, SWARM};
use swarm_kernel_testkit::store::MemoryStore;
use swarm_kernel_testkit::vectors::authority_harness;

pub const SPEC: &str = include_str!("../../../../protocol/SPEC.md");

/// The cells of the table below the line that begins with `header`, which has `rows` rows. The
/// number is fixed, so that no other heading and no other format makes a test of nothing.
#[track_caller]
pub fn table(header: &str, rows: usize) -> Vec<Vec<&'static str>> {
    let mut parts = SPEC.split(header);
    let below = parts.nth(1).expect("the table is there");
    assert!(parts.next().is_none(), "one table: {header}");
    let all: Vec<Vec<_>> = below
        .lines()
        .skip(2)
        .take_while(|l| l.starts_with('|'))
        .map(|l| l.trim_matches('|').split(" | ").map(str::trim).collect())
        .collect();
    assert_eq!(all.len(), rows, "the rows of {header}");
    all
}

/// The code words of a cell.
pub fn codes(cell: &str) -> Vec<&str> {
    cell.split('`').skip(1).step_by(2).collect()
}

/// `text` without what stands in brackets.
pub fn outside(text: &str) -> String {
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

/// The evidence that the schema allows for `of`, `deliveries` or `intents`.
pub fn evidence(of: &str) -> BTreeSet<String> {
    let schema = include_str!("../../../../protocol/schema/driver.json");
    let schema: Value = serde_json::from_str(schema).expect("json");
    let params = &schema["$defs"]["driver.reconcile.params"]["properties"];
    let all = &params[of]["items"]["properties"]["evidence"]["enum"];
    let all = all.as_array().expect("a list").iter();
    all.map(|e| e.as_str().expect("text").to_owned()).collect()
}

pub const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
/// An operator without a passphrase.
pub const PLAIN: &str = "op_1123456789ABCDEFGHJKMNPQRS";
pub const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
pub const OBS: &str = "obs_0123456789ABCDEFGHJKMNPQRS";
pub const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
pub const BOB: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
pub const NOW: u64 = 1_700_000_000_000;
/// The time after which a lease without a report lapses (SPEC §8, the default).
pub const LEASE: u64 = 120_000;

pub struct World {
    pub h: Harness<MemoryStore>,
    ops: u32,
}

impl World {
    /// `alice` and `bob` have sessions, `carol` has none. The driver declared `can` and is
    /// attached on connection 1. `more` replaces members of the fixture.
    pub fn new(can: &[&str], more: &Value) -> Self {
        let member = |m| json!({"member_id": m, "role_id": "boss", "pool": "p"});
        let session = |m, s| {
            json!({"session_id": s, "member_id": m, "driver_id": DRV, "epoch": 1,
                "binding": {"kind": "paseo", "handle": format!("object-{m}")}})
        };
        let operator = |id| {
            json!({"kind": "operator", "id": id, "scopes": [SWARM],
                "capabilities": ["availability"]})
        };
        let mut f = json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2,
                "roles": [{"role_id": "boss", "grants": [
                    {"capability": "team.message", "scope": "*"},
                    {"capability": "swarm.spawn"}]}],
                "members": [member("alice"), member("bob"), member("carol")],
                "spawn_policy": {"auto_approve": true, "max_generated_members": 8,
                    "max_depth": 4, "allowed_pools": ["p"]},
                "concurrency": {"pools": {"p": 32}, "expiry_minutes": 30}},
            "authority": {SWARM: {"origin": "created", "authority": "kernel",
                "native_mode": "off"}},
            "principals": {"operator": operator(OP), "plain": operator(PLAIN),
                "observer": {"kind": "observer", "id": OBS, "scopes": [SWARM], "operator": OP},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": can}},
            "passphrases": ["operator"],
            "sessions": [session("alice", ALICE), session("bob", BOB)],
        });
        for (k, v) in more.as_object().into_iter().flatten() {
            f[k] = v.clone();
        }
        let mut h = authority_harness::<MemoryStore>(&f).expect("harness");
        let mut lesser = h.caller("driver").expect("driver");
        lesser.availability = false;
        h.principals.insert("lesser".to_owned(), lesser);
        let mut w = Self { h, ops: 0 };
        w.attach(1);
        w
    }

    /// Another operation ID.
    pub fn op(&mut self) -> String {
        self.ops = self.ops.saturating_add(1);
        format!("op-{}", self.ops)
    }

    pub fn attach(&mut self, connection: u64) {
        self.attach_as("driver", connection);
    }

    /// `who` is `driver`, or `lesser`: the same driver on a connection
    /// without the capability `availability`.
    pub fn attach_as(&mut self, who: &str, connection: u64) {
        let p = json!({"swarm_id": SWARM, "worker_generation": 1, "binding_kinds": ["paseo"],
            "operation_id": self.op()});
        self.done(who, connection, "driver.attach", &p);
    }

    /// The operator takes `bob` out of the policy.
    pub fn remove_bob(&mut self) {
        let one = json!({"swarm_id": SWARM});
        let mut policy = self.done("operator", 3, "policy.get", &one)["policy"].clone();
        let members = policy["members"].as_array_mut().expect("members");
        members.retain(|m| m["member_id"] != "bob");
        self.operator(
            "policy.commit",
            json!({"swarm_id": SWARM, "expected_revision": 1, "digest": format!("sha256:{}", "d".repeat(64)),
                "policy": policy,
                "plan": [{"action": "archive", "member_id": "bob", "replay_key": "rk-bob",
                    "expected_session": {"session_id": BOB, "epoch": 1}}]}),
        );
    }

    pub fn ask(&mut self, who: &str, connection: u64, method: &str, p: &Value) -> Response {
        let c = self.h.caller(who).expect("caller");
        self.h.call(&c.on(ConnectionId(connection)), method, p)
    }

    #[track_caller]
    pub fn done(&mut self, who: &str, connection: u64, method: &str, p: &Value) -> Value {
        let r = self.ask(who, connection, method, p);
        let Some(ok) = r.ok() else {
            panic!("{method}: {}", String::from_utf8_lossy(&r.raw));
        };
        Value::Object(ok.clone())
    }

    /// A request of the operator with the approval that it needs.
    #[track_caller]
    pub fn operator(&mut self, method: &str, mut p: Value) -> Value {
        p["operation_id"] = json!(self.op());
        if gate_kind(method).is_some() {
            self.h.approve("operator", method, &p).expect("approve");
        }
        self.done("operator", 3, method, &p)
    }

    pub fn after(&mut self, ms: u64) {
        self.h.clock.advance(ms);
        self.h.tick().expect("tick");
    }
}
