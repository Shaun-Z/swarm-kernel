//! A driver of a harness that does not exist. It speaks the wire as a real one does and keeps
//! what a real one keeps: its token, its number of starts, and the sessions that it bound.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use super::{Client, Home, text};

pub type Answer = Result<Map<String, Value>, Value>;

pub struct FakeDriver {
    pub principal: String,
    pub token: String,
    /// The binding kinds that it declares when it attaches.
    pub kinds: Vec<String>,
    pub client: Client,
    /// The current session of each member that it started.
    pub sessions: BTreeMap<String, Value>,
    generation: u64,
}

impl FakeDriver {
    pub fn connect(home: &Home, principal: &str, token: &str, kinds: &[&str]) -> Self {
        Self {
            principal: principal.to_owned(),
            token: token.to_owned(),
            kinds: kinds.iter().map(|&k| k.to_owned()).collect(),
            client: Client::connect_at(home, "driver", token, "0.4").unwrap(),
            sessions: BTreeMap::new(),
            generation: 0,
        }
    }

    /// The driver was started again, or the kernel was: a new connection.
    pub fn reconnect(&mut self, home: &Home) {
        self.client = Client::connect_at(home, "driver", &self.token, "0.4").unwrap();
    }

    /// Attaches as a new worker.
    pub fn attach(&mut self, swarm: &str) -> Answer {
        self.generation = self.generation.saturating_add(1);
        let g = self.generation;
        self.client.call(
            "driver.attach",
            json!({"swarm_id": swarm, "worker_generation": g, "binding_kinds": self.kinds,
                "operation_id": format!("attach-{g}")}),
        )
    }

    /// Leases the work on sessions that the kernel has for this driver.
    pub fn intents(&mut self, swarm: &str) -> Vec<Value> {
        let r = self
            .client
            .call("driver.intents", json!({"swarm_id": swarm}));
        r.unwrap()["intents"].as_array().unwrap().clone()
    }

    /// Starts the fake session that a `create` asks for, and binds it.
    pub fn start(&mut self, intent: &Value) -> Value {
        let kind = text(&intent["binding_kind"]).to_owned();
        let member = text(&intent["member_id"]).to_owned();
        let bound = self.bind(intent, &kind).unwrap();
        self.sessions.insert(member, bound["session"].clone());
        bound["session"].clone()
    }

    pub fn bind(&mut self, intent: &Value, kind: &str) -> Answer {
        let member = text(&intent["member_id"]);
        self.client.call(
            "session.bind",
            json!({"swarm_id": intent["swarm_id"], "member_id": member,
                "intent_id": intent["intent_id"],
                "binding": {"kind": kind, "handle": format!("{kind}/{member}")},
                "operation_id": format!("bind-{member}")}),
        )
    }

    /// The credential for the session of `member`, with these params besides.
    pub fn credential(&mut self, swarm: &str, member: &str, more: &Value) -> Answer {
        let mut p = json!({"swarm_id": swarm, "session": self.sessions[member]});
        let more = more.as_object().unwrap().clone();
        p.as_object_mut().unwrap().extend(more);
        self.client.call("session.credential.issue", p)
    }

    /// Leases the messages that wait for its sessions.
    pub fn lease(&mut self) -> Vec<Value> {
        let r = self.client.call("driver.lease", json!({"max": 16}));
        r.unwrap()["leases"].as_array().unwrap().clone()
    }

    pub fn report(&mut self, lease: &Value, outcome: &str) -> Answer {
        self.client.call(
            "driver.report",
            json!({"delivery_id": lease["delivery_id"], "lease_epoch": lease["lease_epoch"],
                "outcome": {"kind": outcome}}),
        )
    }
}
