//! A later 0.4 kernel, as a client sees it (SPEC §15.15): what a real kernel answers, with
//! more in it than the schemas of today have. A client whose tests pass behind this proxy
//! keeps the rules for what it does not know.
//!
//! - Every object that is not closed gets the field `later_field`.
//! - Before the first answer after `auth`, and then before every eighth, comes the event
//!   `later.event`.
//! - On request, each value of one enum turns into `later_value`. The counters of
//!   `swarm.status` then count each open delivery or intent as `uncertain`.
//!
//! - On request, with [`OTHER_FORMS`], the `data` of an error gets the fields that the other
//!   forms for its code have.
//!
//! The handshake answer `hello` stays as it is where the proof covers it, and gets the new
//! field like every other answer.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};
use swarm_kernel_proto::frame::PRE_AUTH_MAX_FRAME;

use crate::schema::Registry;

pub const FIELD: &str = "later_field";
pub const VALUE: &str = "later_value";
pub const EVENT: &str = "later.event";
/// Asked for in the place of an enum: fields of other forms in the `data` of an error.
pub const OTHER_FORMS: &str = "other_forms";

/// What the proxy knows of one connection.
#[derive(Debug)]
pub struct Connection {
    /// The place of an enum, as [`Grown::enums`] gives it, or [`OTHER_FORMS`].
    unknown: Option<String>,
    methods: BTreeMap<u64, String>,
    role: String,
    echo: bool,
    limit: usize,
    ready: bool,
    answers: u64,
}

impl Connection {
    pub fn new(unknown: Option<String>) -> Self {
        Self {
            unknown,
            methods: BTreeMap::new(),
            role: String::new(),
            echo: false,
            limit: size(u64::from(PRE_AUTH_MAX_FRAME)),
            ready: false,
            answers: 0,
        }
    }

    /// After the handshake of a client with this role, with or without the echo of `ext.paseo`.
    pub fn of(role: &str, echo: bool) -> Self {
        Self {
            role: role.to_owned(),
            echo,
            ready: true,
            ..Self::new(None)
        }
    }

    /// Notes what a frame of the client asks. The frame itself goes on unchanged.
    pub fn asked(&mut self, payload: &[u8]) {
        let Ok(request) = serde_json::from_slice::<Value>(payload) else {
            return;
        };
        let method = text(&request, "/method");
        if method == "hello" {
            text(&request, "/params/role").clone_into(&mut self.role);
        }
        if let Some(id) = request.get("id").and_then(Value::as_u64) {
            self.methods.insert(id, method.to_owned());
        }
    }

    /// The frames that take the place of a frame of the kernel. A frame that would be too
    /// large with more in it stays as it is.
    pub fn answered(&mut self, payload: Vec<u8>) -> Vec<Vec<u8>> {
        let Ok(answer) = serde_json::from_slice::<Value>(&payload) else {
            return vec![payload];
        };
        let method = answer
            .get("id")
            .and_then(Value::as_u64)
            .and_then(|id| self.methods.remove(&id))
            .unwrap_or_default();
        if method == "hello" && answer.get("result").is_some() {
            self.echo = answer
                .pointer("/result/capabilities")
                .and_then(Value::as_array)
                .is_some_and(|c| c.iter().any(|c| c == "ext.paseo"));
        }
        let grown = self.grown(&method, &answer).frame.to_string().into_bytes();
        // The larger frames hold from the answer to `auth` on, which is still a small one.
        let frame = if grown.len() <= self.limit {
            grown
        } else {
            payload
        };
        let mut out = Vec::new();
        if self.ready && !method.is_empty() {
            if self.answers.is_multiple_of(8) {
                let event = json!({"event": EVENT, "params": {FIELD: [1, null]}});
                out.push(event.to_string().into_bytes());
            }
            self.answers = self.answers.saturating_add(1);
        }
        if method == "hello"
            && let Some(limit) = answer.pointer("/result/max_frame").and_then(Value::as_u64)
        {
            self.limit = size(limit);
        }
        self.ready |= method == "auth" && answer.get("result").is_some();
        out.push(frame);
        out
    }

    /// A frame of the kernel, the answer to `method` or an event, with more in it.
    pub fn grown(&self, method: &str, frame: &Value) -> Grown {
        let r = Registry::get();
        let mut out = Grown {
            frame: frame.clone(),
            enums: Vec::new(),
        };
        let event = text(frame, "/event");
        let own = format!("{method}.result_{}", self.role);
        let (part, name) = if !event.is_empty() {
            ("params", format!("{event}.params"))
        } else if frame.get("result").is_some() {
            let name = r.named(&own).map(|_| own);
            ("result", name.unwrap_or_else(|| format!("{method}.result")))
        } else {
            // The schema of the data depends on the code.
            ("error", format!("{}_data", text(frame, "/error/code")))
        };
        let at = match part {
            "error" => "/error/data".to_owned(),
            _ => format!("/{part}"),
        };
        if let (Some((doc, schema)), Some(old)) = (r.named(&name), frame.pointer(&at)) {
            let slot = at;
            let at = Walk {
                r,
                echo: self.echo,
                unknown: self.unknown.as_deref(),
                closed: false,
            };
            let mut new = old.clone();
            at.grow(doc, &name, schema, old, &mut new, &mut out.enums);
            if part == "error" && self.unknown.as_deref() == Some(OTHER_FORMS) {
                other_forms(r, doc, schema, &mut new);
            }
            if name == "swarm.status.result" {
                self.count_unknown(&mut new);
            }
            if let Some(slot) = out.frame.pointer_mut(&slot) {
                *slot = new;
            }
        }
        out
    }
}

impl Connection {
    /// A state that is not over and that a client does not know is counted as `uncertain`.
    fn count_unknown(&self, status: &mut Value) {
        let Value::Object(status) = status else {
            return;
        };
        let (rows, open) = match self.unknown.as_deref() {
            Some("delivery_state") => ("pools", ["queued", "dispatching"]),
            Some("intent_state") => ("intents", ["pending", "dispatching"]),
            _ => return,
        };
        let rows = match status.get_mut(rows) {
            Some(Value::Array(rows)) => rows.iter_mut().collect(),
            Some(one) => vec![one],
            None => Vec::new(),
        };
        for row in rows.into_iter().filter_map(Value::as_object_mut) {
            let mut all = row.get("uncertain").and_then(Value::as_u64).unwrap_or(0);
            for name in open {
                if let Some(n) = row.get_mut(name) {
                    all = all.saturating_add(n.as_u64().unwrap_or(0));
                    *n = json!(0);
                }
            }
            row.insert("uncertain".to_owned(), json!(all));
        }
    }
}

/// A frame with more in it, and the values of enums that it has, each with its place: the
/// nearest definition and the path from there, such as `delivery_state` or
/// `member.terminate.result/terminated/reason`.
#[derive(Debug)]
pub struct Grown {
    pub frame: Value,
    pub enums: Vec<(String, String)>,
}

fn text<'a>(v: &'a Value, at: &str) -> &'a str {
    v.pointer(at).and_then(Value::as_str).unwrap_or_default()
}

fn size(n: u64) -> usize {
    usize::try_from(n).unwrap_or(usize::MAX)
}

/// Adds each field that a form of `schema` has and `data` has not.
fn other_forms(r: &Registry, doc: &str, schema: &Value, data: &mut Value) {
    if let Some(to) = schema.get("$ref").and_then(Value::as_str)
        && let Some((doc, target)) = r.resolve(doc, to)
    {
        other_forms(r, doc, target, data);
    }
    for form in schema
        .get("oneOf")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        other_forms(r, doc, form, data);
    }
    let fields = schema.get("properties").and_then(Value::as_object);
    if let (Some(fields), Some(data)) = (fields, data.as_object_mut()) {
        for (name, field) in fields.iter().filter(|(name, _)| *name != "reason") {
            data.entry(name.as_str())
                .or_insert_with(|| fitting(r, doc, field));
        }
    }
}

/// A value that `field` allows, if one of a few simple ones does: a client that goes by the
/// fields would take it.
fn fitting(r: &Registry, doc: &str, field: &Value) -> Value {
    let mut simple = vec![json!(1), json!(true), json!("later")];
    simple.extend(field.pointer("/enum/0").cloned());
    if let Some(items) = field.get("items") {
        simple.push(json!([fitting(r, doc, items)]));
    }
    let fits = |v: &Value| r.holds(doc, true, field, v);
    simple.into_iter().find(fits).unwrap_or_else(later)
}

fn later() -> Value {
    json!({"of": ["a", 1, null]})
}

struct Walk<'a> {
    r: &'a Registry,
    echo: bool,
    unknown: Option<&'a str>,
    /// Inside a closed object.
    closed: bool,
}

impl Walk<'_> {
    /// Adds to `new`, which begins as a copy of `old`, what `schema` lets a later kernel
    /// add. Which shape of a `oneOf` counts is decided by `old`.
    fn grow(
        &self,
        doc: &str,
        place: &str,
        schema: &Value,
        old: &Value,
        new: &mut Value,
        enums: &mut Vec<(String, String)>,
    ) {
        let Some(s) = schema.as_object() else { return };
        if s.contains_key("x-closed") && !self.closed {
            // No new field in it, but a value of its enums can be unknown.
            let inside = Walk {
                closed: true,
                ..*self
            };
            return inside.grow(doc, place, schema, old, new, enums);
        }
        if let Some(to) = s.get("$ref").and_then(Value::as_str)
            && let Some((doc, target)) = self.r.resolve(doc, to)
        {
            let name = to.rsplit_once("$defs/").map_or(to, |(_, name)| name);
            self.grow(doc, name, target, old, new, enums);
        }
        if s.contains_key("x-unknown") {
            let value = old.as_str().unwrap_or_default();
            enums.push((place.to_owned(), value.to_owned()));
            if self.unknown == Some(place) {
                *new = Value::from(VALUE);
            }
        }
        for key in ["allOf", "oneOf", "anyOf"] {
            for shape in s.get(key).and_then(Value::as_array).into_iter().flatten() {
                if self.r.holds(doc, self.echo, shape, old) {
                    self.grow(doc, place, shape, old, new, enums);
                }
            }
        }
        if let (Some(items), Some(old), Some(new)) =
            (s.get("items"), old.as_array(), new.as_array_mut())
        {
            for (old, new) in old.iter().zip(new) {
                self.grow(doc, place, items, old, new, enums);
            }
        }
        if let (Some(old), Some(new)) = (old.as_object(), new.as_object_mut()) {
            self.object(doc, place, s, (old, new), enums);
        }
    }

    fn object(
        &self,
        doc: &str,
        place: &str,
        s: &Map<String, Value>,
        (old, new): (&Map<String, Value>, &mut Map<String, Value>),
        enums: &mut Vec<(String, String)>,
    ) {
        let fields = s.get("properties").and_then(Value::as_object);
        for (name, field) in fields.into_iter().flatten() {
            if let (Some(old), Some(new)) = (old.get(name), new.get_mut(name)) {
                self.grow(doc, &format!("{place}/{name}"), field, old, new, enums);
            }
        }
        match s.get("additionalProperties") {
            Some(Value::Bool(false)) if !self.closed => {
                new.insert(FIELD.to_owned(), later());
            }
            // A map: its keys are data, and only its values have a shape.
            Some(values) if values.is_object() => {
                for (name, old) in old {
                    if fields.is_none_or(|f| !f.contains_key(name))
                        && let Some(new) = new.get_mut(name)
                    {
                        self.grow(doc, place, values, old, new, enums);
                    }
                }
            }
            _ => {}
        }
    }
}

/// Between the clients of `listener` and the kernel at `kernel`, until the listener fails.
#[cfg(unix)]
pub fn serve(
    listener: &std::os::unix::net::UnixListener,
    kernel: &std::path::Path,
    unknown: Option<&str>,
) -> std::io::Result<()> {
    use std::os::unix::net::UnixStream;
    use std::sync::{Arc, Mutex};
    for client in listener.incoming() {
        let client = client?;
        let Ok(kernel) = UnixStream::connect(kernel) else {
            // As a kernel that has gone: the client sees its connection end.
            continue;
        };
        let state = Arc::new(Mutex::new(Connection::new(unknown.map(str::to_owned))));
        let (from_client, to_client) = (client.try_clone()?, client);
        let (from_kernel, to_kernel) = (kernel.try_clone()?, kernel);
        let asked = Arc::clone(&state);
        std::thread::spawn(move || {
            pump(from_client, to_kernel, |payload| {
                if let Ok(mut state) = asked.lock() {
                    state.asked(&payload);
                }
                vec![payload]
            })
        });
        std::thread::spawn(move || {
            pump(from_kernel, to_client, |payload| match state.lock() {
                Ok(mut state) => state.answered(payload),
                Err(_) => vec![payload],
            })
        });
    }
    Ok(())
}

/// Copies whole frames, and ends both directions when one of them ends.
#[cfg(unix)]
fn pump(
    mut from: std::os::unix::net::UnixStream,
    mut to: std::os::unix::net::UnixStream,
    mut change: impl FnMut(Vec<u8>) -> Vec<Vec<u8>>,
) {
    use std::io::{Read as _, Write as _};
    use swarm_kernel_proto::frame::MAX_FRAME;
    let mut copy = || -> std::io::Result<()> {
        loop {
            let mut head = [0; 4];
            from.read_exact(&mut head)?;
            let length = u32::from_be_bytes(head);
            if length > MAX_FRAME {
                // For the receiver to refuse, which it does without the payload.
                to.write_all(&head)?;
                return std::io::copy(&mut from, &mut to).map(|_| ());
            }
            let mut payload = vec![0; size(u64::from(length))];
            from.read_exact(&mut payload)?;
            for frame in change(payload) {
                let length = u32::try_from(frame.len()).unwrap_or(u32::MAX);
                to.write_all(&[&length.to_be_bytes(), frame.as_slice()].concat())?;
            }
        }
    };
    // The end of a connection is no fault, and both sides learn of it below.
    let _ = copy();
    let _ = from.shutdown(std::net::Shutdown::Both);
    let _ = to.shutdown(std::net::Shutdown::Both);
}
