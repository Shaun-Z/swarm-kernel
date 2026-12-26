//! Checks a value against `protocol/schema`. The files use a small part of JSON Schema
//! 2020-12, and this is only that part: an unknown keyword is an error and not ignored
//! ([`Registry::unknown_keywords`]). The harness runs every answer and every event of
//! every test through it, and the params of every call that succeeded.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use serde_json::{Map, Value};
use swarm_kernel_server::{Caller, Event};

use crate::growth::Connection;

/// Keywords that say something to a reader and nothing about a value.
const NOTES: [&str; 13] = [
    "$schema",
    "$id",
    "$defs",
    "title",
    "description",
    "default",
    "since",
    "roles",
    "replaces",
    "x-methods",
    "x-removed",
    "x-unknown",
    "x-closed",
];

/// The schemas by `$id`.
#[derive(Debug)]
pub struct Registry {
    docs: BTreeMap<String, Value>,
}

/// One comparison: where it stands, and whether the connection has the `ext.paseo` echo.
#[derive(Clone, Copy)]
struct At<'a> {
    doc: &'a str,
    echo: bool,
}

impl Registry {
    /// The schemas of this repository.
    pub fn get() -> &'static Self {
        static REGISTRY: OnceLock<Registry> = OnceLock::new();
        REGISTRY.get_or_init(|| {
            let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../protocol/schema");
            let (registry, error) = match Self::load(&dir) {
                Ok(registry) => (registry, String::new()),
                Err(e) => (
                    Self {
                        docs: BTreeMap::new(),
                    },
                    e,
                ),
            };
            assert!(error.is_empty(), "{}: {error}", dir.display());
            registry
        })
    }

    /// The schemas as a client reads them that knows nothing of the extension: without its
    /// document, and without each shape that stands there.
    pub fn core() -> &'static Self {
        static CORE: OnceLock<Registry> = OnceLock::new();
        CORE.get_or_init(|| {
            let mut docs = Self::get().docs.clone();
            docs.retain(|id, _| !of_extension(id));
            docs.values_mut().for_each(without_extension);
            Self { docs }
        })
    }

    fn load(dir: &Path) -> Result<Self, String> {
        let mut docs = BTreeMap::new();
        for entry in std::fs::read_dir(dir).map_err(|e| e.to_string())? {
            let path = entry.map_err(|e| e.to_string())?.path();
            let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
            let doc: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
            let id = doc
                .get("$id")
                .and_then(Value::as_str)
                .ok_or("a schema without $id")?;
            if docs.insert(id.to_owned(), doc.clone()).is_some() {
                return Err(format!("two schemas with the $id {id}"));
            }
        }
        Ok(Self { docs })
    }

    /// The document and the definition `name`, which one document has at most.
    pub fn named(&self, name: &str) -> Option<(&str, &Value)> {
        let mut found = self
            .docs
            .iter()
            .filter_map(|(id, d)| d["$defs"].get(name).map(|s| (id.as_str(), s)));
        let first = found.next();
        assert!(found.next().is_none(), "two definitions of {name}");
        first
    }

    /// Every definition with its document and its name.
    pub fn definitions(&self) -> impl Iterator<Item = (&str, &str, &Value)> {
        self.docs.iter().flat_map(|(id, d)| {
            let named = d.get("$defs").and_then(Value::as_object);
            named
                .into_iter()
                .flatten()
                .map(|(name, s)| (id.as_str(), name.as_str(), s))
        })
    }

    /// What is wrong with `value` as `name`, on a connection with or without the echo.
    pub fn faults(&self, name: &str, value: &Value, echo: bool) -> Vec<String> {
        let mut out = Vec::new();
        match self.named(name) {
            None => out.push(format!("no definition {name}")),
            Some((doc, schema)) => self.check(At { doc, echo }, schema, value, "", &mut out),
        }
        out
    }

    /// What a `$ref` in `doc` leads to, with its document.
    pub fn resolve<'a>(&'a self, doc: &'a str, to: &str) -> Option<(&'a str, &'a Value)> {
        let (id, pointer) = to.split_once('#').unwrap_or((to, ""));
        let (id, root) = if id.is_empty() {
            (doc, self.docs.get(doc)?)
        } else {
            let (id, root) = self.docs.get_key_value(id)?;
            (id.as_str(), root)
        };
        Some((id, root.pointer(pointer)?))
    }

    /// Whether `value` fits `schema`, a part of `doc`.
    pub(crate) fn holds(&self, doc: &str, echo: bool, schema: &Value, value: &Value) -> bool {
        self.fits(At { doc, echo }, schema, value)
    }

    /// Whether `value` fits, without saying why not.
    fn fits(&self, at: At<'_>, schema: &Value, value: &Value) -> bool {
        let mut out = Vec::new();
        self.check(at, schema, value, "", &mut out);
        out.is_empty()
    }

    fn check(&self, at: At<'_>, schema: &Value, v: &Value, path: &str, out: &mut Vec<String>) {
        let Some(s) = schema.as_object() else {
            if schema == &Value::Bool(false) {
                out.push(format!("{path}: not allowed"));
            }
            return;
        };
        for (key, rule) in s {
            self.keyword(at, s, (key, rule), v, path, out);
        }
    }

    fn keyword(
        &self,
        at: At<'_>,
        s: &Map<String, Value>,
        (key, rule): (&str, &Value),
        v: &Value,
        path: &str,
        out: &mut Vec<String>,
    ) {
        let mut fail = |what: String| out.push(format!("{path}: {what}"));
        let all = |f: &dyn Fn(&Value) -> bool| rule.as_array().is_some_and(|a| a.iter().all(f));
        let count = || rule.as_u64().unwrap_or(u64::MAX);
        let size = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
        match key {
            "$ref" => {
                let to = rule.as_str().unwrap_or_default();
                match self.resolve(at.doc, to) {
                    None => fail(format!("the reference {to} leads nowhere")),
                    Some((doc, _)) if !at.echo && into_extension(at.doc, doc) => {
                        fail("only with the ext.paseo echo".to_owned());
                    }
                    Some((doc, t)) => self.check(At { doc, ..at }, t, v, path, out),
                }
            }
            "type" => {
                let is = match rule.as_str() {
                    Some("object") => v.is_object(),
                    Some("array") => v.is_array(),
                    Some("string") => v.is_string(),
                    Some("integer") => v.is_u64() || v.is_i64(),
                    Some("boolean") => v.is_boolean(),
                    Some("null") => v.is_null(),
                    _ => false,
                };
                if !is {
                    fail(format!("not of the type {rule}"));
                }
            }
            "const" if v != rule => fail(format!("{v} is not {rule}")),
            "enum" if rule.as_array().is_some_and(|a| !a.contains(v)) => {
                fail(format!("{v} is not a value of the enum"));
            }
            "properties" => {
                let (Some(props), Some(have)) = (rule.as_object(), v.as_object()) else {
                    return;
                };
                for (name, p) in props {
                    let Some(v) = have.get(name) else { continue };
                    let path = format!("{path}/{name}");
                    self.check(at, p, v, &path, out);
                }
            }
            "required" => {
                for name in rule.as_array().into_iter().flatten() {
                    let name = name.as_str().unwrap_or_default();
                    if v.as_object().is_some_and(|o| !o.contains_key(name)) {
                        fail(format!("lacks {name}"));
                    }
                }
            }
            "additionalProperties" => {
                let known = s.get("properties").and_then(Value::as_object);
                for (name, v) in v.as_object().into_iter().flatten() {
                    if known.is_none_or(|k| !k.contains_key(name)) {
                        if rule == &Value::Bool(false) {
                            out.push(format!("{path}: does not know {name}"));
                        } else {
                            self.check(at, rule, v, &format!("{path}/{name}"), out);
                        }
                    }
                }
            }
            "propertyNames" => {
                for name in v.as_object().into_iter().flat_map(Map::keys) {
                    self.check(at, rule, &Value::from(name.as_str()), path, out);
                }
            }
            "dependentRequired" => {
                for (name, needs) in rule.as_object().into_iter().flatten() {
                    for need in needs.as_array().into_iter().flatten() {
                        let need = need.as_str().unwrap_or_default();
                        if v.get(name).is_some() && v.get(need).is_none() {
                            fail(format!("{name} without {need}"));
                        }
                    }
                }
            }
            "items" => {
                for (n, item) in v.as_array().into_iter().flatten().enumerate() {
                    self.check(at, rule, item, &format!("{path}/{n}"), out);
                }
            }
            "maxItems" if v.as_array().is_some_and(|a| size(a.len()) > count()) => {
                fail("too many items".to_owned());
            }
            "minItems" if v.as_array().is_some_and(|a| size(a.len()) < count()) => {
                fail("too few items".to_owned());
            }
            "maxProperties" if v.as_object().is_some_and(|o| size(o.len()) > count()) => {
                fail("too many properties".to_owned());
            }
            "uniqueItems" => {
                let items = v.as_array().map_or(&[][..], Vec::as_slice);
                if items
                    .iter()
                    .enumerate()
                    .any(|(n, i)| items.iter().take(n).any(|before| before == i))
                {
                    fail("an item twice".to_owned());
                }
            }
            "maxLength"
                if v.as_str()
                    .is_some_and(|t| size(t.chars().count()) > count()) =>
            {
                fail("too long".to_owned());
            }
            "minLength"
                if v.as_str()
                    .is_some_and(|t| size(t.chars().count()) < count()) =>
            {
                fail("too short".to_owned());
            }
            "x-maxUtf8Bytes" if v.as_str().is_some_and(|t| size(t.len()) > count()) => {
                fail("too many bytes".to_owned());
            }
            "minimum" if v.as_i64().zip(rule.as_i64()).is_some_and(|(v, r)| v < r) => {
                fail(format!("{v} is below {rule}"));
            }
            "maximum" if v.as_u64().zip(rule.as_u64()).is_some_and(|(v, r)| v > r) => {
                fail(format!("{v} is above {rule}"));
            }
            "pattern" => {
                let fits = |t: &str| pattern::matches(rule.as_str().unwrap_or_default(), t);
                if v.as_str().is_some_and(|t| !fits(t)) {
                    fail(format!("{v} does not match {rule}"));
                }
            }
            "allOf" => {
                for part in rule.as_array().into_iter().flatten() {
                    self.check(at, part, v, path, out);
                }
            }
            "anyOf" if all(&|p| !self.fits(at, p, v)) => {
                fail(format!("none of the shapes: {}", self.why(at, rule, v)));
            }
            "oneOf" => {
                // Of a core shape and one of the extension, the echo says which it is.
                let own = |p: &&Value| {
                    let to = p.get("$ref").and_then(Value::as_str).unwrap_or_default();
                    self.resolve(at.doc, to)
                        .is_some_and(|(doc, _)| into_extension(at.doc, doc))
                };
                let parts = rule.as_array().into_iter().flatten();
                let extended = at.echo && parts.clone().any(|p| own(&p));
                let parts = parts.filter(|p| !extended || own(p));
                match parts.filter(|p| self.fits(at, p, v)).count() {
                    1 => {}
                    0 => fail(format!("none of the shapes: {}", self.why(at, rule, v))),
                    _ => fail("more than one of the shapes".to_owned()),
                }
            }
            "not" if self.fits(at, rule, v) => fail(format!("must not be {rule}")),
            "if" => {
                let then = if self.fits(at, rule, v) {
                    "then"
                } else {
                    "else"
                };
                if let Some(rule) = s.get(then) {
                    self.check(at, rule, v, path, out);
                }
            }
            _ => {}
        }
    }

    /// The first fault of each shape.
    fn why(&self, at: At<'_>, shapes: &Value, v: &Value) -> String {
        let mut all = Vec::new();
        for shape in shapes.as_array().into_iter().flatten() {
            let mut out = Vec::new();
            self.check(at, shape, v, "", &mut out);
            all.extend(out.into_iter().next());
        }
        all.join(" | ")
    }

    /// Every keyword that the check does not know, every reference that leads nowhere, and
    /// every pattern that [`pattern`] cannot read.
    pub fn unknown_keywords(&self) -> Vec<String> {
        const KNOWN: [&str; 27] = [
            "$ref",
            "type",
            "const",
            "enum",
            "properties",
            "required",
            "additionalProperties",
            "propertyNames",
            "dependentRequired",
            "items",
            "maxItems",
            "minItems",
            "maxProperties",
            "uniqueItems",
            "maxLength",
            "minLength",
            "x-maxUtf8Bytes",
            "minimum",
            "maximum",
            "pattern",
            "allOf",
            "anyOf",
            "oneOf",
            "not",
            "if",
            "then",
            "else",
        ];
        fn walk(r: &Registry, doc: &str, s: &Value, at: &str, out: &mut Vec<String>) {
            let Some(s) = s.as_object() else { return };
            for (key, rule) in s {
                let at = format!("{at}/{key}");
                if !KNOWN.contains(&key.as_str()) && !NOTES.contains(&key.as_str()) {
                    out.push(format!("{doc}{at}: unknown keyword"));
                }
                match key.as_str() {
                    "$ref" => {
                        if r.resolve(doc, rule.as_str().unwrap_or_default()).is_none() {
                            out.push(format!("{doc}{at}: {rule} leads nowhere"));
                        }
                    }
                    "pattern" => {
                        if let Err(e) = pattern::parse(rule.as_str().unwrap_or_default()) {
                            out.push(format!("{doc}{at}: {e}"));
                        }
                    }
                    "properties" | "$defs" => {
                        for (name, s) in rule.as_object().into_iter().flatten() {
                            walk(r, doc, s, &format!("{at}/{name}"), out);
                        }
                    }
                    "allOf" | "anyOf" | "oneOf" => {
                        for (n, s) in rule.as_array().into_iter().flatten().enumerate() {
                            walk(r, doc, s, &format!("{at}/{n}"), out);
                        }
                    }
                    "items"
                    | "not"
                    | "if"
                    | "then"
                    | "else"
                    | "additionalProperties"
                    | "propertyNames" => walk(r, doc, rule, &at, out),
                    _ => {}
                }
            }
        }
        let mut out = Vec::new();
        for (id, doc) in &self.docs {
            walk(self, id, doc, "", &mut out);
        }
        out
    }
}

/// Whether a reference from `from` to `to` leaves the core for the schemas of the
/// `ext.paseo` extension (SPEC §15.12). What stands there is only for a connection with
/// the echo.
fn into_extension(from: &str, to: &str) -> bool {
    of_extension(to) && !of_extension(from)
}

fn of_extension(doc: &str) -> bool {
    doc.ends_with(":ext-paseo")
}

fn without_extension(schema: &mut Value) {
    let own = |s: &Value| {
        let to = s.get("$ref").and_then(Value::as_str).unwrap_or_default();
        !to.split('#').next().is_some_and(of_extension)
    };
    match schema {
        Value::Object(fields) => {
            for key in ["oneOf", "anyOf"] {
                if let Some(Value::Array(shapes)) = fields.get_mut(key) {
                    shapes.retain(own);
                }
            }
            fields.values_mut().for_each(without_extension);
        }
        Value::Array(all) => all.iter_mut().for_each(without_extension),
        _ => {}
    }
}

/// What is wrong, by the schemas, with an answer that `caller` got to `payload`, with the
/// params if the call succeeded, and with the events that came with it.
pub fn answer_faults(caller: &Caller, payload: &[u8], raw: &[u8], events: &[Event]) -> Vec<String> {
    let r = if caller.extension {
        Registry::get()
    } else {
        Registry::core()
    };
    let mut out = Vec::new();
    for event in events {
        let frame = event.frame().unwrap_or_default();
        let frame: Value = serde_json::from_slice(&frame).unwrap_or_default();
        out.extend(event_faults(
            r,
            event.name().as_str(),
            &frame,
            caller.extension,
        ));
    }
    let (Ok(request), Ok(answer)) = (
        serde_json::from_slice::<Value>(payload),
        serde_json::from_slice::<Value>(raw),
    ) else {
        return out;
    };
    let method = request
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let (whole, said) = match answer.get("error") {
        Some(_) => ("response_error", "error"),
        None => ("response_ok", "answer"),
    };
    let faults = r.faults(whole, &answer, caller.extension);
    out.extend(faults.into_iter().map(|f| format!("{method} {said} {f}")));
    if let Some(result) = answer.get("result") {
        let faults = r.faults("request", &request, caller.extension);
        out.extend(faults.into_iter().map(|f| format!("{method} request{f}")));
        let params = request.get("params").unwrap_or(&Value::Null);
        for (kind, value) in [("params", params), ("result", result)] {
            let own = format!("{method}.{kind}_{}", caller.role().as_str());
            let name = match r.named(&own) {
                Some(_) => own,
                None => format!("{method}.{kind}"),
            };
            let faults = r.faults(&name, value, caller.extension);
            out.extend(faults.into_iter().map(|f| format!("{name}{f}")));
        }
        // What it says that another method answered is an answer of that method.
        if let ("operation.lookup", Some(inner)) = (method, result.get("result")) {
            let of = params.get("method").and_then(Value::as_str);
            let name = format!("{}.result", of.unwrap_or_default());
            let faults = r.faults(&name, inner, caller.extension);
            out.extend(faults.into_iter().map(|f| format!("{method} {name}{f}")));
        }
    }
    out
}

/// What is wrong with the `result` of `hello` or `auth`, which come before there is a
/// caller, for a client with this role.
pub fn handshake_faults(role: &str, method: &str, result: &Value) -> Vec<String> {
    let r = Registry::get();
    let own = format!("{method}.result_{role}");
    let name = match r.named(&own) {
        Some(_) => own,
        None => format!("{method}.result"),
    };
    let faults = r.faults(&name, result, false);
    faults.into_iter().map(|f| format!("{name}{f}")).collect()
}

/// What is wrong with the whole `frame` of an event, and with its params.
fn event_faults(r: &Registry, name: &str, frame: &Value, echo: bool) -> Vec<String> {
    let mut faults = r.faults("event", frame, echo);
    let params = frame.get("params").unwrap_or(&Value::Null);
    faults.extend(r.faults(&format!("{name}.params"), params, echo));
    faults.iter().map(|f| format!("{name}{f}")).collect()
}

/// Whether a schema has a member called `name`, so that an expectation can name it.
pub(crate) fn names_a_member(name: &str) -> bool {
    fn collect(v: &Value, out: &mut BTreeSet<String>) {
        match v {
            Value::Object(m) => {
                if let Some(Value::Object(p)) = m.get("properties") {
                    out.extend(p.keys().cloned());
                }
                m.values().for_each(|v| collect(v, out));
            }
            Value::Array(a) => a.iter().for_each(|v| collect(v, out)),
            _ => {}
        }
    }
    static NAMES: OnceLock<BTreeSet<String>> = OnceLock::new();
    let names = NAMES.get_or_init(|| {
        let mut out = BTreeSet::new();
        let docs = &Registry::get().docs;
        docs.values().for_each(|d| collect(d, &mut out));
        out
    });
    names.contains(name)
}

/// Every test that makes a call compares the answer with the schemas.
pub(crate) fn hold(caller: &Caller, payload: &[u8], raw: &[u8], events: &[Event]) {
    let faults = answer_faults(caller, payload, raw, events);
    assert!(faults.is_empty(), "not as the schemas say: {faults:#?}");
    note_values(caller, payload, raw);
}

/// The enum values in the answers of this process so far, by the place of the enum.
static VALUES: Mutex<BTreeMap<String, BTreeSet<String>>> = Mutex::new(BTreeMap::new());

fn note_values(caller: &Caller, payload: &[u8], raw: &[u8]) {
    let (Ok(request), Ok(answer)) = (
        serde_json::from_slice::<Value>(payload),
        serde_json::from_slice::<Value>(raw),
    ) else {
        return;
    };
    let Some(method) = request.get("method").and_then(Value::as_str) else {
        return;
    };
    let connection = Connection::of(caller.role().as_str(), caller.extension);
    let found = connection.grown(method, &answer).enums;
    if let Ok(mut values) = VALUES.lock() {
        for (place, value) in found {
            values.entry(place).or_default().insert(value);
        }
    }
}

/// What the answers of this process had, by the place of the enum
/// ([`crate::growth::Grown`]).
pub fn values_seen() -> BTreeMap<String, BTreeSet<String>> {
    VALUES.lock().map(|v| v.clone()).unwrap_or_default()
}

/// The regular expressions of the schemas: characters, classes, groups with `|`, and the
/// repetitions `*`, `+`, `{n}` and `{n,m}`, always from `^` to `$`.
pub mod pattern {
    use std::iter::Peekable;
    use std::str::Chars;

    /// One element and how often it may stand there.
    #[derive(Clone, Debug)]
    pub struct Part {
        one: One,
        min: usize,
        max: usize,
    }

    #[derive(Clone, Debug)]
    enum One {
        /// Whether the class is negated, and its ranges.
        Class(bool, Vec<(char, char)>),
        Group(Vec<Vec<Part>>),
    }

    /// Whether the whole of `text` matches. A pattern that cannot be read matches nothing.
    pub fn matches(pattern: &str, text: &str) -> bool {
        let text: Vec<char> = text.chars().collect();
        parse(pattern).is_ok_and(|p| ends(&p, &text, 0).contains(&text.len()))
    }

    /// Every place at which `parts` can end when they begin at `from`.
    fn ends(parts: &[Part], text: &[char], from: usize) -> Vec<usize> {
        let mut at = vec![from];
        for part in parts {
            let mut reached = if part.min == 0 {
                at.clone()
            } else {
                Vec::new()
            };
            for n in 1..=part.max {
                let mut next: Vec<usize> = Vec::new();
                for &i in &at {
                    match &part.one {
                        One::Class(not, ranges) => {
                            let hit = text.get(i).is_some_and(|c| {
                                ranges.iter().any(|(a, b)| a <= c && c <= b) != *not
                            });
                            if hit {
                                next.push(i.saturating_add(1));
                            }
                        }
                        One::Group(options) => {
                            next.extend(options.iter().flat_map(|o| ends(o, text, i)));
                        }
                    }
                }
                next.sort_unstable();
                next.dedup();
                if next.is_empty() {
                    break;
                }
                if n >= part.min {
                    reached.extend(&next);
                }
                at = next;
            }
            reached.sort_unstable();
            reached.dedup();
            at = reached;
        }
        at
    }

    pub fn parse(pattern: &str) -> Result<Vec<Part>, String> {
        let inner = pattern
            .strip_prefix('^')
            .and_then(|p| p.strip_suffix('$'))
            .ok_or_else(|| format!("{pattern}: not from ^ to $"))?;
        let mut chars = inner.chars().peekable();
        let mut options = alternatives(&mut chars).map_err(|e| format!("{pattern}: {e}"))?;
        match (chars.next(), options.len()) {
            (None, 1) => Ok(options.remove(0)),
            _ => Err(format!("{pattern}: cannot be read")),
        }
    }

    fn alternatives(p: &mut Peekable<Chars<'_>>) -> Result<Vec<Vec<Part>>, String> {
        let mut all = vec![Vec::new()];
        while let Some(&c) = p.peek() {
            if c == ')' {
                break;
            }
            p.next();
            let one = match c {
                '|' => {
                    all.push(Vec::new());
                    continue;
                }
                '(' => {
                    let options = alternatives(p)?;
                    if p.next() != Some(')') {
                        return Err("an open group".into());
                    }
                    One::Group(options)
                }
                '[' => class(p)?,
                '\\' => single(escaped(p)?),
                '.' | '*' | '+' | '?' | '{' | '}' | ']' | '^' | '$' => {
                    return Err(format!("{c} is not supported here"));
                }
                c => single(c),
            };
            let (min, max) = times(p)?;
            if let Some(last) = all.last_mut() {
                last.push(Part { one, min, max });
            }
        }
        Ok(all)
    }

    fn single(c: char) -> One {
        One::Class(false, vec![(c, c)])
    }

    fn escaped(p: &mut Peekable<Chars<'_>>) -> Result<char, String> {
        let hex = |p: &mut Peekable<Chars<'_>>, n: usize| {
            let digits: String = p.take(n).collect();
            let code = u32::from_str_radix(&digits, 16).ok();
            code.and_then(char::from_u32)
                .ok_or_else(|| format!("{digits} is no character"))
        };
        match p.next() {
            Some('u') => hex(p, 4),
            Some('x') => hex(p, 2),
            Some(c) if !c.is_ascii_alphanumeric() => Ok(c),
            other => Err(format!("the escape {other:?}")),
        }
    }

    fn class(p: &mut Peekable<Chars<'_>>) -> Result<One, String> {
        let not = p.next_if_eq(&'^').is_some();
        let mut ranges = Vec::new();
        loop {
            let c = match p.next() {
                None => return Err("an open class".into()),
                Some(']') => return Ok(One::Class(not, ranges)),
                Some('\\') => escaped(p)?,
                Some(c) => c,
            };
            let mut ahead = p.clone();
            if ahead.next() == Some('-') && ahead.next().is_some_and(|c| c != ']') {
                p.next();
                let end = match p.next() {
                    Some('\\') => escaped(p)?,
                    Some(c) => c,
                    None => return Err("an open class".into()),
                };
                ranges.push((c, end));
            } else {
                ranges.push((c, c));
            }
        }
    }

    fn times(p: &mut Peekable<Chars<'_>>) -> Result<(usize, usize), String> {
        match p.peek() {
            Some('*') => {
                p.next();
                Ok((0, usize::MAX))
            }
            Some('+') => {
                p.next();
                Ok((1, usize::MAX))
            }
            Some('{') => {
                p.next();
                let inner: String = p.by_ref().take_while(|c| *c != '}').collect();
                let (min, max) = inner.split_once(',').unwrap_or((&inner, &inner));
                let number = |t: &str| t.parse().map_err(|_| format!("the count {inner}"));
                Ok((number(min)?, number(max)?))
            }
            _ => Ok((1, 1)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_registry_uses_only_what_the_check_knows() {
        let unknown = Registry::get().unknown_keywords();
        assert!(unknown.is_empty(), "{unknown:#?}");
    }

    /// A client that knows nothing of the extension works with the schemas of the core alone:
    /// each shape of the extension has one of the core beside it. Every answer on a connection
    /// without the extension is held to these schemas, see [`answer_faults`].
    #[test]
    fn the_core_stands_without_the_extension() {
        fn look(schema: &Value, at: &str, refs: &mut usize, out: &mut Vec<String>) {
            match schema {
                Value::Object(fields) => {
                    if let Some(to) = fields.get("$ref").and_then(Value::as_str) {
                        *refs += 1;
                        if to.contains("ext-paseo") {
                            out.push(format!("{at} leads into the extension"));
                        }
                    }
                    for key in ["oneOf", "anyOf"] {
                        let shapes = fields.get(key).and_then(Value::as_array);
                        if shapes.is_some_and(Vec::is_empty) {
                            out.push(format!("{at} has no shape in the core"));
                        }
                    }
                    for (key, below) in fields {
                        look(below, &format!("{at}/{key}"), refs, out);
                    }
                }
                Value::Array(all) => {
                    for (n, below) in all.iter().enumerate() {
                        look(below, &format!("{at}/{n}"), refs, out);
                    }
                }
                _ => {}
            }
        }
        let core = Registry::core();
        assert_eq!(core.docs.len() + 1, Registry::get().docs.len());
        let (mut refs, mut out) = (0, Vec::new());
        for (id, doc) in &core.docs {
            look(doc, id, &mut refs, &mut out);
        }
        assert!(refs > 100, "only {refs} references read");
        assert!(out.is_empty(), "{out:#?}");
    }

    #[test]
    fn an_event_is_compared_as_a_whole() {
        use serde_json::json;
        let swarm = "swarm_0123456789ABCDEFGHJKMNPQRS";
        let of = |frame: Value| event_faults(Registry::get(), "inbox.available", &frame, false);
        let sound = json!({"event": "inbox.available", "params": {"swarm_id": swarm}});
        assert!(of(sound.clone()).is_empty());
        for (at, value) in [
            ("event", json!("no name")),
            ("more", json!(1)),
            ("params", json!({})),
            ("params", json!({"swarm_id": "x"})),
            ("params", json!({"swarm_id": swarm, "more": 1})),
        ] {
            let mut bad = sound.clone();
            bad[at] = value;
            assert_eq!(of(bad.clone()).len(), 1, "{bad}");
        }
    }

    #[test]
    fn patterns() {
        for (p, yes, no) in [
            ("^a{2}$", &["aa"][..], &["a", "aaa", ""][..]),
            (
                "^[a-z][a-z0-9_-]{0,3}$",
                &["a", "a-_9"],
                &["", "9", "abcde", "aB"],
            ),
            (
                "^(op|drv)_[0-7]$",
                &["op_1", "drv_7"],
                &["op_8", "opdrv_1", "_1"],
            ),
            (
                "^(0|[1-9][0-9]{0,3})\\.(0|[1-9][0-9]{0,3})$",
                &["0.4", "10.0"],
                &["0", "01.1"],
            ),
            (
                "^[^\\u0000-\\u001F\\u007F]+$",
                &["é x"],
                &["", "a\n", "\u{7f}"],
            ),
            (
                "^[a-z]+(-[a-z]+)*(\\.[a-z]+)*$",
                &["a-b.c.d"],
                &["a-", ".a", "a..b"],
            ),
            ("^\\\\\\\\\\.\\\\pipe$", &["\\\\.\\pipe"], &["\\.\\pipe"]),
        ] {
            assert!(yes.iter().all(|t| pattern::matches(p, t)), "{p}");
            assert!(!no.iter().any(|t| pattern::matches(p, t)), "{p}");
        }
        for bad in ["a", "^a?$", "^(a$", "^[a$", "^.$", "^\\d$"] {
            assert!(pattern::parse(bad).is_err(), "{bad}");
        }
    }

    /// A call with an answer that the schemas do not have ends the test that made it.
    #[test]
    #[should_panic(expected = "not as the schemas say")]
    fn an_answer_of_another_shape_ends_the_test() {
        let caller = Caller::operator("op_0123456789ABCDEFGHJKMNPQRS".parse().unwrap(), []);
        let request = br#"{"id":1,"method":"swarm.list","params":{}}"#;
        hold(&caller, request, br#"{"id":1,"result":{"swarms":7}}"#, &[]);
    }

    /// A connection without the echo sees the core shape only, one with the echo that of the
    /// extension only.
    #[test]
    fn the_echo_decides_the_shape() {
        use serde_json::json;
        let r = Registry::get();
        let core = json!({"driver_epoch": 1, "attach_epoch": 1});
        let more = json!({"driver_epoch": 1, "attach_epoch": 1, "mode_revision": 1});
        for (value, echo, fits) in [
            (&core, false, true),
            (&core, true, false),
            (&more, false, false),
            (&more, true, true),
        ] {
            let faults = r.faults("driver.attach.result", value, echo);
            assert_eq!(faults.is_empty(), fits, "{value} {echo}: {faults:?}");
        }
    }

    /// Each keyword refuses something: a check that lets everything through would keep every
    /// other test green.
    #[test]
    fn each_keyword_refuses() {
        use serde_json::json;
        let r = Registry::get();
        let at = At {
            doc: "none",
            echo: false,
        };
        let id = "urn:swarm-kernel:0.4:common#/$defs/member_id";
        for (schema, good, bad) in [
            (json!({"$ref": id}), json!("alice"), json!("A b")),
            (json!({"type": "integer"}), json!(1), json!(1.5)),
            (json!({"const": true}), json!(true), json!(false)),
            (json!({"enum": ["a"]}), json!("a"), json!("b")),
            (
                json!({"properties": {"a": {"const": 1}}}),
                json!({"a": 1}),
                json!({"a": 2}),
            ),
            (json!({"required": ["a"]}), json!({"a": 1}), json!({})),
            (
                json!({"additionalProperties": false}),
                json!({}),
                json!({"a": 1}),
            ),
            (
                json!({"additionalProperties": {"const": 1}}),
                json!({"a": 1}),
                json!({"a": 2}),
            ),
            (
                json!({"propertyNames": {"maxLength": 1}}),
                json!({"a": 1}),
                json!({"ab": 1}),
            ),
            (
                json!({"dependentRequired": {"a": ["b"]}}),
                json!({"b": 1}),
                json!({"a": 1}),
            ),
            (json!({"items": {"const": 1}}), json!([1]), json!([1, 2])),
            (json!({"maxItems": 1}), json!([1]), json!([1, 2])),
            (json!({"minItems": 1}), json!([1]), json!([])),
            (
                json!({"maxProperties": 1}),
                json!({"a": 1}),
                json!({"a": 1, "b": 1}),
            ),
            (json!({"uniqueItems": true}), json!([1, 2]), json!([1, 1])),
            (json!({"maxLength": 1}), json!("é"), json!("ab")),
            (json!({"minLength": 2}), json!("ab"), json!("é")),
            (json!({"x-maxUtf8Bytes": 1}), json!("a"), json!("é")),
            (json!({"minimum": 1}), json!(1), json!(0)),
            (json!({"maximum": 1}), json!(1), json!(2)),
            (json!({"pattern": "^a$"}), json!("a"), json!("b")),
            (
                json!({"allOf": [{"minimum": 1}, {"maximum": 2}]}),
                json!(2),
                json!(3),
            ),
            (
                json!({"anyOf": [{"const": 1}, {"const": 2}]}),
                json!(2),
                json!(3),
            ),
            (
                json!({"oneOf": [{"minimum": 1}, {"minimum": 3}]}),
                json!(2),
                json!(3),
            ),
            (json!({"not": {"const": 1}}), json!(2), json!(1)),
            (
                json!({"if": {"minimum": 5}, "then": {"const": 6}}),
                json!(6),
                json!(7),
            ),
            (
                json!({"if": {"minimum": 5}, "else": {"const": 1}}),
                json!(1),
                json!(2),
            ),
        ] {
            assert!(r.fits(at, &schema, &good), "{schema} {good}");
            assert!(!r.fits(at, &schema, &bad), "{schema} {bad}");
        }
    }
}
