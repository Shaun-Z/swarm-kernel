//! H1-7 part 5 (kernel-dev): what may change within 0.4 (SPEC §15.15), kept by the schemas:
//! every enum in an answer says what an unknown value means, and what a client hashes,
//! compares or sends back is closed.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use swarm_kernel_testkit::schema::Registry;

const SPEC: &str = include_str!("../../../protocol/SPEC.md");

/// An object or an enum that a definition leads to.
struct Found<'a> {
    schema: &'a Value,
    /// The closed definition that it is, or is a part of.
    closed: Option<&'a str>,
}

/// All that the definitions chosen by `root` lead to, by place: the document, the nearest
/// named definition and the path from there.
fn reach<'a>(r: &'a Registry, root: impl Fn(&str) -> bool) -> BTreeMap<String, Found<'a>> {
    let mut out = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for (doc, name, schema) in r.definitions().filter(|(_, name, _)| root(name)) {
        walk(
            r,
            doc,
            &format!("{doc}/{name}"),
            schema,
            None,
            &mut seen,
            &mut out,
        );
    }
    out
}

fn walk<'a>(
    r: &'a Registry,
    doc: &'a str,
    place: &str,
    schema: &'a Value,
    closed: Option<&'a str>,
    seen: &mut BTreeSet<(String, bool)>,
    out: &mut BTreeMap<String, Found<'a>>,
) {
    if let Value::Array(all) = schema {
        for (n, s) in all.iter().enumerate() {
            walk(r, doc, &format!("{place}/{n}"), s, closed, seen, out);
        }
    }
    let Value::Object(fields) = schema else {
        return;
    };
    if let Some(to) = fields.get("$ref").and_then(Value::as_str) {
        // A reference that leads nowhere is found by the test of the registry itself.
        let Some((doc, target)) = r.resolve(doc, to) else {
            return;
        };
        let name = to.rsplit_once("$defs/").map_or(to, |(_, name)| name);
        let closed = match target.get("x-closed") {
            Some(_) => Some(name),
            None => closed,
        };
        let place = format!("{doc}/{name}");
        if seen.insert((place.clone(), closed.is_some())) {
            walk(r, doc, &place, target, closed, seen, out);
        }
    }
    if fields.contains_key("enum") || fields.contains_key("properties") {
        // Reached in both ways, it is open.
        let found = out
            .entry(place.to_owned())
            .or_insert(Found { schema, closed });
        found.closed = found.closed.and(closed);
    }
    for (key, s) in fields {
        if !matches!(key.as_str(), "$ref" | "enum" | "x-unknown") {
            walk(r, doc, &format!("{place}/{key}"), s, closed, seen, out);
        }
    }
}

/// What the kernel sends: the results, and the params of the events.
fn sent(name: &str) -> bool {
    const EVENTS: [&str; 2] = ["message.state.params", ".available.params"];
    name.contains(".result") || EVENTS.iter().any(|e| name.ends_with(e))
}

fn taken(name: &str) -> bool {
    name.ends_with(".params") && !sent(name)
}

#[test]
fn an_unknown_value_in_an_answer_has_a_meaning() {
    let answers = reach(Registry::get(), sent);
    let enums = || {
        answers
            .iter()
            .filter(|(_, f)| f.schema.get("enum").is_some())
    };
    assert!(enums().count() > 40, "the walk finds the enums");
    let without: Vec<_> = enums()
        // A policy and a grant grow only by a capability.
        .filter(|(_, f)| !matches!(f.closed, Some("policy" | "grant")))
        .filter(|(_, f)| {
            let meaning = f.schema.get("x-unknown").and_then(Value::as_str);
            meaning.is_none_or(|m| m.len() < 10)
        })
        .map(|(place, _)| place)
        .collect();
    assert_eq!(without, Vec::<&String>::new());
}

#[test]
fn what_a_client_sends_back_or_hashes_is_closed() {
    let r = Registry::get();
    let answers = reach(r, sent);
    let params = reach(r, taken);
    let hashed = reach(r, |name| {
        matches!(
            name,
            "handback_header" | "handback_intent" | "handback_delivery" | "lineage_record"
        )
    });
    let open: Vec<_> = answers
        .iter()
        .filter(|(_, f)| {
            f.schema
                .get("properties")
                .is_some_and(|p| p != &serde_json::json!({}))
        })
        .filter(|(place, _)| params.contains_key(*place) || hashed.contains_key(*place))
        .filter(|(_, f)| f.closed.is_none())
        .map(|(place, _)| place)
        .collect();
    assert_eq!(open, Vec::<&String>::new());
}

#[test]
fn the_spec_names_every_closed_object() {
    let marked: BTreeSet<&str> = Registry::get()
        .definitions()
        .filter(|(_, _, s)| s.get("x-closed").is_some())
        .map(|(_, name, _)| name)
        .collect();
    let text = SPEC.split("**Closed objects.**").nth(1).unwrap();
    let text = text.split("\n\n").nth(1).unwrap();
    let named: BTreeSet<&str> = text.lines().filter_map(|l| l.split('`').nth(1)).collect();
    assert_eq!(marked, named);
}
