//! H1-7 part 5 (kernel-dev): what may change within 0.4 (SPEC §15.15), kept by the schemas:
//! every enum in an answer says what an unknown value means, and what a client hashes,
//! compares or sends back is closed.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};
use swarm_kernel_proto::envelope::{EventName, Method};
use swarm_kernel_testkit::growth::{Connection, EVENT, FIELD, OTHER_FORMS, VALUE};
use swarm_kernel_testkit::schema::Registry;
use swarm_kernel_testkit::vectors::{load_all, vectors_dir};

const SPEC: &str = include_str!("../../../protocol/SPEC.md");
const EXT: &str = include_str!("../../../protocol/EXT-PASEO.md");

/// Each field of an answer with a fixed value.
const FIXED: [&str; 32] = [
    "authority/operation.lookup.result/status",
    "authority/swarm.list.result/incomplete",
    "authority/swarm.status.result/properties/members/items/pull_only",
    "authority/swarm.status.result/properties/members/items/suspended",
    "authority/swarm_list_damaged/damaged",
    "common/delivery_view/exposed",
    "common/delivery_view/stranded",
    "common/delivery_view/withdrawn",
    "credential/session.credential.issue.result/credential_withheld",
    "delivery/delivery.resolve.result/exposed",
    "delivery/delivery.resolve.result/outcome_unknown",
    "driver/driver.reconcile.result/properties/resolved/items/exposed",
    "driver/driver.reconcile.result/properties/resolved/items/outcome_unknown",
    "driver/driver.report.result/exposed",
    "driver/driver.report.result/outcome_unknown",
    "events/message.state.params/exposed",
    "events/message.state.params/stranded",
    "events/message.state.params/withdrawn",
    "ext-paseo/classification/kind",
    "ext-paseo/handback_delivery/exposed",
    "ext-paseo/paseo.swarm.mode.get.result/drivers_damaged",
    "ext-paseo/paseo.swarm.mode.get.result/handback_damaged",
    "ext-paseo/paseo.swarm.mode.get.result/message_counter_damaged",
    "handshake/auth.result/properties/principal/kind",
    "handshake/auth.result_session/properties/principal/kind",
    "lifecycle/member.spawn.result/outcome",
    "message/message.send.result/state",
    "policy/grant/capability",
    "policy/policy/format",
    "policy/swarm.create.result/lineage_revision",
    "policy/swarm.create.result/policy_revision",
    "session/session.open.result/credential_withheld",
];

/// The fields that not every form has, form by form, for each value of an answer with several.
const FORMS: [(&str, &str); 20] = [
    ("authority/driver.attach.result", " | mode_revision"),
    (
        "authority/operation.lookup.result",
        "params_digest result | ",
    ),
    (
        "authority/swarm.list.result/properties/swarms/items",
        "damaged | authority lineage_revision origin policy_revision project_id registered_at_ms team_id | authority lineage_revision mode_revision native_mode origin policy_revision project_id registered_at_ms registration registration_revision team_id",
    ),
    (
        "authority/swarm.list.result/properties/swarms/items/oneOf/1",
        " | mode_revision native_mode registration registration_revision",
    ),
    (
        "authority/swarm.status.result/properties/record",
        " | mode_revision native_mode paseo_placement transition",
    ),
    ("availability/member_availability", "retry_after_ms | "),
    ("availability/recipient_availability", "retry_after_ms | "),
    ("common/as_of", " | mode_revision"),
    (
        "credential/session.credential.issue.result",
        "token | credential_withheld",
    ),
    ("error/busy_data", "retry_after_ms | reason"),
    ("error/conflict_data", " | swarm_id | count expires_at_ms"),
    ("error/forbidden_data", " | next_available_at_ms reasons"),
    ("ext-paseo/classification", " | code | code | missing | "),
    (
        "ext-paseo/paseo.swarm.handback.get.result",
        "header | policy | lineage next_cursor | intents next_cursor | deliveries next_cursor",
    ),
    (
        "ext-paseo/paseo.swarm.mode.get.result",
        "drivers | drivers_damaged",
    ),
    ("handshake/auth.result/properties/principal", " | operator"),
    (
        "lifecycle/driver.intents.result/properties/intents/items",
        " | paseo_placement project_ref publication_digest",
    ),
    (
        "lifecycle/intent.list.result/properties/intents/items",
        " | paseo_placement project_ref publication_digest",
    ),
    (
        "lifecycle/member.spawn.result",
        "intent_id lineage_revision member | proposal",
    ),
    ("policy/grant", " | scope | scope | scope"),
];

/// An object, an enum or a choice of forms that a definition leads to.
struct Found<'a> {
    doc: &'a str,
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
    if ["enum", "properties", "oneOf", "anyOf"]
        .iter()
        .any(|k| fields.contains_key(*k))
    {
        // Reached in both ways, it is open.
        let found = out.entry(place.to_owned()).or_insert(Found {
            doc,
            schema,
            closed,
        });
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

/// The data of an error.
fn refused(name: &str) -> bool {
    name.ends_with("_data")
}

fn taken(name: &str) -> bool {
    name.ends_with(".params") && !sent(name)
}

/// `envelope.json` keeps no list of the methods and events: a method or an event is one that
/// has `<name>.params` in a schema. These are exactly those of the program, and all of them
/// fit the patterns of the envelope.
#[test]
fn the_schemas_have_the_methods_and_events_of_the_program() {
    let r = Registry::get();
    let (mut methods, mut events) = (BTreeSet::new(), BTreeSet::new());
    for (doc, name, _) in r.definitions() {
        if let Some((name, _)) = name.split_once(".params") {
            let of = match doc.ends_with(":events") {
                true => &mut events,
                false => &mut methods,
            };
            of.insert(name.to_owned());
        }
    }
    let sent: BTreeSet<String> = EventName::ALL.map(|e| e.as_str().to_owned()).into();
    assert_eq!(events, sent);
    let taken: BTreeSet<String> = Method::ALL.map(|m| m.as_str().to_owned()).into();
    assert_eq!(methods, taken);
    for (kind, names) in [("event_name", events), ("method", methods)] {
        for name in names {
            let faults = r.faults(kind, &Value::from(name.as_str()), true);
            assert!(faults.is_empty(), "{name}: {faults:?}");
        }
    }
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

    // A client goes by the code where it does not know the reason.
    let data = reach(Registry::get(), refused);
    let enums = data
        .iter()
        .filter(|(place, f)| f.schema.get("enum").is_some() && !place.ends_with("/reason"));
    let (mut seen, mut without) = (0, Vec::new());
    for (place, f) in enums {
        seen += 1;
        if f.schema.get("x-unknown").is_none() {
            without.push(place);
        }
    }
    assert_eq!((seen, without), (1, Vec::new()));
}

/// The proxy counts what it makes unknown, and the reasons in the data of an error grow.
#[test]
fn an_unknown_state_is_counted_and_an_unknown_reason_arrives() {
    let status = json!({"id": 1, "result": {"pools": [
            {"pool": "p", "dispatching": 1, "queued": 2, "uncertain": 3}],
        "intents": {"pending": 1, "dispatching": 0, "uncertain": 0}}});
    for (of, pool, intents) in [
        ("delivery_state", [0, 0, 6], [1, 0, 0]),
        ("intent_state", [1, 2, 3], [0, 0, 1]),
        ("outage_reason", [1, 2, 3], [1, 0, 0]),
    ] {
        let later = Connection::new(Some(of.to_owned())).grown("swarm.status", &status);
        let read = |at: &str| later.frame.pointer(at).and_then(Value::as_u64);
        let got =
            ["dispatching", "queued", "uncertain"].map(|n| read(&format!("/result/pools/0/{n}")));
        assert_eq!(got, pool.map(Some), "{of}");
        let got =
            ["pending", "dispatching", "uncertain"].map(|n| read(&format!("/result/intents/{n}")));
        assert_eq!(got, intents.map(Some), "{of}");
    }
    let data = json!({"reason": "spawn_refused", "reasons": ["count"]});
    let refused = json!({"id": 1, "error": {"code": "forbidden", "message": "no", "data": data}});
    let place = "spawn_refused_data/reasons";
    let later = Connection::new(Some(place.to_owned())).grown("member.spawn", &refused);
    assert_eq!(later.enums, [(place.to_owned(), "count".to_owned())]);
    let data = &later.frame["error"]["data"];
    assert_eq!(data["reasons"], json!([VALUE]));
    assert_eq!(data["reason"], "spawn_refused");
    assert!(data.get(FIELD).is_some());
}

/// A fixed value in an answer has no `x-unknown`: another value there, and another shape of
/// its `oneOf`, needs a capability. The list says where that is, so that a new place is a
/// decision. The states of an availability are not in it, their object has the meaning.
#[test]
fn a_fixed_value_in_an_answer_is_in_the_list() {
    let answers = reach(Registry::get(), sent);
    let field = |f: &Found<'_>, name: &str, key: &str| {
        let field = f.schema.get("properties").and_then(|p| p.get(name));
        field.is_some_and(|s| s.get(key).is_some())
    };
    let mut found = BTreeSet::new();
    for (place, f) in &answers {
        let fields = f.schema.get("properties").and_then(Value::as_object);
        for name in fields.into_iter().flatten().map(|(name, _)| name) {
            // An `if` only asks for a value.
            if !field(f, name, "const") || place.split('/').any(|p| p == "if") {
                continue;
            }
            // The object around the shapes can say what an unknown value means.
            let around = place.split_once("/oneOf/").map(|(around, _)| around);
            if around.is_some_and(|a| answers.get(a).is_some_and(|f| field(f, name, "$ref"))) {
                continue;
            }
            let place = place.rsplit_once(':').map_or(place.as_str(), |(_, p)| p);
            let place = place.split("/oneOf/").next().unwrap_or(place);
            found.insert(format!("{place}/{name}"));
        }
    }
    let list = FIXED.map(str::to_owned).into();
    assert_eq!(found, list);
}

/// The forms of a `oneOf` or an `anyOf`, each with its document.
fn forms<'a>(r: &'a Registry, doc: &'a str, schema: &'a Value) -> Vec<(&'a str, &'a Value)> {
    let (doc, schema) = target(r, doc, schema);
    let inner = ["oneOf", "anyOf"]
        .iter()
        .find_map(|k| schema.get(k)?.as_array());
    match inner {
        // The object around the forms is the value, and they only narrow it.
        Some(inner) if schema.get("properties").is_none() => {
            inner.iter().flat_map(|s| forms(r, doc, s)).collect()
        }
        _ => vec![(doc, schema)],
    }
}

fn target<'a>(r: &'a Registry, doc: &'a str, schema: &'a Value) -> (&'a str, &'a Value) {
    let to = schema.get("$ref").and_then(Value::as_str);
    // A reference that leads nowhere is found by the test of the registry itself.
    match to.and_then(|to| r.resolve(doc, to)) {
        Some((doc, schema)) => target(r, doc, schema),
        None => (doc, schema),
    }
}

fn names<'a>(schema: &'a Value, key: &str) -> BTreeSet<&'a str> {
    match schema.get(key) {
        Some(Value::Object(fields)) => fields.keys().map(String::as_str).collect(),
        Some(Value::Array(all)) => all.iter().filter_map(Value::as_str).collect(),
        _ => BTreeSet::new(),
    }
}

/// Whether no value fits both, by what the two schemas say themselves.
fn apart(r: &Registry, a: (&str, &Value), b: (&str, &Value)) -> bool {
    let all = |(doc, s)| -> Vec<(String, Value)> {
        let all = forms(r, doc, s).into_iter();
        all.map(|(doc, s)| (doc.to_owned(), s.clone())).collect()
    };
    let (a, b) = (all(a), all(b));
    a.iter().all(|a| {
        b.iter()
            .all(|b| one_way(r, a, b) || one_way(r, b, a) || by_field(r, a, b))
    })
}

fn one_way(r: &Registry, (_, a): &(String, Value), (doc, b): &(String, Value)) -> bool {
    let fixed = match (a.get("const"), a.get("enum").and_then(Value::as_array)) {
        (Some(one), _) => Some(vec![one]),
        (None, all) => all.map(|all| all.iter().collect()),
    };
    if let Some(fixed) = fixed {
        return fixed.iter().all(|v| !r.holds(doc, true, b, v));
    }
    let types = (a.get("type"), b.get("type"));
    if let (Some(a), Some(b)) = types
        && a != b
    {
        return true;
    }
    let needs = names(a, "required");
    let known = names(b, "properties");
    let closed = b.get("additionalProperties") == Some(&json!(false));
    let never = b.get("not").map(|not| names(not, "required"));
    closed && needs.iter().any(|n| !known.contains(n))
        || never.is_some_and(|never| !never.is_empty() && never.is_subset(&needs))
}

/// A field that both need tells them apart.
fn by_field(r: &Registry, (da, a): &(String, Value), (db, b): &(String, Value)) -> bool {
    let needs = names(b, "required");
    let field = |s: &Value, name: &str| s.get("properties").and_then(|p| p.get(name)).cloned();
    names(a, "required")
        .into_iter()
        .filter(|n| needs.contains(n))
        .filter_map(|n| field(a, n).zip(field(b, n)))
        .any(|(a, b)| apart(r, (da, &a), (db, &b)))
}

/// A strict validator takes a value of a `oneOf` only if exactly one form fits. So no value may
/// fit two, in answers and in params.
#[test]
fn no_value_fits_two_forms() {
    fn look(
        r: &Registry,
        doc: &str,
        at: &str,
        schema: &Value,
        seen: &mut usize,
        out: &mut Vec<String>,
    ) {
        if let Some(all) = schema.get("oneOf").and_then(Value::as_array) {
            for (n, a) in all.iter().enumerate() {
                for (m, b) in all.iter().enumerate().skip(n + 1) {
                    *seen += 1;
                    if !apart(r, (doc, a), (doc, b)) {
                        out.push(format!("{at}: {n} and {m}"));
                    }
                }
            }
        }
        match schema {
            Value::Object(o) => o
                .iter()
                .for_each(|(k, s)| look(r, doc, &format!("{at}/{k}"), s, seen, out)),
            Value::Array(a) => a
                .iter()
                .enumerate()
                .for_each(|(n, s)| look(r, doc, &format!("{at}/{n}"), s, seen, out)),
            _ => {}
        }
    }
    let r = Registry::get();
    let (mut seen, mut out) = (0, Vec::new());
    for (doc, name, schema) in r.definitions() {
        look(
            r,
            doc,
            &format!("{doc}/{name}"),
            schema,
            &mut seen,
            &mut out,
        );
    }
    assert!(seen > 60, "only {seen} pairs");
    assert_eq!(out, Vec::<String>::new());

    // The two that were wrong once: the check sees them.
    let done = json!({"type": "object", "properties": {"kind": {"const": "done"}},
        "required": ["kind"], "additionalProperties": false});
    let mut placed = done.clone();
    placed["properties"]["placement"] = json!({"type": "string"});
    let doc = r.named("grant").unwrap().0;
    assert!(!apart(r, (doc, &done), (doc, &placed)));
    placed["required"] = json!(["kind", "placement"]);
    assert!(apart(r, (doc, &done), (doc, &placed)));
    let (a, b) = (json!({"required": ["a"]}), json!({"required": ["b"]}));
    assert!(!apart(r, (doc, &a), (doc, &b)));
}

/// The forms of an `anyOf` may overlap, so `no_value_fits_two_forms` does not look at them. Each
/// is a decision: a `oneOf` that becomes an `anyOf` has to come into this list with a reason.
#[test]
fn every_any_of_has_a_reason() {
    const REASONS: [(&str, &str); 10] = [
        (
            "authority/adopt_record/properties/granted/items",
            "the prefix of an ID says what it names",
        ),
        (
            "common/session_owner",
            "the prefix of an ID says what it names",
        ),
        (
            "ext-paseo/manifest_entry/properties/state",
            "`kind` decides, and a word of both enums is over in both or in none",
        ),
        (
            "ext-paseo/manifest_entry/properties/state_at_begin",
            "`kind` decides, and a word of both enums is over in both or in none",
        ),
        (
            "ext-paseo/paseo.swarm.mode.begin.params/allOf/0/else/not",
            "a condition, not the forms of a value",
        ),
        (
            "ext-paseo/paseo.swarm.mode.manifest.result/properties/items",
            "only the empty list fits both",
        ),
        (
            "lifecycle/driver.intents.result/properties/intents/items",
            "the second one has the fields of the first and those of the extension",
        ),
        (
            "lifecycle/intent.list.result/properties/intents/items",
            "the second one has the fields of the first and those of the extension",
        ),
        (
            "lifecycle/intent_outcome/oneOf/0",
            "params: what fits both means the same",
        ),
        (
            "policy/plan_entry/allOf/0/else/not",
            "a condition, not the forms of a value",
        ),
    ];
    fn look(at: &str, schema: &Value, out: &mut Vec<String>) {
        if schema.get("anyOf").is_some_and(Value::is_array) {
            out.push(at.to_owned());
        }
        match schema {
            Value::Object(o) => o
                .iter()
                .for_each(|(k, s)| look(&format!("{at}/{k}"), s, out)),
            Value::Array(a) => {
                let all = a.iter().enumerate();
                all.for_each(|(n, s)| look(&format!("{at}/{n}"), s, out));
            }
            _ => {}
        }
    }
    let mut found = Vec::new();
    for (doc, name, schema) in Registry::get().definitions() {
        let doc = doc.rsplit(':').next().unwrap();
        look(&format!("{doc}/{name}"), schema, &mut found);
    }
    found.sort();
    assert_eq!(found, REASONS.map(|(place, _)| place));
}

/// What tells the forms of a value in an answer apart. A later kernel may not give a form a
/// field that another one has without a capability (SPEC §15.15), except in the data of an
/// error. So a new form, or a field that moves, is a decision.
#[test]
fn the_forms_of_an_answer_are_in_the_list() {
    let r = Registry::get();
    let mut found = BTreeMap::new();
    for (place, f) in reach(r, |name| sent(name) || refused(name)) {
        if f.schema.get("oneOf").or(f.schema.get("anyOf")).is_none() {
            continue;
        }
        let of = match f.schema.get("properties") {
            // The forms only say which fields come together.
            Some(_) => {
                let all = f.schema.get("oneOf").or(f.schema.get("anyOf"));
                let all = all.and_then(Value::as_array).unwrap();
                all.iter()
                    .map(|s| {
                        names(s, "required")
                            .union(&names(s, "properties"))
                            .copied()
                            .collect()
                    })
                    .collect::<Vec<BTreeSet<&str>>>()
            }
            None => {
                let all = forms(r, f.doc, f.schema).into_iter();
                all.map(|(_, s)| names(s, "properties")).collect()
            }
        };
        if of.iter().all(BTreeSet::is_empty) {
            continue;
        }
        let own = |s: &BTreeSet<&str>| {
            let own = s.iter().filter(|n| !of.iter().all(|o| o.contains(*n)));
            own.copied().collect::<Vec<_>>().join(" ")
        };
        let text = of.iter().map(own).collect::<Vec<_>>().join(" | ");
        let place = place.rsplit_once(':').map_or(place.as_str(), |(_, p)| p);
        found.insert(place.to_owned(), text);
    }
    let list = FORMS.map(|(place, text)| (place.to_owned(), text.to_owned()));
    assert_eq!(found, BTreeMap::from(list), "{found:#?}");
}

/// The data of an error keeps its reason and gets the fields of the other forms.
#[test]
fn the_data_of_an_error_can_have_the_fields_of_other_forms() {
    let later = |code: &str, data: Value| {
        let frame = json!({"id": 1, "error": {"code": code, "message": "no", "data": data}});
        let later = Connection::new(Some(OTHER_FORMS.to_owned())).grown("member.spawn", &frame);
        later.frame["error"]["data"].clone()
    };
    let busy = later("busy", json!({"reason": "credential_limit"}));
    assert_eq!(busy["retry_after_ms"], 1);
    assert_eq!(busy["reason"], "credential_limit");
    // What is there stays, and nobody makes up a reason.
    let busy = later("busy", json!({"retry_after_ms": 70}));
    assert_eq!(busy["retry_after_ms"], 70);
    assert_eq!(busy.get("reason"), None);
    let refused = later("forbidden", json!({"reason": "not_granted"}));
    assert_eq!(refused["reason"], "not_granted");
    assert_eq!(refused["reasons"], json!(["disabled"]));
    assert_eq!(refused["next_available_at_ms"], 1);
    // Every code with several forms, and only on request.
    let r = Registry::get();
    let mut codes = 0;
    for (doc, name, schema) in r.definitions().filter(|(_, name, _)| refused_forms(name)) {
        let code = name.trim_end_matches("_data");
        let fields = forms(r, doc, schema);
        let fields: BTreeSet<&str> = fields
            .iter()
            .flat_map(|(_, s)| names(s, "properties"))
            .collect();
        let got = later(code, json!({"reason": "x"}));
        assert!(fields.iter().all(|n| got.get(n).is_some()), "{name}: {got}");
        codes += 1;
    }
    assert_eq!(codes, 3);
    let frame = json!({"id": 1, "error": {"code": "busy", "message": "no",
        "data": {"reason": "credential_limit"}}});
    let plain = Connection::new(None).grown("message.send", &frame);
    assert!(plain.frame["error"]["data"].get("retry_after_ms").is_none());
}

fn refused_forms(name: &str) -> bool {
    matches!(name, "busy_data" | "conflict_data" | "forbidden_data")
}

/// The states of an availability grow at all three places, also where each has its own shape.
#[test]
fn an_unknown_availability_reaches_every_reader() {
    let away = json!({"state": "unavailable", "reason": "usage_limit", "for_ms": 1, "held": 0});
    for (method, result, at) in [
        (
            "message.send",
            json!({"recipient_availability": {"state": "probing"}}),
            "/recipient_availability",
        ),
        (
            "swarm.status",
            json!({"members": [{"member_id": "bob", "availability": away}]}),
            "/members/0/availability",
        ),
    ] {
        let later = Connection::new(Some("availability_state".to_owned()));
        let more = later.grown(method, &json!({"id": 1, "result": result.clone()}));
        let read = more.frame.pointer(&format!("/result{at}"));
        let read = read.unwrap_or(&Value::Null);
        assert_eq!(read["state"], VALUE, "{method}");
        assert!(read.get(FIELD).is_some(), "{method}");
        let mut today = without(read);
        today["state"] = result.pointer(at).unwrap_or(&Value::Null)["state"].clone();
        assert_eq!(Some(&today), result.pointer(at), "{method}");
    }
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
        .filter(|(_, f)| f.schema.get("properties").is_some_and(|p| p != &json!({})))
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
    // Each list is the paragraph after its label.
    let listed = |file: &'static str, label: &str| -> BTreeSet<&str> {
        let text = file.split(label).nth(1).unwrap();
        let list = text.split("\n\n").nth(1).unwrap();
        list.lines().filter_map(|l| l.split('`').nth(1)).collect()
    };
    let core = listed(SPEC, "**Closed objects.**");
    let extension = listed(EXT, "**Closed objects** of the extension");
    assert_eq!(core.intersection(&extension).count(), 0);
    assert_eq!(marked, core.union(&extension).copied().collect());
}

/// Two devices have two clocks (SPEC §15.17). The extension, which lives on one, has times.
#[test]
fn no_param_of_the_core_has_a_time_of_its_client() {
    let params = reach(Registry::get(), taken);
    let times = |f: &Found<'_>| -> Vec<String> {
        let fields = f.schema.get("properties").and_then(Value::as_object);
        let time = |(name, s): &(&String, &Value)| {
            name.ends_with("_at_ms") || s.to_string().contains("timestamp_ms")
        };
        let named = fields.into_iter().flatten().filter(time);
        named.map(|(name, _)| name.clone()).collect()
    };
    let (extension, core): (Vec<_>, Vec<_>) = params
        .iter()
        .flat_map(|(place, f)| times(f).into_iter().map(move |t| format!("{place}/{t}")))
        .partition(|place| place.contains("ext-paseo"));
    assert_eq!(core, Vec::<String>::new());
    assert!(!extension.is_empty(), "the walk finds times");
}

/// The vectors for clients show answers of today with more in them, and nothing else.
#[test]
fn the_vectors_for_clients_are_answers_of_today_with_more() {
    let r = Registry::get();
    let vectors = load_all(&vectors_dir().join("growth")).unwrap();
    assert_eq!(vectors.len(), 3);
    for v in vectors {
        let mut unknown = 0;
        let requests = v.input["requests"].as_array().unwrap();
        for frame in v.input["frames"].as_array().unwrap() {
            let today: Value =
                serde_json::from_str(&frame.to_string().replace(VALUE, "queued")).unwrap();
            let today = without(&today);
            unknown += usize::from(&today != frame || frame["event"] == EVENT);
            let Some(asked) = requests.iter().find(|q| q["id"] == frame["id"]) else {
                assert_eq!(frame["event"], EVENT);
                continue;
            };
            let name = |kind: &str| format!("{}.{kind}", asked["method"].as_str().unwrap());
            let mut faults = r.faults(&name("params"), &asked["params"], true);
            faults.extend(match today.get("result") {
                Some(result) => r.faults(&name("result"), result, true),
                None => r.faults("response_error", &today, true),
            });
            assert_eq!(faults, Vec::<String>::new(), "{}", v.id);
            let read = v.expected["read_as"].as_array();
            let mut read = read.into_iter().flatten();
            if let Some(read) = read.find(|e| e["id"] == frame["id"])
                && let Some(result) = read.get("result")
            {
                assert_eq!(today.get("result"), Some(result), "{}", v.id);
            }
        }
        assert!(unknown > 0, "{}", v.id);
    }
}

fn without(v: &Value) -> Value {
    match v {
        Value::Array(a) => a.iter().map(without).collect(),
        Value::Object(o) => o
            .iter()
            .filter(|(k, _)| *k != FIELD)
            .map(|(k, v)| (k.clone(), without(v)))
            .collect(),
        v => v.clone(),
    }
}
