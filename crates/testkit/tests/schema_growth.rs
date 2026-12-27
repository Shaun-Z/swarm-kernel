//! H1-7 part 5 (kernel-dev): what may change within 0.4 (SPEC §15.15), kept by the schemas:
//! every enum in an answer says what an unknown value means, and what a client hashes,
//! compares or sends back is closed.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};
use swarm_kernel_proto::envelope::{EventName, Method};
use swarm_kernel_testkit::growth::{Connection, EVENT, FIELD, VALUE};
use swarm_kernel_testkit::schema::Registry;
use swarm_kernel_testkit::vectors::{load_all, vectors_dir};

const SPEC: &str = include_str!("../../../protocol/SPEC.md");
const EXT: &str = include_str!("../../../protocol/EXT-PASEO.md");

/// Each field of an answer with a fixed value.
const FIXED: [&str; 21] = [
    "authority/operation.lookup.result/status",
    "authority/swarm.status.result/properties/members/items/pull_only",
    "authority/swarm.status.result/properties/members/items/suspended",
    "common/delivery_view/exposed",
    "common/delivery_view/stranded",
    "common/delivery_view/withdrawn",
    "credential/session.credential.issue.result/credential_withheld",
    "delivery/delivery.resolve.result/exposed",
    "events/message.state.params/exposed",
    "events/message.state.params/stranded",
    "events/message.state.params/withdrawn",
    "ext-paseo/classification/kind",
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
