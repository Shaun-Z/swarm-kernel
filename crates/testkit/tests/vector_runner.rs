//! The vector runner checks everything that a vector expects: a member that it does not know
//! fails the vector, at any depth, and so does a changed value (SPEC §10).

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use serde_json::{Value, json};
    use swarm_kernel_core::ext_paseo::other_events::OTHER_EVENTS;
    use swarm_kernel_core::ext_paseo::switch::GIVEN_EVENTS;
    use swarm_kernel_proto::envelope::Method;
    use swarm_kernel_testkit::audit_kinds::AUDIT_KINDS;
    use swarm_kernel_testkit::vectors::{
        CASE_EXPECTATIONS, Vector, Verdict, load_all, run, vectors_dir,
    };

    /// These say that a check is made. The runner makes it for `true` only, so `false` would
    /// look like an expectation and check nothing.
    const FLAGS: [&str; 28] = [
        "all_accepted",
        "all_cases_match",
        "all_close_connection",
        "all_rejected",
        "audit_event_written",
        "client_fails_locally_before_send",
        "closes_attempt",
        "data_has_non_negative_retry_after_ms",
        "data_must_be_absent",
        "error_data_absent",
        "failed_sends_consume_zero_seq",
        "internal_error_if_kernel_attempted",
        "m2_held_while_m1_dispatching",
        "must_not_auto_requeue",
        "must_not_become_queued",
        "must_not_contain_secret",
        "must_not_contain_sensitive_substrings",
        "must_not_leak_existence",
        "next_cursor_absent",
        "next_cursor_present",
        "operation_refused",
        "ordered_ascending",
        "origin_seq_preserved",
        "reject_before_alloc",
        "policy_unchanged",
        "revoked_absent",
        "unauthorized_and_nonexistent_indistinguishable",
        "writes_nothing",
    ];
    /// What no runner can compare with an answer, and why.
    const NOT_COMPARED: [(&str, &str); 7] = [
        ("message", "the text of an error is not normative"),
        ("name", "the label of a scenario"),
        ("after_ms", "when the case looks, not what it sees"),
        ("comparator_version", "bound to the version of this kernel"),
        ("client_local_error_code", "of the client alone"),
        ("forbidden_fields_in_error", "what must not be there"),
        ("forbidden_substrings", "what must not be there"),
    ];

    /// The pointers of all objects in `v`, or of everything else that is not a list.
    fn parts(v: &Value, objects: bool, at: &str, out: &mut Vec<String>) {
        match v {
            Value::Object(m) => {
                if objects {
                    out.push(at.to_owned());
                }
                for (k, v) in m {
                    let k = k.replace('~', "~0").replace('/', "~1");
                    parts(v, objects, &format!("{at}/{k}"), out);
                }
            }
            Value::Array(a) => {
                for (i, v) in a.iter().enumerate() {
                    parts(v, objects, &format!("{at}/{i}"), out);
                }
            }
            // `null` says that something is absent.
            Value::Null => {}
            _ if objects => {}
            _ => out.push(at.to_owned()),
        }
    }

    /// The name of the member of a case in `/cases/<number>/<name>…`.
    fn in_a_case(at: &str) -> Option<&str> {
        at.strip_prefix("/cases/")?.split('/').nth(1)
    }

    /// The places in which `v` says what it expects: `expected`, and what a case of the input
    /// expects. `true` is the side of `expected`.
    fn places(v: &Vector, objects: bool) -> Vec<(bool, String)> {
        let mut out = Vec::new();
        for (expected, side) in [(true, &v.expected), (false, &v.input)] {
            let mut all = Vec::new();
            parts(side, objects, "", &mut all);
            let has = |p: &String, name: &str| p.split('/').any(|k| k == name);
            all.retain(|p| {
                expected
                    || has(p, "expected")
                    || has(p, "step_expectations")
                    || in_a_case(p).is_some_and(|name| CASE_EXPECTATIONS.contains(&name))
            });
            out.extend(all.into_iter().map(|p| (expected, p)));
        }
        out
    }

    fn side(v: &mut Vector, expected: bool) -> &mut Value {
        if expected {
            &mut v.expected
        } else {
            &mut v.input
        }
    }

    /// The changes that no runner notices, each as the vector and the pointer, with the value.
    fn unnoticed(objects: bool, change: fn(&mut Value)) -> BTreeSet<(String, String, String)> {
        let mut ran = load_all(&vectors_dir()).unwrap();
        ran.retain(|v| run(v) == Verdict::Passed);
        assert!(ran.len() > 100);
        let work = |part: &[Vector]| {
            let mut found = Vec::new();
            for v in part {
                for (expected, at) in places(v, objects) {
                    let mut v = v.clone();
                    let value = side(&mut v, expected).pointer_mut(&at).unwrap();
                    let before = value.to_string();
                    change(value);
                    if run(&v) == Verdict::Passed {
                        found.push((v.id, at, before));
                    }
                }
            }
            found
        };
        std::thread::scope(|s| {
            let parts = ran.chunks(ran.len().div_ceil(8));
            let running: Vec<_> = parts.map(|p| s.spawn(move || work(p))).collect();
            let done = running.into_iter().flat_map(|r| r.join().unwrap());
            done.collect()
        })
    }

    #[test]
    fn an_unknown_member_of_an_expectation_fails_the_vector() {
        let found = unnoticed(true, |v| v["zz_unknown"] = json!("zz"));
        assert!(found.is_empty(), "{found:#?}");
    }

    /// A move is refused when no event makes it. For a state that the kernel does not have that
    /// is always so, and the vector would check nothing.
    #[test]
    fn a_move_from_or_to_an_unknown_state_fails_the_vector() {
        let mut changed = 0_usize;
        for v in load_all(&vectors_dir()).unwrap() {
            for list in ["transitions", "cases"] {
                let of = |v: &Vector| v.input[list].as_array().map_or(0, Vec::len);
                for i in (0..of(&v)).filter(|i| {
                    let one = &v.input[list][*i];
                    let only = one.as_object().is_some_and(|o| {
                        let known = ["name", "from", "to", "outcome_unknown"];
                        o.keys().all(|k| known.contains(&k.as_str()))
                    });
                    only && one["from"].is_string() && one["to"].is_string()
                }) {
                    for (end, word) in [("from", "admitted"), ("to", "admitted"), ("to", "zz")] {
                        let mut v = v.clone();
                        v.input[list][i][end] = json!(word);
                        assert!(matches!(run(&v), Verdict::Failed(_)), "{} {i} {end}", v.id);
                        changed = changed.saturating_add(1);
                    }
                }
            }
        }
        assert!(changed > 100, "{changed}");
    }

    #[test]
    fn a_changed_value_of_an_expectation_fails_the_vector() {
        let mut found = unnoticed(false, |v| {
            *v = match &*v {
                Value::Bool(b) => json!(!b),
                Value::Number(n) => json!(n.as_u64().unwrap_or(0).saturating_add(1)),
                _ => json!("zz"),
            };
        });
        found.retain(|(_, at, before)| {
            let names = || at.split('/').rev().filter(|k| k.parse::<usize>().is_err());
            let name = names().next().unwrap();
            let flag = FLAGS.contains(&name);
            let not_compared = NOT_COMPARED.iter().any(|(k, _)| *k == name);
            !not_compared && !(flag && before == "true")
        });
        assert!(found.is_empty(), "{found:#?}");
    }

    /// Whatever a case is told by, a letter less in its name fails the vector.
    #[test]
    fn a_misspelled_member_of_a_case_fails_the_vector() {
        let mut tried = 0;
        for v in load_all(&vectors_dir()).unwrap() {
            let cases = v.input.get("cases").and_then(Value::as_array);
            if cases.is_none() || run(&v) != Verdict::Passed {
                continue;
            }
            for (i, case) in cases.unwrap().iter().enumerate() {
                for name in case.as_object().into_iter().flat_map(|c| c.keys()) {
                    let mut v = v.clone();
                    let case = v.input["cases"][i].as_object_mut().unwrap();
                    let value = case.remove(name).unwrap();
                    case.insert(name[..name.len() - 1].to_owned(), value);
                    assert_ne!(run(&v), Verdict::Passed, "{} case {i} {name}", v.id);
                    tried += 1;
                }
            }
        }
        assert!(tried > 1_000, "{tried}");
    }

    /// The runner knows the vector's expectation, or the case has one of its own.
    #[test]
    fn a_case_without_an_expectation_fails_the_vector() {
        let mut tried = 0;
        for mut v in load_all(&vectors_dir()).unwrap() {
            let of_all = v.expected.as_object().unwrap();
            if run(&v) != Verdict::Passed || of_all.keys().any(|k| k != "all_cases_match") {
                continue;
            }
            let Some(cases) = v.input.get("cases").and_then(Value::as_array) else {
                continue;
            };
            for i in 0..cases.len() {
                let case = v.input["cases"][i].as_object_mut().unwrap();
                let before = case.clone();
                case.retain(|k, _| !CASE_EXPECTATIONS.contains(&k.as_str()));
                assert_ne!(run(&v), Verdict::Passed, "{} case {i}", v.id);
                v.input["cases"][i] = Value::Object(before);
                tried += 1;
            }
        }
        assert!(tried > 100, "{tried}");
    }

    /// A name that no answer can have is absent from every answer.
    #[test]
    fn a_misspelled_absent_name_fails_the_vector() {
        let absent = |v: &Vector| -> Option<String> {
            let mut all = Vec::new();
            parts(&v.expected, false, "", &mut all);
            all.into_iter().find(|p| p.contains("/result_absent/"))
        };
        let all = load_all(&vectors_dir()).unwrap();
        let mut tried = 0;
        for v in &all {
            let Some(at) = absent(v).filter(|_| run(v) == Verdict::Passed) else {
                continue;
            };
            for (name, passes) in [("next_cursor", true), ("next_curser", false)] {
                let mut v = v.clone();
                *v.expected.pointer_mut(&at).unwrap() = json!(name);
                let said = run(&v);
                let misspelled = matches!(&said, Verdict::Failed(e) if e.contains("no schema"));
                assert_eq!(misspelled, !passes, "{} {name}: {said:?}", v.id);
            }
            tried += 1;
        }
        assert!(tried > 5, "{tried}");
    }

    /// A misspelled name would be right about "none of these", which most of them expect.
    #[test]
    fn a_misspelled_audit_kind_or_member_without_intents_fails_the_vector() {
        let (mut kinds, mut members) = (0, 0);
        for v in load_all(&vectors_dir()).unwrap() {
            if run(&v) != Verdict::Passed {
                continue;
            }
            for (expected, at) in places(&v, true) {
                let of = at.rsplit('/').next().unwrap();
                let audits = of.starts_with("audit_");
                if !audits && of != "intents_of" {
                    continue;
                }
                let old = side(&mut v.clone(), expected).pointer(&at).unwrap().clone();
                for (name, want) in old.as_object().unwrap() {
                    if !audits && *want != json!([]) {
                        continue;
                    }
                    let mut v = v.clone();
                    let place = side(&mut v, expected).pointer_mut(&at).unwrap();
                    let place = place.as_object_mut().unwrap();
                    let want = place.remove(name).unwrap();
                    place.insert(format!("{name}z"), want);
                    let said = run(&v);
                    let why = if audits { "no audit kind" } else { "never had" };
                    let refused = matches!(&said, Verdict::Failed(e) if e.contains(why));
                    assert!(refused, "{} {at} {name}: {said:?}", v.id);
                    *(if audits { &mut kinds } else { &mut members }) += 1;
                }
            }
        }
        assert!(kinds > 100 && members > 5, "{kinds} {members}");
    }

    /// What stands in the sources in quotes with a dot in it and is no audit kind: capabilities,
    /// columns, files, and names in tests. A method is none either, unless it stands where the
    /// kind of an event does, and neither is a failpoint of the store or the service.
    const NO_KINDS: [&str; 29] = [
        "a.b",
        "acme.chat",
        "c.session_id",
        "c.swarm_id",
        "com.example.agent",
        "config.json",
        "d.swarm",
        "discovery.json",
        "files.read",
        "files.write",
        "kernel.log",
        "member.admitted_at_ms",
        "member.depth",
        "member.generation",
        "member.grants",
        "member.member_id",
        "member.parent_member_id",
        "member.pool",
        "paseo.shadow.report.result",
        "paseo.shadow.stages.params",
        "policy.commix",
        "s.binding",
        "start.rs",
        "swarm.downgrade",
        "swarm.spawn",
        "swarm.terminate",
        "team.message",
        "web.fetch",
        "web.search",
    ];

    /// Every `"word.word"` of `text`, with whether it stands where the kind of an event does.
    fn dotted(text: &str) -> Vec<(&str, bool)> {
        let word = |c: char| c.is_ascii_lowercase() || c == '_';
        let quotes = text.match_indices('"');
        let found = quotes.filter_map(|(at, _)| {
            let (before, after) = text.split_at(at);
            let name = after.strip_prefix('"')?.split('"').next()?;
            let words: Vec<&str> = name.split('.').collect();
            let dotted = words.len() > 1 && words.iter().all(|w| !w.is_empty());
            let before = before.trim_end();
            // `leaked.rs` hands its events to `push(change, swarm, kind, text)`.
            let statement = before.rsplit(';').next().unwrap_or_default();
            let pushed = statement.contains("self.push(") && statement.ends_with("swarm,");
            let places = ["audit(", "principal_audit(tx,", "kind:"];
            let kind = pushed || places.iter().any(|p| before.ends_with(p));
            (dotted && name.chars().all(|c| word(c) || c == '.')).then_some((name, kind))
        });
        found.collect()
    }

    /// The table of audit kinds has every kind of the kernel and no other. A new one in the
    /// sources fails here until somebody has said in the table whose event it is.
    #[test]
    fn the_audit_kinds_are_those_of_the_kernel() {
        fn read(dir: &std::path::Path, out: &mut String) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    read(&path, out);
                } else if path.ends_with("ext_paseo/other_events.rs") {
                    // A list of the kinds: no event is written there.
                } else {
                    let text = std::fs::read_to_string(&path).unwrap();
                    let code = text.lines().filter(|l| !l.trim_start().starts_with("//"));
                    code.for_each(|l| {
                        out.push_str(l);
                        out.push('\n');
                    });
                }
            }
        }
        let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut sources = String::new();
        for name in ["core", "store", "server", "kernel"] {
            read(&crates.join(name).join("src"), &mut sources);
        }
        let table: Vec<&str> = AUDIT_KINDS.iter().map(|(kind, _)| *kind).collect();
        assert!(
            table.is_sorted_by(|a, b| a < b),
            "one entry for a kind, in order"
        );
        // `audit.list` shows every one, and a kind without its form would be damage.
        assert!(table.iter().all(|k| swarm_kernel_core::shown::is_kind(k)));
        let mut listed = [&OTHER_EVENTS[..], &GIVEN_EVENTS].concat();
        listed.sort_unstable();
        assert_eq!(listed, table, "each kind gives a Swarm to somebody or not");
        let found = dotted(&sources);
        let mut gone = table.clone();
        gone.retain(|kind| found.iter().all(|(name, _)| name != kind));
        assert!(gone.is_empty(), "no kind of the kernel: {gone:?}");

        let methods: BTreeSet<&str> = Method::ALL.iter().map(|m| m.as_str()).collect();
        let point = |name: &str| name.starts_with("store.") || name.starts_with("service.");
        let mut others = NO_KINDS.to_vec();
        let mut new = BTreeSet::new();
        for (name, kind) in found {
            others.retain(|other| *other != name);
            // Two names of unit tests stand where a kind does; nothing else may.
            let other = ["acme.chat", "team.message"].contains(&name)
                || !kind && (NO_KINDS.contains(&name) || methods.contains(name) || point(name));
            if !table.contains(&name) && !other {
                new.insert(name);
            }
        }
        assert!(new.is_empty(), "not in AUDIT_KINDS: {new:?}");
        assert!(others.is_empty(), "nowhere in the sources: {others:?}");
    }
}
