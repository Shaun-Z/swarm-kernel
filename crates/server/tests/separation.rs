//! Authority separation (SPEC §14.12, §14.14 item 11; P3-11a): observers take no
//! part in kernel-primary, and no authoritative path reads shadow state. The
//! fail-closed table rows run through the step runner in
//! `swarm-kernel-testkit/tests/separation.rs`.

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use swarm_kernel_core::ids::{ObserverId, SwarmId};
    use swarm_kernel_proto::envelope::Method;
    use swarm_kernel_server::caller::Caller;
    use swarm_kernel_server::conn::{Connection, Step};
    use swarm_kernel_testkit::fakes::SeededRandom;
    use swarm_kernel_testkit::harness::NoTokens;

    /// An observer gets `forbidden` for every method but its own two submissions and
    /// `swarm.list`, and its connection stays open.
    #[test]
    fn an_observer_is_forbidden_every_kernel_primary_method() {
        let swarm = SwarmId::from_u128(1);
        let caller = Caller::observer(ObserverId::from_u128(2), [swarm]).with_extension(true);
        let mut conn = Connection::authenticated(caller);
        let r = SeededRandom::new(1);
        let mut swept = 0u32;
        for (id, m) in (1u64..).zip(Method::ALL) {
            // `swarm.list` gives it the IDs of its Swarms and nothing else (SPEC §14.2).
            let open = matches!(m, Method::Hello | Method::Auth | Method::SwarmList);
            if m.is_submission() || open {
                continue;
            }
            swept = swept.saturating_add(1);
            let payload = serde_json::json!({"id": id, "method": m.as_str(),
                "params": {"swarm_id": swarm.to_string()}})
            .to_string();
            match conn.on_payload(payload.as_bytes(), &r, &NoTokens) {
                Step::Respond {
                    reply: Some(reply),
                    close: false,
                } => {
                    let reply = String::from_utf8(reply).unwrap();
                    assert!(reply.contains("\"forbidden\""), "{m:?}: {reply}");
                }
                other => panic!("{m:?}: {other:?}"),
            }
        }
        assert!(swept >= 20, "{swept} methods swept");
    }

    /// The `ShadowStore` methods, read from the trait (so a new one is covered).
    fn shadow_store_methods(core: &Path) -> Vec<String> {
        let text = std::fs::read_to_string(core.join("src/ext_paseo/shadow.rs")).unwrap();
        let start = text.find("pub trait ShadowStore").unwrap();
        let body = &text[start..];
        let end = body.find("\n}\n").unwrap();
        body[..end]
            .split("fn ")
            .skip(1)
            .filter_map(|s| s.split(['(', '<']).next())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect()
    }

    fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                rust_files(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }

    /// No authoritative decision reads shadow state (SPEC §14.12 "No shadow
    /// input", ADR §4, ATK-042). Outside the shadow modules (`src/ext_paseo/comparison/`,
    /// `src/ext_paseo/shadow.rs`) the server calls a `ShadowStore` method only for
    /// these, none of them a decision input: `operation.lookup` resolving a window
    /// operation, a grant naming a window, and the switch commit closing the open
    /// window (§14.9). Any new call fails this test until it is reviewed.
    #[test]
    fn no_authoritative_path_reads_shadow_state() {
        let server = Path::new(env!("CARGO_MANIFEST_DIR"));
        let core = server.join("../core");
        let methods = shadow_store_methods(&core);
        assert!(
            methods.len() >= 15 && methods.iter().any(|m| m == "latest_fact"),
            "{methods:?}"
        );
        let mut files = Vec::new();
        rust_files(&server.join("src"), &mut files);
        let mut found: Vec<(String, String)> = Vec::new();
        // Both shadow places have to be there, or the test looks past what moved.
        let mut shadow = std::collections::BTreeSet::new();
        for file in files {
            let rel = file
                .strip_prefix(server)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if let Some(place) = ["src/ext_paseo/comparison/", "src/ext_paseo/shadow.rs"]
                .into_iter()
                .find(|p| rel.starts_with(p))
            {
                shadow.insert(place);
                continue;
            }
            // Calls on the store, across line breaks: `store.m(` or `store().m(`
            // (the service's own `shadow.*` handlers share some names).
            let text: String = std::fs::read_to_string(&file)
                .unwrap()
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            for m in &methods {
                for call in [format!("store.{m}("), format!("store().{m}(")] {
                    for _ in text.matches(&call) {
                        found.push((rel.clone(), m.clone()));
                    }
                }
            }
        }
        assert_eq!(shadow.len(), 2, "{shadow:?}");
        found.sort();
        let allowed: Vec<(String, String)> = [
            // Only the Swarm that a window names (`swarm_of_window`).
            ("src/ext_paseo/mod.rs", "shadow_window"),
            ("src/ext_paseo/switch.rs", "open_window_of"),
        ]
        .iter()
        .map(|(f, m)| ((*f).to_owned(), (*m).to_owned()))
        .collect();
        assert_eq!(found, allowed);
    }
}
