//! The migration extension stays in its modules (SPEC §15.12). This reads the sources:
//! outside the `ext_paseo` modules, no code of the kernel may use a name that an `ext_paseo`
//! module exports, a column or field that only the extension has, or the word `paseo`. What
//! still does is listed in [`EXCEPTIONS`] with the task that ends it, or with why it stays. The numbers there only
//! go down: a new use fails, and so does an exception that is larger than what is left.
//!
//! Comments and `#[cfg(test)]` modules do not count. Neither do files under `tests/`.

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::{Path, PathBuf};

    /// The crates whose sources are split.
    const CRATES: [&str; 4] = ["core", "proto", "server", "store"];

    /// Fields and columns that hold extension state: who owns a Swarm beside the kernel, its
    /// switch, and the refs of the other orchestrator.
    const FIELDS: [&str; 8] = [
        "native_mode",
        "mode_revision",
        "placement",
        "placement_revision",
        "registration",
        "registration_revision",
        "workspace_ref",
        "transition",
    ];

    /// Modules of the extension that are also reached by a path without its name.
    const MODULES: [&str; 2] = ["handback", "shadow"];

    /// Names of the extension that the kernel also has with a meaning of its own. Who takes
    /// one from the extension has to import it, and that counts.
    const SHARED: [&str; 21] = [
        "ALL",
        "Apply",
        "DEFAULT_LIMIT",
        "Decision",
        "Entry",
        "Facts",
        "LIMIT",
        "LineageRow",
        "MAX_LIMIT",
        "Native",
        "Operation",
        "Pending",
        "READ",
        "Recorded",
        "Spawn",
        "Terminate",
        "TerminateScope",
        "as_str",
        "from_core",
        "is_open",
        "to_core",
    ];

    /// File, the task that ends it or why it stays, and the words with how often each is there. `re-export` is
    /// one `pub use` of extension names at their old path.
    type Exception = (&'static str, &'static str, &'static [(&'static str, usize)]);
    const EXCEPTIONS: &[Exception] = &[
        ("core/src/authority.rs", "H1-6 part 2", &[("re-export", 1)]),
        (
            "core/src/authority.rs",
            "H1-6 part 3",
            &[
                ("NativeMode", 4),
                ("Placement", 1),
                ("Registration", 2),
                ("TransitionPhase", 3),
                ("TransitionRecord", 1),
                ("mode_revision", 9),
                ("native_mode", 4),
                ("placement", 7),
                ("placement_revision", 6),
                ("registration", 6),
                ("registration_revision", 6),
                ("transition", 6),
            ],
        ),
        ("core/src/binding.rs", "H1-7", &[("paseo", 3)]),
        (
            "core/src/delivery.rs",
            "stays: the state machine of a delivery has a function of this name",
            &[("transition", 1)],
        ),
        ("core/src/ids.rs", "H1-7", &[("paseo", 4)]),
        ("core/src/lib.rs", "H1-6 part 2", &[("re-export", 1)]),
        (
            "core/src/lib.rs",
            "stays: the module of the extension is declared here",
            &[("paseo", 1)],
        ),
        (
            "core/src/lineage.rs",
            "H1-6 part 4",
            &[("Placement", 4), ("placement", 7)],
        ),
        (
            "core/src/operator.rs",
            "H1-6 part 2",
            &[("placement", 2), ("shadow", 6)],
        ),
        (
            "core/src/traits.rs",
            "H1-6 part 5",
            &[
                ("HandbackConsume", 1),
                ("HandbackMeta", 2),
                ("HandbackPart", 1),
                ("ManifestItem", 2),
                ("Registration", 2),
                ("SettlementRecord", 2),
                ("SwitchWrite", 1),
                ("TransitionDetail", 1),
                ("TransitionRecord", 2),
                ("handback", 1),
                ("registration", 1),
                ("transition", 1),
            ],
        ),
        (
            "proto/src/adopt.rs",
            "H1-6 part 3",
            &[
                ("TransitionPhase", 2),
                ("mode_revision", 1),
                ("placement_revision", 1),
            ],
        ),
        (
            "proto/src/authority.rs",
            "H1-6 part 2",
            &[("re-export", 1), ("shadow", 1)],
        ),
        (
            "proto/src/authority.rs",
            "H1-6 part 3",
            &[
                ("NativeMode", 3),
                ("PlacementWire", 2),
                ("RegistrationWire", 1),
                ("TransitionView", 2),
                ("mode_revision", 5),
                ("native_mode", 4),
                ("placement", 3),
                ("placement_revision", 3),
                ("registration", 1),
                ("registration_revision", 1),
                ("transition", 3),
            ],
        ),
        (
            "proto/src/authority.rs",
            "H1-7",
            &[("format1_capability", 1), ("paseo", 7)],
        ),
        ("proto/src/credential.rs", "H1-7", &[("paseo", 1)]),
        (
            "proto/src/envelope.rs",
            "H1-6 part 2",
            &[
                ("Bounded", 1),
                ("PlacementChange", 9),
                ("PlacementChangeParams", 1),
                ("ShadowGapParams", 1),
                ("ShadowReportParams", 1),
                ("ShadowStagesParams", 1),
                ("ShadowSubmitParams", 1),
                ("ShadowWindowCloseParams", 1),
                ("ShadowWindowDiscardParams", 1),
                ("ShadowWindowOpenParams", 1),
                ("ShadowWindowsParams", 1),
                ("SwarmHandbackConsumeParams", 1),
                ("SwarmHandbackGetParams", 1),
                ("SwarmModeAbortParams", 1),
                ("SwarmModeBeginParams", 1),
                ("SwarmModeCommitParams", 1),
                ("SwarmModeGetParams", 1),
                ("SwarmModeManifestParams", 1),
                ("SwarmModeSettleParams", 1),
                ("SwarmRegisterParams", 1),
                ("handback", 5),
                ("placement", 1),
                ("registration", 1),
                ("shadow", 18),
            ],
        ),
        ("proto/src/lib.rs", "H1-6 part 2", &[("re-export", 1)]),
        (
            "proto/src/lib.rs",
            "stays: the module of the extension is declared here",
            &[("paseo", 1)],
        ),
        (
            "proto/src/lifecycle.rs",
            "H1-6 part 2",
            &[("re-export", 1), ("shadow", 1)],
        ),
        (
            "proto/src/lifecycle.rs",
            "H1-6 part 3",
            &[("mode_revision", 1), ("placement_revision", 1)],
        ),
        (
            "proto/src/lifecycle.rs",
            "H1-6 part 4",
            &[("PlacementWire", 3), ("placement", 2)],
        ),
        (
            "proto/src/wire.rs",
            "H1-6 part 2",
            &[("re-export", 1), ("shadow", 1)],
        ),
        (
            "proto/src/wire.rs",
            "H1-6 part 4",
            &[("PublicationWire", 1), ("WorkspaceWire", 1)],
        ),
        (
            "proto/src/wire.rs",
            "H1-7",
            &[("PROPOSE", 1), ("paseo", 19)],
        ),
        (
            "proto/src/wire.rs",
            "stays: `placement` of `swarm.create` is one opaque text",
            &[("placement", 1)],
        ),
        (
            "proto/src/wire.rs",
            "stays: `registration` of `swarm.create`",
            &[("registration", 1)],
        ),
        (
            "server/src/config.rs",
            "stays: the limits of shadow comparison are configuration",
            &[("shadow", 2)],
        ),
        (
            "server/src/lib.rs",
            "stays: adoption and the offline downgrade are commands of the CLI (the old path of the comparison ends with H1-6 part 2)",
            &[("re-export", 3)],
        ),
        (
            "server/src/lib.rs",
            "stays: the module of the extension is declared here",
            &[("paseo", 1)],
        ),
        (
            "server/src/methods/authority.rs",
            "H1-6 part 2",
            &[
                ("PlacementChange", 3),
                ("SwarmModeGetParams", 2),
                ("SwarmModeGetResult", 3),
                ("SwarmRegisterParams", 1),
            ],
        ),
        (
            "server/src/methods/authority.rs",
            "H1-6 part 3",
            &[
                ("RegistrationWire", 2),
                ("mode_revision", 8),
                ("native_mode", 2),
                ("registration", 2),
                ("registration_revision", 2),
            ],
        ),
        (
            "server/src/methods/authority.rs",
            "H1-6 part 5",
            &[
                ("HandbackRefWire", 3),
                ("TransitionView", 2),
                ("handback", 3),
                ("handback_digest", 1),
                ("handback_place", 1),
                ("transition", 1),
            ],
        ),
        (
            "server/src/methods/availability.rs",
            "H1-6 part 5",
            &[("check_handbacks", 1), ("check_manifests", 1)],
        ),
        (
            "server/src/methods/control.rs",
            "H1-6 part 2",
            &[
                ("RegistrationWire", 1),
                ("SwarmRegisterParams", 3),
                ("SwarmRegisterResult", 3),
            ],
        ),
        (
            "server/src/methods/control.rs",
            "stays: `swarm.create` has fields of these names (`swarm.register` beside it ends with H1-6 part 2)",
            &[("placement", 2), ("registration", 7)],
        ),
        (
            "server/src/methods/domain.rs",
            "stays: the state machine of a delivery has a function of this name",
            &[("transition", 2)],
        ),
        (
            "server/src/methods/driver.rs",
            "H1-6 part 5",
            &[("drain_manifest", 1)],
        ),
        (
            "server/src/methods/driver.rs",
            "stays: the state machine of a delivery has a function of this name",
            &[("transition", 3)],
        ),
        (
            "server/src/methods/intents.rs",
            "H1-6 part 4",
            &[
                ("Placement", 5),
                ("PlacementChange", 1),
                ("PlacementChangeParams", 2),
                ("PlacementChangeResult", 2),
                ("PlacementWire", 2),
                ("PublicationWire", 1),
                ("WorkspaceWire", 1),
                ("placement", 22),
                ("placement_revision", 6),
                ("workspace_ref", 2),
            ],
        ),
        (
            "server/src/methods/lifecycle.rs",
            "H1-6 part 3",
            &[("mode_revision", 2), ("placement_revision", 2)],
        ),
        (
            "server/src/methods/lifecycle.rs",
            "H1-6 part 4",
            &[("PlacementWire", 2), ("placement", 3)],
        ),
        (
            "server/src/methods/lifecycle.rs",
            "H1-6 part 5",
            &[("drain_manifest", 2)],
        ),
        (
            "server/src/methods/operator.rs",
            "H1-6 part 2",
            &[("PlacementChange", 1)],
        ),
        (
            "server/src/methods/operator.rs",
            "H1-6 part 3",
            &[("mode_revision", 2)],
        ),
        (
            "server/src/methods/status.rs",
            "H1-7",
            &[("GuideAction", 3), ("authorize_guide", 3), ("paseo", 2)],
        ),
        (
            "server/src/service.rs",
            "H1-6 part 2",
            &[
                ("PlacementChange", 3),
                ("shadow_gap", 1),
                ("shadow_report", 1),
                ("shadow_stages", 1),
                ("shadow_submit", 1),
                ("shadow_window_close", 1),
                ("shadow_window_discard", 1),
                ("shadow_window_open", 1),
                ("shadow_windows", 1),
                ("swarm_handback_consume", 1),
                ("swarm_handback_get", 1),
                ("swarm_mode_abort", 1),
                ("swarm_mode_begin", 1),
                ("swarm_mode_commit", 1),
                ("swarm_mode_manifest", 1),
                ("swarm_mode_settle", 1),
            ],
        ),
        (
            "server/src/service.rs",
            "H1-6 part 5",
            &[
                ("ShadowState", 1),
                ("ShadowStore", 3),
                ("paseo", 1),
                ("shadow", 4),
                ("shadow_tick", 1),
            ],
        ),
        (
            "server/src/service.rs",
            "stays: the state machine of a delivery has a function of this name",
            &[("transition", 3)],
        ),
        (
            "store/src/authority.rs",
            "H1-6 part 3",
            &[
                ("NativeMode", 2),
                ("Registration", 2),
                ("mode_revision", 6),
                ("native_mode", 4),
                ("placement_revision", 6),
                ("registration", 3),
                ("registration_revision", 4),
            ],
        ),
        (
            "store/src/authority.rs",
            "H1-6 part 4",
            &[("Placement", 2), ("placement", 5), ("workspace_ref", 6)],
        ),
        (
            "store/src/authority.rs",
            "H1-6 part 5",
            &[
                ("ADOPTED_EVENT", 2),
                ("HANDBACK_SWARM", 3),
                ("HandbackConsume", 2),
                ("HandbackMeta", 3),
                ("HandbackPart", 2),
                ("ManifestItem", 3),
                ("SettlementRecord", 3),
                ("SwitchWrite", 2),
                ("TRANSITION_COLUMNS", 2),
                ("TRANSITION_SWARM", 7),
                ("TransitionDetail", 2),
                ("TransitionRecord", 3),
                ("adopter_in", 2),
                ("handback", 7),
                ("handback_from", 2),
                ("handback_in", 2),
                ("insert_transition", 2),
                ("manifest_rows", 3),
                ("open_transition", 2),
                ("paseo", 2),
                ("settlement_rows", 3),
                ("switch_in", 2),
                ("transition", 9),
                ("transition_row", 2),
            ],
        ),
        (
            "store/src/lib.rs",
            "H1-6 part 3",
            &[
                ("Registration", 2),
                ("mode_revision", 1),
                ("native_mode", 1),
                ("placement_revision", 1),
                ("registration", 2),
                ("registration_revision", 1),
            ],
        ),
        (
            "store/src/lib.rs",
            "H1-6 part 5",
            &[
                ("CaptureRow", 1),
                ("GapRow", 1),
                ("shadow", 2),
                ("shadow_windows", 1),
            ],
        ),
        ("store/src/lib.rs", "H1-7", &[("paseo", 2)]),
        (
            "store/src/lifecycle.rs",
            "H1-6 part 4",
            &[
                ("Placement", 2),
                ("placement", 7),
                ("placement_revision", 2),
                ("workspace_ref", 4),
            ],
        ),
        (
            "store/src/schema.rs",
            "H1-7",
            &[
                ("mode_revision", 4),
                ("native_mode", 2),
                ("paseo", 2),
                ("placement_revision", 3),
                ("registration_revision", 2),
                ("shadow_windows", 14),
            ],
        ),
        ("store/src/start.rs", "H1-6 part 4", &[("placement", 3)]),
        (
            "store/src/start.rs",
            "H1-6 part 5",
            &[
                ("HandbackPart", 2),
                ("NativeMode", 2),
                ("TransitionPhase", 2),
                ("WINDOW_COLUMNS", 1),
                ("handback", 7),
                ("handback_from", 1),
                ("mode_revision", 7),
                ("native_mode", 1),
                ("paseo", 3),
                ("placement_revision", 1),
                ("shadow", 22),
                ("shadow_windows", 5),
                ("transition", 14),
                ("window_from", 1),
            ],
        ),
    ];

    fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                sources(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }

    /// The code of a file: without comments and without test modules. Texts stay, because a
    /// column or a wire name is one.
    fn code(text: &str) -> String {
        let mut out = String::new();
        let mut lines = text.lines().peekable();
        while let Some(line) = lines.next() {
            // Only a module at the top level, up to its closing brace; a test item elsewhere
            // is read as code.
            if line == "#[cfg(test)]" {
                while lines.next_if(|l| l.starts_with("#[")).is_some() {}
                if lines
                    .next_if(|l| {
                        l.trim_start_matches("pub(crate) ").starts_with("mod ") && l.ends_with('{')
                    })
                    .is_some()
                {
                    lines.by_ref().find(|l| *l == "}").unwrap();
                }
                continue;
            }
            let bytes = line.as_bytes();
            let (mut quoted, mut end, mut i) = (false, line.len(), 0);
            while i < bytes.len() {
                match bytes[i] {
                    b'\\' if quoted => i = i.saturating_add(1),
                    // Not the character '"'.
                    b'"' if !line[..i].ends_with('\'') => quoted = !quoted,
                    b'/' if !quoted && line[i..].starts_with("//") => {
                        end = i;
                        break;
                    }
                    _ => {}
                }
                i = i.saturating_add(1);
            }
            out.push_str(&line[..end]);
            out.push('\n');
        }
        out
    }

    fn words(code: &str) -> impl Iterator<Item = &str> {
        code.split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .filter(|w| !w.is_empty())
    }

    /// Takes out each `pub use` of extension names, and says how many there were.
    fn without_reexports(code: &str) -> (String, usize) {
        let (mut out, mut n) = (String::new(), 0_usize);
        let mut lines = code.lines();
        while let Some(line) = lines.next() {
            if line.starts_with("pub use ") && line.contains("ext_paseo") {
                n = n.saturating_add(1);
                if !line.ends_with(';') {
                    lines.by_ref().find(|l| l.ends_with(';')).unwrap();
                }
                continue;
            }
            out.push_str(line);
            out.push('\n');
        }
        (out, n)
    }

    /// What the modules under `ext_paseo` export: types and constants, and functions and
    /// methods whose name has more than one word (one word alone is too common to tell).
    fn exported(code: &str, out: &mut BTreeSet<String>) {
        for line in code.lines() {
            let line = line.trim_start();
            let Some(rest) = ["pub ", "pub(crate) "]
                .iter()
                .find_map(|p| line.strip_prefix(p))
            else {
                continue;
            };
            if rest.contains('$') {
                // The name in a macro, given where the macro is used.
                continue;
            }
            let mut w = words(rest);
            let mut kind = w.next();
            let mut name = w.next();
            if kind == Some("const") && name == Some("fn") {
                kind = name;
                name = w.next();
            }
            let counts = match (kind, name) {
                (Some("struct" | "enum" | "const" | "trait" | "type"), Some(_)) => true,
                (Some("fn"), Some(name)) => name.contains('_'),
                _ => false,
            };
            if let (true, Some(name)) = (counts, name) {
                out.insert(name.to_owned());
            }
        }
    }

    fn in_extension(file: &str) -> bool {
        file.split('/')
            .any(|p| p == "ext_paseo" || p == "ext_paseo.rs")
    }

    fn found() -> BTreeMap<(String, String), usize> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let mut files = Vec::new();
        for c in CRATES {
            sources(&root.join(c).join("src"), &mut files);
        }
        let files: Vec<(String, String)> = files
            .iter()
            .map(|p| {
                let name: Vec<_> = p
                    .strip_prefix(root)
                    .unwrap()
                    .iter()
                    .map(|c| c.to_str().unwrap())
                    .collect();
                (name.join("/"), code(&fs::read_to_string(p).unwrap()))
            })
            .collect();
        let mut names: BTreeSet<String> = FIELDS.iter().map(|f| (*f).to_owned()).collect();
        for (_, code) in files.iter().filter(|(f, _)| in_extension(f)) {
            exported(code, &mut names);
        }
        names.extend(MODULES.map(str::to_owned));
        for shared in SHARED {
            assert!(names.remove(shared), "{shared} is no name of the extension");
        }
        // The lists above are not empty by mistake.
        for known in [
            "TransitionRecord",
            "SwarmModeBeginParams",
            "WindowRecord",
            "PROPOSE",
        ] {
            assert!(names.contains(known), "{known}: {names:?}");
        }
        let mut out: BTreeMap<(String, String), usize> = BTreeMap::new();
        for (file, code) in files.iter().filter(|(f, _)| !in_extension(f)) {
            let (code, reexports) = without_reexports(code);
            if reexports > 0 {
                out.insert((file.clone(), "re-export".to_owned()), reexports);
            }
            for word in words(&code) {
                let word = if word.to_lowercase().contains("paseo") {
                    "paseo"
                } else if names.contains(word) {
                    word
                } else {
                    continue;
                };
                let n = out.entry((file.clone(), word.to_owned())).or_default();
                *n = n.saturating_add(1);
            }
        }
        out
    }

    #[test]
    fn the_kernel_uses_nothing_of_the_extension_beside_the_named_exceptions() {
        let mut found = found();
        let mut wrong = Vec::new();
        for (file, until, words) in EXCEPTIONS {
            assert!(
                until.starts_with("H1-") || until.starts_with("stays: "),
                "{file}: which task ends it?"
            );
            for (word, times) in *words {
                let key = ((*file).to_owned(), (*word).to_owned());
                let is = found.remove(&key).unwrap_or(0);
                if is != *times {
                    wrong.push(format!(
                        "{file}: `{word}` {is} times, the exception says {times}"
                    ));
                }
            }
        }
        for ((file, word), times) in found {
            wrong.push(format!("{file}: `{word}` {times} times, no exception"));
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// The reader itself: what it counts and what it leaves out.
    #[test]
    fn the_reader_sees_code_and_texts_only() {
        let text = "use a::B; // paseo\nlet u = \"http://x\"; let p = '\"'; // c\n/// doc\n\
                    #[cfg(test)]\nmod tests {\n    paseo\n}\nlet q = \"SELECT placement\";\n";
        assert_eq!(
            code(text),
            "use a::B; \nlet u = \"http://x\"; let p = '\"'; \n\nlet q = \"SELECT placement\";\n"
        );
        let mut names = BTreeSet::new();
        exported(
            "pub const fn a_b() {\n    pub(crate) fn a_c()\npub fn next()\npub struct B;\npub const C: u8\nfn d_e()\npub use x::E;",
            &mut names,
        );
        assert_eq!(names, ["a_b", "a_c", "B", "C"].map(str::to_owned).into());
    }
}
