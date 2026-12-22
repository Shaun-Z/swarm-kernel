//! No text that somebody else chose acts on the terminal where a human approves (Lead
//! #411): every free text field of every summary is shown escaped. Without Paseo.

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use serde_json::{Value, json};
    use swarm_kernel::{adopt, operator};
    use swarm_kernel_core::authority::{Authority, Revisions};
    use swarm_kernel_core::traits::SwarmRecord;
    use swarm_kernel_server::AdoptView;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::SWARM;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    /// One of each kind: C0, line feed, DEL, C1 (`CSI` and next line), and the
    /// characters that reorder or hide text.
    const ACTIVE: [char; 30] = [
        '\u{1b}',
        '\n',
        '\r',
        '\u{7f}',
        '\u{85}',
        '\u{9b}',
        '\u{ad}',
        '\u{34f}',
        '\u{61c}',
        '\u{115f}',
        '\u{1160}',
        '\u{17b4}',
        '\u{180e}',
        '\u{200b}',
        '\u{200f}',
        '\u{2028}',
        '\u{202e}',
        '\u{2066}',
        '\u{2069}',
        '\u{3164}',
        '\u{fe00}',
        '\u{fe0f}',
        '\u{feff}',
        '\u{ffa0}',
        '\u{fff9}',
        '\u{fffb}',
        '\u{e0001}',
        '\u{e007f}',
        '\u{1d173}',
        '\u{e01ef}',
    ];

    /// Text of the ledger: `name`, every active character and an ordinary one. Only a
    /// damaged or edited ledger has control characters in it.
    fn stored(name: &str) -> String {
        format!("{name}{}\u{e9}", ACTIVE.iter().collect::<String>())
    }

    /// The same as far as a request takes it: its schema refuses control characters.
    fn sent(name: &str) -> String {
        stored(name).replace(char::is_control, "")
    }

    /// Every one of `names` is shown, none of its active characters is, and the summary
    /// has as many lines as the same one with `harmless` text.
    fn check(shown: &str, harmless: &str, names: &[&str]) {
        for c in ACTIVE.iter().filter(|c| **c != '\n') {
            assert!(!shown.contains(*c), "{c:?} in {shown:?}");
        }
        assert_eq!(shown.lines().count(), harmless.lines().count(), "{shown}");
        for name in names {
            let line = shown.lines().find(|l| l.contains(name));
            let line = line.unwrap_or_else(|| panic!("{name} in {shown}"));
            assert!(
                line.contains("\\u{202e}") && line.contains('\u{e9}'),
                "{line}"
            );
        }
    }

    fn request(method: &str, params: &Value) -> Result<operator::Request, String> {
        let file = json!({"format": 1, "operator": OP, "kind": "operation",
            "method": method, "params": params});
        operator::parse_request(file.to_string().as_bytes())
    }

    fn create(text: &dyn Fn(&str) -> String) -> Value {
        json!({"operation_id": "o",
            "registration": {"locator": text("LOCATOR"), "team_id": "t",
                "title": text("TITLE"), "placement": "p"},
            "policy": {"format": 2,
                "roles": [{"role_id": "r", "grants": [
                    {"capability": "files.read", "scope": [text("FILES")]},
                    {"capability": "acme:tools", "scope": [text("TOOLS")]}]}],
                "members": [{"member_id": "alice", "role_id": "r"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}}})
    }

    #[test]
    fn a_definition_and_a_registration() {
        let shown = |p: &Value| operator::summary(&request("swarm.create", p).unwrap());
        check(
            &shown(&create(&sent)),
            &shown(&create(&str::to_owned)),
            &["LOCATOR", "TITLE", "FILES", "TOOLS"],
        );
        let register = |locator: String| {
            let p = json!({"operation_id": "o", "team_id": "t", "locator": locator});
            operator::summary(&request("swarm.register", &p).unwrap())
        };
        check(
            &register(sent("LOCATOR")),
            &register("x".into()),
            &["LOCATOR"],
        );
    }

    /// A credential's ceiling, and the title that the plugin registered.
    #[test]
    fn a_credential_request() {
        let shown = |text: &dyn Fn(&str) -> String, title: String| {
            let h = authority_harness::<SqliteStore>(&json!({
                "clock": {"now_utc_ms": 1_700_000_000_000_u64},
                "policy": {"format": 2, "roles": [{"role_id": "r"}],
                    "members": [{"member_id": "alice", "role_id": "r"}],
                    "concurrency": {"pools": {}, "expiry_minutes": 30}},
                "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                    "driver": {"kind": "driver", "id": "drv_0123456789ABCDEFGHJKMNPQRS",
                        "scopes": [SWARM], "operator": OP}},
                "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                    "mode_revision": 1, "registration": {"project_ref": "p",
                        "workspace_ref": "w", "team_title": title}}},
                "sessions": [{"session_id": ALICE, "member_id": "alice", "epoch": 1,
                    "driver_id": "drv_0123456789ABCDEFGHJKMNPQRS",
                    "binding": {"kind": "paseo", "agent_id": "BINDING"}}]
            }))
            .unwrap();
            let r = request(
                "session.credential.issue",
                &json!({"swarm_id": SWARM, "operation_id": "o",
                    "session": {"session_id": ALICE, "epoch": 1},
                    "ceiling": [{"capability": "web.fetch", "scope": [text("FETCH")]},
                        {"capability": "acme:tools", "scope": [text("TOOLS")]}]}),
            );
            operator::summary_of(h.service.store(), &r.unwrap()).unwrap()
        };
        let harmless = shown(&str::to_owned, "TITLE".into());
        // What a driver chose is not shown at all.
        assert!(!harmless.contains("BINDING"));
        check(
            &shown(&sent, stored("TITLE")),
            &harmless,
            &["TITLE", "FETCH", "TOOLS"],
        );
    }

    #[test]
    fn an_adoption() {
        let shown = |text: &dyn Fn(&str) -> String| {
            adopt::summary(&AdoptView {
                swarm: SwarmRecord {
                    swarm_id: SWARM.parse().unwrap(),
                    project_id: "proj_0123456789ABCDEFGHJKMNPQRS".parse().unwrap(),
                    locator: text("LOCATOR"),
                    team_id: "t".parse().unwrap(),
                },
                team_title: Some(text("TITLE")),
                operator: OP.parse().unwrap(),
                operator_epoch: 1,
                previous_operator: None,
                granted: BTreeSet::new(),
                authority: Authority::Kernel,
                revisions: Revisions {
                    mode: 1,
                    policy: 1,
                    lineage: 0,
                    placement: 0,
                },
                driver_epoch: 0,
                transition: None,
            })
        };
        check(
            &shown(&stored),
            &shown(&str::to_owned),
            &["LOCATOR", "TITLE"],
        );
    }

    /// No free text of a request takes a control character.
    #[test]
    fn a_request_has_no_control_characters() {
        assert!(request("swarm.create", &create(&str::to_owned)).is_ok());
        for at in [
            "/registration/locator",
            "/registration/title",
            "/policy/roles/0/grants/0/scope/0",
            "/policy/roles/0/grants/1/scope/0",
        ] {
            for c in ACTIVE.iter().filter(|c| c.is_control()) {
                let mut p = create(&str::to_owned);
                *p.pointer_mut(at).unwrap() = json!(format!("x{c}"));
                assert!(request("swarm.create", &p).is_err(), "{at} {c:?}");
            }
        }
    }

    /// Everything else a summary shows is an ID, which has no room for such text.
    #[test]
    fn ids_refuse_it() {
        for (at, name) in [
            ("/operation_id", "o"),
            ("/registration/team_id", "t"),
            ("/registration/placement", "p"),
            ("/policy/roles/0/role_id", "r"),
            ("/policy/roles/0/grants/1/capability", "acme:tools"),
            ("/policy/members/0/member_id", "alice"),
            ("/policy/members/0/role_id", "r"),
        ] {
            let mut p = create(&str::to_owned);
            assert_eq!(p.pointer(at), Some(&json!(name)));
            for c in ACTIVE {
                *p.pointer_mut(at).unwrap() = json!(format!("{name}{c}"));
                let shown = request("swarm.create", &p).map(|r| operator::summary(&r));
                let refused = shown.as_ref().map_or(true, |s| s.contains("(no summary: "));
                assert!(refused, "{at} {c:?}: {shown:?}");
                let safe = shown.map_or(true, |s| {
                    ACTIVE.iter().all(|c| *c == '\n' || !s.contains(*c))
                });
                assert!(safe, "{at} {c:?}");
            }
        }
    }

    /// A refused request file is quoted in the message, and so is a path that it names;
    /// neither acts on the terminal or adds a line (verifier #425 B1).
    #[cfg(unix)]
    #[test]
    fn messages_about_a_request_file() {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

        let home = std::env::temp_dir().join(format!("skt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&home)
            .unwrap();
        let command = |args: &[&str]| {
            std::process::Command::new(env!("CARGO_BIN_EXE_swarm-kernel"))
                .arg("--home")
                .arg(&home)
                .args(args)
                .env("XDG_RUNTIME_DIR", &home)
                .output()
                .unwrap()
        };
        let made = command(&["principal", "create", "--kind", "operator"]);
        assert!(made.status.success(), "{made:?}");
        let file = home.join("request.json");
        let mut body = json!({"format": 1});
        body[stored("member")] = json!(1);
        std::fs::write(&file, body.to_string()).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let at = file.to_str().unwrap();
        let missing = home.join(stored("missing"));
        for (args, named) in [
            (vec!["operator", "approve", "--request", at], "member"),
            (
                vec!["swarm", "downgrade", "--request", at, "--receipt", "/r"],
                "member",
            ),
            (
                vec![
                    "operator",
                    "approve",
                    "--request",
                    missing.to_str().unwrap(),
                ],
                "missing",
            ),
            (vec!["swarm", missing.to_str().unwrap()], "missing"),
        ] {
            let out = command(&args);
            let text = String::from_utf8(out.stderr).unwrap();
            assert!(!out.status.success() && text.contains(named), "{text:?}");
            for c in ACTIVE.iter().filter(|c| **c != '\n') {
                assert!(!text.contains(*c), "{args:?}: {c:?} in {text:?}");
            }
            assert!(text.contains("\\u{202e}"), "{text:?}");
            if named == "member" {
                assert_eq!(text.lines().count(), 1, "{text:?}");
            }
        }
        let _ = std::fs::remove_dir_all(&home);
        let path = std::path::PathBuf::from(format!("/nowhere/{}", stored("receipt")));
        let error = swarm_kernel::home::write_receipt_file(&path, "{}").unwrap_err();
        assert!(
            error.starts_with("cannot create the receipt file "),
            "{error:?}"
        );
        assert!(ACTIVE.iter().all(|c| !error.contains(*c)), "{error:?}");
    }
}
