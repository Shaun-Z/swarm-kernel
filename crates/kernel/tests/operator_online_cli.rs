//! Online operator commands against the binary and the kernel's socket.
#![cfg(unix)]

#[cfg(test)]
mod common;

#[cfg(test)]
mod tests {
    use super::common;

    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};

    use serde_json::{Value, json};
    use swarm_kernel_testkit::growth;

    use common::mcp::{Every, Pair, Relay, private};
    use common::{BIN, Client};

    fn operator_file(pair: &Pair) -> PathBuf {
        let path = pair.home.root.join("operator-token");
        private(&path, pair.secrets[0].as_bytes());
        path
    }

    fn command(home: &Path, token: &Path, verb: [&str; 2], swarm: &str, args: &[&str]) -> Output {
        Command::new(BIN)
            .arg("--home")
            .arg(home)
            .args(verb)
            .arg("--token-file")
            .arg(token)
            .args(["--swarm", swarm])
            .args(args)
            .output()
            .unwrap()
    }

    fn answer(out: Output, status: i32) -> Value {
        assert_eq!(out.status.code(), Some(status), "{out:?}");
        assert!(out.stderr.is_empty(), "{out:?}");
        serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {out:?}"))
    }

    #[test]
    fn reads_a_policy_and_publishes_an_editable_copy_once() {
        let mut pair = Pair::new();
        let token = operator_file(&pair);
        let path = pair.home.root.join("policy.json");
        let call = |out: &Path| {
            command(
                &pair.home.path,
                &token,
                ["policy", "get"],
                &pair.swarm,
                &["--out", out.to_str().unwrap()],
            )
        };
        let first = answer(call(&path), 0);
        let wire = pair
            .op
            .call("policy.get", json!({"swarm_id": pair.swarm}))
            .unwrap();
        assert_eq!(first["swarm_origin"], "created");
        for name in [
            "revision",
            "policy",
            "digest",
            "policy_digest",
            "committed_at_ms",
        ] {
            assert_eq!(first[name], wire[name], "{name}");
        }
        let contents = std::fs::read(&path).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&contents).unwrap(),
            json!({"revision": first["revision"], "policy": first["policy"]})
        );
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(answer(call(&path), 1)["error"]["code"], "output_failed");
        let alias = pair.home.root.join("alias.json");
        symlink(&path, &alias).unwrap();
        assert_eq!(answer(call(&alias), 1)["error"]["code"], "output_failed");
        assert_eq!(std::fs::read(&path).unwrap(), contents);
    }

    #[test]
    fn revokes_one_credential_or_the_credentials_of_the_named_session_through_growth() {
        let mut pair = Pair::new();
        let operator = operator_file(&pair);
        let (one, one_id) = pair.token("alice");
        let (two, two_id) = pair.token("alice");
        let (three, three_id) = pair.token("alice");
        let (bob, _) = pair.token("bob");
        let (proxy, listener) = pair.detour("growth.sock");
        let socket = pair.home.socket();
        std::thread::spawn(move || growth::serve(&listener, &socket, Some(growth::OTHER_FORMS)));
        let revoke = |target: &[&str]| {
            command(
                &proxy,
                &operator,
                ["credential", "revoke"],
                &pair.swarm,
                target,
            )
        };
        assert_eq!(
            answer(
                command(&proxy, &operator, ["policy", "get"], &pair.swarm, &[]),
                0
            )["swarm_origin"],
            "created"
        );
        assert_eq!(
            answer(revoke(&["--credential", &one_id]), 0)["revoked"],
            json!([one_id])
        );
        assert!(Client::connect(&pair.home, "session", &one).is_err());
        assert!(Client::connect(&pair.home, "session", &two).is_ok());

        let mut ids = [two_id, three_id];
        ids.sort();
        let result = answer(revoke(&["--member", "alice"]), 0);
        assert_eq!(result["revoked"], json!(ids));
        assert!(Client::connect(&pair.home, "session", &two).is_err());
        assert!(Client::connect(&pair.home, "session", &three).is_err());
        assert!(Client::connect(&pair.home, "session", &bob).is_ok());
        assert_eq!(
            answer(revoke(&["--member", "carol"]), 3)["error"]["code"],
            "no_session"
        );
    }

    #[test]
    fn a_stale_member_lookup_never_revokes_the_replacement_session() {
        let mut pair = Pair::new();
        let operator = operator_file(&pair);
        let (detour, listener) = pair.detour("stale.sock");
        let relay = Relay::start(listener, pair.home.socket());
        let status = pair
            .op
            .call("swarm.status", json!({"swarm_id": pair.swarm}))
            .unwrap();
        let alice = status["members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["member_id"] == "alice")
            .unwrap();
        let opened = pair.approved(
            "session.open",
            &json!({
                "swarm_id": pair.swarm, "member_id": "alice", "expected_session": alice["session"],
                "operation_id": "replace-alice", "credential": {}
            }),
        );
        relay.every(Some(Every {
            method: "swarm.status",
            after: 0,
            carry: false,
            error: json!({"result": status}),
        }));
        let output = command(
            &detour,
            &operator,
            ["credential", "revoke"],
            &pair.swarm,
            &["--member", "alice"],
        );
        let result = answer(output, 0);
        assert_eq!(result["revoked"], json!([]));
        assert!(
            result["note"]
                .as_str()
                .unwrap()
                .contains("may have a newer session")
        );
        assert!(Client::connect(&pair.home, "session", opened["token"].as_str().unwrap()).is_ok());
        let asked = relay.asked.lock().unwrap();
        assert_eq!(
            asked.iter().filter(|name| *name == "swarm.status").count(),
            1
        );
        assert_eq!(
            asked
                .iter()
                .filter(|name| *name == "session.credential.revoke")
                .count(),
            1
        );
    }

    #[test]
    fn native_policy_requires_its_own_authority() {
        let mut pair = Pair::new();
        let operator = operator_file(&pair);
        // This fixture speaks the extension. The CLI is an ordinary core client.
        let native = pair.approved(
            "paseo.swarm.register",
            &json!({"locator": "native", "team_id": "native", "operation_id": "register-native"}),
        );
        let result = answer(
            command(
                &pair.home.path,
                &operator,
                ["policy", "get"],
                native["swarm_id"].as_str().unwrap(),
                &[],
            ),
            3,
        );
        assert_eq!(result["error"]["reason"], "not_kernel_authority");
        assert!(!result.to_string().contains("paseo"));
    }

    #[test]
    fn exit_codes_distinguish_a_refusal_from_an_unknown_write() {
        let mut pair = Pair::new();
        let operator = operator_file(&pair);
        let (detour, listener) = pair.detour("errors.sock");
        let relay = Relay::start(listener, pair.home.socket());
        let (session, credential) = pair.token("alice");
        let call =
            |verb, arguments: &[&str]| command(&detour, &operator, verb, &pair.swarm, arguments);
        for (code, reason, exit) in [
            ("protocol_error", None, 3),
            ("unsupported_version", None, 3),
            ("unauthenticated", None, 6),
            ("unsupported_credential", None, 6),
            ("forbidden", None, 3),
            ("not_found", None, 3),
            ("invalid_params", None, 2),
            ("conflict", None, 4),
            ("busy", None, 4),
            ("stale_lease", None, 3),
            ("corrupt_store", None, 3),
            ("internal", None, 4),
            ("forbidden", Some("approval_required"), 7),
            ("later_code", Some("later_reason"), 3),
        ] {
            let mut error = json!({"code": code, "message": "Do not print this\u{001b}"});
            if code == "busy" {
                error["data"]["retry_after_ms"] = json!(60_000);
            }
            if let Some(reason) = reason {
                error["data"]["reason"] = json!(reason);
            }
            relay.every(Some(Every {
                method: "policy.get",
                after: 0,
                carry: false,
                error,
            }));
            let result = answer(call(["policy", "get"], &[]), exit);
            assert_eq!(
                result["error"]["code"],
                if code == "later_code" {
                    "unknown_error"
                } else {
                    code
                }
            );
            assert!(!result.to_string().contains("Do not print"));
        }
        relay.every(None);
        relay.lose("session.credential.revoke", || {});
        let result = answer(
            call(["credential", "revoke"], &["--credential", &credential]),
            5,
        );
        assert_eq!(result["error"]["code"], "outcome_unknown");
        assert!(Client::connect(&pair.home, "session", &session).is_err());
        assert_eq!(
            relay
                .asked
                .lock()
                .unwrap()
                .iter()
                .filter(|name| *name == "session.credential.revoke")
                .count(),
            1
        );
    }

    #[test]
    fn only_an_explicit_private_operator_token_file_can_log_in() {
        let pair = Pair::new();
        let operator = operator_file(&pair);
        let driver = pair.home.root.join("driver-token");
        private(&driver, pair.secrets[1].as_bytes());
        let policy =
            |home: &Path, file: &Path| command(home, file, ["policy", "get"], &pair.swarm, &[]);
        assert_eq!(
            answer(policy(&pair.home.path, &driver), 6)["error"]["code"],
            "unauthenticated"
        );
        let empty = common::Home::new(None);
        assert_eq!(
            answer(policy(&empty.path, &operator), 4)["error"]["code"],
            "kernel_unavailable"
        );
        let env_only = Command::new(BIN)
            .arg("--home")
            .arg(&pair.home.path)
            .args(["policy", "get", "--swarm", &pair.swarm])
            .env("SWARM_KERNEL_TOKEN_FILE", &operator)
            .output()
            .unwrap();
        assert_eq!(env_only.status.code(), Some(2));
        assert!(env_only.stdout.is_empty());
        let log = std::fs::read_to_string(pair.home.path.join("logs/kernel.log")).unwrap();
        assert!(pair.secrets.iter().all(|secret| !log.contains(secret)));
        std::fs::set_permissions(&operator, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            answer(policy(&pair.home.path, &operator), 6)["error"]["code"],
            "no_credential"
        );
    }

    #[test]
    fn terminal_rendering_escapes_hostile_policy_values_and_keys() {
        let mut pair = Pair::new();
        let operator = operator_file(&pair);
        let (detour, listener) = pair.detour("terminal.sock");
        let relay = Relay::start(listener, pair.home.socket());
        let mut policy = pair
            .op
            .call("policy.get", json!({"swarm_id": pair.swarm}))
            .unwrap();
        let hostile = "\u{001b}[2J\n\u{202e}text\u{e0041}";
        policy["policy"]["later\u{202e}"] = json!(hostile);
        relay.every(Some(Every {
            method: "policy.get",
            after: 0,
            carry: false,
            error: json!({"result": policy}),
        }));
        let file = pair.home.root.join("policy-out");
        answer(
            command(
                &detour,
                &operator,
                ["policy", "get"],
                &pair.swarm,
                &["--out", file.to_str().unwrap()],
            ),
            0,
        );
        let raw = std::fs::read_to_string(file).unwrap();
        assert!(
            raw.trim_end()
                .chars()
                .all(|c| !swarm_kernel_client::escape::is_invisible(c))
        );
        assert_eq!(
            serde_json::from_str::<Value>(&raw).unwrap()["policy"]["later\u{202e}"],
            hostile
        );
        for args in [&[][..], &["--text"][..]] {
            let out = command(&detour, &operator, ["policy", "get"], &pair.swarm, args);
            assert!(out.status.success(), "{out:?}");
            let text = String::from_utf8(out.stdout).unwrap();
            assert!(text.contains("\\u202e"));
            assert!(
                text.lines()
                    .flat_map(str::chars)
                    .all(|c| !swarm_kernel_client::escape::is_invisible(c))
            );
            assert!(!text.contains(&pair.secrets[0]));
            if args.is_empty() {
                assert_eq!(
                    serde_json::from_str::<Value>(&text).unwrap()["policy"]["later\u{202e}"],
                    hostile
                );
            }
        }
    }
}
