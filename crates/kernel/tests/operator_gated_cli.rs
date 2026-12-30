//! Part B uses the real program, controlling terminal and socket.

#![cfg(unix)]

#[cfg(test)]
mod common;

#[cfg(test)]
mod tests {
    use std::os::unix::process::CommandExt as _;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};

    use serde_json::{Value, json};
    use swarm_kernel::operator::{MAX_REQUEST_BYTES, parse_request};

    use super::common::mcp::{Every, Pair, Relay, private};
    use super::common::terminal::{at_prompt, at_terminal};
    use super::common::{BIN, Home};

    const AS_SHELL: &str = "SWARM_KERNEL_P4_HEADLESS_ARGS";
    const PASS: &str = "a passphrase of the mcp test";

    fn path(file: &Path) -> &str {
        file.to_str().unwrap()
    }

    fn token(pair: &Pair) -> PathBuf {
        let file = pair.home.root.join("operator-token");
        private(&file, pair.secrets[0].as_bytes());
        file
    }

    fn definition(title: &str) -> Value {
        json!({
            "registration": {"locator": "p4b", "team_id": "p4b", "title": title},
            "policy": {
                "format": 2,
                "roles": [{"role_id": "worker"}],
                "members": [{"member_id": "alice", "role_id": "worker"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}
            }
        })
    }

    fn command(home: &Path, args: &[&str]) -> Output {
        Command::new(BIN)
            .arg("--home")
            .arg(home)
            .args(args)
            .output()
            .unwrap()
    }

    fn answer(output: Output, code: i32) -> Value {
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        serde_json::from_slice(&output.stdout).unwrap_or_else(|e| panic!("{e}: {output:?}"))
    }

    fn approve(home: &Home, file: &Path) -> super::common::terminal::Done {
        at_terminal(
            home,
            &["operator", "approve", "--request", path(file)],
            PASS,
        )
    }

    fn prepare(pair: &Pair, source: &Path, key: &Path) -> (PathBuf, Value) {
        let request = pair.home.root.join("create-request");
        let out = answer(
            command(
                &pair.home.path,
                &[
                    "swarm",
                    "create",
                    "--token-file",
                    path(key),
                    "--file",
                    path(source),
                    "--prepare",
                    path(&request),
                ],
            ),
            0,
        );
        (request, out)
    }

    #[test]
    fn becomes_the_program_without_a_terminal() {
        let Some(args) = std::env::var_os(AS_SHELL) else {
            return;
        };
        rustix::process::setsid().unwrap();
        let args: Vec<String> = serde_json::from_str(args.to_str().unwrap()).unwrap();
        let error = Command::new(BIN).env_remove(AS_SHELL).args(args).exec();
        panic!("{error}");
    }

    fn headless(home: &Home, args: &[&str]) -> Output {
        let mut words = vec!["--home", path(&home.path)];
        words.extend(args);
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::becomes_the_program_without_a_terminal"])
            .env(AS_SHELL, serde_json::to_string(&words).unwrap())
            .output()
            .unwrap()
    }

    #[test]
    fn one_command_uses_a_terminal_and_preserves_the_committed_revision() {
        let mut pair = Pair::new();
        let key = token(&pair);
        let source = pair.home.root.join("definition");
        private(&source, definition("p4b inline").to_string().as_bytes());
        let args = [
            "swarm",
            "create",
            "--token-file",
            path(&key),
            "--file",
            path(&source),
        ];
        let denied = headless(&pair.home, &args);
        assert_eq!(denied.status.code(), Some(3), "{denied:?}");
        assert!(String::from_utf8_lossy(&denied.stdout).contains("no_terminal"));
        let done = at_terminal(&pair.home, &args, PASS);
        assert!(done.ok, "{}", done.printed);
        assert!(done.seen.contains("p4b inline"));
        let swarm = done.out["swarm_id"].as_str().unwrap();
        let snapshot = pair.home.root.join("policy");
        let out = answer(
            command(
                &pair.home.path,
                &[
                    "policy",
                    "get",
                    "--token-file",
                    path(&key),
                    "--swarm",
                    swarm,
                    "--out",
                    path(&snapshot),
                ],
            ),
            0,
        );
        let old: Value = serde_json::from_slice(&std::fs::read(&snapshot).unwrap()).unwrap();
        let mut change = old.clone();
        change["policy"]["concurrency"]["expiry_minutes"] = json!(40);
        private(&snapshot, change.to_string().as_bytes());
        let args = [
            "policy",
            "commit",
            "--token-file",
            path(&key),
            "--swarm",
            swarm,
            "--file",
            path(&snapshot),
        ];
        let done = at_terminal(&pair.home, &args, PASS);
        assert!(done.ok, "{}", done.printed);
        assert_eq!(done.out["revision"], 2);
        let wire = pair
            .op
            .call("policy.get", json!({"swarm_id": swarm}))
            .unwrap();
        assert_eq!(wire["revision"], 2);
        assert_eq!(wire["policy"]["concurrency"]["expiry_minutes"], 40);
        assert_eq!(out["revision"], 1);

        private(&snapshot, old.to_string().as_bytes());
        let failed = at_terminal(&pair.home, &args, PASS);
        assert!(!failed.ok && failed.before.is_empty(), "{}", failed.printed);
        assert_eq!(failed.out["error"]["code"], "revision_changed");
    }

    #[test]
    fn a_prepared_request_rejects_changes_and_replays_a_lost_answer() {
        let mut pair = Pair::new();
        let key = token(&pair);
        let source = pair.home.root.join("definition");
        private(&source, definition("p4b prepared").to_string().as_bytes());
        let (request, prep) = prepare(&pair, &source, &key);
        let approval = approve(&pair.home, &request);
        assert!(approval.ok, "{}", approval.printed);
        let shown = approval
            .seen
            .split_whitespace()
            .collect::<String>()
            .replace('↳', "");
        assert!(
            shown.contains(prep["request_digest"].as_str().unwrap()),
            "{}",
            approval.seen
        );
        let original = std::fs::read(&request).unwrap();
        let mut changed: Value = serde_json::from_slice(&original).unwrap();
        changed["params"]["registration"]["title"] = json!("different text");
        private(&request, changed.to_string().as_bytes());
        let args = [
            "swarm",
            "create",
            "--token-file",
            path(&key),
            "--request",
            path(&request),
        ];
        assert_eq!(
            answer(command(&pair.home.path, &args), 7)["error"]["reason"],
            "approval_required"
        );
        private(&request, &original);
        let not_this_method = [
            "policy",
            "commit",
            "--token-file",
            path(&key),
            "--request",
            path(&request),
        ];
        assert_eq!(
            answer(command(&pair.home.path, &not_this_method), 2)["error"]["code"],
            "invalid_input"
        );

        let (_, other) = pair.home.principal("operator", None);
        let other_key = pair.home.root.join("other-token");
        private(&other_key, other.as_bytes());
        let wrong = [
            "swarm",
            "create",
            "--token-file",
            path(&other_key),
            "--request",
            path(&request),
        ];
        assert_eq!(
            answer(command(&pair.home.path, &wrong), 6)["error"]["code"],
            "operator_mismatch"
        );

        let (detour, listener) = pair.detour("replay.sock");
        let relay = Relay::start(listener, pair.home.socket());
        relay.lose("swarm.create", || {});
        let result = answer(command(&detour, &args), 0);
        let swarm = result["swarm_id"].as_str().unwrap();
        assert!(
            pair.op
                .call("policy.get", json!({"swarm_id": swarm}))
                .is_ok()
        );
        assert_eq!(
            relay
                .asked
                .lock()
                .unwrap()
                .iter()
                .filter(|name| *name == "swarm.create")
                .count(),
            2
        );
        assert_eq!(answer(command(&pair.home.path, &args), 0), result);
    }

    #[test]
    fn a_digest_expectation_refuses_a_changed_request_before_a_prompt() {
        let pair = Pair::new();
        let key = token(&pair);
        let source = pair.home.root.join("definition");
        private(&source, definition("before edit").to_string().as_bytes());
        let (request, prepared) = prepare(&pair, &source, &key);
        let digest = prepared["request_digest"].as_str().unwrap();
        assert!(
            prepared["next"]
                .as_str()
                .unwrap()
                .contains(&format!("--expect-digest {digest}"))
        );
        let mut rewritten: Value =
            serde_json::from_slice(&std::fs::read(&request).unwrap()).unwrap();
        rewritten["params"]["registration"]["title"] = json!("after edit");
        private(&request, rewritten.to_string().as_bytes());
        let args = [
            "operator",
            "approve",
            "--request",
            path(&request),
            "--expect-digest",
            digest,
        ];
        let refused = at_terminal(&pair.home, &args, PASS);
        assert!(
            !refused.ok && refused.before.is_empty() && refused.seen.is_empty(),
            "{}",
            refused.printed
        );
        assert!(refused.printed.contains("request_digest_mismatch"));
        let send = [
            "swarm",
            "create",
            "--request",
            path(&request),
            "--token-file",
            path(&key),
        ];
        assert_eq!(
            answer(command(&pair.home.path, &send), 7)["error"]["reason"],
            "approval_required"
        );
        let malformed = command(
            &pair.home.path,
            &[
                "operator",
                "approve",
                "--request",
                path(&request),
                "--expect-digest",
                "wrong",
            ],
        );
        assert_eq!(malformed.status.code(), Some(2));
        assert!(malformed.stdout.is_empty());

        let without = approve(&pair.home, &request);
        assert!(without.ok, "{}", without.printed);
        let seen = without
            .seen
            .split_whitespace()
            .collect::<String>()
            .replace('↳', "");
        let digest = swarm_kernel_proto::text::Digest::sha256(
            &parse_request(rewritten.to_string().as_bytes())
                .unwrap()
                .digest,
        );
        let pos = seen.find(digest.as_str()).unwrap();
        let after_edit = seen.find("afteredit").unwrap();
        assert!(pos < after_edit);
    }

    #[test]
    fn a_removed_driver_member_has_its_current_session_archived() {
        let mut pair = Pair::new();
        let key = token(&pair);
        let source = pair.home.root.join("policy");
        let request = pair.home.root.join("commit-request");
        let status = pair
            .op
            .call("swarm.status", json!({"swarm_id": pair.swarm}))
            .unwrap();
        let old = status["members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["member_id"] == "bob")
            .unwrap();
        answer(
            command(
                &pair.home.path,
                &[
                    "policy",
                    "get",
                    "--token-file",
                    path(&key),
                    "--swarm",
                    &pair.swarm,
                    "--out",
                    path(&source),
                ],
            ),
            0,
        );
        let mut policy: Value = serde_json::from_slice(&std::fs::read(&source).unwrap()).unwrap();
        policy["policy"]["members"]
            .as_array_mut()
            .unwrap()
            .retain(|row| row["member_id"] != "bob");
        private(&source, policy.to_string().as_bytes());
        answer(
            command(
                &pair.home.path,
                &[
                    "policy",
                    "commit",
                    "--token-file",
                    path(&key),
                    "--swarm",
                    &pair.swarm,
                    "--file",
                    path(&source),
                    "--prepare",
                    path(&request),
                ],
            ),
            0,
        );
        let saved: Value = serde_json::from_slice(&std::fs::read(&request).unwrap()).unwrap();
        let entries = saved["params"]["plan"].as_array().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["member_id"], "bob");
        assert_eq!(entries[0]["action"], "archive");
        assert_eq!(entries[0]["expected_session"], old["session"]);
        let approved = approve(&pair.home, &request);
        assert!(approved.ok, "{}", approved.printed);
        let changed = answer(
            command(
                &pair.home.path,
                &[
                    "policy",
                    "commit",
                    "--token-file",
                    path(&key),
                    "--request",
                    path(&request),
                ],
            ),
            0,
        );
        assert_eq!(changed["revision"], 2);
        assert_eq!(changed["intents"][0]["member_id"], "bob");
    }

    #[test]
    fn an_unused_inline_grant_is_withdrawn_and_had_a_short_expiry() {
        let pair = Pair::new();
        let key = token(&pair);
        let source = pair.home.root.join("definition");
        private(&source, definition("p4b unused").to_string().as_bytes());
        let (detour, listener) = pair.detour("busy.sock");
        let relay = Relay::start(listener, pair.home.socket());
        relay.every(Some(Every {
            method: "swarm.create",
            after: 0,
            carry: false,
            error: json!({"code":"busy", "message":"busy", "data":{"retry_after_ms": 60_000}}),
        }));
        private(
            &pair.home.path.join("discovery.json"),
            &std::fs::read(detour.join("discovery.json")).unwrap(),
        );
        let done = at_terminal(
            &pair.home,
            &[
                "swarm",
                "create",
                "--token-file",
                path(&key),
                "--file",
                path(&source),
            ],
            PASS,
        );
        assert!(!done.ok, "{}", done.printed);
        assert_eq!(done.out["error"]["code"], "busy");

        let db = rusqlite::Connection::open_with_flags(
            pair.home.path.join("ledger.sqlite3"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let unused: i64 = db
            .query_row(
                "SELECT count(*) FROM operator_grants WHERE used = 0",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(unused, 0);
        let details: Vec<(String, i64, String)> = db.prepare(
            "SELECT kind, at, detail FROM audit WHERE kind IN ('operator.grant.issued','operator.grant.deleted') ORDER BY rowid",
        ).unwrap().query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap().collect::<Result<_,_>>().unwrap();
        let (_, issued_at, issued) = &details[details.len().saturating_sub(2)];
        let expires: i64 = issued
            .split(" expires_at_ms ")
            .last()
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(expires.saturating_sub(*issued_at), 30_000);
        assert!(
            details
                .last()
                .unwrap()
                .2
                .ends_with("reason request_finished")
        );
    }

    #[test]
    fn a_call_over_the_negotiated_frame_is_refused_before_publication_or_approval() {
        let home = Home::new(Some(json!({"format": 1, "max_frame": 16_384})));
        let _kernel = home.serve();
        let (_, value) = home.principal("operator", None);
        let key = home.root.join("operator-token");
        private(&key, value.as_bytes());
        let source = home.root.join("definition");
        let names: Vec<_> = (0..32)
            .map(|i| format!("member-{i:03}-{}", "x".repeat(50)))
            .collect();
        let mut definition = definition("larger than the negotiated frame");
        definition["policy"]["roles"] = json!(
            (0..32)
                .map(|i| json!({"role_id": format!("r{i}"),
            "grants": [{"capability": "team.message", "scope": &names[..20]}]}))
                .collect::<Vec<_>>()
        );
        definition["policy"]["members"] = json!(
            names
                .iter()
                .enumerate()
                .map(|(i, name)| json!({
                    "member_id": name, "role_id": format!("r{i}")
                }))
                .collect::<Vec<_>>()
        );
        let body = definition.to_string();
        assert!(body.len() > 16_384 && u64::try_from(body.len()).unwrap() < MAX_REQUEST_BYTES);
        private(&source, body.as_bytes());
        let request = home.root.join("request");
        let expected = [
            "swarm",
            "create",
            "--token-file",
            path(&key),
            "--file",
            path(&source),
        ];
        let mut prepare = expected.to_vec();
        prepare.extend(["--prepare", path(&request)]);
        assert_eq!(
            answer(command(&home.path, &prepare), 2)["error"]["code"],
            "call_too_large"
        );
        assert!(!request.exists());
        let done = at_terminal(&home, &expected, PASS);
        assert!(!done.ok && done.seen.is_empty(), "{}", done.printed);
        assert_eq!(done.out["error"]["code"], "call_too_large");
    }

    fn kill(pid: u32) {
        use rustix::process::{Pid, Signal, kill_process};
        kill_process(
            Pid::from_raw(i32::try_from(pid).unwrap()).unwrap(),
            Signal::KILL,
        )
        .unwrap();
    }

    fn unused(pair: &Pair) -> Vec<(i64, i64)> {
        let db = rusqlite::Connection::open_with_flags(
            pair.home.path.join("ledger.sqlite3"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        db.prepare("SELECT issued_at, expires_at FROM operator_grants WHERE used = 0")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    #[test]
    fn a_kill_before_and_after_issuance_leaves_only_the_exact_short_grant() {
        use std::sync::{
            Arc,
            atomic::{AtomicU32, Ordering},
            mpsc,
        };
        let pair = Pair::new();
        let key = token(&pair);
        let source = pair.home.root.join("definition");
        private(&source, definition("before a kill").to_string().as_bytes());
        let args = [
            "swarm",
            "create",
            "--token-file",
            path(&key),
            "--file",
            path(&source),
        ];
        let killed = at_prompt(&pair.home, &args, PASS, |pid| {
            kill(pid);
            false
        });
        assert!(!killed.ok && !killed.seen.is_empty());
        assert!(unused(&pair).is_empty());

        let (detour, listener) = pair.detour("kill.sock");
        let relay = Relay::start(listener, pair.home.socket());
        let (write, read) = mpsc::channel();
        let pid = Arc::new(AtomicU32::new(0));
        let kill_pid = pid.clone();
        relay.drop_before("swarm.create", move |raw| {
            write.send(raw).unwrap();
            kill(kill_pid.load(Ordering::SeqCst));
        });
        private(
            &pair.home.path.join("discovery.json"),
            &std::fs::read(detour.join("discovery.json")).unwrap(),
        );
        let stopped = at_prompt(&pair.home, &args, PASS, move |from| {
            pid.store(from, Ordering::SeqCst);
            true
        });
        assert!(!stopped.ok);
        let mut raw = read.recv().unwrap();
        let grants = unused(&pair);
        assert_eq!(grants.len(), 1);
        assert_eq!(grants[0].1.saturating_sub(grants[0].0), 30_000);
        raw["params"]["registration"]["title"] = json!("a different title");
        let request = pair.home.root.join("different-request");
        private(
            &request,
            json!({"format":1, "operator":pair.op_id, "kind":"operation",
            "method":"swarm.create", "params":raw["params"]})
            .to_string()
            .as_bytes(),
        );
        assert_eq!(
            answer(
                command(
                    &pair.home.path,
                    &[
                        "swarm",
                        "create",
                        "--token-file",
                        path(&key),
                        "--request",
                        path(&request)
                    ]
                ),
                7
            )["error"]["reason"],
            "approval_required"
        );
    }

    #[test]
    fn a_restart_invalidates_prepared_and_inline_approvals() {
        use std::{mem::ManuallyDrop, sync::mpsc};
        let mut pair = Pair::new();
        let key = token(&pair);
        let source = pair.home.root.join("definition");
        private(
            &source,
            definition("cannot survive restart").to_string().as_bytes(),
        );
        let (request, _) = prepare(&pair, &source, &key);
        assert!(approve(&pair.home, &request).ok);
        let dead = pair.kernel.take().unwrap();
        dead.signal("KILL");
        assert!(!dead.wait().0);
        pair.kernel = Some(pair.home.serve());
        assert_eq!(
            answer(
                command(
                    &pair.home.path,
                    &[
                        "swarm",
                        "create",
                        "--token-file",
                        path(&key),
                        "--request",
                        path(&request)
                    ]
                ),
                7
            )["error"]["reason"],
            "approval_required"
        );

        let dead = pair.kernel.take().unwrap();
        let handle = ManuallyDrop::new(Home {
            root: pair.home.root.clone(),
            path: pair.home.path.clone(),
        });
        let (send, receive) = mpsc::channel();
        let done = at_prompt(
            &pair.home,
            &[
                "swarm",
                "create",
                "--token-file",
                path(&key),
                "--file",
                path(&source),
            ],
            PASS,
            move |_| {
                dead.signal("KILL");
                assert!(!dead.wait().0);
                send.send(handle.serve()).unwrap();
                true
            },
        );
        pair.kernel = Some(receive.recv().unwrap());
        assert!(!done.ok, "{}", done.printed);
        assert_eq!(done.out["error"]["code"], "approval_required");
        let created = at_terminal(
            &pair.home,
            &[
                "swarm",
                "create",
                "--token-file",
                path(&key),
                "--file",
                path(&source),
            ],
            PASS,
        );
        assert!(created.ok, "{}", created.printed);
    }

    #[test]
    fn an_approved_old_policy_cannot_overwrite_a_newer_commit() {
        let mut pair = Pair::new();
        let key = token(&pair);
        let source = pair.home.root.join("policy");
        let request = pair.home.root.join("stale-request");
        let mut edit = answer(
            command(
                &pair.home.path,
                &[
                    "policy",
                    "get",
                    "--token-file",
                    path(&key),
                    "--swarm",
                    &pair.swarm,
                ],
            ),
            0,
        );
        let policy = json!({"revision": edit["revision"], "policy": edit["policy"]});
        edit = policy.clone();
        edit["policy"]["concurrency"]["expiry_minutes"] = json!(40);
        private(&source, edit.to_string().as_bytes());
        let write = [
            "policy",
            "commit",
            "--token-file",
            path(&key),
            "--swarm",
            &pair.swarm,
            "--file",
            path(&source),
        ];
        let mut prepare = write.to_vec();
        prepare.extend(["--prepare", path(&request)]);
        answer(command(&pair.home.path, &prepare), 0);
        assert!(approve(&pair.home, &request).ok);
        edit["policy"]["concurrency"]["expiry_minutes"] = json!(55);
        private(&source, edit.to_string().as_bytes());
        let other = at_terminal(&pair.home, &write, PASS);
        assert!(other.ok, "{}", other.printed);
        let stale = command(
            &pair.home.path,
            &[
                "policy",
                "commit",
                "--token-file",
                path(&key),
                "--request",
                path(&request),
            ],
        );
        let stale = answer(stale, 3);
        assert!(
            stale["error"]["message"]
                .as_str()
                .unwrap()
                .contains("policy get"),
            "{stale}"
        );
        let live = pair
            .op
            .call("policy.get", json!({"swarm_id": pair.swarm}))
            .unwrap();
        assert_eq!(live["revision"], 2);
        assert_eq!(live["policy"]["concurrency"]["expiry_minutes"], 55);
    }

    #[test]
    fn oversized_build_has_no_request_file_and_no_passphrase_prompt() {
        let pair = Pair::new();
        let key = token(&pair);
        let source = pair.home.root.join("definition");
        let request = pair.home.root.join("request");
        let prepared = json!({
            "format": 1, "kind": "operation", "operator": pair.op_id,
            "method": "swarm.create",
            "params": {"registration": definition("size")["registration"],
                "policy": definition("size")["policy"], "operation_id": "test-cap"}
        });
        assert!(parse_request(prepared.to_string().as_bytes()).is_ok());
        let mut file = definition("size");
        // Keep the source below the limit; its request envelope takes it over.
        let width = usize::try_from(MAX_REQUEST_BYTES)
            .unwrap()
            .saturating_sub(file.to_string().len())
            .saturating_sub(8);
        file["registration"]["title"] = json!("x".repeat(width));
        private(&source, file.to_string().as_bytes());
        let error = answer(
            command(
                &pair.home.path,
                &[
                    "swarm",
                    "create",
                    "--token-file",
                    path(&key),
                    "--file",
                    path(&source),
                    "--prepare",
                    path(&request),
                ],
            ),
            2,
        );
        assert_eq!(error["error"]["code"], "request_too_large");
        assert!(error.to_string().contains(&MAX_REQUEST_BYTES.to_string()));
        assert!(!request.exists());
    }
}
