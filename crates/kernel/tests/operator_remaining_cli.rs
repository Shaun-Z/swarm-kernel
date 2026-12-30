//! Exercise operator reads and token-only operations on the real binary and socket.

#![cfg(unix)]

#[cfg(test)]
mod common;

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::process::Command;

    use serde_json::{Value, json};
    use swarm_kernel_core::ids::{DeliveryId, IntentId, ProposalId};
    use swarm_kernel_proto::wire::PolicyWire;

    use super::common::mcp::{Every, Pair, Relay, private};
    use super::common::terminal::at_terminal;
    use super::common::{BIN, Client};

    fn token(pair: &Pair) -> std::path::PathBuf {
        let file = pair.home.root.join("operator");
        private(&file, pair.secrets[0].as_bytes());
        file
    }

    fn cli(home: &Path, token: &Path, args: &[&str], status: i32) -> String {
        let run = Command::new(BIN)
            .arg("--home")
            .arg(home)
            .args(args)
            .arg("--token-file")
            .arg(token)
            .output()
            .unwrap();
        assert_eq!(run.status.code(), Some(status), "{args:?}: {run:?}");
        String::from_utf8(run.stdout).unwrap()
    }

    fn read(home: &Path, token: &Path, args: &[&str], status: i32) -> Value {
        serde_json::from_str(&cli(home, token, args, status)).unwrap()
    }

    fn send(pair: &mut Pair, key: &str, reply: Option<&Value>) -> Value {
        let mut params = json!({
            "swarm_id": pair.swarm, "from": pair.driver.sessions["alice"], "to": "bob",
            "thread_id": "messages", "thread_title": "title\u{202e}", "summary": "summary\u{200b}",
            "tag": "update", "body": "body\u{001b}\u{2069}\u{e0061}",
            "idempotency_key": key,
        });
        if let Some(reply) = reply {
            params["reply_to"] = reply.clone();
        }
        Value::Object(pair.driver.client.call("message.send", params).unwrap())
    }

    #[test]
    fn messages_are_bounded_and_the_terminal_never_gets_sender_controls() {
        let mut pair = Pair::new();
        let token = token(&pair);
        let first = send(&mut pair, "first", None);
        send(&mut pair, "next", Some(&first["message_id"]));
        let id = &first["message_id"];
        let first_key = format!(
            "{}:{}",
            id["origin_node"].as_str().unwrap(),
            id["origin_seq"]
        );
        let home = &pair.home.path;
        let swarm = pair.swarm.as_str();
        let list = [
            "message", "list", "--swarm", swarm, "--thread", "messages", "--limit", "1",
        ];
        let page = read(home, &token, &list, 0);
        assert_eq!(page["messages"].as_array().unwrap().len(), 1, "{page}");
        let cursor = page["next_cursor"].as_str().unwrap();
        let mut next = list.to_vec();
        next.extend(["--cursor", cursor]);
        let next = read(home, &token, &next, 0);
        assert_eq!(next["messages"].as_array().unwrap().len(), 1, "{next}");
        assert_ne!(
            next["messages"][0]["message_id"],
            page["messages"][0]["message_id"]
        );
        assert!(next.get("next_cursor").is_none(), "{next}");

        let key = next["messages"][0]["message_id"].as_str().unwrap();
        let get = ["message", "get", "--swarm", swarm, "--message-id", key];
        let message = read(home, &token, &get, 0);
        assert_eq!(message["message"]["message_id"], key);
        assert_eq!(message["message"]["reply_to"], first_key);
        assert_eq!(next["messages"][0]["reply_to"], first_key);
        assert_eq!(page["messages"][0]["message_id"], first_key);
        assert_eq!(message["message"]["body"], "body\u{001b}\u{2069}\u{e0061}");
        assert_eq!(message["message"]["thread_title"], "title\u{202e}");
        assert_eq!(message["message"]["summary"], "summary\u{200b}");
        assert_eq!(message["message"]["tag"], "update");
        for args in [&list[..], &get[..]] {
            let mut text = args.to_vec();
            text.push("--text");
            for rendered in [cli(home, &token, args, 0), cli(home, &token, &text, 0)] {
                assert!(
                    !rendered.contains([
                        '\u{001b}',
                        '\u{202e}',
                        '\u{200b}',
                        '\u{2066}',
                        '\u{2069}',
                        '\u{e0061}'
                    ]),
                    "{rendered}"
                );
                assert!(
                    rendered.contains(r"\u202e") || rendered.contains(r"\u202E"),
                    "{rendered}"
                );
            }
        }
    }

    #[test]
    fn operator_can_list_swarms_members_and_intents_and_read_status() {
        let pair = Pair::new();
        let token = token(&pair);
        let home = &pair.home.path;
        let swarm = pair.swarm.as_str();
        let all = read(home, &token, &["swarm", "list"], 0);
        assert_eq!(all["swarms"][0]["swarm_id"], swarm);
        let status = read(home, &token, &["swarm", "status", "--swarm", swarm], 0);
        assert!(status["as_of"].is_object(), "{status}");
        assert_eq!(status["members"].as_array().unwrap().len(), 3);
        let lineage = read(home, &token, &["member", "list", "--swarm", swarm], 0);
        assert_eq!(lineage["members"], json!([]));
        let done = read(
            home,
            &token,
            &["intent", "list", "--swarm", swarm, "--state", "done"],
            0,
        );
        assert_eq!(done["intents"].as_array().unwrap().len(), 2, "{done}");
        let pending = read(
            home,
            &token,
            &["intent", "list", "--swarm", swarm, "--state", "pending"],
            0,
        );
        assert_eq!(pending["intents"], json!([]));
    }

    #[test]
    fn proposal_listing_labels_unknown_decisions_and_omits_launch_material() {
        let pair = Pair::new();
        let token = token(&pair);
        let (dir, listener) = pair.detour("proposals.sock");
        let relay = Relay::start(listener, pair.home.socket());
        let id = ProposalId::from_u128(1).to_string();
        let digest = format!("sha256:{}", "b".repeat(64));
        relay.every(Some(Every {
            method: "member.proposals",
            after: 0,
            carry: false,
            error: json!({"result": {"proposals": [{
                "proposal_id": id, "state": "future_state", "decision_auth_method": "future_auth",
                "decided_by": pair.op_id, "launch_digest": digest,
                "replay_key": "private", "launch": {"path": "private"}
            }]}}),
        }));
        let answer = read(
            &dir,
            &token,
            &["member", "proposals", "--swarm", &pair.swarm],
            0,
        );
        assert_eq!(
            answer["proposals"],
            json!([{
                "proposal_id": id, "decision_auth_method": "unknown", "state": "unknown",
                "decided_by": pair.op_id, "launch_digest": digest
            }])
        );
    }

    #[test]
    fn status_pages_members_and_preserves_the_first_page_if_a_later_read_fails() {
        let mut pair = Pair::new();
        let token = token(&pair);
        let members: Vec<_> = (0..200)
            .map(|n| json!({"member_id": format!("worker-{n:03}"), "role_id": "worker"}))
            .collect();
        let many = pair.approved(
            "swarm.create",
            &json!({
                "operation_id": "many",
                "registration": {"locator": "many", "team_id": "many"},
                "policy": {"format": 2, "roles": [{"role_id": "worker"}],
                    "members": members, "concurrency": {"pools": {}, "expiry_minutes": 30}}
            }),
        );
        let swarm = many["swarm_id"].as_str().unwrap();
        let kernel = pair.kernel.take().unwrap();
        kernel.signal("KILL");
        kernel.wait();
        private(
            &pair.home.path.join("config.json"),
            br#"{"format":1,"max_frame":16384}"#,
        );
        pair.kernel = Some(pair.home.serve());
        let mut op = Client::connect_with(
            &pair.home,
            "operator",
            &pair.secrets[0],
            "0.4",
            &["availability"],
        )
        .unwrap();
        let first = Value::Object(op.call("swarm.status", json!({"swarm_id": swarm})).unwrap());
        assert!(first["members_next_cursor"].is_string());
        let args = ["swarm", "status", "--swarm", swarm];
        let status = read(&pair.home.path, &token, &args, 0);
        assert_eq!(status["members"].as_array().unwrap().len(), members.len());
        assert!(status["as_of"]["read_at_ms"].is_u64());
        assert_eq!(
            status["as_of"]["policy_revision"],
            first["as_of"]["policy_revision"]
        );
        assert!(status.get("members_next_cursor").is_none());

        let (dir, listener) = pair.detour("pages.sock");
        let relay = Relay::start(listener, pair.home.socket());
        relay.every(Some(Every {
            method: "swarm.status",
            after: 1,
            carry: false,
            error: json!({"code": "corrupt_store", "message": "unreadable"}),
        }));
        let partial = read(&dir, &token, &args, 3);
        assert!(partial["as_of"]["read_at_ms"].is_u64());
        assert_eq!(
            partial["as_of"]["policy_revision"],
            first["as_of"]["policy_revision"]
        );
        assert_eq!(partial["members"], first["members"]);
        assert_eq!(partial["error"]["code"], "corrupt_store");

        let broken = json!({"swarm_id": swarm, "damaged": true});
        relay.every(Some(Every {
            method: "swarm.list",
            after: 0,
            carry: false,
            error: json!({"result": {"swarms": [&broken], "incomplete": true}}),
        }));
        let partial = read(&dir, &token, &["swarm", "list"], 3);
        assert_eq!(partial, json!({"swarms": [broken], "incomplete": true}));
    }

    #[test]
    fn token_only_changes_replay_a_lost_answer() {
        let mut pair = Pair::new();
        let token = token(&pair);
        let delivery = send(&mut pair, "cancel", None)["delivery_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let (dir, listener) = pair.detour("operator.sock");
        let relay = Relay::start(listener, pair.home.socket());
        let swarm = pair.swarm.clone();
        let change = |method: &str, args: &[&str]| {
            relay.lose(method, || {});
            let mut scoped = args.to_vec();
            scoped.extend(["--swarm", &swarm]);
            let output = read(&dir, &token, &scoped, 0);
            let mut asked = relay.asked.lock().unwrap();
            assert_eq!(
                asked.iter().filter(|call| call.as_str() == method).count(),
                2,
                "{asked:?}"
            );
            asked.clear();
            output
        };
        let canceled = change(
            "delivery.resolve",
            &["delivery", "cancel", "--delivery", &delivery],
        );
        assert_eq!(canceled["state"], "expired");
        let reset = change("member.reset", &["member", "reset", "--member", "alice"]);
        assert!(reset["intent_id"].is_string(), "{reset}");

        let mut driver = Client::connect_with(
            &pair.home,
            "driver",
            &pair.secrets[1],
            "0.4",
            &["availability", "lifecycle"],
        )
        .unwrap();
        driver.call("driver.attach", json!({
            "swarm_id": swarm, "worker_generation": 2, "binding_kinds": ["fake"], "operation_id": "test-attach"
        })).unwrap();
        driver.call("driver.availability", json!({
            "swarm_id": swarm, "session": pair.driver.sessions["bob"], "report_id": "hold-bob",
            "state": "unavailable", "reason": "usage_limit", "retry_after_ms": 60_000,
        })).unwrap();
        let released = change("member.release", &["member", "release", "--member", "bob"]);
        assert_eq!(released["released"], true);

        pair.approved("session.open", &json!({
            "swarm_id": swarm, "operation_id": "test-pull", "member_id": "carol", "expected_session": null,
        }));
        let ended = change("session.end", &["session", "end", "--member", "carol"]);
        assert_eq!(ended["ended"], true, "{ended}");
        let refused = read(
            &pair.home.path,
            &token,
            &["session", "end", "--swarm", &swarm, "--member", "bob"],
            3,
        );
        assert_eq!(refused["error"]["code"], "driver_session", "{refused}");
    }

    #[test]
    fn lost_write_that_cannot_be_confirmed_points_to_the_read() {
        let pair = Pair::new();
        let token = token(&pair);
        let (dir, listener) = pair.detour("unknown.sock");
        let relay = Relay::start(listener, pair.home.socket());
        let refuse = relay.clone();
        relay.lose("member.release", move || {
            refuse.every(Some(Every {
                method: "member.release",
                after: 0,
                carry: false,
                error: json!({"code": "forbidden", "message": "refused"}),
            }));
        });
        let answer = read(
            &dir,
            &token,
            &[
                "member",
                "release",
                "--swarm",
                &pair.swarm,
                "--member",
                "bob",
            ],
            5,
        );
        assert_eq!(answer["error"]["code"], "outcome_unknown");
        assert!(
            answer["error"]["message"]
                .as_str()
                .unwrap()
                .contains("swarm status")
        );
    }

    #[test]
    fn refused_decision_preflight_names_the_appropriate_read() {
        let mut pair = Pair::new();
        let token = token(&pair);
        let queued = send(&mut pair, "queued", None);
        let settled = queued["delivery_id"].as_str().unwrap();
        let home = &pair.home.path;
        let swarm = pair.swarm.as_str();
        let canceled = read(
            home,
            &token,
            &[
                "delivery",
                "cancel",
                "--swarm",
                swarm,
                "--delivery",
                settled,
            ],
            0,
        );
        assert_eq!(canceled["state"], "expired");
        let intents = read(
            home,
            &token,
            &["intent", "list", "--swarm", swarm, "--state", "done"],
            0,
        );
        let done = intents["intents"][0]["intent_id"].as_str().unwrap();
        let missing_intent = IntentId::from_u128(1).to_string();
        let missing_delivery = DeliveryId::from_u128(1).to_string();
        let preflight = |args: &[&str]| {
            let mut command = args.to_vec();
            command.extend(["--token-file", token.to_str().unwrap()]);
            let done = at_terminal(&pair.home, &command, "a passphrase of the mcp test");
            assert_eq!(done.code, Some(3), "{}", done.printed);
            assert!(done.before.is_empty(), "{}", done.seen);
            done.out
        };
        for verb in ["abandon", "retry"] {
            for id in [&missing_intent, done] {
                let answer = preflight(&["intent", verb, "--intent", id]);
                assert_eq!(answer["error"]["code"], "approval_failed");
                let message = answer["error"]["message"].as_str().unwrap();
                assert!(
                    message.contains("approvals list") && message.contains("intent list"),
                    "{message}"
                );
            }
        }
        for verb in ["abandon", "requeue"] {
            for id in [&missing_delivery, settled] {
                let answer = preflight(&["delivery", verb, "--swarm", swarm, "--delivery", id]);
                assert_eq!(answer["error"]["code"], "approval_failed");
                assert!(
                    answer["error"]["message"]
                        .as_str()
                        .unwrap()
                        .contains("approvals list")
                );
            }
        }
    }

    #[test]
    fn remove_cascades_and_stop_turns_off_automatic_approval_even_after_lost_answers() {
        let mut pair = Pair::new();
        let token = token(&pair);
        let digest = format!("sha256:{}", "b".repeat(64));
        let made = pair.approved("swarm.create", &json!({
            "operation_id": "spawnable",
            "registration": {"locator": "spawnable", "team_id": "demo"},
            "policy": {
                "format": 2, "roles": [{"role_id": "lead", "grants": [{"capability": "swarm.spawn"}]}],
                "members": [{"member_id": "lead", "role_id": "lead"}],
                "concurrency": {"pools": {"p": 8}, "expiry_minutes": 30},
                "spawn_policy": {"auto_approve": true, "out_of_policy": "propose", "max_generated_members": 8,
                    "max_depth": 4, "allowed_pools": ["p"]}
            },
            "plan": [{"action": "create", "member_id": "lead", "binding_kind": "fake",
                "launch_digest": digest, "prompt_digest": digest, "replay_key": "start-lead"}],
        }));
        let swarm = made["swarm_id"].as_str().unwrap();
        pair.driver.attach(swarm).unwrap();
        for intent in pair.driver.intents(swarm) {
            pair.driver.start(&intent);
        }
        let spawn = |pair: &mut Pair, parent: &str, child: &str| {
            let got = pair.driver.client.call("member.spawn", json!({
                "swarm_id": swarm, "parent": pair.driver.sessions[parent], "member_id": child,
                "binding_kind": "fake", "pool": "p", "grants": [{"capability": "swarm.spawn"}],
                "replay_key": format!("spawn-{child}"), "operation_id": format!("spawn-{child}"),
                "request_digest": digest, "launch_digest": digest, "prompt_digest": digest,
            })).unwrap();
            assert!(got["intent_id"].is_string(), "{got:?}");
            for intent in pair.driver.intents(swarm) {
                pair.driver.start(&intent);
            }
        };
        spawn(&mut pair, "lead", "child");
        spawn(&mut pair, "child", "grandchild");
        spawn(&mut pair, "lead", "another");
        let (dir, listener) = pair.detour("stop.sock");
        let relay = Relay::start(listener, pair.home.socket());
        relay.lose("member.terminate", || {});
        let removed = read(
            &dir,
            &token,
            &["member", "remove", "--swarm", swarm, "--member", "child"],
            0,
        );
        let ended = removed["terminated"].as_array().unwrap();
        assert_eq!(ended.len(), 2, "{removed}");
        assert!(ended.iter().any(|row| row["member_id"] == "grandchild"));
        relay.lose("member.terminate", || {});
        let stopped = read(&dir, &token, &["swarm", "stop", "--swarm", swarm], 0);
        assert_eq!(stopped["terminated"][0]["member_id"], "another");
        assert_eq!(stopped["auto_approve"], false);
        assert!(stopped["note"].as_str().unwrap().contains("policy commit"));
        let policy = Value::Object(
            pair.op
                .call("policy.get", json!({"swarm_id": swarm}))
                .unwrap(),
        );
        assert_eq!(policy["policy"]["spawn_policy"]["auto_approve"], false);
        assert_eq!(
            relay
                .asked
                .lock()
                .unwrap()
                .iter()
                .filter(|call| *call == "member.terminate")
                .count(),
            4
        );
        assert_eq!(
            relay
                .asked
                .lock()
                .unwrap()
                .iter()
                .filter(|call| *call == "policy.get")
                .count(),
            1,
            "only the confirmed stop reads the policy, even after replay"
        );
    }

    #[test]
    fn stop_on_a_damaged_policy_does_not_claim_auto_approve_is_off() {
        let mut pair = Pair::new();
        let token = token(&pair);
        let mut swarms = Vec::new();
        for stored_on in [true, false] {
            let made = pair.approved("swarm.create", &json!({
                "operation_id": format!("damaged-{stored_on}"),
                "registration": {"locator": "damage-stop", "team_id": format!("test-{stored_on}")},
                "policy": {
                    "format": 2, "roles": [{"role_id": "r"}], "members": [{"member_id": "m", "role_id": "r"}],
                    "concurrency": {"pools": {}, "expiry_minutes": 30},
                    "spawn_policy": {"auto_approve": true, "out_of_policy": "refuse", "max_generated_members": 4,
                        "max_depth": 2, "allowed_pools": []}
                }
            }));
            swarms.push((made["swarm_id"].as_str().unwrap().to_owned(), stored_on));
        }
        let kernel = pair.kernel.take().unwrap();
        kernel.signal("KILL");
        kernel.wait();
        let db = rusqlite::Connection::open(pair.home.path.join("ledger.sqlite3")).unwrap();
        for (swarm, on) in &swarms {
            let policy: Vec<u8> = db
                .query_row(
                    "SELECT policy FROM policies WHERE swarm_id = ?1",
                    [swarm],
                    |row| row.get(0),
                )
                .unwrap();
            let mut policy: Value = serde_json::from_slice(&policy).unwrap();
            policy["concurrency"]["expiry_minutes"] = json!(31);
            policy["spawn_policy"]["auto_approve"] = json!(on);
            assert_eq!(
                db.execute(
                    "UPDATE policies SET policy = ?1 WHERE swarm_id = ?2",
                    rusqlite::params![serde_json::to_vec(&policy).unwrap(), swarm]
                )
                .unwrap(),
                1
            );
        }
        pair.kernel = Some(pair.home.serve());
        for (swarm, on) in &swarms {
            let answer = read(
                &pair.home.path,
                &token,
                &["swarm", "stop", "--swarm", swarm],
                3,
            );
            assert!(answer.get("auto_approve").is_none(), "{answer}");
            assert_eq!(answer["policy_revision"], 1);
            assert_eq!(answer["terminated"], json!([]));
            assert_eq!(answer["error"]["code"], "corrupt_store", "{answer}");
            let text = answer["error"]["message"].as_str().unwrap();
            assert!(
                text.contains("damage prevented reading")
                    && text.contains("§15.11")
                    && text.contains("swarm stop"),
                "{text}"
            );
            let stored: bool = db.query_row(
                "SELECT json_extract(CAST(policy AS TEXT), '$.spawn_policy.auto_approve') FROM policies WHERE swarm_id = ?1",
                [swarm], |row| row.get(0),
            ).unwrap();
            assert_eq!(stored, *on);
        }
    }

    #[test]
    fn a_confirmed_stop_retains_its_rows_for_every_policy_read_outcome() {
        let pair = Pair::new();
        let token = token(&pair);
        let (dir, listener) = pair.detour("stop-policy.sock");
        let relay = Relay::start(listener, pair.home.socket());
        let args = ["swarm", "stop", "--swarm", &pair.swarm];
        let normal = read(&pair.home.path, &token, &args, 0);
        assert_eq!(normal["auto_approve"], false);
        assert!(!normal["note"].as_str().unwrap().contains("policy commit"));

        let policy: PolicyWire = serde_json::from_value(json!({
            "format": 2, "roles": [{"role_id": "r"}], "members": [{"member_id": "m", "role_id": "r"}],
            "concurrency": {"pools": {}, "expiry_minutes": 30},
            "spawn_policy": {"auto_approve": true, "out_of_policy": "refuse", "max_generated_members": 4,
                "max_depth": 2, "allowed_pools": []}
        })).unwrap();
        let digest = policy.digest().unwrap();
        let mut revision = normal["policy_revision"].as_u64().unwrap();
        for (reply, status, on, code, message) in [
            (
                json!({"result": {"policy": policy, "policy_digest": digest}}),
                3,
                Some(true),
                Some("conflict"),
                "policy get",
            ),
            (
                json!({"code": "not_found", "message": "none"}),
                0,
                Some(false),
                None,
                "No policy was found",
            ),
            (
                json!({"code": "corrupt_store", "message": "broken row"}),
                3,
                None,
                Some("corrupt_store"),
                "§15.11",
            ),
            (
                json!({"result": {"policy": policy, "policy_digest": format!("sha256:{}", "1".repeat(64))}}),
                3,
                None,
                Some("policy_digest_mismatch"),
                "stayed as it is",
            ),
            (
                json!({"code": "busy", "message": "busy"}),
                3,
                None,
                Some("policy_unconfirmed"),
                "policy get",
            ),
            (
                json!({"code": "unauthenticated", "message": "ended"}),
                3,
                None,
                Some("policy_unconfirmed"),
                "policy get",
            ),
        ] {
            relay.asked.lock().unwrap().clear();
            relay.every(Some(Every {
                method: "policy.get",
                after: 0,
                carry: false,
                error: reply,
            }));
            let answer = read(&dir, &token, &args, status);
            for key in ["terminated", "intents", "lineage_revision"] {
                assert_eq!(answer.get(key), normal.get(key), "{answer}");
            }
            revision = revision.saturating_add(1);
            assert_eq!(answer["policy_revision"], revision, "{answer}");
            assert_eq!(
                answer.get("auto_approve").and_then(Value::as_bool),
                on,
                "{answer}"
            );
            assert_eq!(answer["error"]["code"].as_str(), code, "{answer}");
            let text = if code.is_some() {
                &answer["error"]["message"]
            } else {
                &answer["note"]
            };
            let text = text.as_str().unwrap();
            assert!(text.contains(message), "{text}");
            if code == Some("corrupt_store") {
                assert!(!text.contains("stayed as it is"), "{text}");
            }
            assert_eq!(
                relay
                    .asked
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|name| *name == "policy.get")
                    .count(),
                1
            );
        }

        relay.every(Some(Every { method: "member.terminate", after: 0, carry: false, error: json!({
            "result": {"terminated": [], "intents": [], "policy_revision": 1, "lineage_revision": 1, "unarchived_members": ["alice"]}
        }) }));
        for args in [
            &args[..],
            &[
                "member",
                "remove",
                "--swarm",
                &pair.swarm,
                "--member",
                "alice",
            ][..],
        ] {
            let answer = read(&dir, &token, args, 0);
            assert_eq!(answer["unarchived_members"], json!(["alice"]));
            let note = answer["unarchived_note"].as_str().unwrap();
            assert!(
                note.contains("may still be running")
                    && note.contains("must be ended in their harness"),
                "{note}"
            );
        }
    }
}
