//! Read and decide the operator's queue using the real terminal and socket.

#![cfg(unix)]

#[cfg(test)]
mod common;

#[cfg(test)]
mod tests {
    use std::path::Path;

    use serde_json::{Value, json};
    use swarm_kernel_core::ids::ProposalId;

    use super::common::mcp::{Every, Pair, Relay, private};
    use super::common::terminal::at_terminal;
    use super::common::{BIN, Client};

    const PASS: &str = "a passphrase of the mcp test";

    #[test]
    fn decisions_return_the_queue_to_empty() {
        let mut pair = Pair::new();
        let file = pair.home.root.join("operator");
        private(&file, pair.secrets[0].as_bytes());
        let key = file.to_str().unwrap();
        let digest = format!("sha256:{}", "b".repeat(64));
        let plan = |name: &str| {
            json!({
                "action": "create", "member_id": name, "binding_kind": "fake",
                "launch_digest": digest, "prompt_digest": digest, "replay_key": format!("start-{name}"),
            })
        };
        let created = pair.approved("swarm.create", &json!({
            "operation_id": "decisions-swarm",
            "registration": {"locator": "decisions", "team_id": "test"},
            "policy": {
                "format": 2,
                "roles": [{"role_id": "worker", "grants": [
                    {"capability": "swarm.spawn"}, {"capability": "team.message", "scope": "*"}
                ]}],
                "members": [
                    {"member_id": "lead2", "role_id": "worker", "pool": "p"},
                    {"member_id": "peer2", "role_id": "worker", "pool": "p"}
                ],
                "concurrency": {"pools": {"p": 4}, "expiry_minutes": 30},
                "spawn_policy": {"auto_approve": false, "out_of_policy": "propose", "max_generated_members": 4, "max_depth": 2, "allowed_pools": ["p"]}
            },
            "plan": [plan("lead2"), plan("peer2")],
        }));
        pair.swarm = created["swarm_id"].as_str().unwrap().to_owned();
        let swarm = pair.swarm.clone();
        pair.driver.attach(&swarm).unwrap();
        for intent in pair.driver.intents(&swarm) {
            pair.driver.start(&intent);
        }
        let spawn =
            |w: &mut Pair, name: &str| {
                let got = w.driver.client.call("member.spawn", json!({
                "swarm_id": swarm, "parent": w.driver.sessions["lead2"],
                "member_id": name, "binding_kind": "fake", "pool": "p", "grants": [],
                "replay_key": format!("rp-{name}"), "operation_id": format!("spawn-{name}"),
                "request_digest": digest, "launch_digest": digest, "prompt_digest": digest,
            })).unwrap();
                got["proposal"]["proposal_id"].as_str().unwrap().to_owned()
            };
        let approve = spawn(&mut pair, "approve-me");
        let reject = spawn(&mut pair, "reject-me");
        let list = |pair: &Pair| {
            let (ok, answer) =
                pair.home
                    .cli(&["approvals", "list", "--token-file", key, "--swarm", &swarm]);
            assert!(ok, "{answer}");
            answer["swarms"][0]["items"].as_array().unwrap().clone()
        };
        let queue = list(&pair);
        assert_eq!(queue.len(), 2);
        for item in &queue {
            assert_eq!(item["kind"], "member_proposal");
            assert_eq!(item["decisions"][0]["approval"], true);
            assert_eq!(item["decisions"][1]["approval"], false);
        }
        let done = at_terminal(
            &pair.home,
            &[
                "member",
                "approve",
                "--token-file",
                key,
                "--swarm",
                &swarm,
                "--proposal",
                &approve,
            ],
            PASS,
        );
        assert!(done.ok, "{}", done.printed);
        let intent = done.out["intent_id"].as_str().unwrap();
        let (ok, answer) = pair.home.cli(&[
            "member",
            "reject",
            "--token-file",
            key,
            "--swarm",
            &swarm,
            "--proposal",
            &reject,
        ]);
        assert!(ok, "{answer}");
        let (ok, proposals) = pair.home.cli(&[
            "member",
            "proposals",
            "--token-file",
            key,
            "--swarm",
            &swarm,
            "--state",
            "rejected",
        ]);
        assert!(ok, "{proposals}");
        let rows = proposals["proposals"].as_array().unwrap();
        assert_eq!(rows.len(), 1, "{proposals}");
        assert_eq!(rows[0]["proposal_id"], reject);
        assert_eq!(rows[0]["decided_by"], pair.op_id);
        assert_eq!(rows[0]["decision_auth_method"], "unknown");
        assert!(rows[0]["launch_digest"].is_string());
        assert!(rows[0].get("replay_key").is_none());
        let (ok, proposals) = pair.home.cli(&[
            "member",
            "proposals",
            "--token-file",
            key,
            "--swarm",
            &swarm,
            "--state",
            "approved",
        ]);
        assert!(ok, "{proposals}");
        assert_eq!(proposals["proposals"][0]["decided_by"], pair.op_id);
        assert_eq!(
            proposals["proposals"][0]["decision_auth_method"],
            "token+passphrase"
        );
        let missing = ProposalId::from_u128(1).to_string();
        for (id, code, reason) in [
            (reject.as_str(), "conflict", Some("proposal_closed")),
            (missing.as_str(), "not_found", None),
        ] {
            let refused = at_terminal(
                &pair.home,
                &[
                    "member",
                    "approve",
                    "--token-file",
                    key,
                    "--swarm",
                    &swarm,
                    "--proposal",
                    id,
                ],
                PASS,
            );
            assert_eq!(refused.code, Some(3), "{}", refused.printed);
            assert!(refused.before.is_empty(), "{}", refused.seen);
            assert_eq!(refused.out["error"]["code"], "not_found");
            assert!(
                refused.out["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains("approvals list")
            );
            let (ok, answer) = pair.home.cli(&[
                "member",
                "reject",
                "--token-file",
                key,
                "--swarm",
                &swarm,
                "--proposal",
                id,
            ]);
            assert!(!ok, "{answer}");
            assert_eq!(answer["error"]["code"], code);
            assert_eq!(answer["error"]["reason"].as_str(), reason);
            assert!(
                answer["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains("approvals list")
            );
        }
        let mut agent = pair.agent("lead2");
        assert!(!agent.send("peer2", "private note").is_error);
        let leases = pair.driver.lease();
        let delivery = leases[0]["delivery_id"].as_str().unwrap();
        assert!(
            pair.driver
                .intents(&swarm)
                .iter()
                .any(|row| row["intent_id"] == intent)
        );
        pair.driver.reconnect(&pair.home);
        pair.driver.attach(&swarm).unwrap();

        let queue = list(&pair);
        assert_eq!(queue.len(), 2, "{queue:?}");
        assert_eq!(queue[0]["intent_id"], intent);
        assert_eq!(queue[1]["delivery_id"], delivery);
        assert!(!json!(queue).to_string().contains("private note"));
        let retry = at_terminal(
            &pair.home,
            &["intent", "retry", "--token-file", key, "--intent", intent],
            PASS,
        );
        assert!(!retry.ok && retry.seen.is_empty(), "{}", retry.printed);
        assert!(
            retry.printed.contains("accept_duplicate"),
            "{}",
            retry.printed
        );
        let abandon = at_terminal(
            &pair.home,
            &["intent", "abandon", "--token-file", key, "--intent", intent],
            PASS,
        );
        assert!(abandon.ok, "{}", abandon.printed);

        let request = pair.home.root.join("delivery-request");
        let request = request.to_str().unwrap();
        let (ok, prepared) = pair.home.cli(&[
            "delivery",
            "abandon",
            "--token-file",
            key,
            "--swarm",
            &swarm,
            "--delivery",
            delivery,
            "--prepare",
            request,
        ]);
        assert!(ok, "{prepared}");
        let expected = prepared["request_digest"].as_str().unwrap();
        let approval = at_terminal(
            &pair.home,
            &[
                "operator",
                "approve",
                "--request",
                request,
                "--expect-digest",
                expected,
            ],
            PASS,
        );
        assert!(approval.ok, "{}", approval.printed);
        let (ok, wrong) = pair.home.cli(&[
            "delivery",
            "requeue",
            "--token-file",
            key,
            "--request",
            request,
        ]);
        assert!(!ok && wrong["error"]["code"] == "invalid_input", "{wrong}");
        let (ok, resolved) = pair.home.cli(&[
            "delivery",
            "abandon",
            "--token-file",
            key,
            "--request",
            request,
        ]);
        assert!(ok, "{resolved}");
        assert!(list(&pair).is_empty());
    }

    fn second_kernel_swarm(pair: &mut Pair) -> Value {
        pair.approved(
            "swarm.create",
            &json!({
                "operation_id": "list-swarm",
                "registration": {"locator": "lists", "team_id": "second"},
                "policy": {"format": 2, "roles": [{"role_id": "worker"}],
                    "members": [{"member_id": "second", "role_id": "worker"}],
                    "concurrency": {"pools": {}, "expiry_minutes": 30}}
            }),
        )["swarm_id"]
            .clone()
    }

    fn listing(home: &Path, token: &Path, args: &[&str], exit: i32) -> Value {
        let output = std::process::Command::new(BIN)
            .arg("--home")
            .arg(home)
            .args(["approvals", "list", "--token-file"])
            .arg(token)
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(exit), "{output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn group<'a>(answer: &'a Value, id: &Value) -> &'a Value {
        answer["swarms"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| &row["swarm_id"] == id)
            .unwrap_or_else(|| panic!("{id} missing in {answer}"))
    }

    #[test]
    fn native_swarms_are_informational_and_discovered_damage_remains_an_error() {
        let mut pair = Pair::new();
        let token = pair.home.root.join("operator");
        private(&token, pair.secrets[0].as_bytes());
        let native = pair.approved(
            "paseo.swarm.register",
            &json!({"locator": "native", "team_id": "native", "operation_id": "register-native"}),
        )["swarm_id"]
            .clone();
        let primary = json!(pair.swarm);
        let answer = listing(&pair.home.path, &token, &[], 0);
        assert_eq!(answer["swarms"].as_array().unwrap().len(), 2);
        let native_row = group(&answer, &native);
        assert_eq!(native_row["authority"], "native");
        assert!(native_row["note"].as_str().unwrap().contains("not listed"));
        assert_eq!(native_row.as_object().unwrap().len(), 3);
        assert_eq!(group(&answer, &primary)["items"], json!([]));
        let explicit = listing(
            &pair.home.path,
            &token,
            &["--swarm", native.as_str().unwrap()],
            3,
        );
        assert_eq!(
            group(&explicit, &native)["error"]["reason"],
            "not_kernel_authority"
        );

        let damaged = second_kernel_swarm(&mut pair);
        let kernel = pair.kernel.take().unwrap();
        kernel.signal("KILL");
        kernel.wait();
        let db = rusqlite::Connection::open(pair.home.path.join("ledger.sqlite3")).unwrap();
        let changed = db
            .execute(
                "UPDATE policies SET policy = x'00' WHERE swarm_id = ?1",
                [damaged.as_str().unwrap()],
            )
            .unwrap();
        assert_eq!(changed, 1);
        drop(db);
        pair.kernel = Some(pair.home.serve());
        let mut op = Client::connect_at(&pair.home, "operator", &pair.secrets[0], "0.4").unwrap();
        let discovered = Value::Object(op.call("swarm.list", json!({})).unwrap());
        assert_eq!(group(&discovered, &damaged)["damaged"], true);
        let answer = listing(&pair.home.path, &token, &[], 3);
        assert_eq!(answer["swarms"].as_array().unwrap().len(), 3);
        assert_eq!(group(&answer, &primary)["items"], json!([]));
        assert_eq!(group(&answer, &native), native_row);
        assert_eq!(group(&answer, &damaged)["error"]["code"], "corrupt_store");
    }

    #[test]
    fn listing_all_swarms_keeps_available_results_and_names_a_failure() {
        let mut pair = Pair::new();
        let file = pair.home.root.join("operator");
        private(&file, pair.secrets[0].as_bytes());
        let second = second_kernel_swarm(&mut pair);
        let (dir, listener) = pair.detour("list.sock");
        let relay = Relay::start(listener, pair.home.socket());
        relay.every(Some(Every {
            method: "approval.list",
            after: 1,
            carry: false,
            error: json!({"code": "corrupt_store", "message": "damaged"}),
        }));
        let answer = listing(&dir, &file, &[], 3);
        let groups = answer["swarms"].as_array().unwrap();
        assert_eq!(groups.len(), 2, "{answer}");
        for expected in [json!(pair.swarm), second] {
            assert!(
                groups.iter().any(|group| group["swarm_id"] == expected),
                "{answer}"
            );
        }
        assert!(groups[0].get("error").is_none(), "{answer}");
        assert_eq!(groups[1]["error"]["code"], "corrupt_store");

        relay.every(Some(Every {
            method: "approval.list",
            after: 1,
            carry: false,
            error: json!({"code": "conflict", "data": {"reason": "not_kernel_authority"}, "message": "changed authority"}),
        }));
        let answer = listing(&dir, &file, &[], 0);
        let groups = answer["swarms"].as_array().unwrap();
        assert_eq!(groups.len(), 2, "{answer}");
        assert_eq!(groups[0]["items"], json!([]));
        assert_eq!(groups[1]["authority"], "native");
        assert!(groups[1].get("error").is_none(), "{answer}");
    }
}
