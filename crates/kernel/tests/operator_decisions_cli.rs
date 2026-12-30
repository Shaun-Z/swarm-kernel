//! Read and decide the operator's queue using the real terminal and socket.

#![cfg(unix)]

#[cfg(test)]
mod common;

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::common::BIN;
    use super::common::mcp::{Every, Pair, Relay, private};
    use super::common::terminal::at_terminal;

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

    #[test]
    fn listing_all_swarms_keeps_available_results_and_names_a_failure() {
        let mut pair = Pair::new();
        let file = pair.home.root.join("operator");
        private(&file, pair.secrets[0].as_bytes());
        let second = pair.approved(
            "swarm.create",
            &json!({
                "operation_id": "list-swarm",
                "registration": {"locator": "lists", "team_id": "second"},
                "policy": {"format": 2, "roles": [{"role_id": "worker"}],
                    "members": [{"member_id": "second", "role_id": "worker"}],
                    "concurrency": {"pools": {}, "expiry_minutes": 30}}
            }),
        );
        let (dir, listener) = pair.detour("list.sock");
        let relay = Relay::start(listener, pair.home.socket());
        relay.every(Some(Every {
            method: "approval.list",
            after: 1,
            carry: false,
            error: json!({"code": "corrupt_store", "message": "damaged"}),
        }));
        let output = std::process::Command::new(BIN)
            .args([
                "--home",
                dir.to_str().unwrap(),
                "approvals",
                "list",
                "--token-file",
                file.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(3), "{output:?}");
        let answer: Value = serde_json::from_slice(&output.stdout).unwrap();
        let groups = answer["swarms"].as_array().unwrap();
        assert_eq!(groups.len(), 2, "{answer}");
        for expected in [json!(pair.swarm), second["swarm_id"].clone()] {
            assert!(
                groups.iter().any(|group| group["swarm_id"] == expected),
                "{answer}"
            );
        }
        assert!(groups[0].get("error").is_none(), "{answer}");
        assert_eq!(groups[1]["error"]["code"], "corrupt_store");
    }
}
