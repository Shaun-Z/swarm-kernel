//! `swarm-kernel mcp` with a client that somebody else wrote: `rmcp`, the MCP client that
//! harnesses use. Our own client in `mcp.rs` could share a wrong idea with our own server.

#![cfg(unix)]

#[cfg(test)]
mod common;

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::process::{Child, Command};
    use std::time::Duration;

    use rmcp::model::{CallToolRequestParams, ClientConfig, ProtocolVersion};
    use rmcp::service::{
        ClientLifecycleMode, RoleClient, RunningService, serve_client_with_lifecycle,
    };
    use serde_json::{Value, json};
    use swarm_kernel_client::texts;

    use super::common::mcp::Pair;
    use super::common::{BIN, HANG_LIMIT};

    type Harness = RunningService<RoleClient, ClientConfig>;

    struct Ended(Child);

    impl Drop for Ended {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    async fn start(home: &Path, file: &Path, mode: ClientLifecycleMode) -> (Ended, Harness) {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let child = Command::new(BIN)
            .arg("--home")
            .arg(home)
            .args(["mcp", "--credential-file"])
            .arg(file)
            .stdin(OwnedFd::from(theirs.try_clone().unwrap()))
            .stdout(OwnedFd::from(theirs))
            .spawn()
            .unwrap();
        ours.set_nonblocking(true).unwrap();
        let ours = tokio::net::UnixStream::from_std(ours).unwrap();
        let client = ClientConfig::default();
        let served = serve_client_with_lifecycle(client, ours.into_split(), mode);
        (Ended(child), served.await.unwrap())
    }

    async fn tool(client: &Harness, name: &'static str, input: Value) -> Value {
        let params =
            CallToolRequestParams::new(name).with_arguments(input.as_object().unwrap().clone());
        let result = client.call_tool(params).await.unwrap();
        let result = serde_json::to_value(result).unwrap();
        assert_ne!(result["isError"], true, "{result}");
        serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap()
    }

    fn new() -> Vec<ProtocolVersion> {
        vec![ProtocolVersion::V_2026_07_28]
    }

    #[test]
    fn a_foreign_client_works_in_every_lifecycle() {
        let modes = [
            ClientLifecycleMode::Initialize,
            ClientLifecycleMode::Discover {
                preferred_versions: new(),
            },
            ClientLifecycleMode::Auto {
                preferred_versions: new(),
                legacy_version: None,
            },
        ];
        let mut w = Pair::new();
        let files = ["alice", "bob"].map(|m| w.file(m));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            for mode in modes {
                let work = work(&w.home.path, &files, mode.clone());
                let done = tokio::time::timeout(HANG_LIMIT, work).await;
                assert!(done.is_ok(), "{mode:?}");
            }
        });
        let all = w.messages();
        assert_eq!(all.len(), 9);
        assert!(all.iter().all(|m| m["delivery"]["state"] == "consumed"));
    }

    async fn work(home: &Path, files: &[std::path::PathBuf; 2], mode: ClientLifecycleMode) {
        let (_a, alice) = start(home, &files[0], mode.clone()).await;
        let (_b, bob) = start(home, &files[1], mode.clone()).await;
        let old = mode == ClientLifecycleMode::Initialize;
        let version = alice.peer_info().unwrap().protocol_version.clone();
        assert_eq!(
            version != ProtocolVersion::V_2026_07_28,
            old,
            "{mode:?}: {version}"
        );
        let tools = alice.list_all_tools().await.unwrap();
        let names: Vec<_> = tools.iter().map(|t| t.name.as_ref()).collect();
        assert_eq!(
            names,
            [
                "swarm_send",
                "swarm_inbox",
                "swarm_read",
                "swarm_ack",
                "swarm_info"
            ]
        );

        // Three calls at once: each gets its own answer.
        let send = |body: &str| {
            let body = format!("{mode:?} {body}");
            tool(
                &alice,
                "swarm_send",
                json!({"to": "bob", "summary": "s", "body": body}),
            )
        };
        let sent = tokio::join!(send("one"), send("two"), send("three"));
        let sent: Vec<Value> = [sent.0, sent.1, sent.2]
            .iter()
            .map(|r| r["message_id"].clone())
            .collect();
        // A call that the harness gives up. The next one is answered as if nothing was.
        let gone = tokio::time::timeout(Duration::ZERO, tool(&bob, "swarm_inbox", json!({}))).await;
        assert!(gone.is_err());
        let inbox = tool(&bob, "swarm_inbox", json!({})).await;
        assert_eq!(inbox["status"], texts::INBOX);
        let ids: Vec<Value> = inbox["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["message_id"].clone())
            .collect();
        assert_eq!(ids, sent);
        let done = tool(&bob, "swarm_ack", json!({"message_ids": ids})).await;
        for one in done["results"].as_array().unwrap() {
            assert_eq!(one["result"], "acknowledged");
        }
        let unknown = alice.call_tool(CallToolRequestParams::new("nothing")).await;
        assert!(unknown.unwrap_err().to_string().contains("Unknown tool"));
        alice.cancel().await.unwrap();
        bob.cancel().await.unwrap();
    }
}
