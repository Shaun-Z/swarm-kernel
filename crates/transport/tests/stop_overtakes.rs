//! H1-LIMITS: an operator's Stop All on a new connection overtakes what the same operator had
//! asked for on a busy one, over a real Unix socket and without Paseo. What it overtakes takes no
//! effect any more (SPEC §8 "Whose turn it is", §14.6). A look-up does not overtake.

#![cfg(unix)]

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;
    use std::time::Duration;

    use serde_json::{Value, json};
    use swarm_kernel_core::ids::{KernelInstanceId, NodeId};
    use swarm_kernel_core::traits::{NoFaults, PrincipalRef, PrincipalStore, WallMs};
    use swarm_kernel_proto::b64;
    use swarm_kernel_proto::preauth::KernelHello;
    use swarm_kernel_server::Service;
    use swarm_kernel_server::auth::token_hash;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_testkit::fakes::{ManualClock, SeededRandom};
    use swarm_kernel_testkit::harness::SWARM;
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;
    use swarm_kernel_transport::{Limits, NoLog};

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const TOKEN: [u8; 32] = [1; 32];

    fn policy(auto_approve: bool) -> Value {
        json!({"format": 2, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "boss", "grants": [{"capability": "swarm.spawn"}]}],
            "members": [{"member_id": "lead", "role_id": "boss", "pool": "p"}],
            "concurrency": {"pools": {"p": 4}, "expiry_minutes": 30},
            "spawn_policy": {"auto_approve": auto_approve, "max_generated_members": 6,
                "max_depth": 2, "allowed_pools": ["p"], "out_of_policy": "propose"}})
    }

    struct Kernel {
        path: std::path::PathBuf,
        stop: Option<tokio::sync::oneshot::Sender<()>>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl Drop for Kernel {
        fn drop(&mut self) {
            if let Some(s) = self.stop.take() {
                let _ = s.send(());
            }
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
            let _ = std::fs::remove_dir_all(self.path.parent().unwrap());
        }
    }

    /// A Swarm in which `lead` has asked for a member, with what approves it and what turns
    /// automatic spawning on. The operator has agreed to both.
    fn start(tag: &str, limits: Limits) -> (Kernel, [(&'static str, Value); 2]) {
        let mut h = authority_harness::<MemoryStore>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": policy(false),
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}},
            "passphrases": ["operator"],
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": [{"session_id": LEAD, "member_id": "lead", "driver_id": DRV, "epoch": 1}],
            "grants": []
        }))
        .unwrap();
        let driver = h.caller("driver").unwrap().on(ConnectionId(1));
        let attach = json!({"swarm_id": SWARM, "worker_generation": 1,
            "binding_kinds": ["paseo"], "operation_id": "attach"});
        assert_eq!(h.call(&driver, "driver.attach", &attach).code(), None);
        let digest = |byte: &str| format!("sha256:{}", byte.repeat(32));
        let spawn = json!({"swarm_id": SWARM, "parent": {"session_id": LEAD, "epoch": 1},
            "member_id": "new", "binding_kind": "paseo", "pool": "p", "grants": [],
            "request_digest": digest("aa"), "launch_digest": digest("bb"),
            "prompt_digest": digest("cc"), "replay_key": "new", "operation_id": "spawn"});
        let made = h.call(&driver, "member.spawn", &spawn);
        let made = &made.ok().unwrap()["proposal"];
        let asked = [
            (
                "member.approve",
                json!({"swarm_id": SWARM, "proposal_id": made["proposal_id"],
                "proposal_digest": made["proposal_digest"], "operation_id": "approve"}),
            ),
            (
                "policy.commit",
                json!({"swarm_id": SWARM, "expected_revision": 1, "plan": [],
                "digest": digest("dd"), "policy": policy(true), "operation_id": "on"}),
            ),
        ];
        // A new token ends the grants of its operator, so it comes first.
        let operator = PrincipalRef::Operator(OP.parse().unwrap());
        h.service
            .store_mut()
            .rotate_principal(&operator, token_hash(&TOKEN), WallMs(NOW))
            .unwrap()
            .unwrap();
        for (method, p) in &asked {
            h.approve("operator", method, p).unwrap();
        }
        let config = *h.service.config();
        let store = h.service.into_store();
        let dir = std::env::temp_dir().join(format!("sks-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("k.sock");
        let service = Service::new(
            store,
            Arc::new(ManualClock::new(WallMs(NOW))),
            Arc::new(SeededRandom::new(9)),
            Arc::new(NoFaults),
            config,
        )
        .unwrap();
        let hello = KernelHello {
            versions: swarm_kernel_proto::SUPPORTED_VERSIONS.to_vec(),
            instance: KernelInstanceId::from_u128(2),
            node: NodeId::from_u128(1),
            max_frame: 1_048_576,
            secret: [3; 32],
        };
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let (ready_tx, ready) = std::sync::mpsc::channel();
        let sock = path.clone();
        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = tokio::net::UnixListener::bind(&sock).unwrap();
                let uid = std::fs::metadata(&sock).unwrap().uid();
                ready_tx.send(()).unwrap();
                let shutdown = async {
                    let _ = stopped.await;
                };
                let log = Arc::new(NoLog);
                swarm_kernel_transport::serve(listener, service, hello, limits, uid, shutdown, log)
                    .await
                    .unwrap();
            });
        });
        ready.recv().unwrap();
        let kernel = Kernel {
            path,
            stop: Some(stop),
            thread: Some(thread),
        };
        (kernel, asked)
    }

    fn frame(id: u64, method: &str, params: &Value) -> Vec<u8> {
        let payload = json!({"id": id, "method": method, "params": params}).to_string();
        let mut f = u32::try_from(payload.len()).unwrap().to_be_bytes().to_vec();
        f.extend_from_slice(payload.as_bytes());
        f
    }

    struct Client(UnixStream);

    impl Client {
        fn open(k: &Kernel) -> Self {
            let socket = UnixStream::connect(&k.path).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut c = Self(socket);
            c.ok(
                "hello",
                &json!({"versions": ["0.4"], "role": "operator", "capabilities": [],
                "client_nonce": b64::encode(&[1; 32])}),
            );
            c.ok("auth", &json!({"token": b64::encode(&TOKEN)}));
            c
        }

        /// The answer to the request `id`. Events before it are passed over.
        fn answer(&mut self, id: u64) -> Value {
            loop {
                let mut len = [0u8; 4];
                self.0.read_exact(&mut len).unwrap();
                let mut buf = vec![0u8; u32::from_be_bytes(len) as usize];
                self.0.read_exact(&mut buf).unwrap();
                let v: Value = serde_json::from_slice(&buf).unwrap();
                if v.get("id") == Some(&json!(id)) {
                    return v;
                }
            }
        }

        fn ok(&mut self, method: &str, params: &Value) -> Value {
            self.0.write_all(&frame(1, method, params)).unwrap();
            let r = self.answer(1);
            assert!(r.get("result").is_some(), "{method}: {r}");
            r["result"].clone()
        }
    }

    /// Whichever comes first: after the stop nobody is there and automatic spawning is off.
    /// Often enough the stop comes first, and then the other one is refused.
    #[test]
    fn what_a_stop_overtakes_has_no_effect() {
        for which in 0..2 {
            let mut overtaken = 0;
            for round in 0..200 {
                let (k, asked) = start(&format!("{which}-{round}"), Limits::default());
                let (method, params) = &asked[which];
                let (mut old, mut new) = (Client::open(&k), Client::open(&k));
                let list = json!({"swarm_id": SWARM});
                let mut all: Vec<u8> = (2..=50)
                    .flat_map(|id| frame(id, "policy.get", &list))
                    .collect();
                all.extend(frame(51, method, params));
                old.0.write_all(&all).unwrap();
                // The kernel has read all of them when it answers the first.
                old.answer(2);
                new.ok(
                    "member.terminate",
                    &json!({"swarm_id": SWARM, "scope": "stop_all",
                    "operation_id": "stop"}),
                );
                let late = old.answer(51);
                if late["error"]["code"] == json!("conflict") {
                    overtaken += 1;
                } else {
                    assert!(late.get("result").is_some(), "{method}: {late}");
                }
                let lineage = new.ok("lineage.get", &list);
                for m in lineage["members"].as_array().unwrap() {
                    assert_eq!(m["state"], json!("terminated"), "{method}, round {round}");
                }
                let now = new.ok("policy.get", &list);
                let on = &now["policy"]["spawn_policy"]["auto_approve"];
                assert_eq!(on, &json!(false), "{method}, round {round}");
                if overtaken == 5 {
                    break;
                }
            }
            assert_eq!(
                overtaken, 5,
                "{which}: the stop never comes first, so nothing is tested"
            );
        }
    }

    /// The other way round for a look-up: it runs behind what it asks about, so it never says
    /// `absent` of a request that the kernel has read (SPEC §8, §14.2).
    #[test]
    fn a_look_up_waits_for_what_was_read_before() {
        let mut proven = 0;
        for round in 0..200 {
            let limits = Limits {
                in_flight: 3,
                ..Limits::default()
            };
            let (k, asked) = start(&format!("look-{round}"), limits);
            let (method, params) = &asked[0];
            let (mut old, mut new) = (Client::open(&k), Client::open(&k));
            // The third is the approve, and the fourth is `busy` when it is read while all three
            // wait. So that answer says that the approve was read and not carried out.
            let list = json!({"swarm_id": SWARM});
            let mut all: Vec<u8> = (2..=3)
                .flat_map(|id| frame(id, "policy.get", &list))
                .collect();
            all.extend(frame(4, method, params));
            all.extend(frame(5, "policy.get", &list));
            old.0.write_all(&all).unwrap();
            let read = old.answer(5)["error"]["code"] == json!("busy");
            let ask = json!({"method": method, "operation_id": params["operation_id"]});
            let found = new.ok("operation.lookup", &ask);
            if read {
                assert_eq!(found["status"], json!("committed"), "round {round}");
                proven += 1;
            }
            if proven == 5 {
                return;
            }
        }
        panic!("the kernel was never busy, so nothing is tested");
    }
}
