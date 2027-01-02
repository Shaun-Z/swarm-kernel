//! H1-4 step d, verifier: a session principal over a real Unix socket (SPEC §15.3,
//! §7.1 "Events"), without Paseo. Its raw frames may name no sender, actor, viewer or
//! Swarm; every other method is `forbidden`; and `message.state` of what it sends
//! reaches operators only, at the admission and at the delivery, while each driver
//! concerned is connected.

#![cfg(unix)]

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;
    use std::time::Duration;

    use serde_json::{Value, json};
    use swarm_kernel_core::credential::CredentialStore;
    use swarm_kernel_core::credential::{Credential, CredentialState, NewCredential};
    use swarm_kernel_core::ids::{CredentialId, Epoch, KernelInstanceId, NodeId};
    use swarm_kernel_core::traits::{AuditEvent, NoFaults, PrincipalRef, PrincipalStore, WallMs};
    use swarm_kernel_proto::b64;
    use swarm_kernel_proto::envelope::Method;
    use swarm_kernel_proto::preauth::KernelHello;
    use swarm_kernel_server::auth::token_hash;
    use swarm_kernel_server::{Config, Service};
    use swarm_kernel_testkit::fakes::{ManualClock, SeededRandom};
    use swarm_kernel_testkit::harness::SWARM;
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;
    use swarm_kernel_transport::{Limits, NoLog};

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const DRV_C: &str = "drv_2123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    /// One token per principal: the operator, the drivers, alice's credential.
    const TOKENS: [(&str, u8); 5] = [
        ("operator", 1),
        ("driver_a", 2),
        ("driver_b", 3),
        ("driver_c", 4),
        ("alice", 5),
    ];

    fn token(who: &str) -> [u8; 32] {
        [TOKENS.iter().find(|(n, _)| *n == who).unwrap().1; 32]
    }

    /// `driver_a` owns alice's session, `driver_b` bob's; `driver_c` owns none and
    /// issued alice's credential.
    fn fixture() -> Value {
        let driver = |id: &str| {
            json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                "capabilities": ["ack", "lifecycle"]})
        };
        json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2,
                "roles": [{"role_id": "plain"}],
                "members": [{"member_id": "alice", "role_id": "plain"},
                    {"member_id": "bob", "role_id": "plain"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver_a": driver(DRV_A), "driver_b": driver(DRV_B),
                "driver_c": driver(DRV_C)},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": [
                {"session_id": ALICE, "member_id": "alice", "driver_id": DRV_A, "epoch": 1},
                {"session_id": BOB, "member_id": "bob", "driver_id": DRV_B, "epoch": 1}],
            "grants": []
        })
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

    fn start(tag: &str) -> Kernel {
        let h = authority_harness::<MemoryStore>(&fixture()).unwrap();
        let mut store = h.service.into_store();
        for (who, id) in [
            ("operator", PrincipalRef::Operator(OP.parse().unwrap())),
            ("driver_a", PrincipalRef::Driver(DRV_A.parse().unwrap())),
            ("driver_b", PrincipalRef::Driver(DRV_B.parse().unwrap())),
            ("driver_c", PrincipalRef::Driver(DRV_C.parse().unwrap())),
        ] {
            let hash = token_hash(&token(who));
            store.seed_scope(id, SWARM.parse().unwrap());
            store
                .rotate_principal(&id, hash, WallMs(NOW))
                .unwrap()
                .unwrap();
        }
        let new = NewCredential {
            credential: Credential {
                credential_id: CredentialId::from_u128(7),
                swarm: SWARM.parse().unwrap(),
                member: "alice".parse().unwrap(),
                session: ALICE.parse().unwrap(),
                epoch: Epoch::new(1).unwrap(),
                ceiling: None,
                issued_by: PrincipalRef::Driver(DRV_C.parse().unwrap()),
                issued_at: WallMs(NOW),
                expires_at: WallMs(NOW + 86_400_000),
                state: CredentialState::Live,
            },
            token_hash: token_hash(&token("alice")),
            audit: AuditEvent {
                kind: "credential.issued",
                detail: String::new(),
            },
            operation: None,
        };
        store.issue_credential(new, WallMs(NOW)).unwrap();
        let dir = std::env::temp_dir().join(format!("sks-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("k.sock");
        let service = Service::new(
            store,
            Arc::new(ManualClock::new(WallMs(NOW))),
            Arc::new(SeededRandom::new(9)),
            Arc::new(NoFaults),
            Config::new(NodeId::from_u128(1)),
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
                let limits = Limits::default();
                let log = Arc::new(NoLog);
                swarm_kernel_transport::serve(listener, service, hello, limits, uid, shutdown, log)
                    .await
                    .unwrap();
            });
        });
        ready.recv().unwrap();
        Kernel {
            path,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    struct Client {
        socket: UnixStream,
        next: u64,
        /// The events read so far.
        events: Vec<Value>,
    }

    impl Client {
        fn open(k: &Kernel, who: &str) -> Self {
            let socket = UnixStream::connect(&k.path).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut c = Self {
                socket,
                next: 0,
                events: Vec::new(),
            };
            let (role, capabilities) = match who {
                "operator" => ("operator", json!([])),
                "alice" => ("session", json!([])),
                _ => ("driver", json!(["ack", "lifecycle"])),
            };
            let hello = c.call(
                "hello",
                &json!({"versions": ["0.4"], "role": role, "capabilities": capabilities,
                    "client_nonce": b64::encode(&[1; 32])}),
            );
            assert!(hello.get("result").is_some(), "{hello}");
            let auth = c.call("auth", &json!({"token": b64::encode(&token(who))}));
            assert!(auth.get("result").is_some(), "{who}: {auth}");
            c
        }

        fn read(&mut self) -> Value {
            let mut len = [0u8; 4];
            self.socket.read_exact(&mut len).unwrap();
            let mut buf = vec![0u8; u32::from_be_bytes(len) as usize];
            self.socket.read_exact(&mut buf).unwrap();
            serde_json::from_slice(&buf).unwrap()
        }

        /// Sends one request and reads to its reply, keeping the events before it.
        fn call(&mut self, method: &str, params: &Value) -> Value {
            let id = self.next;
            self.next = self.next.saturating_add(1);
            let payload = json!({"id": id, "method": method, "params": params}).to_string();
            let mut f = u32::try_from(payload.len()).unwrap().to_be_bytes().to_vec();
            f.extend_from_slice(payload.as_bytes());
            self.socket.write_all(&f).unwrap();
            loop {
                let v = self.read();
                if v.get("id") == Some(&json!(id)) {
                    return v;
                }
                self.events.push(v);
            }
        }

        fn ok(&mut self, method: &str, params: &Value) -> Value {
            let r = self.call(method, params);
            assert!(r.get("result").is_some(), "{method}: {r}");
            r["result"].clone()
        }

        /// Every state named by a `message.state` this client got. The request makes
        /// the kernel answer after all that it had queued for the connection.
        fn states(&mut self) -> Vec<String> {
            let _ = self.call("policy.get", &json!({"swarm_id": SWARM}));
            self.events
                .iter()
                .filter(|e| e["event"] == json!("message.state"))
                .map(|e| e["params"]["state"].as_str().unwrap().to_owned())
                .collect()
        }
    }

    fn send(key: &str) -> Value {
        json!({"to": "bob", "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": key})
    }

    #[test]
    fn message_state_of_a_session_sent_message_reaches_no_driver() {
        let k = start("events");
        let mut op = Client::open(&k, "operator");
        let mut drivers = ["driver_a", "driver_b", "driver_c"].map(|d| Client::open(&k, d));
        for (n, d) in drivers.iter_mut().enumerate() {
            d.ok(
                "driver.attach",
                &json!({"swarm_id": SWARM, "worker_generation": 1,
                    "binding_kinds": ["paseo"], "operation_id": format!("a{n}")}),
            );
        }
        let mut alice = Client::open(&k, "alice");
        let deliver = |b: &mut Client| {
            let leased = b.ok("driver.lease", &json!({"max": 8}));
            assert_eq!(leased["leases"].as_array().unwrap().len(), 1, "{leased}");
            let l = &leased["leases"][0];
            let p = json!({"delivery_id": l["delivery_id"], "lease_epoch": l["lease_epoch"],
                "outcome": {"kind": "handed_off"}});
            b.ok("driver.report", &p);
        };
        alice.ok("message.send", &send("k1"));
        deliver(&mut drivers[1]);
        let seen = op.states();
        assert!(seen.len() >= 2, "admission and delivery: {seen:?}");
        for (n, d) in drivers.iter_mut().enumerate() {
            assert_eq!(d.states(), Vec::<String>::new(), "driver {n}");
        }
        assert_eq!(alice.call("session.info", &json!({}))["error"], Value::Null);
        assert!(alice.events.is_empty(), "{:?}", alice.events);

        // Control: the driver that attests the sender gets both, the others nothing.
        let mut p = send("k2");
        p["swarm_id"] = json!(SWARM);
        p["from"] = json!({"session_id": ALICE, "epoch": 1});
        drivers[0].ok("message.send", &p);
        deliver(&mut drivers[1]);
        assert_eq!(op.states().len(), 2 * seen.len());
        assert_eq!(drivers[0].states(), seen);
        assert!(drivers[1].states().is_empty() && drivers[2].states().is_empty());
    }

    #[test]
    fn a_session_names_no_identity_and_calls_nothing_else() {
        let k = start("shape");
        let mut alice = Client::open(&k, "alice");
        let session = json!({"session_id": BOB, "epoch": 1});
        let check = json!({"capability": "shell", "purpose": "p"});
        let list = json!({"swarm_id": SWARM});
        let node = "node_0123456789ABCDEFGHJKMNPQRS";
        let id = json!({"swarm_id": SWARM, "origin_node": node, "origin_seq": 1});
        let ack = json!({"message_ids": [id]});
        let unknown = json!({"results": [{"message_id": id, "result": "not_found"}]});
        assert_eq!(json!(alice.ok("message.ack", &ack)), unknown);
        for (method, base, field, value) in [
            ("message.send", send("f"), "from", session.clone()),
            ("message.send", send("f"), "swarm_id", json!(SWARM)),
            ("message.send", send("f"), "sender_auth", json!("driver")),
            ("message.send", send("f"), "credential_id", json!("x")),
            ("capability.check", check.clone(), "actor", session.clone()),
            ("capability.check", check.clone(), "swarm_id", json!(SWARM)),
            ("capability.check", check, "ceiling", json!([])),
            ("message.list", list.clone(), "viewer", session.clone()),
            ("message.ack", ack.clone(), "session", session.clone()),
            ("message.ack", ack.clone(), "member_id", json!("bob")),
            ("message.ack", ack, "swarm_id", json!(SWARM)),
            ("message.inbox", json!({}), "session", session.clone()),
            ("message.inbox", json!({}), "member_id", json!("bob")),
            ("message.inbox", json!({}), "swarm_id", json!(SWARM)),
            ("session.info", json!({}), "session", session.clone()),
            ("session.members", json!({}), "session", session),
            ("session.members", json!({}), "member_id", json!("bob")),
            ("session.members", json!({}), "swarm_id", json!(SWARM)),
        ] {
            let mut p = base;
            p[field] = value;
            let r = alice.call(method, &p);
            assert_eq!(
                r["error"]["code"],
                json!("invalid_params"),
                "{method} {field}: {r}"
            );
        }
        assert_eq!(alice.ok("message.list", &list)["messages"], json!([]));
        assert_eq!(alice.ok("message.inbox", &json!({}))["items"], json!([]));
        let own = [
            "message.send",
            "message.get",
            "message.list",
            "message.ack",
            "message.inbox",
            "session.info",
            "session.members",
            "capability.check",
        ];
        let mut refused = 0;
        for m in Method::ALL {
            if own.contains(&m.as_str()) || matches!(m, Method::Hello | Method::Auth) {
                continue;
            }
            let r = alice.call(m.as_str(), &list);
            assert_eq!(
                r["error"]["code"],
                json!("forbidden"),
                "{}: {r}",
                m.as_str()
            );
            refused = usize::saturating_add(refused, 1);
        }
        assert_eq!(refused, Method::ALL.len() - own.len() - 2);
        // And the methods of a session are its own.
        let r = Client::open(&k, "driver_a").call("session.info", &json!({}));
        assert_eq!(r["error"]["code"], json!("forbidden"), "{r}");
    }
}
