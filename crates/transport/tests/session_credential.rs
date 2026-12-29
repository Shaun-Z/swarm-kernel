//! Session credentials through a real Unix socket (SPEC §15.3 "Presentation", H1-4
//! step c), without Paseo: `role: session` authenticates at 0.3; every token that
//! does not name a working credential gets the same `unauthenticated` reply; at
//! most four connections per credential, and all session connections together
//! leave 16 for operators, drivers and observers; a revocation closes the
//! credential's connections when it commits, and an expiry within a second.

#![cfg(unix)]

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use serde_json::{Value, json};
    use swarm_kernel_core::credential::{
        CONNECTIONS_PER_CREDENTIAL, Credential, CredentialState, CredentialStore, NewCredential,
        Revoke,
    };
    use swarm_kernel_core::ids::{CredentialId, Epoch, KernelInstanceId, NodeId};
    use swarm_kernel_core::traits::{AuditEvent, NoFaults, PolicyRecord, PrincipalRef, WallMs};
    use swarm_kernel_proto::b64;
    use swarm_kernel_proto::handshake::PrincipalKind;
    use swarm_kernel_proto::preauth::KernelHello;
    use swarm_kernel_server::auth::{create_principal, token_hash};
    use swarm_kernel_server::{Config, Service};
    use swarm_kernel_testkit::fakes::{ManualClock, SeededRandom};
    use swarm_kernel_testkit::harness::SWARM;
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;
    use swarm_kernel_transport::{Limits, NoLog};

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const TTL: u64 = 60_000;

    /// Credentials of the test kernel: alice's live ones (1–3), and refused ones:
    /// revoked (4), expired (5), lead's whose session was replaced (6) and bob's
    /// whose member left the policy (7).
    const LIVE: [u8; 3] = [1, 2, 3];
    const REVOKED: u8 = 4;
    const EXPIRED: u8 = 5;
    const REPLACED: u8 = 6;
    const REMOVED: u8 = 7;
    /// Of a member of [`OTHER`], a Swarm that is not under the kernel.
    const NATIVE: u8 = 8;
    const OTHER: &str = "swarm_7123456789ABCDEFGHJKMNPQRS";
    const CAROL: &str = "sess_4123456789ABCDEFGHJKMNPQRS";

    fn fixture() -> Value {
        json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "plain"}],
                "members": [
                    {"member_id": "lead", "role_id": "plain"},
                    {"member_id": "alice", "role_id": "plain"},
                    {"member_id": "bob", "role_id": "plain"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM], "capabilities": ["ext.paseo"]},
                "driver_a": {"kind": "driver", "id": DRV_A, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}, OTHER: {"authority": "native", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": [
                {"session_id": CAROL, "swarm_id": OTHER, "member_id": "alice", "driver_id": DRV_A, "epoch": 1},
                {"session_id": LEAD, "member_id": "lead", "driver_id": DRV_A, "epoch": 1},
                {"session_id": ALICE, "member_id": "alice", "driver_id": DRV_A, "epoch": 1},
                {"session_id": BOB, "member_id": "bob", "driver_id": DRV_A, "epoch": 1}],
            "grants": []
        })
    }

    fn id(n: u8) -> CredentialId {
        format!("cred_0123456789ABCDEFGHJKMNP{n:03}")
            .parse()
            .unwrap()
    }

    fn token(n: u8) -> [u8; 32] {
        [0x40_u8.wrapping_add(n); 32]
    }

    /// Credential `n` of `member` on `session`, issued by `issuer` at `at`.
    fn new(n: u8, member: &str, session: &str, issuer: PrincipalRef, at: u64) -> NewCredential {
        NewCredential {
            credential: Credential {
                credential_id: id(n),
                swarm: SWARM.parse().unwrap(),
                member: member.parse().unwrap(),
                session: session.parse().unwrap(),
                epoch: Epoch::new(1).unwrap(),
                ceiling: None,
                issued_by: issuer,
                issued_at: WallMs(at),
                expires_at: WallMs(at.saturating_add(TTL)),
                state: CredentialState::Live,
            },
            token_hash: token_hash(&token(n)),
            audit: AuditEvent {
                kind: "credential.issued",
                detail: format!("credential {} issued", id(n)),
            },
            operation: None,
        }
    }

    struct Kernel {
        path: std::path::PathBuf,
        token: String,
        clock: Arc<ManualClock>,
        stop: Option<tokio::sync::oneshot::Sender<()>>,
        thread: Option<std::thread::JoinHandle<()>>,
        /// The stored state of credential 1 once `serve` has returned.
        first: std::sync::Mutex<std::sync::mpsc::Receiver<CredentialState>>,
    }

    impl Kernel {
        fn stopped(mut self) -> CredentialState {
            if let Some(s) = self.stop.take() {
                let _ = s.send(());
            }
            self.first
                .get_mut()
                .unwrap()
                .recv_timeout(Duration::from_secs(10))
                .expect("the kernel stopped")
        }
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

    fn start(tag: &str, limits: Limits) -> Kernel {
        start_with(tag, limits, 0)
    }

    /// The credential of the `n`th further member.
    const fn more(n: u8) -> u8 {
        n.saturating_add(100)
    }

    /// With `members` more, each with a session and a credential ([`more`]).
    fn start_with(tag: &str, limits: Limits, members: u8) -> Kernel {
        let mut fixture = fixture();
        let session = |n: u8| format!("sess_3123456789ABCDEFGHJKMNP{n:03}");
        for n in 0..members {
            let member = format!("m{n}");
            let list = fixture["policy"]["members"].as_array_mut().unwrap();
            list.push(json!({"member_id": member, "role_id": "plain"}));
            let list = fixture["sessions"].as_array_mut().unwrap();
            list.push(json!({"session_id": session(n), "member_id": member, "driver_id": DRV_A, "epoch": 1}));
        }
        let mut store = authority_harness::<MemoryStore>(&fixture)
            .unwrap()
            .service
            .into_store();
        let rng = SeededRandom::new(5);
        let issued =
            create_principal(&mut store, &rng, None, PrincipalKind::Operator, WallMs(1)).unwrap();
        store.seed_scope(issued.principal, SWARM.parse().unwrap());
        let issuer = issued.principal;
        let swarm = SWARM.parse().unwrap();
        for n in LIVE.into_iter().chain([REVOKED]) {
            store
                .issue_credential(new(n, "alice", ALICE, issuer, NOW), WallMs(NOW))
                .unwrap();
        }
        for n in 0..members {
            let credential = new(more(n), &format!("m{n}"), &session(n), issuer, NOW);
            store.issue_credential(credential, WallMs(NOW)).unwrap();
        }
        let gone = |c: &Credential| AuditEvent {
            kind: "credential.revoked",
            detail: format!("credential {} revoked", c.credential_id),
        };
        store
            .revoke_credentials(&swarm, Revoke::One(id(REVOKED)), WallMs(NOW), &gone)
            .unwrap();
        let earlier = NOW - 2 * TTL;
        store
            .issue_credential(
                new(EXPIRED, "alice", ALICE, issuer, earlier),
                WallMs(earlier),
            )
            .unwrap();
        store
            .issue_credential(new(REPLACED, "lead", LEAD, issuer, NOW), WallMs(NOW))
            .unwrap();
        store
            .issue_credential(new(REMOVED, "bob", BOB, issuer, NOW), WallMs(NOW))
            .unwrap();
        let mut native = new(NATIVE, "alice", CAROL, issuer, NOW);
        native.credential.swarm = OTHER.parse().unwrap();
        store.issue_credential(native, WallMs(NOW)).unwrap();
        // Lead's session is replaced; bob leaves the policy.
        let mut lead = swarm_kernel_core::traits::ControlStore::current_session(
            &store,
            &swarm,
            &"lead".parse().unwrap(),
        )
        .unwrap()
        .unwrap();
        lead.epoch = lead.epoch.next().unwrap();
        lead.session_id = "sess_7123456789ABCDEFGHJKMNPQRS".parse().unwrap();
        swarm_kernel_testkit::backend::FixtureStore::seed_session(&mut store, lead).unwrap();
        let old = swarm_kernel_core::traits::ControlStore::policy(&store, &swarm)
            .unwrap()
            .unwrap();
        let mut wire: Value = serde_json::from_slice(&old.policy).unwrap();
        wire["members"]
            .as_array_mut()
            .unwrap()
            .retain(|m| m["member_id"] != json!("bob"));
        let record = PolicyRecord {
            revision: old.revision.saturating_add(1),
            policy: serde_json::to_vec(&wire).unwrap(),
            ..old
        };
        swarm_kernel_testkit::backend::FixtureStore::seed_policy(&mut store, record).unwrap();

        let dir = std::env::temp_dir().join(format!("skc-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("k.sock");
        let clock = Arc::new(ManualClock::new(WallMs(NOW)));
        let service = Service::new(
            store,
            clock.clone(),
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
        let sock = path.clone();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (first_tx, first) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = tokio::net::UnixListener::bind(&sock).unwrap();
                ready_tx.send(()).unwrap();
                let uid = std::fs::metadata(&sock).map(|m| {
                    use std::os::unix::fs::MetadataExt;
                    m.uid()
                });
                let shutdown = async {
                    let _ = stopped.await;
                };
                let report = swarm_kernel_transport::serve(
                    listener,
                    service,
                    hello,
                    limits,
                    uid.unwrap(),
                    shutdown,
                    Arc::new(NoLog),
                )
                .await;
                if let Ok(Some(c)) = report.unwrap().service.store().credential(&id(1)) {
                    let _ = first_tx.send(c.state);
                }
            });
        });
        ready_rx.recv().unwrap();
        Kernel {
            path,
            token: issued.token,
            clock,
            stop: Some(stop),
            thread: Some(thread),
            first: first.into(),
        }
    }

    struct Client(UnixStream);

    impl Client {
        /// Says `hello` as `role` at `version` and sends `auth` with `token`: the
        /// connection, or the reply that refused it.
        fn open(
            k: &Kernel,
            role: &str,
            version: &str,
            token: &str,
        ) -> Result<(Self, Value), Value> {
            let s = UnixStream::connect(&k.path).unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
            let mut c = Self(s);
            c.send(
                json!({"id": 0, "method": "hello", "params": {"versions": [version],
                "role": role,
                "capabilities": if (role, version) == ("operator", "0.4") { &["ext.paseo"][..] } else { &[] },
                "client_nonce": b64::encode(&[1; 32])}}),
            );
            let hello = c.read().unwrap();
            if hello.get("result").is_none() {
                return Err(hello);
            }
            c.send(json!({"id": 1, "method": "auth", "params": {"token": token}}));
            let r = c.read().unwrap();
            if r.get("result").is_some() {
                Ok((c, r))
            } else {
                Err(r)
            }
        }

        fn session(k: &Kernel, n: u8) -> Result<Self, Value> {
            Self::open(k, "session", "0.4", &b64::encode(&token(n))).map(|(c, _)| c)
        }

        fn operator(k: &Kernel) -> Self {
            Self::open(k, "operator", "0.4", &k.token).unwrap().0
        }

        fn send(&mut self, v: Value) {
            let payload = v.to_string();
            let mut f = u32::try_from(payload.len()).unwrap().to_be_bytes().to_vec();
            f.extend_from_slice(payload.as_bytes());
            self.0.write_all(&f).unwrap();
        }

        fn read(&mut self) -> Option<Value> {
            let mut len = [0u8; 4];
            self.0.read_exact(&mut len).ok()?;
            let mut buf = vec![0u8; u32::from_be_bytes(len) as usize];
            self.0.read_exact(&mut buf).ok()?;
            serde_json::from_slice(&buf).ok()
        }

        /// Whether a call is answered. When the kernel has closed the connection, it is not.
        fn answers(&mut self) -> bool {
            let payload = json!({"id": 9, "method": "paseo.swarm.mode.get",
                "params": {"swarm_id": SWARM}})
            .to_string();
            let len = u32::try_from(payload.len()).unwrap().to_be_bytes();
            let sent = self.0.write_all(&[&len, payload.as_bytes()].concat());
            sent.is_ok() && self.read().is_some()
        }

        /// How long until the kernel closed the connection without a byte.
        fn closed_within(mut self, limit: Duration) -> Duration {
            let _ = self.0.set_read_timeout(Some(limit));
            let start = Instant::now();
            match self.0.read(&mut [0u8; 1]) {
                Ok(0) => start.elapsed(),
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => start.elapsed(),
                other => panic!("not closed after {:?}: {other:?}", start.elapsed()),
            }
        }
    }

    /// A live credential authenticates as `role: session` at 0.3 and names its
    /// member and session. Every token without a working credential, a credential
    /// under another role, and `role: session` before 0.3 get one identical
    /// `unauthenticated` error, so a caller learns nothing about which row failed.
    #[test]
    fn a_session_authenticates_and_every_refusal_is_the_same() {
        let k = start("auth", Limits::default());
        let (_c, ok) = Client::open(&k, "session", "0.4", &b64::encode(&token(1))).unwrap();
        let p = &ok["result"]["principal"];
        assert_eq!(p["kind"], json!("session"), "{ok}");
        assert_eq!(p["id"], json!(id(1).to_string()));
        assert_eq!(p["swarm_id"], json!(SWARM));
        assert_eq!(p["member_id"], json!("alice"));
        assert_eq!(p["session"], json!({"session_id": ALICE, "epoch": 1}));

        let unknown = Client::session(&k, 99).err().unwrap();
        assert_eq!(
            unknown["error"]["code"],
            json!("unauthenticated"),
            "{unknown}"
        );
        for (what, refused) in [
            ("revoked", Client::session(&k, REVOKED).err()),
            ("expired", Client::session(&k, EXPIRED).err()),
            ("session replaced", Client::session(&k, REPLACED).err()),
            ("member removed", Client::session(&k, REMOVED).err()),
            (
                "operator role",
                Client::open(&k, "operator", "0.4", &b64::encode(&token(1))).err(),
            ),
            (
                "driver role",
                Client::open(&k, "driver", "0.4", &b64::encode(&token(1))).err(),
            ),
            (
                "operator token",
                Client::open(&k, "session", "0.4", &k.token).err(),
            ),
        ] {
            let refused = refused.unwrap_or_else(|| panic!("{what} authenticated"));
            assert_eq!(refused["error"], unknown["error"], "{what}");
        }
    }

    /// An expiry first seen at `auth` is recorded, not only refused: no timer runs
    /// here, and the kernel stops with the row `expired`.
    #[test]
    fn an_expiry_first_seen_at_auth_is_recorded() {
        let limits = Limits {
            tick_interval: Duration::from_secs(3_600),
            ..Limits::default()
        };
        let k = start("auth-expiry", limits);
        // The first timer pass runs at the start, before the expiry.
        drop(Client::session(&k, 1).unwrap());
        k.clock.advance(TTL);
        assert!(Client::session(&k, 1).is_err());
        let state = k.stopped();
        assert!(
            matches!(state, CredentialState::Expired { .. }),
            "{state:?}"
        );
    }

    /// At most four connections per credential; the fifth is closed with `busy`,
    /// and another credential still connects.
    #[test]
    fn a_credential_holds_at_most_four_connections() {
        let k = start("per-credential", Limits::default());
        let held: Vec<Client> = (0..CONNECTIONS_PER_CREDENTIAL)
            .map(|_| Client::session(&k, 1).unwrap())
            .collect();
        let refused = Client::session(&k, 1).err().unwrap();
        assert_eq!(refused["error"]["code"], json!("busy"), "{refused}");
        let _other = Client::session(&k, 2).unwrap();
        drop(held);
        std::thread::sleep(Duration::from_millis(200));
        assert!(Client::session(&k, 1).is_ok());
    }

    /// Session connections together leave 16 of the authenticated cap free: with
    /// a cap of 20, the fifth session connection is `busy` while an operator
    /// still connects.
    #[test]
    fn session_connections_leave_room_for_operators_and_drivers() {
        let limits = Limits {
            authenticated: 20,
            ..Limits::default()
        };
        let k = start("reserved", limits);
        let _held: Vec<Client> = (0..4).map(|_| Client::session(&k, 1).unwrap()).collect();
        let refused = Client::session(&k, 2).err().unwrap();
        assert_eq!(refused["error"]["code"], json!("busy"), "{refused}");
        let mut op = Client::operator(&k);
        op.send(json!({"id": 2, "method": "paseo.swarm.mode.get", "params": {"swarm_id": SWARM}}));
        assert!(op.read().unwrap().get("result").is_some());
    }

    /// SPEC §8: 48 of 49 members are connected and at rest, and the last one gets in after about
    /// a second. An operator gets in at once.
    #[test]
    fn one_more_member_than_places_gets_in() {
        let k = start_with("one-more", Limits::default(), 49);
        let mut held: Vec<Client> = (0..48)
            .map(|n| Client::session(&k, more(n)).unwrap())
            .collect();
        let began = Instant::now();
        let mut last = loop {
            match Client::session(&k, more(48)) {
                Ok(c) => break c,
                Err(e) => assert_eq!(e["error"]["code"], json!("busy"), "{e}"),
            }
            assert!(began.elapsed() < Duration::from_secs(10));
            std::thread::sleep(Duration::from_millis(50));
        };
        drop(Client::operator(&k));
        assert!(last.answers());
        let open = held.iter_mut().filter_map(|c| c.answers().then_some(()));
        assert_eq!(open.count(), 47, "one had to go");
    }

    /// Four places for agents, and a kernel that has run for longer than an agent may rest.
    fn four_places(tag: &str) -> Kernel {
        let limits = Limits {
            authenticated: 20,
            ..Limits::default()
        };
        let k = start_with(tag, limits, 1);
        std::thread::sleep(Duration::from_millis(1_200));
        k
    }

    /// SPEC §8: the time of rest begins with the login, however long the kernel has run. So nobody
    /// is closed for somebody else before the first request.
    #[test]
    fn a_new_connection_has_its_time() {
        let k = four_places("own-time");
        for _ in 0..20 {
            let began = Instant::now();
            let mut held: Vec<Client> = (0..4).map(|_| Client::session(&k, 1).unwrap()).collect();
            let refused = Client::session(&k, more(0)).err();
            if began.elapsed() < Duration::from_millis(900) {
                let refused = refused.expect("everybody has just come");
                assert_eq!(refused["error"]["code"], json!("busy"), "{refused}");
                assert!(held.iter_mut().all(Client::answers));
                return;
            }
        }
        panic!("the host is too slow for this");
    }

    /// Nobody has to go for a login that is refused, whether the token is refused or only the
    /// look at the Swarm behind it: the second one here is not under the kernel.
    #[test]
    fn a_refused_login_takes_no_place() {
        let k = four_places("refused");
        let mut held: Vec<Client> = (0..4).map(|_| Client::session(&k, 1).unwrap()).collect();
        std::thread::sleep(Duration::from_millis(1_200));
        for n in [NATIVE, REMOVED, REPLACED, REVOKED, EXPIRED] {
            let refused = Client::session(&k, n).err().unwrap();
            assert_eq!(refused["error"]["code"], json!("unauthenticated"));
        }
        assert!(held.iter_mut().all(Client::answers));
        // One that is not refused does get a place.
        assert!(Client::session(&k, more(0)).is_ok());
    }

    /// SPEC §8: with more members than places everybody gets on, when all work now and then.
    #[test]
    fn many_more_members_than_places_take_turns() {
        const MEMBERS: u8 = 60;
        const ROUNDS: usize = 3;
        let k = start_with("turns", Limits::default(), MEMBERS);
        let began = Instant::now();
        // One login at a time: the limit of those without one is not what this is about.
        let login = std::sync::Mutex::new(());
        std::thread::scope(|s| {
            for n in 0..MEMBERS {
                let (k, login) = (&k, &login);
                let enter = move || {
                    let _one = login.lock();
                    Client::session(k, more(n))
                };
                s.spawn(move || {
                    for round in 0..ROUNDS {
                        // In, one call, and then it keeps its connection until the kernel closes
                        // it or nobody needs the place.
                        loop {
                            let late = began.elapsed() > Duration::from_secs(40);
                            assert!(!late, "member {n} waits in round {round}");
                            if let Ok(mut c) = enter()
                                && c.answers()
                            {
                                let _ = c.0.set_read_timeout(Some(Duration::from_millis(1_500)));
                                let _ = c.0.read(&mut [0u8; 1]);
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(20));
                        }
                    }
                });
            }
        });
    }

    /// A revocation closes the credential's connections when it commits, not at
    /// the next tick (here a minute away); the connections of alice's other
    /// credential stay open.
    #[test]
    fn a_revocation_closes_the_credentials_connections() {
        let limits = Limits {
            tick_interval: Duration::from_secs(60),
            ..Limits::default()
        };
        let k = start("revoke", limits);
        let a = Client::session(&k, 1).unwrap();
        let mut b = Client::session(&k, 2).unwrap();
        let mut op = Client::operator(&k);
        op.send(json!({"id": 2, "method": "session.credential.revoke",
            "params": {"swarm_id": SWARM, "credential_id": id(1).to_string()}}));
        let r = op.read().unwrap();
        assert!(r.get("result").is_some(), "{r}");
        a.closed_within(Duration::from_secs(1));
        // b is still open: a request reaches it (and is refused by role, not by
        // authentication, until session methods exist).
        b.send(json!({"id": 3, "method": "paseo.swarm.mode.get", "params": {"swarm_id": SWARM}}));
        let answer = b.read().unwrap();
        assert_ne!(
            answer["error"]["code"],
            json!("unauthenticated"),
            "{answer}"
        );
        assert!(Client::session(&k, 1).is_err());
    }

    /// An expiry closes the connection within a second of the kernel clock
    /// passing it, although the connection sends nothing.
    #[test]
    fn an_expiry_closes_the_connection_within_a_second() {
        let k = start("expiry", Limits::default());
        let a = Client::session(&k, 1).unwrap();
        let mut b = Client::session(&k, 2).unwrap();
        k.clock.advance(TTL - 1);
        std::thread::sleep(Duration::from_millis(300));
        b.send(json!({"id": 3, "method": "paseo.swarm.mode.get", "params": {"swarm_id": SWARM}}));
        assert!(b.read().is_some(), "open just before expiry");
        k.clock.advance(1);
        let took = a.closed_within(Duration::from_secs(2));
        assert!(took <= Duration::from_secs(1), "{took:?}");
        assert!(Client::session(&k, 1).is_err());
    }
}
