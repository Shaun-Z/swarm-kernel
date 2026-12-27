//! SPEC §8 "Audit": every audit event names who made the call that wrote it. On both
//! stores. [`Harness`] compares the actor of every event with the caller after each call of
//! every test; here is what a call leaves behind, one test for each form of the actor. The
//! real program and its offline commands are in `crates/kernel/tests`.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_core::operator::{
        OperatorStore, PassphraseRecord, Secret, StoredHash, Verified,
    };
    use swarm_kernel_core::traits::{Actor, AuditEvent, PrincipalRef, PrincipalStore, WallMs};
    use swarm_kernel_proto::b64;
    use swarm_kernel_server::auth::token_hash;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, NODE, Response, SWARM};
    use swarm_kernel_testkit::store::{MemoryStore, points};
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DLV: &str = "dlv_0123456789ABCDEFGHJKMNPQRS";
    const OTHER: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    macro_rules! both {
        ($($name:ident => $run:ident;)*) => {$(
            mod $name {
                #[test]
                fn sqlite() {
                    super::$run::<super::SqliteStore>();
                }

                #[test]
                fn memory() {
                    super::$run::<super::MemoryStore>();
                }
            }
        )*};
    }

    both! {
        a_driver_is_the_actor_of_what_it_does => driver;
        a_session_is_the_actor_by_its_credential => session;
        what_follows_from_a_call_has_its_caller => operator;
        the_timer_is_the_kernel => timer;
        a_deadline_that_a_call_notices_is_the_kernels => noticed;
        an_authorization_lost_before_the_call_is_the_kernels => lost;
        an_expired_credential_is_the_kernels => expired;
        a_credential_that_expired_before_its_session_ended_is_the_kernels => expired_first;
        a_lease_that_a_call_ends_is_the_callers => revoked;
        a_lease_that_was_gone_before_is_the_kernels => gone;
        one_call_can_meet_leases_of_both => mixed;
        a_lease_that_runs_out_is_the_kernels => ran_out;
        no_secret_is_in_an_event => secrets;
    }

    fn sess(n: u64) -> String {
        format!("sess_{n}123456789ABCDEFGHJKMNPQRS")
    }

    fn message(n: u64) -> Value {
        json!({"swarm_id": SWARM, "origin_node": NODE, "origin_seq": n})
    }

    fn harness<S: FixtureStore>() -> Harness<S> {
        harness_with(&json!([]))
    }

    /// With the message 1 from alice to bob when there is a delivery of it.
    fn harness_with<S: FixtureStore>(deliveries: &Value) -> Harness<S> {
        harness_of(
            deliveries,
            &json!([{"capability": "swarm.spawn"},
                {"capability": "team.message", "scope": "*"}]),
        )
    }

    fn harness_of<S: FixtureStore>(deliveries: &Value, grants: &Value) -> Harness<S> {
        let messages = if deliveries == &json!([]) {
            json!([])
        } else {
            json!([{"message_id": message(1), "from_member_id": "alice", "to_member_id": "bob",
                "thread_id": "t", "summary": "s", "body": "b", "admitted_at_utc_ms": NOW}])
        };
        let member = |m: &str| json!({"member_id": m, "role_id": "w", "pool": "codex"});
        let bound = |n: u64, m: &str, of: &str| json!({"session_id": sess(n), "member_id": m, "driver_id": of, "epoch": 1});
        let f = json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "alice",
                "roles": [{"role_id": "w", "grants": grants}],
                "members": [member("alice"), member("bob")],
                "concurrency": {"pools": {"codex": 4}, "expiry_minutes": 30},
                "spawn_policy": {"auto_approve": true, "max_generated_members": 6,
                    "max_depth": 2, "allowed_pools": ["codex"], "out_of_policy": "propose"}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle", "availability"]},
                "other": {"kind": "driver", "id": OTHER, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle", "availability"]}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": [bound(1, "alice", DRV), bound(2, "bob", DRV), bound(3, "kid", OTHER)],
            "lineage": [{"member_id": "kid", "parent_member_id": "alice", "pool": "codex",
                "depth": 1, "state": "active", "activated_epoch": 1}],
            "messages": messages, "deliveries": deliveries, "grants": []
        });
        let mut h = authority_harness::<S>(&f).unwrap();
        attach(&mut h, "driver", 1);
        h
    }

    fn attach<S: FixtureStore>(h: &mut Harness<S>, who: &str, generation: u64) {
        let p = json!({"swarm_id": SWARM, "worker_generation": generation,
            "binding_kinds": ["paseo"], "operation_id": format!("attach-{generation}")});
        ok(&call(h, who, "driver.attach", &p));
    }

    fn call<S: FixtureStore>(h: &mut Harness<S>, who: &str, method: &str, p: &Value) -> Response {
        let on = ConnectionId(match who {
            "driver" => 1,
            "other" => 2,
            _ => 0,
        });
        let c = h.caller(who).unwrap().on(on);
        h.call(&c, method, p)
    }

    #[track_caller]
    fn ok(r: &Response) -> Value {
        let result = r.ok();
        assert!(result.is_some(), "{}", String::from_utf8_lossy(&r.raw));
        Value::Object(result.unwrap().clone())
    }

    fn sends(key: &str, to: &str) -> Value {
        json!({"swarm_id": SWARM, "from": {"session_id": sess(1), "epoch": 1}, "to": to,
            "thread_id": "t", "summary": "s", "body": "the text", "idempotency_key": key})
    }

    /// A credential of bob for a minute.
    fn bob<S: FixtureStore>(h: &mut Harness<S>) -> (Caller, Value) {
        let p = json!({"swarm_id": SWARM, "ttl_ms": 60_000,
            "session": {"session_id": sess(2), "epoch": 1}});
        let issued = ok(&call(h, "driver", "session.credential.issue", &p));
        let id = issued["credential_id"].as_str().unwrap().parse().unwrap();
        let mut bob = Caller::session(id, SWARM.parse().unwrap()).on(ConnectionId(9));
        bob.credential_epoch = Some(1);
        (bob, issued)
    }

    /// `(kind, actor, detail)` of what `f` writes.
    fn written<S: FixtureStore>(
        h: &mut Harness<S>,
        f: impl FnOnce(&mut Harness<S>),
    ) -> Vec<(String, String, String)> {
        let mark = h.service.store().audit_mark();
        f(h);
        h.service.store().audit_after(mark)
    }

    fn named(rows: &[(String, String, String)]) -> Vec<(&str, &str)> {
        rows.iter()
            .map(|(k, a, _)| (k.as_str(), a.as_str()))
            .collect()
    }

    fn driver<S: FixtureStore>() {
        let mut h = harness::<S>();
        let rows = written(&mut h, |h| {
            ok(&call(h, "driver", "message.send", &sends("k1", "bob")));
        });
        assert_eq!(named(&rows), [("message.admitted", DRV)]);
        let want = format!(
            "origin_node {NODE} origin_seq 1 from alice session {} epoch 1 to bob",
            sess(1)
        );
        assert_eq!(rows[0].2, want);
        // The same message again is not another event.
        let rows = written(&mut h, |h| {
            ok(&call(h, "driver", "message.send", &sends("k1", "bob")));
        });
        assert_eq!(rows, []);
    }

    fn session<S: FixtureStore>() {
        let mut h = harness::<S>();
        let (who, issued) = bob(&mut h);
        let credential = issued["credential_id"].as_str().unwrap();
        ok(&call(&mut h, "driver", "message.send", &sends("k1", "bob")));
        let rows = written(&mut h, |h| {
            let p = json!({"to": "alice", "thread_id": "t", "summary": "s", "body": "b",
                "idempotency_key": "b1"});
            ok(&h.call(&who, "message.send", &p));
            ok(&h.call(&who, "message.ack", &json!({"message_ids": [message(1)]})));
        });
        assert_eq!(
            named(&rows),
            [
                ("message.admitted", credential),
                ("message.consumed", credential)
            ]
        );
        let sender = format!("from bob session {} epoch 1 to alice", sess(2));
        assert!(rows[0].2.ends_with(&sender), "{}", rows[0].2);
    }

    /// An operator ends a member: its session, its messages and its intents end with it.
    fn operator<S: FixtureStore>() {
        let mut h = harness::<S>();
        ok(&call(&mut h, "driver", "message.send", &sends("k1", "kid")));
        let rows = written(&mut h, |h| {
            let p = json!({"swarm_id": SWARM, "scope": "remove", "target_member_id": "kid",
                "operation_id": "end"});
            ok(&call(h, "operator", "member.terminate", &p));
        });
        let kinds: Vec<&str> = rows.iter().map(|(k, ..)| k.as_str()).collect();
        for kind in [
            "delivery.member_terminated",
            "session.ended",
            "member.terminated",
            "member.terminate",
        ] {
            assert!(kinds.contains(&kind), "{kind}: {kinds:?}");
        }
        assert!(rows.iter().all(|(_, a, _)| a == OP), "{rows:?}");
    }

    fn timer<S: FixtureStore>() {
        let mut h = harness::<S>();
        ok(&call(&mut h, "driver", "message.send", &sends("k1", "bob")));
        let rows = written(&mut h, |h| {
            h.clock.advance(30 * 60_000);
            h.tick().unwrap();
        });
        assert_eq!(named(&rows), [("delivery.deadline", "kernel")]);
    }

    /// One transaction, two actors: the time of a message that may have been handed over ran
    /// out, and its member acknowledges it.
    fn noticed<S: FixtureStore>() {
        let mut h = harness_with::<S>(&json!([{"message_id": message(1), "delivery_id": DLV,
            "state": "queued", "lease_epoch": 1, "lease_open": false, "lease_holder": "driver",
            "outcome_unknown": true, "expires_at_utc_ms": NOW + 1_000}]));
        let (who, issued) = bob(&mut h);
        h.clock.advance(1_000);
        let rows = written(&mut h, |h| {
            ok(&h.call(&who, "message.ack", &json!({"message_ids": [message(1)]})));
        });
        let credential = issued["credential_id"].as_str().unwrap();
        assert_eq!(
            named(&rows),
            [
                ("delivery.deadline", "kernel"),
                ("message.consumed", credential)
            ]
        );
    }

    /// The policy took the right to send from alice while her message waited. Whoever looks
    /// for the message next did not do that: neither the driver nor the recipient.
    fn lost<S: FixtureStore>() {
        for method in ["driver.lease", "message.inbox", "message.ack"] {
            let mut h = harness_of::<S>(
                &json!([{"message_id": message(1), "delivery_id": DLV, "state": "queued",
                    "lease_epoch": 0, "expires_at_utc_ms": NOW + 3_600_000}]),
                &json!([{"capability": "swarm.spawn"}]),
            );
            let (who, _) = bob(&mut h);
            let rows = written(&mut h, |h| match method {
                "driver.lease" => {
                    let got = ok(&call(h, "driver", method, &json!({"max": 1})));
                    assert_eq!(got["leases"], json!([]));
                }
                "message.inbox" => {
                    assert_eq!(ok(&h.call(&who, method, &json!({})))["items"], json!([]));
                }
                _ => {
                    let got = ok(&h.call(&who, method, &json!({"message_ids": [message(1)]})));
                    assert_eq!(got["results"][0]["result"], "closed");
                }
            });
            let want = [("delivery.authorization_lost", "kernel")];
            assert_eq!(named(&rows), want, "{method}");
        }
    }

    /// The driver ends a session with two credentials. The time of one had passed before.
    fn expired_first<S: FixtureStore>() {
        let mut h = harness::<S>();
        let (_, short) = bob(&mut h);
        let p = json!({"swarm_id": SWARM, "ttl_ms": 3_600_000,
            "session": {"session_id": sess(2), "epoch": 1}});
        ok(&call(&mut h, "driver", "session.credential.issue", &p));
        h.clock.advance(60_000);
        let rows = written(&mut h, |h| {
            let p = json!({"swarm_id": SWARM, "session": {"session_id": sess(2), "epoch": 1},
                "reason": "exited", "operation_id": "end"});
            ok(&call(h, "driver", "session.end", &p));
        });
        let mut of = rows.iter().filter(|(k, ..)| k.starts_with("credential."));
        let (kind, actor, detail) = of.next().unwrap();
        assert_eq!(
            (kind.as_str(), actor.as_str()),
            ("credential.expired", "kernel")
        );
        let want = format!(
            "credential {} member bob session {}/1 expires_at_ms {}",
            short["credential_id"].as_str().unwrap(),
            sess(2),
            NOW + 60_000
        );
        assert_eq!(*detail, want);
        let (kind, actor, detail) = of.next().unwrap();
        assert_eq!((kind.as_str(), actor.as_str()), ("credential.ended", DRV));
        assert_eq!(detail, "session_ended 1");
        assert!(of.next().is_none(), "{rows:?}");
    }

    fn expired<S: FixtureStore>() {
        let mut h = harness::<S>();
        let (who, _) = bob(&mut h);
        let rows = written(&mut h, |h| {
            h.clock.advance(60_000);
            let refused = h.call(&who, "session.info", &json!({}));
            assert!(refused.ok().is_none());
        });
        assert_eq!(named(&rows), [("credential.expired", "kernel")]);
    }

    /// The driver has a delivery and an intent.
    fn leased<S: FixtureStore>() -> Harness<S> {
        let mut h = harness::<S>();
        ok(&call(&mut h, "driver", "message.send", &sends("k1", "bob")));
        let lease = ok(&call(&mut h, "driver", "driver.lease", &json!({"max": 1})));
        assert_eq!(lease["leases"].as_array().unwrap().len(), 1);
        let digest = |c: &str| format!("sha256:{}", c.repeat(64));
        let spawn = json!({"swarm_id": SWARM, "parent": {"session_id": sess(1), "epoch": 1},
            "member_id": "new", "binding_kind": "paseo", "pool": "codex", "grants": [],
            "request_digest": digest("a"), "launch_digest": digest("a"), "prompt_digest": digest("b"),
            "replay_key": "rk", "operation_id": "spawn"});
        ok(&call(&mut h, "driver", "member.spawn", &spawn));
        let p = json!({"swarm_id": SWARM});
        let intents = ok(&call(&mut h, "driver", "driver.intents", &p));
        assert_eq!(intents["intents"].as_array().unwrap().len(), 1);
        h
    }

    /// `(actor, detail)` of the lapses among `rows`: of the intent, then of the delivery.
    fn lapses(rows: &[(String, String, String)]) -> Vec<(&str, &str)> {
        let mut found = Vec::new();
        for kind in ["intent.lapsed", "delivery.lapsed"] {
            let mut of = rows.iter().filter(|(k, ..)| k == kind);
            let (_, actor, detail) = of.next().unwrap_or_else(|| panic!("{kind}: {rows:?}"));
            assert!(of.next().is_none(), "{kind}: {rows:?}");
            found.push((actor.as_str(), detail.as_str()));
        }
        found
    }

    /// The driver itself ends its leases: with a new attachment, or by leaving.
    fn revoked<S: FixtureStore>() {
        for leaves in [false, true] {
            let mut h = leased::<S>();
            let rows = written(&mut h, |h| {
                if leaves {
                    let p = json!({"swarm_id": SWARM, "end_sessions": false,
                        "operation_id": "detach"});
                    ok(&call(h, "driver", "driver.detach", &p));
                } else {
                    attach(h, "driver", 2);
                }
            });
            let [(i, intent), (d, delivery)] = lapses(&rows)[..] else {
                panic!("{rows:?}");
            };
            assert_eq!((i, d), (DRV, DRV), "{rows:?}");
            assert!(intent.contains(" attachment_revoked "), "{intent}");
            assert!(delivery.ends_with(" revoked"), "{delivery}");
        }
    }

    /// The kernel that gave the leases is gone. Whoever attaches first, the holder or
    /// somebody else, only is the first to meet them.
    fn gone<S: FixtureStore>() {
        for (who, id, generation) in [("other", OTHER, 1), ("driver", DRV, 2)] {
            let mut h = leased::<S>().restart().unwrap();
            let rows = written(&mut h, |h| attach(h, who, generation));
            let [(i, intent), (d, delivery)] = lapses(&rows)[..] else {
                panic!("{rows:?}");
            };
            assert_eq!((i, d), ("kernel", "kernel"), "{rows:?}");
            assert!(intent.contains(" attachment_gone "), "{intent}");
            assert!(delivery.ends_with(" gone"), "{delivery}");
            let attached = rows.iter().find(|(k, ..)| k == "driver.attached").unwrap();
            assert_eq!(attached.1, id);
        }
    }

    /// The driver is gone, and the lapse of its intent could not be written. The other one
    /// leaves: its own lease ends by its call, and the older one only is met by it.
    fn mixed<S: FixtureStore>() {
        let mut h = leased::<S>();
        attach(&mut h, "other", 1);
        ok(&call(&mut h, "driver", "message.send", &sends("k2", "kid")));
        let lease = ok(&call(&mut h, "other", "driver.lease", &json!({"max": 1})));
        assert_eq!(lease["leases"].as_array().unwrap().len(), 1);
        h.faults.arm(points::LIFECYCLE, 1);
        let rows = written(&mut h, |h| {
            h.service.connection_closed(ConnectionId(1));
        });
        assert_eq!(named(&rows), [("delivery.lapsed", "kernel")]);
        let rows = written(&mut h, |h| {
            let p = json!({"swarm_id": SWARM, "end_sessions": false, "operation_id": "detach"});
            ok(&call(h, "other", "driver.detach", &p));
        });
        let [(i, intent), (d, delivery)] = lapses(&rows)[..] else {
            panic!("{rows:?}");
        };
        assert_eq!((i, d), ("kernel", OTHER), "{rows:?}");
        assert!(intent.contains(" attachment_gone "), "{intent}");
        assert!(delivery.ends_with(" revoked"), "{delivery}");
    }

    fn ran_out<S: FixtureStore>() {
        let mut h = leased::<S>();
        let ttl = h.service.config().lease_ttl_ms;
        h.clock.advance(ttl);
        let rows = written(&mut h, |h| drop(h.tick().unwrap()));
        let actors: Vec<&str> = lapses(&rows).iter().map(|(a, _)| *a).collect();
        assert_eq!(actors, ["kernel", "kernel"]);
        // What the driver does next is its own again.
        let rows = written(&mut h, |h| {
            ok(&call(h, "driver", "message.send", &sends("k2", "bob")));
        });
        assert_eq!(named(&rows), [("message.admitted", DRV)]);
    }

    fn secrets<S: FixtureStore>() {
        let mut h = harness::<S>();
        let rows = written(&mut h, |h| {
            let (who, issued) = bob(h);
            let token = issued["token"].as_str().unwrap().to_owned();
            let p = json!({"to": "alice", "thread_id": "t", "summary": "s", "body": "the text",
                "idempotency_key": "b1"});
            ok(&h.call(&who, "message.send", &p));
            let hash = token_hash(&b64::decode_32(&token).unwrap());
            let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
            for (kind, detail) in h.service.store().audit_details() {
                for secret in [token.as_str(), &hex, &b64::encode(&hash), "the text"] {
                    assert!(!detail.contains(secret), "{kind} {detail}");
                }
            }
        });
        assert_eq!(rows.len(), 2);
    }

    /// Outside of a service it is the offline commands that write.
    fn offline<S: OperatorStore + PrincipalStore>(store: &mut S) {
        let op = OP.parse().unwrap();
        let event = |kind| AuditEvent {
            kind,
            detail: String::new(),
        };
        store
            .create_principal(PrincipalRef::Operator(op), None, [7; 32], WallMs(1))
            .unwrap();
        let phc = || "$argon2id$of-nothing".to_owned();
        let passphrase = PassphraseRecord {
            principal: op,
            phc: phc(),
            recovery_phc: phc(),
            format: 1,
            set_at: WallMs(1),
            changed_at: WallMs(1),
        };
        store
            .set_passphrase(passphrase, 1, event("operator.passphrase.set"))
            .unwrap();
        let which = Secret::Passphrase;
        store
            .book_attempt(&op, which, "test", &|| WallMs(1))
            .unwrap();
        let by = Verified {
            operator: op,
            secret: which,
            hash: StoredHash(phc()),
        };
        store.rely_on_secret(1, &by).unwrap();
        store
            .operator_audit(event("operator.passphrase.changed"), WallMs(2))
            .unwrap();
    }

    const OFFLINE: [&str; 4] = ["local:cli", "local:cli", "local:cli", OP];

    #[test]
    fn an_offline_command_is_the_cli_until_it_knows_the_operator() {
        let mut memory = MemoryStore::default();
        offline(&mut memory);
        let actors: Vec<String> = memory.audit().iter().map(|r| r.actor.to_string()).collect();
        assert_eq!(actors, OFFLINE);
    }

    #[test]
    fn a_verified_secret_changes_no_other_actor() {
        let op = OP.parse().unwrap();
        assert_eq!(Actor::Kernel.verified(op), Actor::Kernel);
        let driver = Actor::Principal(PrincipalRef::Driver(DRV.parse().unwrap()));
        assert_eq!(driver.verified(op), driver);
    }

    /// The number of the schema stays, because no kernel with it was released. A ledger of an
    /// earlier build is refused and not changed.
    #[test]
    fn a_ledger_without_the_column_is_refused() {
        let h = harness::<SqliteStore>();
        let dir = h.service.store().dir().unwrap().to_owned();
        let db = rusqlite::Connection::open(dir.join(swarm_kernel_store::DB_FILE)).unwrap();
        db.execute_batch("ALTER TABLE audit DROP COLUMN actor")
            .unwrap();
        let shape = || -> String {
            let sql = "SELECT group_concat(sql) || (SELECT count(*) FROM audit)
                FROM sqlite_schema";
            db.query_row(sql, [], |r| r.get(0)).unwrap()
        };
        let before = shape();
        let faults = || std::sync::Arc::new(swarm_kernel_core::traits::NoFaults);
        for refused in [
            SqliteStore::open(&dir, faults()),
            SqliteStore::open_to_serve(&dir, faults()),
            SqliteStore::open_read_only(&dir, faults()),
            SqliteStore::open_beside_damage(&dir, faults(), true),
        ] {
            let e = refused.err().unwrap().to_string();
            assert!(e.contains("another build of the kernel made it"), "{e}");
        }
        assert_eq!(shape(), before);
    }

    /// It is a record: a kernel starts and serves beside an actor that says nothing.
    #[test]
    fn an_unreadable_actor_stops_nothing() {
        let mut h = harness::<SqliteStore>();
        let db = h
            .service
            .store()
            .dir()
            .unwrap()
            .join(swarm_kernel_store::DB_FILE);
        for (n, actor) in (2..).zip(["''", "'nobody'", "CAST(x'ff' AS TEXT)"]) {
            let sql = format!(
                "INSERT INTO audit (at, swarm, kind, detail, actor)
                 VALUES (1, '{SWARM}', 'member.spawn', 'd', {actor})"
            );
            let other = rusqlite::Connection::open(&db).unwrap();
            assert_eq!(other.execute(&sql, []).unwrap(), 1);
            drop(other);
            h = h.restart().unwrap();
            attach(&mut h, "driver", n);
            let send = sends(&format!("k{n}"), "bob");
            let sent = ok(&call(&mut h, "driver", "message.send", &send));
            assert_eq!(sent["duplicate"], false, "{actor}");
            h.tick().unwrap();
        }
        assert!(swarm_kernel_core::traits::DamageStore::take_damage(h.service.store()).is_empty());
    }
}
