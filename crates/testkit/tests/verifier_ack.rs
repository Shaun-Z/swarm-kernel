//! H1-5 group B, tests of the verifier (SPEC §15.9 `message.ack`): the whole table of what
//! an acknowledgement can meet, one ID at a time and many in a call, by the recipient and
//! by everybody else. On both stores and without Paseo.

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::{Value, json};
    use swarm_kernel_core::delivery::DeliveryState as S;
    use swarm_kernel_core::ids::DeliveryId;
    use swarm_kernel_core::traits::DeliveryRecord;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, NODE, Response, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const MEMBERS: [&str; 4] = ["alice", "bob", "carol", "mute"];

    /// One delivery to bob. `mute` may send nothing, so its messages fail the check.
    #[derive(Clone, Copy, Debug)]
    struct Case {
        state: S,
        unknown: bool,
        exposed: bool,
        stranded: bool,
        /// `expires_at_ms` minus the time of the request.
        left: i64,
        authorized: bool,
    }

    /// Every combination that a kernel can store.
    fn cases() -> Vec<Case> {
        let mut out = Vec::new();
        for state in S::ALL {
            for bits in 0..16_u8 {
                let bit = |n: u8| bits & (1 << n) != 0;
                for left in [-1, 0, 1] {
                    let c = Case {
                        state,
                        unknown: bit(0),
                        exposed: bit(1),
                        stranded: bit(2),
                        left,
                        authorized: bit(3),
                    };
                    let stored = match state {
                        // Never on a stored delivery: admission enqueues at once.
                        S::Admitted => false,
                        // Only a lease leaves an unknown outcome.
                        S::Queued => (c.exposed || !c.unknown) && !c.stranded,
                        S::Dispatching => c.exposed && !c.stranded,
                        S::Uncertain => c.exposed && c.unknown,
                        S::HandedOff | S::Failed | S::Consumed => c.exposed,
                        S::Expired => true,
                    };
                    if stored {
                        out.push(c);
                    }
                }
            }
        }
        out
    }

    /// SPEC §15.9, the four steps in their order: the answer and the state after it.
    fn expected(c: &Case) -> (&'static str, S) {
        let due = c.left <= 0;
        // 2. The deadline settles as the timer does.
        let state = match c.state {
            S::Queued if due && c.unknown => S::Uncertain,
            S::Queued if due => S::Expired,
            S::Uncertain if due && c.stranded => S::Expired,
            s => s,
        };
        // 3. Authorization, only for a queued delivery that was never exposed.
        if state == S::Queued && !c.exposed && !c.authorized {
            let after = if c.unknown { S::Uncertain } else { S::Expired };
            return ("closed", after);
        }
        // 4. The result.
        match state {
            S::Expired | S::Failed => ("closed", state),
            S::Consumed => ("already_consumed", state),
            _ => ("consumed", S::Consumed),
        }
    }

    fn dlv(n: usize) -> DeliveryId {
        DeliveryId::from_u128(0x7000_0000_u128.saturating_add(u128::try_from(n).unwrap()))
    }

    fn message(n: usize) -> Value {
        json!({"swarm_id": SWARM, "origin_node": NODE, "origin_seq": n.saturating_add(1)})
    }

    fn session(member: &str) -> String {
        let n = MEMBERS.iter().position(|m| *m == member).unwrap();
        format!("sess_{n}123456789ABCDEFGHJKMNPQRS")
    }

    fn harness<St: FixtureStore>(cases: &[Case]) -> Harness<St> {
        let mut messages = Vec::new();
        let mut deliveries = Vec::new();
        for (n, c) in cases.iter().enumerate() {
            let from = if c.authorized { "alice" } else { "mute" };
            messages.push(json!({"message_id": message(n), "from_member_id": from,
                "to_member_id": "bob", "thread_id": "t", "summary": "s", "body": "b",
                "admitted_at_utc_ms": NOW - 1_000}));
            let leased = c.exposed;
            let mut d = json!({"message_id": message(n), "delivery_id": dlv(n).to_string(),
                "state": c.state.as_str(), "outcome_unknown": c.unknown,
                "exposed": c.exposed, "stranded": c.stranded,
                "lease_epoch": u64::from(leased), "lease_open": c.state == S::Dispatching,
                "expires_at_utc_ms": NOW.saturating_add_signed(c.left)});
            if leased {
                d["lease_holder"] = json!("driver");
                d["driver_epoch"] = json!(1);
            }
            deliveries.push(d);
        }
        let sessions: Vec<Value> = MEMBERS
            .iter()
            .map(
                |m| json!({"session_id": session(m), "member_id": m, "driver_id": DRV, "epoch": 1}),
            )
            .collect();
        let members: Vec<Value> = MEMBERS
            .iter()
            .map(|m| {
                let role = if *m == "mute" { "mute" } else { "w" };
                json!({"member_id": m, "role_id": role, "provider": "codex"})
            })
            .collect();
        let mut h = authority_harness::<St>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 1, "orchestrator_member_id": "alice",
                "roles": [{"role_id": "w",
                        "grants": [{"capability": "team.message", "scope": "*"}]},
                    {"role_id": "mute", "grants": []}],
                "members": members,
                "concurrency": {"per_provider": {"codex": 4}, "expiry_minutes": 30}},
            "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle", "availability"]}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": sessions, "messages": messages, "deliveries": deliveries}))
        .unwrap();
        let p = json!({"swarm_id": SWARM, "worker_generation": 1, "binding_kinds": ["paseo"],
            "operation_id": "attach"});
        ok(&call(&mut h, "driver", "driver.attach", &p));
        h
    }

    fn call<St: FixtureStore>(h: &mut Harness<St>, who: &str, method: &str, p: &Value) -> Response {
        let c = h.caller(who).unwrap().on(ConnectionId(1));
        h.call_at(&c, "0.4".parse().unwrap(), method, p)
    }

    #[track_caller]
    fn ok(r: &Response) -> Value {
        let result = r.ok();
        assert!(result.is_some(), "{}", String::from_utf8_lossy(&r.raw));
        Value::Object(result.unwrap().clone())
    }

    /// A connection of `member`'s own session, and its credential.
    fn agent<St: FixtureStore>(h: &mut Harness<St>, member: &str) -> (Caller, String) {
        let p = json!({"swarm_id": SWARM,
            "session": {"session_id": session(member), "epoch": 1}});
        let issued = ok(&call(h, "driver", "session.credential.issue", &p));
        let id = issued["credential_id"].as_str().unwrap().to_owned();
        let mut c =
            Caller::session(id.parse().unwrap(), SWARM.parse().unwrap()).on(ConnectionId(9));
        c.credential_epoch = Some(1);
        (c, id)
    }

    fn ack<St: FixtureStore>(h: &mut Harness<St>, who: &Caller, ids: &[Value]) -> Response {
        let p = json!({"message_ids": ids});
        h.call_at(who, "0.4".parse().unwrap(), "message.ack", &p)
    }

    fn answers(r: &Response, ids: &[Value]) -> Vec<String> {
        let r = ok(r);
        let results = r["results"].as_array().unwrap();
        // In request order, and nothing but the ID and its result.
        let named: Vec<&Value> = results.iter().map(|r| &r["message_id"]).collect();
        assert_eq!(named, ids.iter().collect::<Vec<_>>());
        for r in results {
            assert_eq!(r.as_object().unwrap().len(), 2, "{r}");
        }
        results
            .iter()
            .map(|r| r["result"].as_str().unwrap().to_owned())
            .collect()
    }

    fn stored<St: FixtureStore>(h: &Harness<St>, n: usize) -> DeliveryRecord {
        h.service.store().delivery(&dlv(n)).unwrap().unwrap()
    }

    fn audits<St: FixtureStore>(h: &Harness<St>, kind: &str) -> Vec<String> {
        let all = h.service.store().audit_details();
        let of = all.into_iter().filter(|a| a.0 == kind);
        of.map(|a| a.1).collect()
    }

    #[track_caller]
    fn check<St: FixtureStore>(h: &Harness<St>, n: usize, c: &Case, was: &DeliveryRecord) {
        let d = stored(h, n);
        let (_, after) = expected(c);
        assert_eq!(d.status.state, after, "{c:?}");
        assert_eq!(d.status.outcome_unknown, c.unknown, "{c:?}");
        assert_eq!(d.lease_epoch, was.lease_epoch, "{c:?}");
        if after == S::Consumed {
            assert!(d.exposed && !d.lease_open, "{c:?}");
        }
        if after == c.state {
            assert_eq!(&d, was, "{c:?}");
        }
    }

    /// One by one: the answer, the state, the audit event, and the same call again.
    fn alone<St: FixtureStore>() {
        let all = cases();
        let mut met = BTreeMap::<&str, Vec<usize>>::new();
        for (i, chunk) in all.chunks(8).enumerate() {
            let mut h = harness::<St>(chunk);
            let (bob, credential) = agent(&mut h, "bob");
            for (n, c) in chunk.iter().enumerate() {
                let was = stored(&h, n);
                let ids = [message(n)];
                let before = audits(&h, "message.consumed").len();
                let r = ack(&mut h, &bob, &ids);
                let (want, after) = expected(c);
                assert_eq!(answers(&r, &ids), [want], "{i} {c:?}");
                check(&h, n, c, &was);
                met.entry(want).or_default().push(i);
                let written = audits(&h, "message.consumed").split_off(before);
                assert_eq!(written.len(), usize::from(want == "consumed"), "{c:?}");
                assert!(written.iter().all(|a| a.contains(&credential)), "{c:?}");
                // A repeated call never turns `closed` into `consumed` (Lead #421).
                let again = match after {
                    S::Consumed => "already_consumed",
                    _ => "closed",
                };
                let d = stored(&h, n);
                assert_eq!(answers(&ack(&mut h, &bob, &ids), &ids), [again], "{c:?}");
                assert_eq!(stored(&h, n), d, "{c:?}");
            }
        }
        assert_eq!(met.len(), 3, "{met:?}");
        assert!(met.values().all(|n| n.len() > 10), "{met:?}");
    }

    /// Many in one call, in another order: the same as one by one, whatever is beside it.
    fn together<St: FixtureStore>() {
        let all = cases();
        let size = 60;
        for chunk in all.chunks(size) {
            let mut h = harness::<St>(chunk);
            let (bob, _) = agent(&mut h, "bob");
            let was: Vec<DeliveryRecord> = (0..chunk.len()).map(|n| stored(&h, n)).collect();
            // Every seventh one, all over the chunk.
            let mut order: Vec<usize> = (0..chunk.len()).collect();
            order.sort_by_key(|n| (n % 7, *n));
            let mut ids: Vec<Value> = order.iter().map(|n| message(*n)).collect();
            let mut want: Vec<&str> = order.iter().map(|n| expected(&chunk[*n]).0).collect();
            // Unknown ones in between change nothing for the rest.
            ids.insert(3, message(5_000));
            want.insert(3, "not_found");
            assert_eq!(answers(&ack(&mut h, &bob, &ids), &ids), want);
            for (n, c) in chunk.iter().enumerate() {
                check(&h, n, c, &was[n]);
            }
        }
    }

    /// Whoever is not the recipient gets the answer of an unknown ID, byte for byte, and
    /// leaves no trace: not the sender, not another member, whatever the state is.
    fn strangers<St: FixtureStore>() {
        for chunk in cases().chunks(60) {
            let mut h = harness::<St>(chunk);
            for member in ["alice", "carol", "mute"] {
                let (caller, _) = agent(&mut h, member);
                let was: Vec<DeliveryRecord> = (0..chunk.len()).map(|n| stored(&h, n)).collect();
                let trail = h.service.store().audit_view().len();
                let ids: Vec<Value> = (0..chunk.len()).map(message).collect();
                let none: Vec<Value> = ids
                    .iter()
                    .map(|id| {
                        let mut id = id.clone();
                        id["origin_node"] = json!("node_7123456789ABCDEFGHJKMNPQRS");
                        id
                    })
                    .collect();
                let r = ack(&mut h, &caller, &ids);
                let unknown = ack(&mut h, &caller, &none);
                assert!(answers(&r, &ids).iter().all(|a| a == "not_found"));
                assert!(answers(&unknown, &none).iter().all(|a| a == "not_found"));
                assert!(r.events.is_empty() && unknown.events.is_empty(), "{member}");
                let text = |r: &Response| {
                    let t = String::from_utf8(r.raw.clone()).unwrap();
                    let t = t.replace("node_7123456789ABCDEFGHJKMNPQRS", NODE);
                    t.split("\"id\":").next().unwrap().to_owned()
                };
                assert_eq!(text(&r), text(&unknown), "{member}");
                assert_eq!(h.service.store().audit_view().len(), trail, "{member}");
                for (n, d) in was.iter().enumerate() {
                    assert_eq!(&stored(&h, n), d, "{member}");
                }
            }
        }
    }

    /// Only a session may call it, only in 0.4, with 1 to 64 distinct IDs, and a refused
    /// call changes nothing.
    fn refused<St: FixtureStore>() {
        let c = Case {
            state: S::Queued,
            unknown: false,
            exposed: false,
            stranded: false,
            left: 1,
            authorized: true,
        };
        let mut h = harness::<St>(&[c; 65]);
        let was = stored(&h, 0);
        let (bob, _) = agent(&mut h, "bob");
        for who in ["driver", "operator"] {
            let caller = h.caller(who).unwrap().on(ConnectionId(1));
            assert_eq!(
                ack(&mut h, &caller, &[message(0)]).code(),
                Some("forbidden")
            );
        }
        let ids: Vec<Value> = (0..65).map(message).collect();
        for bad in [&ids[..], &[], &[message(0), message(0)]] {
            assert_eq!(ack(&mut h, &bob, bad).code(), Some("invalid_params"));
        }
        assert_eq!(stored(&h, 0), was);
        let all = ack(&mut h, &bob, &ids[..64]);
        assert!(answers(&all, &ids[..64]).iter().all(|a| a == "consumed"));
        assert_eq!(stored(&h, 64).status.state, S::Queued);
    }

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
        every_case_alone => alone;
        every_case_beside_others => together;
        nobody_else_learns_or_changes_anything => strangers;
        only_a_session_and_only_64 => refused;
    }
}
