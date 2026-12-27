//! K-EXPOSED, tests of the verifier (EXT-PASEO §14.10, SPEC §15.9, §15.16): the hand-back record
//! says of every delivery exactly what the kernel itself says after it, in `message.list`, and
//! what was really shown. For the whole table of stored deliveries and for random histories,
//! online and offline, on both stores and without Paseo.

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use serde_json::{Value, json};
    use swarm_kernel_core::delivery::DeliveryState as S;
    use swarm_kernel_core::ids::DeliveryId;
    use swarm_kernel_core::operator::{Grant, GrantId, GrantKind};
    use swarm_kernel_core::traits::{Clock, WallMs};
    use swarm_kernel_proto::canonical::request_digest_bytes;
    use swarm_kernel_proto::ext_paseo::handback::DOWNGRADE_METHOD;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_server::{OfflineCheck, OfflineRequest};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, NODE, Response, SWARM, offline_downgrade};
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
                "to_member_id": "bob", "thread_id": if n.is_multiple_of(3) { "u" } else { "t" }, "summary": "s", "body": format!("body {n}"),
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
                json!({"member_id": m, "role_id": role, "pool": "codex"})
            })
            .collect();
        let mut h = authority_harness::<St>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "alice",
                "roles": [{"role_id": "w",
                        "grants": [{"capability": "team.message", "scope": "*"}]},
                    {"role_id": "mute", "grants": []}],
                "members": members,
                "concurrency": {"pools": {"codex": 4}, "expiry_minutes": 30}},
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
        h.call(&c, method, p)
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

    /// Numbers that look random and are the same in every run.
    struct Dice(u64);

    impl Dice {
        fn roll(&mut self, sides: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            usize::try_from(self.0.checked_rem(u64::try_from(sides).unwrap()).unwrap()).unwrap()
        }
    }

    /// One call of the operator with the approval that it needs.
    fn approved<St: FixtureStore>(h: &mut Harness<St>, method: &str, p: &Value) -> Value {
        let digest = request_digest_bytes(method, p.as_object().unwrap()).unwrap();
        let at = h.clock.wall();
        let operation = p["operation_id"].as_str().unwrap();
        let grant = Grant {
            grant_id: GrantId::from_bytes([7; 32]),
            principal: OP.parse().unwrap(),
            node: h.node,
            instance: h.service.config().kernel_instance.unwrap(),
            kind: GrantKind::Operation,
            method: method.into(),
            swarm: Some(h.swarm),
            operation_id: Some(operation.parse().unwrap()),
            request_digest: Some(digest),
            facts_digest: Some(h.facts_digest(method, p)),
            issued_at: at,
            expires_at: WallMs(at.0.wrapping_add(300_000)),
            consumed_at: None,
        };
        h.service.store_mut().seed_grant(&grant).unwrap();
        ok(&operator(h, method, p))
    }

    fn operator<St: FixtureStore>(h: &mut Harness<St>, method: &str, p: &Value) -> Response {
        let c = h.caller("operator").unwrap().on(ConnectionId(3));
        h.call(&c.with_extension(true), method, p)
    }

    /// Every page of a list of the operator.
    fn pages<St: FixtureStore>(
        h: &mut Harness<St>,
        method: &str,
        p: &Value,
        items: &str,
    ) -> Vec<Value> {
        let mut p = p.clone();
        let mut all = Vec::new();
        loop {
            let r = ok(&operator(h, method, &p));
            let page = r[items].as_array();
            all.extend(
                page.unwrap_or_else(|| panic!("{method}: {r}"))
                    .iter()
                    .cloned(),
            );
            let Some(next) = r.get("next_cursor") else {
                return all;
            };
            p["cursor"] = next.clone();
        }
    }

    fn begin<St: FixtureStore>(h: &mut Harness<St>) -> Value {
        let p = json!({"swarm_id": SWARM, "operation_id": "begin", "to": "native",
            "native_mode": "off", "expected_mode_revision": 1, "expected_policy_revision": 1,
            "drain_timeout_ms": 60_000, "host": {"control_revision": 1, "worker_ref": "w",
                "barrier": {"closed_at_ms": h.clock.wall().0, "workers_quiesced": true}}});
        approved(h, "paseo.swarm.mode.begin", &p)["transition_id"].clone()
    }

    fn commit<St: FixtureStore>(h: &mut Harness<St>, transition: &Value) -> Vec<Value> {
        h.clock.advance(61_000);
        h.tick().unwrap();
        let p = json!({"operation_id": "commit", "transition_id": transition});
        let done = ok(&operator(h, "paseo.swarm.mode.commit", &p));
        let p =
            json!({"swarm_id": SWARM, "handback_id": done["handback_id"], "part": "deliveries"});
        pages(h, "paseo.swarm.handback.get", &p, "deliveries")
    }

    fn downgraded<St: FixtureStore>(h: &mut Harness<St>) -> Vec<Value> {
        let at = ok(&operator(
            h,
            "paseo.swarm.mode.get",
            &json!({"swarm_id": SWARM}),
        ));
        let p = json!({"swarm_id": SWARM, "operation_id": "down", "native_mode": "off",
            "expected_mode_revision": 1, "expected_policy_revision": at["policy_revision"],
            "expected_lineage_revision": at["lineage_revision"],
            "expected_placement_revision": at["record"]["placement_revision"],
            "expected_driver_epoch": at["record"]["driver_epoch"]});
        let digest = request_digest_bytes(DOWNGRADE_METHOD, p.as_object().unwrap());
        let request = OfflineRequest {
            operator: OP.parse().unwrap(),
            params: serde_json::from_value(p).unwrap(),
            request_digest: digest.unwrap(),
        };
        let OfflineCheck::Proceed { operator_epoch } = h.service.offline_check(&request).unwrap()
        else {
            panic!("a replay");
        };
        let done = offline_downgrade(&mut h.service, &request, operator_epoch).unwrap();
        let done = serde_json::to_value(done).unwrap();
        done["handback"]["deliveries"].as_array().unwrap().clone()
    }

    /// The record names every open delivery once, and says of each what `message.list` says of it
    /// afterwards. `open` are the messages that were open when the hand-back began, `seen` those
    /// that somebody had been shown or handed. Counts what it met.
    fn check<St: FixtureStore>(
        h: &mut Harness<St>,
        record: &[Value],
        open: &BTreeSet<usize>,
        seen: &BTreeSet<usize>,
        met: &mut BTreeMap<(String, bool), usize>,
        what: &str,
    ) {
        let listed = pages(h, "message.list", &json!({"swarm_id": SWARM}), "messages");
        let listed: BTreeMap<u64, &Value> = listed
            .iter()
            .map(|m| {
                (
                    m["message_id"]["origin_seq"].as_u64().unwrap(),
                    &m["delivery"],
                )
            })
            .collect();
        let mut named = BTreeSet::new();
        for item in record {
            let seq = item["message_id"]["origin_seq"].as_u64().unwrap();
            let n = usize::try_from(seq.wrapping_sub(1)).unwrap();
            assert!(named.insert(n), "{what}: {item} is there twice");
            let d = listed[&seq];
            assert_eq!(item["state"]["after"], d["state"], "{what}: {item} {d}");
            assert_eq!(
                item["outcome_unknown"], d["outcome_unknown"],
                "{what}: {item} {d}"
            );
            assert_eq!(item.get("exposed"), d.get("exposed"), "{what}: {item} {d}");
            let after = item["state"]["after"].as_str().unwrap();
            let says = matches!(after, "queued" | "expired" | "failed") && seen.contains(&n);
            assert_eq!(
                item.get("exposed"),
                says.then_some(&json!(true)),
                "{what}: {item}"
            );
            let count = met.entry((after.to_owned(), says)).or_default();
            *count = count.wrapping_add(1);
        }
        assert_eq!(&named, open, "{what}");
    }

    fn is_open(state: S) -> bool {
        matches!(state, S::Queued | S::Dispatching | S::Uncertain)
    }

    /// Those of `n` messages for which `of` holds, as the store has them.
    fn which<St: FixtureStore>(
        h: &Harness<St>,
        n: usize,
        of: impl Fn(S, bool) -> bool,
    ) -> BTreeSet<usize> {
        (0..n)
            .filter(|i| {
                let d = h.service.store().delivery(&dlv(*i)).unwrap().unwrap();
                of(d.status.state, d.exposed)
            })
            .collect()
    }

    /// Every delivery that a kernel can have stored.
    fn table<St: FixtureStore>() {
        for online in [true, false] {
            let cases: Vec<Case> = cases().into_iter().filter(|c| c.left == 1).collect();
            let mut h = harness::<St>(&cases);
            let open = which(&h, cases.len(), |s, _| is_open(s));
            let record = if online {
                let transition = begin(&mut h);
                commit(&mut h, &transition)
            } else {
                downgraded(&mut h)
            };
            let seen = (0..cases.len()).filter(|n| cases[*n].exposed).collect();
            let mut met = BTreeMap::new();
            check(
                &mut h,
                &record,
                &open,
                &seen,
                &mut met,
                &format!("online {online}"),
            );
            for exposed in [true, false] {
                assert!(
                    met.contains_key(&("expired".to_owned(), exposed)),
                    "{met:?}"
                );
            }
        }
    }

    /// Random histories: bob lists, acknowledges, his driver leases and reports, and time goes
    /// by, before the hand-back and, online, while it drains.
    fn histories<St: FixtureStore>() {
        let mut met = BTreeMap::new();
        for seed in 1..=40_u64 {
            let online = seed % 4 != 0;
            let mut dice = Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let cases: Vec<Case> = (0..10)
                .map(|_| Case {
                    state: S::Queued,
                    unknown: false,
                    exposed: false,
                    stranded: false,
                    left: [20_000, 50_000, 900_000, 900_000][dice.roll(4)],
                    authorized: true,
                })
                .collect();
            let mut h = harness::<St>(&cases);
            let (bob, _) = agent(&mut h, "bob");
            let mut leased: Vec<(String, u64)> = Vec::new();
            let mut seen = BTreeSet::new();
            let mut transition = None;
            let mut open = BTreeSet::new();
            for step in 0..24 {
                if step == 12 && online {
                    open = which(&h, 10, |s, _| is_open(s));
                    transition = Some(begin(&mut h));
                }
                match dice.roll(6) {
                    0 => {
                        let thread = ["t", "u"][dice.roll(2)];
                        let p = json!({"limit": 1, "thread_id": thread});
                        let r = h.call(&bob, "message.inbox", &p);
                        for i in ok(&r)["items"].as_array().unwrap() {
                            let seq = i["message"]["message_id"]["origin_seq"].as_u64().unwrap();
                            seen.insert(usize::try_from(seq.wrapping_sub(1)).unwrap());
                        }
                    }
                    1 => {
                        let p = json!({"message_ids": [message(dice.roll(10))]});
                        ok(&h.call(&bob, "message.ack", &p));
                    }
                    2 | 3 => {
                        let r = ok(&call(&mut h, "driver", "driver.lease", &json!({"max": 1})));
                        for l in r["leases"].as_array().unwrap() {
                            let id = l["delivery_id"].as_str().unwrap();
                            seen.extend((0..10).filter(|n| dlv(*n).to_string() == id));
                            leased.push((id.to_owned(), l["lease_epoch"].as_u64().unwrap()));
                        }
                    }
                    4 if !leased.is_empty() => {
                        let (id, epoch) = leased.remove(dice.roll(leased.len()));
                        let outcome = [
                            json!({"kind": "handed_off"}),
                            json!({"kind": "refused", "retryable": true, "reason": "r"}),
                            json!({"kind": "refused", "retryable": false, "reason": "r"}),
                            json!({"kind": "uncertain", "reason": "r"}),
                        ][dice.roll(4)]
                        .clone();
                        let p =
                            json!({"delivery_id": id, "lease_epoch": epoch, "outcome": outcome});
                        call(&mut h, "driver", "driver.report", &p);
                        let p = json!({"sessions": [{"state": "idle",
                            "session": {"session_id": session("bob"), "epoch": 1}}]});
                        ok(&call(&mut h, "driver", "driver.occupancy", &p));
                    }
                    _ => {
                        h.clock.advance([100, 4_000][dice.roll(2)]);
                        h.tick().unwrap();
                    }
                }
            }
            let record = if let Some(transition) = &transition {
                commit(&mut h, transition)
            } else {
                open = which(&h, 10, |s, _| is_open(s));
                downgraded(&mut h)
            };
            check(
                &mut h,
                &record,
                &open,
                &seen,
                &mut met,
                &format!("seed {seed}"),
            );
        }
        for (state, exposed) in [
            ("expired", true),
            ("expired", false),
            ("failed", true),
            ("uncertain", false),
        ] {
            let n = met
                .get(&(state.to_owned(), exposed))
                .copied()
                .unwrap_or_default();
            assert!(n >= 5, "{state} {exposed}: {met:?}");
        }
    }

    #[test]
    fn the_record_agrees_with_the_list_for_every_delivery() {
        table::<MemoryStore>();
        table::<SqliteStore>();
    }

    #[test]
    fn the_record_names_what_was_shown_in_random_histories() {
        histories::<MemoryStore>();
        histories::<SqliteStore>();
    }
}
