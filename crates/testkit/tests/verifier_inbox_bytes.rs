//! `max_bytes` of `message.inbox` (SPEC §15.9) from the text alone (H2 P0, verifier): the
//! reader changes `max_bytes` and `limit` from page to page, over messages of every state,
//! with `thread_id` and a small `max_frame`. The lengths of the items come from the
//! bytes that a second, equal kernel answers. On both stores, without Paseo.

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)] // small numbers of the test itself
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_core::ids::DeliveryId;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, NODE, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const SESSION: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const FRAME: usize = 16_384;

    /// Small and repeatable: the test wants variety, not good numbers.
    struct Numbers(u64);

    impl Numbers {
        fn below(&mut self, n: usize) -> usize {
            self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005);
            self.0 = self.0.wrapping_add(1_442_695_040_888_963_407);
            usize::try_from(self.0 >> 33).unwrap() % n
        }
        fn of<T: Copy>(&mut self, all: &[T]) -> T {
            all[self.below(all.len())]
        }
    }

    /// What a message is to the reader.
    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Kind {
        /// Listed, in this state.
        Listed(&'static str),
        /// Not listed: over, not its time any more, or of a sender without the right.
        Over(&'static str),
        Late,
        Lost,
        /// Never listed under the small `max_frame`.
        Huge,
    }

    const KINDS: [Kind; 12] = [
        Kind::Listed("queued"),
        Kind::Listed("queued"),
        Kind::Listed("queued"),
        Kind::Listed("queued"),
        Kind::Listed("dispatching"),
        Kind::Listed("handed_off"),
        Kind::Listed("uncertain"),
        Kind::Over("consumed"),
        Kind::Over("expired"),
        Kind::Late,
        Kind::Lost,
        Kind::Huge,
    ];

    #[derive(Clone, Debug)]
    struct Message {
        kind: Kind,
        thread: &'static str,
        body: String,
    }

    fn delivery(n: usize) -> DeliveryId {
        DeliveryId::from_u128(n as u128)
    }

    fn mailbox(r: &mut Numbers) -> Vec<Message> {
        let pieces = ["b", "\"", "\\", "\n", "\u{1}", "é", "\u{1f600}", "\u{200b}"];
        let count = 6 + r.below(8);
        let mut all = Vec::new();
        for _ in 0..count {
            let kind = r.of(&KINDS);
            let long = match kind {
                Kind::Huge => 17_000,
                // Up to six bytes for each in the encoding: always below the frame.
                _ => r.of(&[1, 3, 40, 900, 2_000, 2_400]),
            };
            let piece = r.of(&pieces);
            all.push(Message {
                kind,
                thread: r.of(&["t", "t", "u"]),
                body: piece.repeat(long),
            });
        }
        all
    }

    fn kernel<S: FixtureStore>(all: &[Message]) -> (Harness<S>, Caller) {
        let id = |n: usize| json!({"swarm_id": SWARM, "origin_node": NODE, "origin_seq": n});
        let mut messages = Vec::new();
        let mut deliveries = Vec::new();
        for (n, m) in (1..).zip(all) {
            // `eve` may write to nobody.
            let from = if m.kind == Kind::Lost { "eve" } else { "alice" };
            messages.push(json!({"message_id": id(n), "from_member_id": from,
                "to_member_id": "bob", "thread_id": m.thread, "summary": "s",
                "body": m.body, "admitted_at_utc_ms": NOW - 10_000}));
            let state = match m.kind {
                Kind::Listed(s) | Kind::Over(s) => s,
                Kind::Late | Kind::Lost | Kind::Huge => "queued",
            };
            let until = if m.kind == Kind::Late {
                NOW
            } else {
                NOW + 3_600_000
            };
            let leased = state != "queued";
            deliveries.push(json!({"message_id": id(n),
                "delivery_id": delivery(n).to_string(), "state": state,
                "lease_epoch": u8::from(leased), "lease_open": state == "dispatching",
                "expires_at_utc_ms": until}));
        }
        let fixture = json!({
            "clock": {"now_utc_ms": NOW},
            "config": {"max_frame": FRAME},
            "policy": {"format": 2, "orchestrator_member_id": "alice",
                "roles": [{"role_id": "w",
                    "grants": [{"capability": "team.message", "scope": "*"}]},
                    {"role_id": "mute", "grants": []}],
                "members": [{"member_id": "alice", "role_id": "w"},
                    {"member_id": "bob", "role_id": "w"},
                    {"member_id": "eve", "role_id": "mute"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": [{"session_id": SESSION, "member_id": "bob", "driver_id": DRV,
                "epoch": 1}],
            "messages": messages, "deliveries": deliveries, "grants": []
        });
        let mut h = authority_harness::<S>(&fixture).unwrap();
        let driver = h.caller("driver").unwrap().on(ConnectionId(1));
        let attach = json!({"swarm_id": SWARM, "worker_generation": 1,
            "binding_kinds": ["paseo"], "operation_id": "attach"});
        assert!(h.call(&driver, "driver.attach", &attach).ok().is_some());
        let issue = json!({"swarm_id": SWARM, "ceiling": [],
            "session": {"session_id": SESSION, "epoch": 1}});
        let issued = h.call(&driver, "session.credential.issue", &issue);
        let credential = issued.ok().unwrap()["credential_id"].as_str().unwrap();
        let credential = credential.parse().unwrap();
        let mut bob = Caller::session(credential, SWARM.parse().unwrap()).on(ConnectionId(9));
        bob.credential_epoch = Some(1);
        (h, bob)
    }

    /// One answer: the number and the length of each item, the length of `items` and of the
    /// whole answer in the bytes of the kernel, and the cursor.
    struct Page {
        items: Vec<(usize, usize)>,
        array: usize,
        frame: usize,
        next: Option<Value>,
    }

    fn read<S: FixtureStore>(h: &mut Harness<S>, who: &Caller, p: &Value) -> Page {
        let r = h.call(who, "message.inbox", p);
        let raw = String::from_utf8(r.raw.clone()).unwrap();
        let answer: Value = serde_json::from_str(&raw).unwrap();
        let result = answer.get("result").unwrap_or_else(|| panic!("{p}: {raw}"));
        let in_answer = |v: &Value| {
            let text = v.to_string();
            assert!(raw.contains(&text), "another encoding");
            text.len()
        };
        let number = |i: &Value| i["message"]["message_id"]["origin_seq"].as_u64().unwrap();
        Page {
            items: (result["items"].as_array().unwrap().iter())
                .map(|i| (usize::try_from(number(i)).unwrap(), in_answer(i)))
                .collect(),
            array: in_answer(&result["items"]),
            frame: raw.len(),
            next: result.get("next_cursor").cloned(),
        }
    }

    fn exposed<S: FixtureStore>(h: &Harness<S>, n: usize) -> bool {
        let d = h.service.store().delivery(&delivery(n)).unwrap();
        d.unwrap().exposed
    }

    /// The items that the reader may get, with the length of each before and after it was
    /// listed for the first time.
    fn lengths<S: FixtureStore>(all: &[Message], thread: Option<&str>) -> Vec<(usize, [usize; 2])> {
        let (mut twin, who) = kernel::<S>(all);
        let mut one_by_one = || {
            let mut p = json!({"limit": 1});
            if let Some(t) = thread {
                p["thread_id"] = json!(t);
            }
            let mut found = Vec::new();
            loop {
                let page = read(&mut twin, &who, &p);
                found.extend(page.items);
                match page.next {
                    Some(c) => p["cursor"] = c,
                    None => return found,
                }
            }
        };
        let (first, again) = (one_by_one(), one_by_one());
        let numbers = |of: &[(usize, usize)]| of.iter().map(|i| i.0).collect::<Vec<_>>();
        assert_eq!(numbers(&first), numbers(&again));
        let want: Vec<usize> = (1..)
            .zip(all)
            .filter(|(_, m)| matches!(m.kind, Kind::Listed(_)))
            .filter(|(_, m)| thread.is_none_or(|t| t == m.thread))
            .map(|(n, _)| n)
            .collect();
        assert_eq!(numbers(&first), want);
        let both = first.iter().zip(&again);
        both.map(|(a, b)| (a.0, [a.1, b.1])).collect()
    }

    /// How often each thing that ends a page was met.
    #[derive(Default, Debug)]
    struct Met {
        exact: usize,
        by_bytes: usize,
        alone: usize,
        by_limit: usize,
        by_frame: usize,
    }

    fn one_reader<S: FixtureStore>(r: &mut Numbers, met: &mut Met) {
        let all = mailbox(r);
        let thread = r.of(&[None, None, Some("t"), Some("u")]);
        let lengths = lengths::<S>(&all, thread);
        let (mut h, who) = kernel::<S>(&all);
        let mut seen: Vec<usize> = Vec::new();
        for round in 0..2 {
            let mut rest = lengths.as_slice();
            let mut p = json!({});
            if let Some(t) = thread {
                p["thread_id"] = json!(t);
            }
            loop {
                // A cursor stays valid when either bound changes.
                let limit = r.of(&[None, None, None, Some(1), Some(2), Some(3)]);
                p.as_object_mut().unwrap().remove("limit");
                if let Some(l) = limit {
                    p["limit"] = json!(l);
                }
                // At the length of the next few items, one less or one more, or anything.
                let run: Vec<usize> = (rest.iter().take(1 + r.below(4)))
                    .map(|i| i.1[round])
                    .collect();
                let exact = run.iter().sum::<usize>() + run.len().saturating_sub(1) + 2;
                let max = match r.below(7) {
                    0 | 6 => None,
                    1 => Some(1 + r.below(20_000)),
                    2 => Some(exact - 1),
                    3 => Some(exact + 1),
                    _ => Some(exact),
                };
                p.as_object_mut().unwrap().remove("max_bytes");
                if let Some(max) = max {
                    p["max_bytes"] = json!(max);
                }
                let page = read(&mut h, &who, &p);

                // The next items in their order, none left out.
                let count = page.items.len();
                assert!(count <= rest.len(), "{p}");
                assert!(limit.is_none_or(|limit| count <= limit), "{p}");
                let (now, later) = rest.split_at(count);
                let want: Vec<(usize, usize)> = now.iter().map(|i| (i.0, i.1[round])).collect();
                assert_eq!(page.items, want, "{p}");
                // The array to the byte: the items, a comma between two, two brackets.
                let array = |items: &[usize]| {
                    items.iter().sum::<usize>() + items.len().saturating_sub(1) + 2
                };
                let mut sizes: Vec<usize> = want.iter().map(|i| i.1).collect();
                assert_eq!(page.array, array(&sizes), "{p}");
                assert!(page.frame <= FRAME, "{p}");
                if let Some(max) = max {
                    // One item may be longer, and nothing is shorter than an empty array.
                    assert!(page.array <= max || count <= 1, "{p}: {}", page.array);
                    met.exact += usize::from(page.array == max && count > 1);
                    met.alone += usize::from(page.array > max && count == 1);
                }
                // `next_cursor` exactly when something is left, and at least one item then.
                assert_eq!(page.next.is_some(), !later.is_empty(), "{p}");
                assert!(count > 0 || rest.is_empty(), "{p}");
                // Only a bound ends a page.
                if let Some(next) = later.first() {
                    sizes.push(next.1[round]);
                    let bytes = max.is_some_and(|max| array(&sizes) > max);
                    let limited = limit == Some(count);
                    // The kernel keeps some room for the longest envelope and cursor.
                    let framed = page.frame + next.1[round] + 1 + 600 > FRAME;
                    assert!(bytes || limited || framed, "{p}: the next one fitted");
                    met.by_bytes += usize::from(bytes && !limited && !framed);
                    met.by_limit += usize::from(limited && !bytes && !framed);
                    met.by_frame += usize::from(framed && !bytes && !limited);
                }
                // The marks are those of the pages, at every moment. A delivery that was
                // leased may have one from before, so only the queued ones count.
                seen.extend(want.iter().map(|i| i.0));
                for (n, m) in (1..).zip(&all) {
                    let queued = m.kind == Kind::Listed("queued");
                    if queued || !matches!(m.kind, Kind::Listed(_) | Kind::Over(_)) {
                        assert_eq!(exposed(&h, n), seen.contains(&n), "{p}: {n} {:?}", m.kind);
                    }
                }
                rest = later;
                match page.next {
                    Some(c) => p["cursor"] = c,
                    None => break,
                }
            }
            assert!(rest.is_empty());
        }
    }

    fn readers<S: FixtureStore>() {
        let mut met = Met::default();
        let mut r = Numbers(15_09);
        for _ in 0..80 {
            one_reader::<S>(&mut r, &mut met);
        }
        // The run says something only if each bound ended pages by itself.
        let enough = [
            met.exact,
            met.by_bytes,
            met.alone,
            met.by_limit,
            met.by_frame,
        ];
        assert!(enough.iter().all(|n| *n >= 10), "{met:?}");
        println!("{met:?}");
    }

    #[test]
    fn a_reader_that_changes_the_bound_gets_all_sqlite() {
        readers::<SqliteStore>();
    }

    #[test]
    fn a_reader_that_changes_the_bound_gets_all_memory() {
        readers::<MemoryStore>();
    }
}
