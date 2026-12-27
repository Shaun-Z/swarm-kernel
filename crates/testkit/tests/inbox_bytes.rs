//! `max_bytes` of `message.inbox` (SPEC §15.9): how much text a page may hold. On both
//! stores and without Paseo.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_core::ids::DeliveryId;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, NODE, Response, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const SESSION: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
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
        every_bound_lists_each_message_once => bounds;
        a_large_message_is_never_skipped => large;
        only_the_page_is_exposed => exposed;
        a_cursor_outlives_a_change_of_the_bound => cursors;
        the_other_bounds_still_hold => others;
        a_bound_outside_the_schema_changes_nothing => shapes;
    }

    fn id(n: usize) -> DeliveryId {
        DeliveryId::from_u128(n as u128)
    }

    /// Queued messages to bob, one for each body, in the threads `t` and `u` by turns.
    fn harness<S: FixtureStore>(bodies: &[String], max_frame: Option<u64>) -> (Harness<S>, Caller) {
        let message = |n: usize| json!({"swarm_id": SWARM, "origin_node": NODE, "origin_seq": n});
        let numbered = || (1..).zip(bodies);
        let messages: Vec<Value> = numbered()
            .map(|(n, body)| {
                json!({"message_id": message(n), "from_member_id": "alice", "to_member_id": "bob",
                    "thread_id": if n % 2 == 1 { "t" } else { "u" }, "summary": "s", "body": body,
                    "admitted_at_utc_ms": NOW})
            })
            .collect();
        let deliveries: Vec<Value> = numbered()
            .map(|(n, _)| {
                json!({"message_id": message(n), "delivery_id": id(n).to_string(),
                    "state": "queued", "lease_epoch": 0, "lease_open": false,
                    "expires_at_utc_ms": NOW + 3_600_000})
            })
            .collect();
        let mut f = json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 2, "orchestrator_member_id": "alice",
                "roles": [{"role_id": "w",
                    "grants": [{"capability": "team.message", "scope": "*"}]}],
                "members": [{"member_id": "alice", "role_id": "w"},
                    {"member_id": "bob", "role_id": "w"}],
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
        if let Some(n) = max_frame {
            f["config"] = json!({"max_frame": n});
        }
        let mut h = authority_harness::<S>(&f).unwrap();
        let driver = h.caller("driver").unwrap().on(ConnectionId(1));
        let p = json!({"swarm_id": SWARM, "worker_generation": 1, "binding_kinds": ["paseo"],
            "operation_id": "attach"});
        ok(&h.call(&driver, "driver.attach", &p));
        let p = json!({"swarm_id": SWARM, "ceiling": [],
            "session": {"session_id": SESSION, "epoch": 1}});
        let issued = ok(&h.call(&driver, "session.credential.issue", &p));
        let credential = issued["credential_id"].as_str().unwrap().parse().unwrap();
        let mut bob = Caller::session(credential, SWARM.parse().unwrap()).on(ConnectionId(9));
        bob.credential_epoch = Some(1);
        (h, bob)
    }

    #[track_caller]
    fn ok(r: &Response) -> Value {
        let result = r.ok();
        assert!(result.is_some(), "{}", String::from_utf8_lossy(&r.raw));
        Value::Object(result.unwrap().clone())
    }

    /// A page as a client sees it: the length of `items` in the bytes that came, the
    /// messages, and the cursor.
    struct Page {
        items: usize,
        numbers: Vec<usize>,
        next: Option<Value>,
    }

    #[track_caller]
    fn page<S: FixtureStore>(h: &mut Harness<S>, who: &Caller, p: &Value) -> Page {
        let r = h.call(who, "message.inbox", p);
        let result = ok(&r);
        let items = &result["items"];
        // The kernel's own bytes, not another encoding of the same value.
        let encoded = serde_json::to_vec(items).unwrap();
        assert!(r.raw.windows(encoded.len()).any(|w| w == encoded));
        let number = |i: &Value| i["message"]["message_id"]["origin_seq"].as_u64().unwrap();
        Page {
            items: encoded.len(),
            numbers: items
                .as_array()
                .unwrap()
                .iter()
                .map(|i| usize::try_from(number(i)).unwrap())
                .collect(),
            next: result.get("next_cursor").cloned(),
        }
    }

    /// Every page of `p`, from the first to the last.
    fn pages<S: FixtureStore>(h: &mut Harness<S>, who: &Caller, p: &Value) -> Vec<Page> {
        let mut p = p.clone();
        let mut all: Vec<Page> = Vec::new();
        loop {
            let one = page(h, who, &p);
            let next = one.next.clone();
            all.push(one);
            assert!(all.len() < 100);
            match next {
                Some(c) => p["cursor"] = c,
                None => return all,
            }
        }
    }

    fn exposed_now<S: FixtureStore>(h: &Harness<S>, count: usize) -> Vec<usize> {
        let exposed = |n: &usize| {
            let d = h.service.store().delivery(&id(*n)).unwrap();
            d.unwrap().exposed
        };
        (1..=count).filter(exposed).collect()
    }

    /// Bodies whose encoding is longer than their text, and of different lengths.
    fn mixed() -> Vec<String> {
        ["b", "\"\\\n", "é\u{1f600}", "zz", "\u{200b}\t"]
            .iter()
            .map(|s| (*s).to_owned())
            .collect()
    }

    /// Whatever the bound is, the pages hold each message once and in order, and each page
    /// holds as many as fit: the bound is that of the encoded `items`, to the byte.
    fn bounds<S: FixtureStore>() {
        let bodies = mixed();
        let (mut h, who) = harness::<S>(&bodies, None);
        let count = bodies.len();
        // The first listing exposes them. From then on each says so and keeps its length.
        page(&mut h, &who, &json!({}));
        let whole = page(&mut h, &who, &json!({}));
        assert_eq!(whole.numbers, (1..=count).collect::<Vec<_>>());
        // The length of `items` for a run of messages, as a client measures it: two brackets,
        // and a comma between two items.
        let single: Vec<usize> = pages(&mut h, &who, &json!({"limit": 1}))
            .iter()
            .map(|p| p.items.checked_sub(2).unwrap())
            .collect();
        let len = |run: &[usize]| {
            let commas = run.len().saturating_sub(1);
            run.iter()
                .sum::<usize>()
                .saturating_add(commas)
                .saturating_add(2)
        };
        assert_eq!(len(&single), whole.items);
        // Only at the length of a run of messages can the pages change.
        let mut bounds = vec![1];
        for from in 0..count {
            for run in (from..count).map(|to| &single[from..=to]) {
                let at = len(run);
                bounds.extend([at.saturating_sub(1), at, at.saturating_add(1)]);
            }
        }
        for max in bounds {
            let all = pages(&mut h, &who, &json!({"max_bytes": max}));
            let numbers: Vec<usize> = all.iter().flat_map(|p| p.numbers.clone()).collect();
            assert_eq!(numbers, whole.numbers, "{max}");
            let mut rest = single.as_slice();
            for one in &all {
                let (page, after) = rest.split_at(one.numbers.len());
                assert_eq!(one.items, len(page));
                assert!(one.items <= max || page.len() == 1, "{max}: {}", one.items);
                if let Some(next) = after.first() {
                    let more = [page, &[*next]].concat();
                    assert!(len(&more) > max, "{max}: the next one fitted");
                }
                assert_eq!(one.next.is_some(), !after.is_empty());
                rest = after;
            }
        }
    }

    /// SPEC §15.9: an item above the bound comes alone, wherever it stands.
    fn large<S: FixtureStore>() {
        for at in 0..3 {
            let mut bodies = vec!["b".to_owned(); 3];
            bodies[at] = "x".repeat(5_000);
            let (mut h, who) = harness::<S>(&bodies, None);
            let all = pages(&mut h, &who, &json!({"max_bytes": 2_000}));
            let numbers: Vec<Vec<usize>> = all.iter().map(|p| p.numbers.clone()).collect();
            let want = [
                vec![vec![1], vec![2, 3]],
                vec![vec![1], vec![2], vec![3]],
                vec![vec![1, 2], vec![3]],
            ];
            assert_eq!(numbers, want[at]);
            assert_eq!(all.iter().filter(|p| p.items > 5_000).count(), 1);
        }
    }

    fn exposed<S: FixtureStore>() {
        let bodies = vec!["b".to_owned(); 4];
        let (mut h, who) = harness::<S>(&bodies, None);
        // Two fit, measured on a twin: a message that was listed before says so, and is longer.
        let (mut twin, bob) = harness::<S>(&bodies, None);
        let two = page(&mut twin, &bob, &json!({"limit": 2})).items;
        let (mut twin, bob) = harness::<S>(&bodies, None);
        let less = page(
            &mut twin,
            &bob,
            &json!({"max_bytes": two.saturating_sub(1)}),
        );
        assert_eq!((less.numbers, exposed_now(&twin, 4)), (vec![1], vec![1]));
        let mut p = json!({"max_bytes": two});
        let first = page(&mut h, &who, &p);
        assert_eq!(first.numbers, [1, 2]);
        assert_eq!(exposed_now(&h, 4), [1, 2]);
        p["cursor"] = first.next.unwrap();
        assert_eq!(page(&mut h, &who, &p).numbers, [3, 4]);
        assert_eq!(exposed_now(&h, 4), [1, 2, 3, 4]);
    }

    fn cursors<S: FixtureStore>() {
        let (mut h, who) = harness::<S>(&vec!["b".to_owned(); 5], None);
        let first = page(&mut h, &who, &json!({"max_bytes": 1}));
        assert_eq!(first.numbers, [1]);
        let at = first.next.unwrap();
        for (p, want) in [
            (json!({"max_bytes": 1, "cursor": at}), vec![2]),
            (
                json!({"max_bytes": 100_000, "cursor": at}),
                vec![2, 3, 4, 5],
            ),
            (json!({"cursor": at}), vec![2, 3, 4, 5]),
        ] {
            assert_eq!(page(&mut h, &who, &p).numbers, want, "{p}");
        }
        // One from a call without a bound goes on with one.
        let at = page(&mut h, &who, &json!({"limit": 2})).next.unwrap();
        let p = json!({"limit": 2, "max_bytes": 1, "cursor": at});
        assert_eq!(page(&mut h, &who, &p).numbers, [3]);
        // `limit` can change too. The thread is still part of it.
        let p = json!({"max_bytes": 1, "cursor": at});
        assert_eq!(page(&mut h, &who, &p).numbers, [3]);
        let p = json!({"limit": 2, "max_bytes": 1, "thread_id": "t", "cursor": at});
        let r = h.call(&who, "message.inbox", &p);
        assert_eq!(r.code(), Some("invalid_params"), "{p}");
    }

    /// With `limit`, a thread and `max_frame`, each for itself.
    fn others<S: FixtureStore>() {
        let of = |all: Vec<Page>| all.into_iter().map(|p| p.numbers).collect::<Vec<_>>();
        let (mut h, who) = harness::<S>(&vec!["b".to_owned(); 5], None);
        let p = json!({"limit": 2, "max_bytes": 100_000});
        assert_eq!(
            of(pages(&mut h, &who, &p)),
            [vec![1, 2], vec![3, 4], vec![5]]
        );
        let p = json!({"thread_id": "t", "max_bytes": 1});
        assert_eq!(of(pages(&mut h, &who, &p)), [[1], [3], [5]]);

        // 1 and 4 can never be shown under this `max_frame`: they are skipped, unmarked,
        // whatever the request allows. The others still end pages at the frame.
        let (over, half) = ("x".repeat(17_000), "x".repeat(7_000));
        let bodies = [over.clone(), half.clone(), half.clone(), over, half];
        let (mut h, who) = harness::<S>(&bodies, Some(16_384));
        for max in [1_000_000, 9_007_199_254_740_991_u64] {
            let all = of(pages(&mut h, &who, &json!({"max_bytes": max})));
            assert_eq!(all, [vec![2, 3], vec![5]]);
        }
        assert_eq!(
            of(pages(&mut h, &who, &json!({"max_bytes": 1}))),
            [[2], [3], [5]]
        );
        assert_eq!(exposed_now(&h, 5), [2, 3, 5]);
    }

    fn shapes<S: FixtureStore>() {
        let (mut h, who) = harness::<S>(&vec!["b".to_owned(); 2], None);
        for bad in [json!(0), json!(-1), json!(1.5), json!("1"), json!(null)] {
            let r = h.call(&who, "message.inbox", &json!({"max_bytes": bad}));
            assert_eq!(r.code(), Some("invalid_params"), "{bad}");
        }
        // No frame has a number above 2^53 - 1 (SPEC §4).
        let r = h.call(
            &who,
            "message.inbox",
            &json!({"max_bytes": 9_007_199_254_740_992_u64}),
        );
        assert_eq!(r.code(), Some("protocol_error"));
        assert!(exposed_now(&h, 2).is_empty());
        // Only the inbox has it.
        let p = json!({"swarm_id": SWARM, "max_bytes": 1});
        assert_eq!(
            h.call(&who, "message.list", &p).code(),
            Some("invalid_params")
        );
    }
}
