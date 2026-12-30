//! Operator queue paging and work bounds on the SQLite store.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use std::time::Instant;
    use swarm_kernel_core::ids::{DeliveryId, IntentId, ProposalId, SessionId};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::vectors::{
        Verdict, authority_harness, load_all, run_with, vectors_dir,
    };

    const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRIVER: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const NODE: &str = "node_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;

    #[test]
    fn the_operator_list_vector_matches_sqlite() {
        let vector = load_all(&vectors_dir())
            .unwrap()
            .into_iter()
            .find(|vector| vector.id == "operator-approval-list")
            .unwrap();
        let observed = run_with::<SqliteStore>(&vector);
        assert_eq!(observed, Verdict::Passed);
    }

    fn fixture() -> Value {
        json!({
            "clock": {"now_utc_ms": NOW},
            "config": {"max_frame": 16_384},
            "policy": {
                "format": 2,
                "roles": [{"role_id": "worker", "grants": [{"capability": "team.message", "scope": "*"}]}],
                "members": [{"member_id": "m0", "role_id": "worker"}, {"member_id": "m1", "role_id": "worker"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}
            },
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "echo": {"kind": "operator", "id": OP, "scopes": [SWARM], "capabilities": ["ext.paseo"]},
                "other": {"kind": "operator", "id": "op_1123456789ABCDEFGHJKMNPQRS", "scopes": [SWARM]},
                "driver": {"kind": "driver", "id": DRIVER, "scopes": [SWARM], "operator": OP}
            },
            "passphrases": ["operator"]
        })
    }

    fn add_deliveries(f: &mut Value, count: u64, members: u64) {
        f["policy"]["members"] = json!(
            (0..members)
                .map(|i| { json!({"member_id": format!("m{i}"), "role_id": "worker"}) })
                .collect::<Vec<_>>()
        );
        f["sessions"] = json!(
            (0..members)
                .map(|i| {
                    json!({"session_id": SessionId::from_u128(u128::from(i.saturating_add(1))).to_string(),
            "member_id": format!("m{i}"), "driver_id": DRIVER, "epoch": 1})
                })
                .collect::<Vec<_>>()
        );
        let message_id = |seq| json!({"swarm_id": SWARM, "origin_node": NODE, "origin_seq": seq});
        f["messages"] = json!((1..=count).map(|seq| json!({
        "message_id": message_id(seq), "thread_id": "t1", "summary": "private summary",
        "body": "private body", "from_member_id": format!("m{}", seq.checked_rem(members).unwrap()),
        "to_member_id": format!("m{}", seq.saturating_add(1).checked_rem(members).unwrap()),
        "admitted_at_utc_ms": (NOW - 30_000).saturating_add(seq),
    })).collect::<Vec<_>>());
        f["deliveries"] = json!((1..=count).map(|seq| json!({
        "message_id": message_id(seq), "delivery_id": DeliveryId::from_u128(seq.into()).to_string(),
        "state": "uncertain", "outcome_unknown": true, "lease_open": false, "lease_epoch": 1,
        "lease_holder": "driver", "expires_at_utc_ms": NOW + 30_000,
    })).collect::<Vec<_>>());
    }

    #[test]
    fn cursors_stay_bound_while_paging_across_the_three_queues() {
        let mut f = fixture();
        add_deliveries(&mut f, 2, 2);
        let digest = format!("sha256:{}", "b".repeat(64));
        let proposal = |n: u128, expires| {
            json!({
                "proposal_id": ProposalId::from_u128(n).to_string(), "parent_member_id": "m0",
            "member_id": format!("new{n}"), "created_at_ms": NOW - 1, "expires_at_ms": expires,
            "launch_digest": digest, "prompt_digest": digest, "request_digest": digest,
            "replay_key": format!("p{n}"), "reasons": ["disabled"],
            })
        };
        f["proposals"] = json!([
            proposal(2, NOW + 50),
            proposal(1, NOW + 50),
            proposal(3, NOW)
        ]);
        let intent = |n: u128, state, origin| {
            json!({
                "intent_id": IntentId::from_u128(n).to_string(), "kind": "create", "origin": origin,
                "state": state, "member_id": "m0", "replay_key": format!("i{n}"),
            })
        };
        f["intents"] = json!([
            intent(1, "pending", "apply"),
            intent(2, "uncertain", "placement"),
            intent(3, "uncertain", "apply"),
        ]);
        let mut h = authority_harness::<SqliteStore>(&f).unwrap();
        let op = h.caller("operator").unwrap();
        let other = h.caller("other").unwrap();
        let echo = h.caller("echo").unwrap();
        let mut params = json!({"swarm_id": SWARM, "limit": 1});
        let expected = [
            (
                "member_proposal",
                "proposal_id",
                ProposalId::from_u128(1).to_string(),
            ),
            (
                "member_proposal",
                "proposal_id",
                ProposalId::from_u128(2).to_string(),
            ),
            ("intent", "intent_id", IntentId::from_u128(3).to_string()),
            (
                "delivery",
                "delivery_id",
                DeliveryId::from_u128(1).to_string(),
            ),
            (
                "delivery",
                "delivery_id",
                DeliveryId::from_u128(2).to_string(),
            ),
        ];
        for (n, (kind, field, id)) in expected.iter().enumerate() {
            let reply = h.call(&op, "approval.list", &params);
            let value = reply.ok().unwrap_or_else(|| panic!("{reply:?}"));
            assert_eq!(value["items"].as_array().unwrap().len(), 1);
            assert_eq!(value["items"][0]["kind"], *kind);
            assert_eq!(value["items"][0][field], id.as_str());
            assert_eq!(value["as_of_ms"], NOW);
            if n == 0 {
                let cursor = &value["next_cursor"];
                let stolen = json!({"swarm_id": SWARM, "limit": 1, "cursor": cursor});
                assert_eq!(
                    h.call(&other, "approval.list", &stolen).code(),
                    Some("invalid_params")
                );
                assert_eq!(
                    h.call(&echo, "approval.list", &stolen).code(),
                    Some("invalid_params")
                );
                assert_eq!(
                    h.call(
                        &op,
                        "approval.list",
                        &json!({"swarm_id": SWARM, "limit": 2, "cursor": cursor})
                    )
                    .code(),
                    Some("invalid_params")
                );
            }
            if n + 1 == expected.len() {
                assert!(value.get("next_cursor").is_none());
            } else {
                params["cursor"] = value["next_cursor"].clone();
            }
        }
        let with_echo = h.call(&echo, "approval.list", &json!({"swarm_id": SWARM}));
        let with_echo = with_echo.ok().unwrap();
        assert_eq!(
            with_echo["items"][2]["intent_id"],
            IntentId::from_u128(2).to_string()
        );
    }

    #[test]
    fn the_smallest_frame_pages_a_full_swarm_without_loading_message_bodies() {
        measure_full_swarm(16_384);
    }

    #[test]
    fn a_maximum_page_reads_only_a_bounded_part_of_the_full_swarm() {
        measure_full_swarm(1_048_576);
    }

    fn measure_full_swarm(frame: usize) {
        let mut f = fixture();
        f["config"]["max_frame"] = json!(frame);
        add_deliveries(&mut f, 4096, 16);
        let mut h = authority_harness::<SqliteStore>(&f).unwrap();
        let op = h.caller("operator").unwrap();
        let before = h.service.store().rows_read();
        let start = Instant::now();
        let response = h.call(
            &op,
            "approval.list",
            &json!({"swarm_id": SWARM, "limit": 200}),
        );
        let elapsed = start.elapsed();
        assert!(response.raw.len() <= frame);
        let raw = std::str::from_utf8(&response.raw).unwrap();
        assert!(!raw.contains("private summary") && !raw.contains("private body"));
        let page = response.ok().unwrap_or_else(|| panic!("{response:?}"));
        let rows = page["items"].as_array().unwrap();
        if frame == 16_384 {
            assert!(!rows.is_empty() && rows.len() < 200);
        } else {
            assert_eq!(rows.len(), 200);
        }
        assert!(page.get("next_cursor").is_some());
        assert!(
            h.service.store().rows_read().checked_sub(before).unwrap() <= 500,
            "{response:?}"
        );
        eprintln!(
            "approval.list at 4096 uncertain deliveries: {} items, {elapsed:?}",
            rows.len()
        );
    }
}
