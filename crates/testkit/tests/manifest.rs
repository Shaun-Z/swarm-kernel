//! P3-17: `swarm.mode.manifest` (SPEC §14.9; design note
//! `docs/phase3-manifest-read.md`) through the phase-3 step runner, on both store
//! backends: pages of an open `to: native` manifest reproduce begin's digest while
//! item states change, the largest manifest reads in 23 pages, `to: kernel` lists
//! the recorded settlements, every page stays within its read bound, the cursor is
//! bound to the principal and the transition, and a closed transition is refused.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_core::authority::SettlementKind;
    use swarm_kernel_core::ids::{DeliveryId, IntentId};
    use swarm_kernel_proto::authority::manifest_digest;
    use swarm_kernel_proto::wire::PolicyWire;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::{Vector, Verdict, run_with};

    const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
    const OTHER_SWARM: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const NODE: &str = "node_0123456789ABCDEFGHJKMNPQRS";
    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const OP2: &str = "op_1123456789ABCDEFGHJKMNPQRS";
    const OP3: &str = "op_2123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const UNKNOWN_TRN: &str = "trn_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const DRAIN_MS: u64 = 60_000;
    /// The per-page read bound of the design note (§3): the transition, the begin
    /// result, at most 256 range rows and at most 256 point reads.
    const PAGE_ROWS: u64 = 514;
    /// A `to: kernel` page: the transition, the begin result and at most 256 rows.
    const KERNEL_PAGE_ROWS: u64 = 258;

    fn run(input: Value, expected: Value) {
        let v = Vector {
            path: "inline.json".into(),
            id: "inline".into(),
            applies_to: "kernel".into(),
            area: "authority".into(),
            input,
            expected,
        };
        for (store, verdict) in [
            ("memory", run_with::<MemoryStore>(&v)),
            ("sqlite", run_with::<SqliteStore>(&v)),
        ] {
            assert_eq!(verdict, Verdict::Passed, "{store}");
        }
    }

    fn dlv(seq: u64) -> String {
        DeliveryId::from_u128(0x4000_0000_u128.saturating_add(u128::from(seq))).to_string()
    }

    fn iid(i: u64) -> String {
        IntentId::from_u128(0x6000_0000_u128.saturating_add(u128::from(i))).to_string()
    }

    fn message(seq: u64, from: &str, to: &str) -> Value {
        json!({"message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": seq},
            "thread_id": "t1", "summary": "s", "body": "b",
            "from_member_id": from, "to_member_id": to, "admitted_at_utc_ms": NOW})
    }

    fn delivery(seq: u64) -> Value {
        json!({"delivery_id": dlv(seq),
            "message_id": {"swarm_id": SWARM, "origin_node": NODE, "origin_seq": seq},
            "state": "queued", "outcome_unknown": false, "lease_epoch": 0, "lease_open": false,
            "expires_at_utc_ms": NOW + 1_800_000})
    }

    /// An `uncertain` cap-exempt cleanup intent of a terminated member: frozen by
    /// begin, never leased.
    fn uncertain_intent(i: u64) -> Value {
        json!({"intent_id": iid(i), "kind": "cleanup", "member_id": "gone",
            "generation": i.saturating_add(1), "origin": "terminate",
            "replay_key": format!("rk-ex-{i}"), "state": "uncertain", "lease_epoch": 1,
            "outcome_unknown": true, "exempt": true})
    }

    /// A `kernel` Swarm (mode revision 1) with `lead`, `alice` and `bob` bound by
    /// `driver_a`; `deliveries` queued alice → bob messages plus, when `last` is
    /// set, one more lead → alice (the highest delivery ID), and `intents` uncertain
    /// cleanup intents. `operator` has a passphrase; `other` shares its scope;
    /// `stranger` has another Swarm only.
    fn native_fixture(deliveries: u64, last: bool, intents: u64) -> Value {
        let mut messages = Vec::new();
        let mut list = Vec::new();
        for seq in 1..=deliveries {
            messages.push(message(seq, "alice", "bob"));
            list.push(delivery(seq));
        }
        if last {
            let seq = deliveries.saturating_add(1);
            messages.push(message(seq, "lead", "alice"));
            list.push(delivery(seq));
        }
        json!({
            "policy": {
                "format": 1,
                "orchestrator_member_id": "lead",
                "roles": [
                    {"role_id": "orchestrator", "grants": [
                        {"capability": "swarm.spawn"}, {"capability": "team.message", "scope": "*"}]},
                    {"role_id": "worker", "grants": [{"capability": "team.message", "scope": "*"}]}
                ],
                "members": [
                    {"member_id": "lead", "role_id": "orchestrator", "provider": "claude"},
                    {"member_id": "alice", "role_id": "worker", "provider": "codex"},
                    {"member_id": "bob", "role_id": "worker", "provider": "codex"}
                ],
                "concurrency": {"per_provider": {"claude": 1, "codex": 4}, "expiry_minutes": 30}
            },
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "other": {"kind": "operator", "id": OP2, "scopes": [SWARM]},
                "stranger": {"kind": "operator", "id": OP3, "scopes": [OTHER_SWARM]},
                "driver_a": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}
            },
            "passphrases": ["operator"],
            "sessions": [
                {"session_id": ALICE, "member_id": "alice", "driver_id": DRV, "epoch": 1},
                {"session_id": "sess_1123456789ABCDEFGHJKMNPQRS", "member_id": "bob",
                    "driver_id": DRV, "epoch": 1},
                {"session_id": LEAD, "member_id": "lead", "driver_id": DRV, "epoch": 1}
            ],
            "messages": messages,
            "deliveries": list,
            "intents": (0..intents).map(uncertain_intent).collect::<Vec<_>>()
        })
    }

    /// `swarm.mode.begin` toward `native` at driver epoch 1 (after `attach`).
    fn native_begin(op: &str) -> Value {
        json!({"swarm_id": SWARM, "operation_id": op, "to": "native", "native_mode": "off",
            "expected_mode_revision": 1, "expected_policy_revision": 1,
            "expected_lineage_revision": 0, "expected_placement_revision": 0,
            "expected_driver_epoch": 1, "drain_timeout_ms": DRAIN_MS,
            "host": {"control_revision": 7, "worker_ref": "worker-1",
                "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}}})
    }

    fn grant(f: &mut Value, params: &Value) {
        let g = json!({"operator": "operator", "kind": "operation", "method": "swarm.mode.begin",
            "operation_id": params["operation_id"].clone(), "swarm_id": SWARM,
            "request": {"method": "swarm.mode.begin", "params": params}});
        match f.get_mut("grants").and_then(Value::as_array_mut) {
            Some(list) => list.push(g),
            None => f["grants"] = json!([g]),
        }
    }

    fn step(name: &str, caller: &str, method: &str, params: Value) -> Value {
        json!({"name": name, "caller": caller, "method": method, "params": params})
    }

    fn attach() -> Value {
        json!({"name": "attach", "connection": "w", "caller": "driver_a", "method": "driver.attach",
            "params": {"swarm_id": SWARM, "worker_generation": 1, "expected_mode_revision": 1,
                "operation_id": "op-attach"}})
    }

    /// A manifest page of the transition begun by step `b`.
    fn page(name: &str, caller: &str, from: Option<&str>, limit: Option<u64>) -> Value {
        let mut params = json!({"swarm_id": SWARM,
            "use_results": {"transition_id": "b.transition_id"}});
        if let Some(f) = from {
            params["use_cursor_from"] = json!(f);
        }
        if let Some(l) = limit {
            params["limit"] = json!(l);
        }
        step(name, caller, "swarm.mode.manifest", params)
    }

    /// The frozen items, sorted bytewise by `item_ref` (the order begin hashed).
    fn sorted(refs: Vec<(String, SettlementKind)>) -> Vec<(String, SettlementKind)> {
        let mut refs = refs;
        refs.sort();
        refs
    }

    fn digest(items: &[(String, SettlementKind)]) -> String {
        manifest_digest(items.iter().map(|(r, k)| (r.as_str(), *k)))
            .unwrap()
            .as_str()
            .to_owned()
    }

    fn native_items(deliveries: u64, last: bool, intents: u64) -> Vec<(String, SettlementKind)> {
        let n = if last {
            deliveries.saturating_add(1)
        } else {
            deliveries
        };
        sorted(
            (1..=n)
                .map(|s| (dlv(s), SettlementKind::Message))
                .chain((0..intents).map(|i| (iid(i), SettlementKind::Intent)))
                .collect(),
        )
    }

    /// The full entry of a frozen item read before anything changed it.
    fn entry(item: &(String, SettlementKind), state: &str) -> Value {
        match item.1 {
            SettlementKind::Message => json!({"item_ref": item.0, "kind": "message",
                "state_at_begin": "queued", "outcome_unknown_at_begin": false,
                "state": state, "outcome_unknown": false}),
            _ => json!({"item_ref": item.0, "kind": "intent",
                "state_at_begin": "uncertain", "outcome_unknown_at_begin": true,
                "state": "uncertain", "outcome_unknown": true}),
        }
    }

    /// Design note §7 cases 1, 2 and 7. The pages, in order, are exactly the frozen
    /// set by `item_ref`, so their `{item_ref, kind}` reproduce begin's
    /// `manifest_digest`; begin's digest and count are on every page. A lease
    /// between pages moves the highest delivery to `dispatching`: the later page
    /// shows the new state while `state_at_begin` stays `queued`. The cursor is not
    /// bound to `limit`. Each page reads at most 514 rows.
    #[test]
    fn native_pages_reproduce_the_begin_digest_while_states_change() {
        let items = native_items(300, true, 2);
        assert_eq!(items.len(), 303);
        let b = native_begin("op-b");
        let mut f = native_fixture(300, true, 2);
        grant(&mut f, &b);
        let last = dlv(301);
        let first_page: Vec<Value> = items.iter().take(256).map(|i| entry(i, "queued")).collect();
        let second_page: Vec<Value> = items
            .iter()
            .skip(256)
            .map(|i| entry(i, if i.0 == last { "dispatching" } else { "queued" }))
            .collect();
        let d = digest(&items);
        run(
            json!({"fixture": f, "steps": [
                attach(),
                step("b", "operator", "swarm.mode.begin", b),
                page("p1", "operator", None, None),
                {"name": "lease", "connection": "w", "caller": "driver_a",
                    "method": "driver.lease", "params": {}},
                page("p2", "operator", Some("p1"), None),
                page("s1", "other", None, Some(100)),
                page("s2", "other", Some("s1"), Some(256))
            ]}),
            json!({"step_expectations": [
                {"name": "b", "result_fields": {"manifest_count": 303, "manifest_digest": d}},
                {"name": "p1", "rows_read_at_most": PAGE_ROWS,
                    "result_fields": {"to": "native", "phase": "draining_out",
                        "manifest_count": 303, "manifest_digest": d, "items": first_page},
                    "result_has": ["next_cursor", "as_of"], "result_absent": ["recorded"]},
                {"name": "lease", "leases": [dlv(1), last.clone()]},
                {"name": "p2", "rows_read_at_most": PAGE_ROWS,
                    "result_fields": {"manifest_count": 303, "manifest_digest": d,
                        "items": second_page},
                    "result_absent": ["next_cursor"]},
                {"name": "s1", "result_fields": {"items.99.item_ref": items[99].0.clone()},
                    "result_has": ["next_cursor"]},
                {"name": "s2", "result_fields": {"items.0.item_ref": items[100].0.clone(),
                    "items.202.item_ref": items[302].0.clone()},
                    "result_absent": ["next_cursor"]}
            ]}),
        );
    }

    /// Acceptance: the largest manifest (4,096 deliveries and 1,791 intents, 5,887
    /// items) reads fully in 23 pages within the default `max_frame`, each page at
    /// most 514 rows. Page i starts at sorted item 256·i and (pages 1–22) ends at
    /// 256·i + 255, so each page is exactly its slice; the last page ends at item
    /// 5,886 without a cursor.
    #[test]
    fn the_largest_manifest_reads_in_23_pages() {
        let items = native_items(4_096, false, 1_791);
        assert_eq!(items.len(), 5_887);
        let b = native_begin("op-b");
        let mut f = native_fixture(4_096, false, 1_791);
        grant(&mut f, &b);
        let mut steps = vec![attach(), step("b", "operator", "swarm.mode.begin", b)];
        let mut expect = vec![
            json!({"name": "b", "result_fields": {"manifest_count": 5_887,
            "manifest_digest": digest(&items)}}),
        ];
        for i in 0..23_usize {
            let name = format!("p{i}");
            let prev = i.checked_sub(1).map(|p| format!("p{p}"));
            steps.push(page(&name, "operator", prev.as_deref(), None));
            let start = i.saturating_mul(256);
            let mut fields = json!({"items.0.item_ref": items[start].0.clone()});
            if i < 22 {
                fields["items.255.item_ref"] = json!(items[start.saturating_add(255)].0.clone());
                expect.push(json!({"name": name, "rows_read_at_most": PAGE_ROWS,
                    "result_fields": fields, "result_has": ["next_cursor"]}));
            } else {
                fields["items.254.item_ref"] = json!(items[5_886].0.clone());
                expect.push(json!({"name": name, "rows_read_at_most": PAGE_ROWS,
                    "result_fields": fields, "result_absent": ["next_cursor"]}));
            }
        }
        run(
            json!({"fixture": f, "steps": steps}),
            json!({"step_expectations": expect}),
        );
    }

    /// Design note §7 case 6: at the smallest `max_frame` (16,384) a page is cut by
    /// the frame, keeps at least one item and carries a cursor; the next page
    /// continues from it.
    #[test]
    fn pages_fit_the_smallest_frame() {
        let items = native_items(300, false, 0);
        let b = native_begin("op-b");
        let mut f = native_fixture(300, false, 0);
        f["config"] = json!({"max_frame": 16_384});
        grant(&mut f, &b);
        run(
            json!({"fixture": f, "steps": [
                attach(),
                step("b", "operator", "swarm.mode.begin", b),
                page("p1", "operator", None, None),
                page("p2", "operator", Some("p1"), None)
            ]}),
            json!({"step_expectations": [
                {"name": "p1", "result_fields": {"items.0.item_ref": items[0].0.clone()},
                    "result_has": ["next_cursor"]},
                {"name": "p2", "result_has": ["items"]}
            ]}),
        );
    }

    /// Design note §7 cases 4 and 5: the cursor is bound to the principal and the
    /// transition (another operator with the same scope, a raw cursor); unknown,
    /// foreign and out-of-scope transitions are `not_found`; a driver is
    /// `forbidden`; `limit` 0 and 257 are `invalid_params`; a 0.2 session does not
    /// know the method. A committed transition is `transition_closed`.
    #[test]
    fn cursors_errors_and_a_committed_transition() {
        let b = native_begin("op-b");
        let mut f = native_fixture(300, false, 0);
        grant(&mut f, &b);
        let mut foreign = page("foreign", "other", Some("p1"), None);
        foreign["params"]["swarm_id"] = json!(SWARM);
        run(
            json!({"fixture": f, "steps": [
                attach(),
                step("b", "operator", "swarm.mode.begin", b),
                page("p1", "operator", None, None),
                foreign,
                step("raw", "operator", "swarm.mode.manifest", json!({"swarm_id": SWARM,
                    "cursor": "AAAAAAAAAAAAAAAAAAAAAAAA",
                    "use_results": {"transition_id": "b.transition_id"}})),
                step("unknown", "operator", "swarm.mode.manifest",
                    json!({"swarm_id": SWARM, "transition_id": UNKNOWN_TRN})),
                step("other_swarm", "stranger", "swarm.mode.manifest",
                    json!({"swarm_id": OTHER_SWARM,
                        "use_results": {"transition_id": "b.transition_id"}})),
                step("out_of_scope", "stranger", "swarm.mode.manifest",
                    json!({"swarm_id": SWARM,
                        "use_results": {"transition_id": "b.transition_id"}})),
                {"name": "driver", "connection": "w", "caller": "driver_a",
                    "method": "swarm.mode.manifest", "params": {"swarm_id": SWARM,
                        "use_results": {"transition_id": "b.transition_id"}}},
                page("zero", "operator", None, Some(0)),
                page("big", "operator", None, Some(257)),
                {"name": "lower", "connection": "low", "version": "0.2", "caller": "operator",
                    "method": "swarm.mode.manifest", "params": {"swarm_id": SWARM,
                        "use_results": {"transition_id": "b.transition_id"}}},
                {"name": "deadline", "tick": true, "advance_ms": DRAIN_MS + 1},
                step("c", "operator", "swarm.mode.commit", json!({"operation_id": "op-c",
                    "use_results": {"transition_id": "b.transition_id"}})),
                page("after_commit", "operator", None, None)
            ]}),
            json!({"step_expectations": [
                {"name": "p1", "result_has": ["next_cursor"]},
                {"name": "foreign", "error_code": "invalid_params"},
                {"name": "raw", "error_code": "invalid_params"},
                {"name": "unknown", "error_code": "not_found"},
                {"name": "other_swarm", "error_code": "not_found"},
                {"name": "out_of_scope", "error_code": "not_found"},
                {"name": "driver", "error_code": "forbidden"},
                {"name": "zero", "error_code": "invalid_params"},
                {"name": "big", "error_code": "invalid_params"},
                {"name": "lower", "error_code": "protocol_error", "closed": true},
                {"name": "c", "result_fields": {"mode_revision": 2}},
                {"name": "after_commit", "error_code": "conflict",
                    "error_reason": "transition_closed"}
            ]}),
        );
    }

    // ------------------------------------------------------------ to: kernel

    fn kernel_policy() -> Value {
        json!({
            "format": 1,
            "orchestrator_member_id": "lead",
            "roles": [
                {"role_id": "orchestrator", "grants": [
                    {"capability": "swarm.spawn"}, {"capability": "team.message", "scope": "*"}]},
                {"role_id": "worker", "grants": [{"capability": "team.message", "scope": "*"}]}
            ],
            "members": [
                {"member_id": "lead", "role_id": "orchestrator", "provider": "claude"},
                {"member_id": "alice", "role_id": "worker", "provider": "codex"}
            ],
            "concurrency": {"per_provider": {"claude": 1, "codex": 4}, "expiry_minutes": 30}
        })
    }

    fn kernel_begin(manifest: &[(String, SettlementKind)]) -> Value {
        let wire: PolicyWire = serde_json::from_value(kernel_policy()).unwrap();
        json!({"swarm_id": SWARM, "operation_id": "op-b", "to": "kernel",
            "expected_mode_revision": 0, "expected_policy_revision": 1,
            "expected_lineage_revision": 0, "expected_placement_revision": 0,
            "expected_driver_epoch": 0, "drain_timeout_ms": DRAIN_MS,
            "host": {"control_revision": 7, "worker_ref": "worker-1",
                "barrier": {"closed_at_ms": NOW, "workers_quiesced": true}},
            "manifest_digest": digest(manifest), "manifest_count": manifest.len(),
            "placement": {"project_ref": "proj-1", "workspace_ref": "ws-1"},
            "import": [], "parentless_generated": [],
            "resulting_policy_digest": wire.digest().unwrap().as_str(),
            "confirmed_differences": [], "drivers": [DRV]})
    }

    fn settle(name: &str, op: &str, items: Value) -> Value {
        step(
            name,
            "operator",
            "swarm.mode.settle",
            json!({"operation_id": op, "items": items,
            "use_results": {"transition_id": "b.transition_id"}}),
        )
    }

    /// Design note §7 case 3 and the abort closure: a `to: kernel` page lists the
    /// recorded settlements by `item_ref` with `recorded` (none before the first
    /// settle; a duplicate settle adds nothing), begin's host digest and count on
    /// every page; a 128-byte `item_ref` fits the cursor; after `abort` the
    /// transition is `transition_closed`.
    #[test]
    fn kernel_pages_list_the_recorded_settlements() {
        let long = "z".repeat(128);
        let manifest = sorted(vec![
            ("m1".to_owned(), SettlementKind::Message),
            ("s1".to_owned(), SettlementKind::SpawnReservation),
            (long.clone(), SettlementKind::Other),
        ]);
        let b = kernel_begin(&manifest);
        let mut f = json!({
            "policy": kernel_policy(),
            "authority": {SWARM: {"authority": "native", "native_mode": "shadow", "mode_revision": 0}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "other": {"kind": "operator", "id": OP2, "scopes": [SWARM]},
                "driver_a": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}
            },
            "passphrases": ["operator"]
        });
        grant(&mut f, &b);
        let d = digest(&manifest);
        run(
            json!({"fixture": f, "steps": [
                step("b", "operator", "swarm.mode.begin", b),
                page("empty", "operator", None, None),
                settle("s_a", "op-s1", json!([
                    {"item_ref": "s1", "kind": "spawn_reservation", "disposition": "cleaned"},
                    {"item_ref": long, "kind": "other", "disposition": "abandoned"}])),
                settle("s_dup", "op-s2", json!([
                    {"item_ref": "s1", "kind": "spawn_reservation", "disposition": "cleaned"}])),
                page("k1", "other", None, Some(1)),
                page("k2", "other", Some("k1"), Some(1)),
                page("all", "operator", None, None),
                step("abort", "operator", "swarm.mode.abort", json!({"operation_id": "op-a",
                    "reason": "test", "use_results": {"transition_id": "b.transition_id"}})),
                page("after_abort", "operator", None, None)
            ]}),
            json!({"step_expectations": [
                {"name": "empty", "rows_read_at_most": KERNEL_PAGE_ROWS, "result_fields": {
                    "to": "kernel", "phase": "fencing_in", "recorded": 0, "items": [],
                    "manifest_count": 3, "manifest_digest": d},
                    "result_absent": ["next_cursor"]},
                {"name": "s_dup", "result_fields": {"recorded": 0, "duplicates": 1}},
                {"name": "k1", "result_fields": {"recorded": 2, "items.0.item_ref": "s1"},
                    "result_has": ["next_cursor"]},
                {"name": "k2", "result_fields": {"items.0.item_ref": long.clone(),
                    "items.0.disposition": "abandoned"},
                    "result_absent": ["next_cursor"]},
                {"name": "all", "rows_read_at_most": KERNEL_PAGE_ROWS, "result_fields": {
                    "recorded": 2, "manifest_digest": d,
                    "items.0.item_ref": "s1", "items.0.kind": "spawn_reservation",
                    "items.0.disposition": "cleaned", "items.1.item_ref": long.clone()},
                    "result_absent": ["next_cursor"]},
                {"name": "after_abort", "error_code": "conflict",
                    "error_reason": "transition_closed"}
            ]}),
        );
    }

    /// Lead #1785, verifier #1783/#1784: a `to: kernel` read shows every settlement
    /// row, including one outside begin's manifest (`recorded` can exceed
    /// `manifest_count`); a settle repeating an item with different content is
    /// `operation_conflict` and the read keeps the first row; the commit compares
    /// the settled set with begin's digest, not only the count, so a substituted
    /// item at the right count is `settlement_incomplete`. Pages are not a
    /// snapshot: a row settled before the cursor's position is not shown on later
    /// pages, and a cursor can lead to an empty last page with no `next_cursor`.
    #[test]
    fn kernel_reads_show_foreign_rows_and_commit_checks_the_set() {
        let manifest = sorted(vec![
            ("m1".to_owned(), SettlementKind::Message),
            ("s1".to_owned(), SettlementKind::SpawnReservation),
        ]);
        let b = kernel_begin(&manifest);
        let mut f = json!({
            "policy": kernel_policy(),
            "authority": {SWARM: {"authority": "native", "native_mode": "shadow", "mode_revision": 0}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver_a": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}
            },
            "passphrases": ["operator"]
        });
        grant(&mut f, &b);
        let commit = |name: &str, op: &str| {
            step(
                name,
                "operator",
                "swarm.mode.commit",
                json!({"operation_id": op,
                "bindings": [], "use_results": {"transition_id": "b.transition_id"}}),
            )
        };
        run(
            json!({"fixture": f, "steps": [
                step("b", "operator", "swarm.mode.begin", b),
                settle("s_m1", "op-s1", json!([
                    {"item_ref": "m1", "kind": "message", "disposition": "delivered"}])),
                settle("s_foreign", "op-s2", json!([
                    {"item_ref": "x9", "kind": "other", "disposition": "abandoned"}])),
                settle("s_changed", "op-s3", json!([
                    {"item_ref": "m1", "kind": "message", "disposition": "abandoned"}])),
                page("p_swap", "operator", None, None),
                commit("c_swap", "op-c1"),
                page("q1", "operator", None, Some(1)),
                settle("s_before", "op-s4", json!([
                    {"item_ref": "a0", "kind": "other", "disposition": "cleaned"}])),
                page("q2", "operator", Some("q1"), Some(1)),
                page("q3", "operator", Some("q2"), Some(1)),
                settle("s_s1", "op-s5", json!([
                    {"item_ref": "s1", "kind": "spawn_reservation", "disposition": "cleaned"}])),
                page("p_over", "operator", None, None),
                commit("c_over", "op-c2")
            ]}),
            json!({"step_expectations": [
                {"name": "s_changed", "error_code": "conflict", "error_reason": "operation_conflict"},
                {"name": "p_swap", "rows_read_at_most": KERNEL_PAGE_ROWS, "result_fields": {
                    "recorded": 2, "manifest_count": 2,
                    "items.0.item_ref": "m1", "items.0.disposition": "delivered",
                    "items.1.item_ref": "x9", "items.1.kind": "other"},
                    "result_absent": ["next_cursor"]},
                {"name": "c_swap", "error_code": "conflict", "error_reason": "settlement_incomplete"},
                {"name": "q1", "result_fields": {"items.0.item_ref": "m1"},
                    "result_has": ["next_cursor"]},
                {"name": "q2", "result_fields": {"recorded": 3, "items.0.item_ref": "x9"},
                    "result_has": ["next_cursor"]},
                {"name": "q3", "result_fields": {"items": []},
                    "result_absent": ["next_cursor"]},
                {"name": "p_over", "rows_read_at_most": KERNEL_PAGE_ROWS, "result_fields": {
                    "recorded": 4, "manifest_count": 2,
                    "items.0.item_ref": "a0", "items.1.item_ref": "m1",
                    "items.2.item_ref": "s1", "items.3.item_ref": "x9"},
                    "result_absent": ["next_cursor"]},
                {"name": "c_over", "error_code": "conflict", "error_reason": "settlement_incomplete"}
            ]}),
        );
    }

    /// The schema's `items` is `anyOf` (an empty page is an empty array, which
    /// matches both branches and would fail a `oneOf`), each branch an array capped
    /// at the kernel's page limit, and `limit` has the same bounds.
    #[test]
    fn schema_items_accept_an_empty_page_and_match_the_limit() {
        use swarm_kernel_proto::authority::SwarmModeManifestParams as P;
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../protocol/schema/authority.json"
        );
        let schema: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let defs = &schema["$defs"];
        let items = &defs["swarm.mode.manifest.result"]["properties"]["items"];
        assert!(items.get("oneOf").is_none());
        let branches = items["anyOf"].as_array().unwrap();
        assert_eq!(branches.len(), 2);
        for b in branches {
            assert_eq!(b["type"], "array");
            assert_eq!(b["maxItems"].as_u64(), Some(u64::from(P::MAX_LIMIT)));
        }
        let limit = &defs["swarm.mode.manifest.params"]["properties"]["limit"];
        assert_eq!(limit["minimum"].as_u64(), Some(1));
        assert_eq!(limit["maximum"].as_u64(), Some(u64::from(P::MAX_LIMIT)));
        assert_eq!(limit["default"].as_u64(), Some(u64::from(P::DEFAULT_LIMIT)));
        assert_eq!(
            schema["x-methods"]["swarm.mode.manifest"],
            json!({"since": "0.3", "roles": ["operator"]})
        );
    }
}
