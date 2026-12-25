//! No response exceeds `max_frame` (SPEC §7.1, P3-24), on both store backends: the
//! list reads return fewer items and a cursor, and any other result too large for one
//! frame is answered `internal` with a note while a committed change stands.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use swarm_kernel_core::ids::{DeliveryId, IntentId, ProposalId, SessionId, SwarmId};
    use swarm_kernel_proto::handshake::Version;
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_server::conn::{Connection, Step};
    use swarm_kernel_server::{Caller, Event};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::fakes::SeededRandom;
    use swarm_kernel_testkit::harness::{Harness, NoTokens, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const OBS: &str = "obs_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const NODE: &str = "node_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const MIN_FRAME: usize = 16_384;
    const MAX_FRAME: usize = 1_048_576;
    /// The bytes of a page the kernel leaves free for the response envelope.
    const RESERVE: usize = 512;
    const ITEMS: u32 = 120;
    /// The most gaps one `paseo.shadow.report` lists.
    const GAPS: usize = 256;

    struct Answer {
        bytes: usize,
        body: Value,
        notes: Vec<String>,
        events: Vec<Event>,
    }

    impl Answer {
        fn code(&self) -> Option<&str> {
            self.body["error"]["code"].as_str()
        }
    }

    fn operator<S: FixtureStore>(h: &Harness<S>) -> Caller {
        let caller = h.caller("operator").unwrap();
        caller.on(ConnectionId(1)).at(Version::V0_3)
    }

    /// One request as `operator` in a 0.3 session of its own.
    fn call<S: FixtureStore>(h: &mut Harness<S>, name: &str, params: &Value) -> Answer {
        let mut conn = Connection::authenticated_at(operator(h), Version::V0_3);
        call_on(h, &mut conn, name, params)
    }

    /// One request as `operator` on `conn`, which must stay open.
    fn call_on<S: FixtureStore>(
        h: &mut Harness<S>,
        conn: &mut Connection,
        name: &str,
        params: &Value,
    ) -> Answer {
        let caller = operator(h);
        call_by(h, conn, &caller, 1, name, params)
    }

    /// The request `id` of `caller` on `conn`, which must stay open.
    fn call_by<S: FixtureStore>(
        h: &mut Harness<S>,
        conn: &mut Connection,
        caller: &Caller,
        id: u64,
        name: &str,
        params: &Value,
    ) -> Answer {
        let payload = json!({"id": id, "method": name, "params": params}).to_string();
        let Step::Execute { id, method, params } =
            conn.on_payload(payload.as_bytes(), &SeededRandom::new(1), &NoTokens)
        else {
            panic!("{name} was not executed");
        };
        let digest = conn.request_digest(id);
        let reply = h.service.handle_request(caller, method, params, digest);
        assert!(!reply.closes(), "{name} closes the connection");
        let raw = conn.complete(id, &reply).unwrap();
        Answer {
            bytes: raw.len(),
            body: serde_json::from_slice(&raw).unwrap(),
            notes: reply.notes,
            events: reply.events,
        }
    }

    fn at_frame<S: FixtureStore>(h: Harness<S>, max_frame: usize) -> Harness<S> {
        h.restart_with(|c| c.max_frame = max_frame).unwrap()
    }

    fn digest(byte: &str) -> String {
        format!("sha256:{}", byte.repeat(32))
    }

    /// `entries` 100-byte scopes: 77 are near the 8 KiB cap of one member's grants.
    fn grants(entries: usize) -> Value {
        let scope: Vec<String> = (0..entries).map(|i| format!("{i:0>100}")).collect();
        json!([{"capability": "files.read", "scope": scope}])
    }

    fn policy() -> Value {
        json!({"format": 1, "orchestrator_member_id": "lead",
            "roles": [{"role_id": "orchestrator"}],
            "members": [{"member_id": "lead", "role_id": "orchestrator", "provider": "claude"}],
            "concurrency": {"per_provider": {"codex": 4}, "expiry_minutes": 30}})
    }

    /// A `kernel` Swarm whose operator is scoped to `ITEMS` further Swarms.
    fn fixture() -> Value {
        let mut scopes = vec![SWARM.to_owned()];
        scopes.extend((1..=ITEMS).map(|i| SwarmId::from_u128(u128::from(i)).to_string()));
        json!({
            "policy": policy(),
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": scopes, "capabilities": ["ext.paseo"]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP,
                    "capabilities": ["ack", "lifecycle"]}
            },
            "passphrases": ["operator"]
        })
    }

    fn proposal(i: u32, grants: &Value) -> Value {
        json!({"proposal_id": ProposalId::from_u128(u128::from(i)).to_string(),
            "parent_member_id": "lead", "member_id": format!("p{i}"), "provider": "codex",
            "grants": grants, "depth": 1, "request_digest": digest("aa"),
            "launch_digest": digest("bb"), "prompt_digest": digest("cc"),
            "replay_key": format!("rk-p{i}"), "reasons": ["provider"], "state": "rejected",
            "created_at_ms": NOW.saturating_sub(u64::from(i))})
    }

    fn intent(i: u32) -> Value {
        json!({"intent_id": IntentId::from_u128(u128::from(i)).to_string(), "kind": "create",
            "member_id": format!("x{i}"), "generation": 1, "origin": "spawn",
            "replay_key": format!("rk-x{i}"), "state": "done", "launch_digest": digest("bb"),
            "prompt_digest": digest("cc"), "expires_at_ms": NOW + 900_000})
    }

    fn size(v: &Value) -> usize {
        serde_json::to_vec(v).unwrap().len()
    }

    /// Reads `list` of `name` to the end and returns the items and the page count.
    /// Every response fits the frame, and no page stops short of an item of `known`
    /// that would still have fit.
    fn walk<S: FixtureStore>(
        h: &mut Harness<S>,
        name: &str,
        list: &str,
        known: Option<&[Value]>,
    ) -> (Vec<Value>, usize) {
        let max_frame = h.service.config().max_frame;
        let mut params = json!({"swarm_id": SWARM, "limit": 200});
        if name == "swarm.list" {
            params.as_object_mut().unwrap().remove("swarm_id");
        }
        let (mut items, mut pages): (Vec<Value>, usize) = (Vec::new(), 0);
        loop {
            let answer = call(h, name, &params);
            assert!(
                answer.bytes <= max_frame,
                "{name} at {max_frame}: {}",
                answer.bytes
            );
            let result = &answer.body["result"];
            let page = result[list].as_array();
            let page = page.unwrap_or_else(|| panic!("{name} at {max_frame}: {}", answer.body));
            assert!(!page.is_empty(), "{name} at {max_frame}: an empty page");
            items.extend_from_slice(page);
            pages = pages.saturating_add(1);
            let Some(cursor) = result.get("next_cursor") else {
                return (items, pages);
            };
            if let Some(known) = known {
                let next = size(&known[items.len()]);
                // Each item is counted with one separator, one more than is needed.
                assert!(
                    [size(result), RESERVE, next, 2].iter().sum::<usize>() > max_frame,
                    "{name} at {max_frame}: {next} more bytes would have fit"
                );
            }
            params["cursor"] = cursor.clone();
        }
    }

    /// Sweeps `max_frame` from the minimum across the widest item and the fields around
    /// the items, every `step` bytes: every page fits and the pages join to the same
    /// items as at the default frame.
    fn sweep<S: FixtureStore>(mut h: Harness<S>, name: &str, list: &str, step: usize) {
        let (known, pages) = walk(&mut h, name, list, None);
        assert_eq!(pages, 1, "{name} fits one page at the default frame");
        let widest = known.iter().map(size).max().unwrap();
        let last = [MIN_FRAME, widest, RESERVE].iter().sum::<usize>();
        for max_frame in (MIN_FRAME..=last).step_by(step) {
            h = at_frame(h, max_frame);
            let (items, pages) = walk(&mut h, name, list, Some(&known));
            assert!(pages > 1, "{name} at {max_frame}: one page");
            assert!(items == known, "{name} at {max_frame}: other items");
        }
    }

    fn lists<S: FixtureStore>(name: &str, list: &str, step: usize) {
        let mut f = fixture();
        let small = grants(1);
        f["proposals"] = json!((1..=ITEMS).map(|i| proposal(i, &small)).collect::<Vec<_>>());
        f["intents"] = json!((1..=ITEMS).map(intent).collect::<Vec<_>>());
        sweep(authority_harness::<S>(&f).unwrap(), name, list, step);
    }

    /// A `native` Swarm with `ITEMS` windows of one Observer.
    fn shadowed<S: FixtureStore>() -> Harness<S> {
        let mut f = fixture();
        f.as_object_mut().unwrap().remove("authority");
        f.as_object_mut().unwrap().remove("passphrases");
        f["principals"]["observer"] = json!({"kind": "observer", "id": OBS, "operator": OP, "scopes": [SWARM], "capabilities": ["ext.paseo"]});
        let mut h = authority_harness::<S>(&f).unwrap();
        for i in 0..ITEMS {
            open_window(&mut h, i);
        }
        h
    }

    fn open_window<S: FixtureStore>(h: &mut Harness<S>, i: u32) {
        // Windows opened in the same millisecond order by their random IDs.
        h.clock.advance(1);
        let opened = call(
            h,
            "paseo.shadow.window.open",
            &json!({"swarm_id": SWARM, "observer": OBS, "operation_id": format!("open-{i}"),
                "policy_revision": 1, "control_revision": 1, "mode_revision": 1,
                "trust": {"host": "sandboxed", "operator_approved_baseline": true,
                    "members_sandboxed": true}}),
        );
        assert!(opened.code().is_none(), "{}", opened.body);
    }

    /// `paseo.shadow.report` has no pages: an empty window's fits the minimum frame, and one
    /// with many gaps is answered `internal` there while the same connection works on.
    fn shadow_report<S: FixtureStore>() {
        let swarm = json!({"swarm_id": SWARM});
        let mut h = at_frame(shadowed::<S>(), MIN_FRAME);
        // The restart closed the last window.
        open_window(&mut h, ITEMS);
        let report = call(&mut h, "paseo.shadow.report", &swarm);
        println!("shadow.report of an empty window: {} bytes", report.bytes);
        assert!(report.code().is_none(), "{}", report.body);
        assert!(report.bytes <= MIN_FRAME);
        let window = &report.body["result"]["window"]["window_id"];
        let observer = h.caller("observer").unwrap();
        let observer = observer.on(ConnectionId(2)).at(Version::V0_3);
        let mut conn = Connection::authenticated_at(observer.clone(), Version::V0_3);
        for i in 0..GAPS {
            let gap = json!({"window_id": window, "gap_id": format!("gap-{i}"),
                "reason": "baseline_missing", "count": 1, "from": NOW - 1, "to": NOW});
            let noted = call_by(&mut h, &mut conn, &observer, 1, "paseo.shadow.gap", &gap);
            assert!(noted.code().is_none(), "{}", noted.body);
        }
        let mut conn = Connection::authenticated_at(operator(&h), Version::V0_3);
        let report = call_on(&mut h, &mut conn, "paseo.shadow.report", &swarm);
        assert_eq!(report.code(), Some("internal"));
        assert!(
            report
                .notes
                .iter()
                .any(|n| n.contains("paseo.shadow.report")),
            "{:?}",
            report.notes
        );
        let next = call_on(&mut h, &mut conn, "paseo.swarm.mode.get", &swarm);
        assert!(next.code().is_none(), "{}", next.body);
        let mut h = at_frame(h, MAX_FRAME);
        let report = call(&mut h, "paseo.shadow.report", &swarm);
        println!("shadow.report with {GAPS} gaps: {} bytes", report.bytes);
        assert_eq!(
            report.body["result"]["gaps"].as_array().map(Vec::len),
            Some(GAPS)
        );
    }

    /// At the default frame (1 MiB) proposals near the grants cap do not fit one page,
    /// and at the minimum one they page singly.
    fn near_cap_proposals<S: FixtureStore>() {
        let mut f = fixture();
        let wide = grants(77);
        f["proposals"] = json!((1..=150).map(|i| proposal(i, &wide)).collect::<Vec<_>>());
        let mut h = authority_harness::<S>(&f).unwrap();
        assert_eq!(h.service.config().max_frame, MAX_FRAME);
        let (known, pages) = walk(&mut h, "member.proposals", "proposals", None);
        assert_eq!((known.len(), pages), (150, 2));
        let mut h = at_frame(h, MIN_FRAME);
        let (items, pages) = walk(&mut h, "member.proposals", "proposals", Some(&known));
        assert_eq!(pages, 150);
        assert!(items == known);
    }

    /// `lineage.get` has no pages: it is served when it fits and answered `internal`
    /// with a note when it does not, at the default frame too.
    fn lineage_get<S: FixtureStore>() {
        let swarm = json!({"swarm_id": SWARM});
        let too_large = |a: &Answer, name: &str| {
            assert_eq!(a.code(), Some("internal"), "{name}");
            assert!(a.notes.iter().any(|n| n.contains(name)), "{:?}", a.notes);
        };
        for (members, frame, served) in [
            (3, MAX_FRAME, true),
            (3, MIN_FRAME, false),
            (150, MAX_FRAME, false),
        ] {
            let mut f = fixture();
            let wide = grants(77);
            f["lineage"] = json!(
                (0..members)
                    .map(
                        |i| json!({"member_id": format!("k{i:03}"), "parent_member_id": "lead",
                        "provider": "codex", "depth": 1, "state": "admitted", "grants": wide})
                    )
                    .collect::<Vec<_>>()
            );
            let mut h = at_frame(authority_harness::<S>(&f).unwrap(), frame);
            let a = call(&mut h, "lineage.get", &swarm);
            if served {
                assert_eq!(
                    a.body["result"]["members"].as_array().unwrap().len(),
                    members
                );
                assert!(a.notes.is_empty(), "{:?}", a.notes);
            } else {
                too_large(&a, "lineage.get");
            }
            assert!(
                call(&mut h, "paseo.swarm.mode.get", &swarm)
                    .code()
                    .is_none()
            );
        }
    }

    /// The check counts the text around the result to the byte: a response of exactly
    /// `max_frame` bytes is served, and at a `max_frame` one byte lower the same request is
    /// answered `internal` while its connection works on. The request has the longest id,
    /// the one the check assumes.
    fn exact_boundary<S: FixtureStore>() {
        let id = swarm_kernel_core::ids::MAX_SAFE_INTEGER;
        let swarm = json!({"swarm_id": SWARM});
        let wide = grants(77);
        let mut f = fixture();
        f["lineage"] = json!(
            (0..3)
                .map(
                    |i| json!({"member_id": format!("k{i}"), "parent_member_id": "lead",
                    "provider": "codex", "depth": 1, "state": "admitted", "grants": wide})
                )
                .collect::<Vec<_>>()
        );
        let lineage = |h: &mut Harness<S>, conn: &mut Connection| {
            let caller = operator(h);
            call_by(h, conn, &caller, id, "lineage.get", &swarm)
        };
        let mut h = authority_harness::<S>(&f).unwrap();
        let mut conn = Connection::authenticated_at(operator(&h), Version::V0_3);
        let whole = lineage(&mut h, &mut conn);
        assert!(whole.bytes > MIN_FRAME, "{} bytes", whole.bytes);

        let mut h = at_frame(h, whole.bytes);
        let mut conn = Connection::authenticated_at(operator(&h), Version::V0_3);
        let exact = lineage(&mut h, &mut conn);
        assert!(exact.code().is_none(), "{}", exact.body);
        assert_eq!(exact.bytes, whole.bytes);

        let mut h = at_frame(h, whole.bytes.saturating_sub(1));
        let mut conn = Connection::authenticated_at(operator(&h), Version::V0_3);
        let over = lineage(&mut h, &mut conn);
        assert_eq!(over.code(), Some("internal"), "one byte too many");
        let next = call_on(&mut h, &mut conn, "paseo.swarm.mode.get", &swarm);
        assert!(next.code().is_none(), "{}", next.body);
    }

    /// `SWARM` with 256 active members under `parent`, each with a session, one queued
    /// message from `lead` to the first of them, a grant for `method` with `params`, and
    /// the minimum frame.
    fn full_swarm(parent: &str, method: &str, params: &Value) -> Value {
        let mut f = fixture();
        f["grants"] = json!([{"operator": "operator", "kind": "operation", "method": method,
            "swarm_id": SWARM, "operation_id": params["operation_id"],
            "request": {"method": method, "params": params}}]);
        let (mut lineage, mut sessions) = (Vec::new(), Vec::new());
        for i in 0..256_u32 {
            let member = format!("g{i:03}");
            lineage.push(json!({"member_id": member, "parent_member_id": parent,
                "provider": "codex", "depth": 1, "state": "active", "activated_epoch": 1}));
            sessions.push(
                json!({"session_id": SessionId::from_u128(u128::from(i)).to_string(),
                "member_id": member, "driver_id": DRV, "epoch": 1}),
            );
        }
        f["lineage"] = json!(lineage);
        f["sessions"] = json!(sessions);
        let message = json!({"swarm_id": SWARM, "origin_node": NODE, "origin_seq": 1});
        f["messages"] = json!([{"message_id": message, "thread_id": "t1", "summary": "s",
            "body": "b", "from_member_id": "lead", "to_member_id": "g000",
            "admitted_at_utc_ms": NOW}]);
        f["deliveries"] = json!([{"delivery_id": DeliveryId::from_u128(1).to_string(),
            "message_id": message, "state": "queued", "outcome_unknown": false,
            "lease_epoch": 0, "lease_open": false, "expires_at_utc_ms": NOW + 1_800_000}]);
        f["config"] = json!({"max_frame": MIN_FRAME});
        f
    }

    /// A change whose result does not fit commits once and is answered `internal`: its
    /// events are sent, the same connection works on, a retry commits nothing and
    /// `operation.lookup` never says `absent`. After a restart with a frame that fits,
    /// both return the stored result.
    fn committed_once<S: FixtureStore>(f: &Value, method: &str, params: &Value) -> Value {
        let mut h = authority_harness::<S>(f).unwrap();
        let swarm = json!({"swarm_id": SWARM});
        let operation = params["operation_id"].as_str().unwrap();
        let lookup = json!({"method": method, "operation_id": operation});
        let refused = |a: &Answer, name: &str| {
            assert_eq!(a.code(), Some("internal"), "{name}: {}", a.body);
            let note = a.notes.iter().find(|n| n.starts_with(name));
            let note = note.unwrap_or_else(|| panic!("{name}: {:?}", a.notes));
            for part in [operation, "max_frame 16384", "committed change stands"] {
                assert!(note.contains(part), "{note}");
            }
        };

        let mut conn = Connection::authenticated_at(operator(&h), Version::V0_3);
        let first = call_on(&mut h, &mut conn, method, params);
        refused(&first, method);
        let expired = |e: &Event| matches!(e, Event::MessageState { .. });
        assert!(first.events.iter().any(expired), "{:?}", first.events);
        let left = call_on(&mut h, &mut conn, "lineage.get", &swarm);
        assert_eq!(left.body["result"]["members"], json!([]), "all terminated");

        let before = h.service.store().snapshot_text();
        let retry = call_on(&mut h, &mut conn, method, params);
        refused(&retry, method);
        assert!(retry.events.is_empty(), "{:?}", retry.events);
        refused(
            &call_on(&mut h, &mut conn, "operation.lookup", &lookup),
            "operation.lookup",
        );
        assert!(
            h.service.store().snapshot_text() == before,
            "{method}: a second change"
        );

        let mut h = at_frame(h, MAX_FRAME);
        let before = h.service.store().snapshot_text();
        let retry = call(&mut h, method, params);
        let result = retry.body["result"].clone();
        assert!(
            result.is_object() && retry.bytes > MIN_FRAME,
            "{}",
            retry.body
        );
        let found = call(&mut h, "operation.lookup", &lookup);
        assert_eq!(found.body["result"]["status"], json!("committed"));
        assert_eq!(found.body["result"]["result"], result);
        assert!(
            h.service.store().snapshot_text() == before,
            "{method}: a second change"
        );
        assert_eq!(
            result["lineage_revision"], left.body["result"]["lineage_revision"],
            "the original result"
        );
        result
    }

    fn stop_all<S: FixtureStore>() {
        let stop = json!({"swarm_id": SWARM, "scope": "stop_all", "operation_id": "op-stop"});
        let f = full_swarm("lead", "member.terminate", &stop);
        let result = committed_once::<S>(&f, "member.terminate", &stop);
        assert_eq!(result["terminated"].as_array().unwrap().len(), 256);
    }

    /// The same for `policy.commit`: archiving one member terminates its 256
    /// descendants, whose intents the result lists.
    fn policy_commit<S: FixtureStore>() {
        let boss = SessionId::from_u128(1_000).to_string();
        let commit = json!({"swarm_id": SWARM, "expected_revision": 1,
            "digest": digest("dd"), "policy": policy(), "operation_id": "op-apply",
            "plan": [{"action": "archive", "member_id": "boss", "replay_key": "rk-boss",
                "expected_session": {"session_id": boss, "epoch": 1}}]});
        let mut f = full_swarm("boss", "policy.commit", &commit);
        let members = f["policy"]["members"].as_array_mut().unwrap();
        members.push(json!({"member_id": "boss", "role_id": "orchestrator", "provider": "claude"}));
        f["sessions"]
            .as_array_mut()
            .unwrap()
            .push(json!({"session_id": boss, "member_id": "boss", "driver_id": DRV, "epoch": 1}));
        let result = committed_once::<S>(&f, "policy.commit", &commit);
        assert_eq!(result["revision"], json!(2));
        assert!(result["intents"].as_array().unwrap().len() > 256);
    }

    /// A client that reads `internal` as "nothing changed" and sends the change again
    /// under a new `operation_id` commits a second operation (ATK-043): the kernel cannot
    /// tell the two apart. The first one stays `internal` in `operation.lookup`, never
    /// `absent`, so a client that asks first is not misled.
    fn resent_under_a_new_operation_id<S: FixtureStore>() {
        let method = "member.terminate";
        let stop = |operation: &str| {
            json!({"swarm_id": SWARM, "scope": "stop_all",
                "operation_id": operation})
        };
        let (first, second) = (stop("op-stop"), stop("op-stop-2"));
        let mut f = full_swarm("lead", method, &first);
        f["grants"].as_array_mut().unwrap().push(
            json!({"operator": "operator", "kind": "operation", "method": method,
                "swarm_id": SWARM, "operation_id": second["operation_id"],
                "request": {"method": method, "params": second}}),
        );
        let mut h = authority_harness::<S>(&f).unwrap();
        let mut conn = Connection::authenticated_at(operator(&h), Version::V0_3);
        let lookup = |h: &mut Harness<S>, conn: &mut Connection, params: &Value| {
            let of = json!({"method": method, "operation_id": params["operation_id"]});
            call_on(h, conn, "operation.lookup", &of)
        };

        let answer = call_on(&mut h, &mut conn, method, &first);
        assert_eq!(answer.code(), Some("internal"), "{}", answer.body);
        let unsent = lookup(&mut h, &mut conn, &second);
        assert_eq!(unsent.body["result"]["status"], json!("absent"));

        let answer = call_on(&mut h, &mut conn, method, &second);
        assert_eq!(
            answer.body["result"]["terminated"],
            json!([]),
            "{}",
            answer.body
        );
        let new = lookup(&mut h, &mut conn, &second);
        assert_eq!(new.body["result"]["status"], json!("committed"));
        assert_eq!(new.body["result"]["result"], answer.body["result"]);
        let old = lookup(&mut h, &mut conn, &first);
        assert_eq!(old.code(), Some("internal"), "{}", old.body);
    }

    /// One test per read and store: a failure never hides another. The budget is the
    /// same code on both stores, so the sweeps try every byte in memory and every 37th
    /// on SQLite, where each frame costs a reopened file.
    macro_rules! on_both_stores {
        ($($name:ident => |$store:ident, $step:ident| $run:expr;)*) => {
            $(mod $name {
                use super::*;

                #[test]
                fn memory() {
                    type $store = MemoryStore;
                    let $step = 1;
                    $run;
                }

                #[test]
                fn sqlite() {
                    type $store = SqliteStore;
                    let $step = 37;
                    $run;
                }
            })*
        };
    }

    on_both_stores! {
        swarm_list_pages_fit => |S, step| lists::<S>("swarm.list", "swarms", step);
        proposal_pages_fit => |S, step| lists::<S>("member.proposals", "proposals", step);
        intent_pages_fit => |S, step| lists::<S>("intent.list", "intents", step);
        window_pages_fit =>
            |S, step| sweep(shadowed::<S>(), "paseo.shadow.windows", "windows", step);
        near_cap_proposals_page_at_both_frame_sizes => |S, _step| near_cap_proposals::<S>();
        a_shadow_report_too_large_for_a_frame_answers_internal =>
            |S, _step| shadow_report::<S>();
        a_lineage_too_large_for_a_frame_answers_internal => |S, _step| lineage_get::<S>();
        a_response_of_exactly_max_frame_is_served => |S, _step| exact_boundary::<S>();
        an_oversized_stop_all_commits_once_and_keeps_its_result => |S, _step| stop_all::<S>();
        an_oversized_policy_commit_commits_once_and_keeps_its_result =>
            |S, _step| policy_commit::<S>();
        a_change_resent_under_a_new_operation_id_commits_again =>
            |S, _step| resent_under_a_new_operation_id::<S>();
    }
}
