//! What `operator approve` shows before a human lets an operator act as a member
//! (SPEC §15.3, H1-4 step f), for fixed requests and a fixed ledger, and what it refuses
//! to show. Without Paseo.

#[cfg(test)]
mod tests {
    use std::path::Path;

    use serde_json::{Value, json};
    use swarm_kernel::operator::{self, Kernel};
    use swarm_kernel::terminal::{Secret, Terminal, TerminalError};
    use swarm_kernel_core::ids::{KernelInstanceId, NodeId};
    use swarm_kernel_core::traits::{RandomError, RandomSource, WallMs};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const REGISTERED: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const OLD: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const HEAD: &str = "Approve this kernel request?";
    const ACTS: &str = "  Whoever holds the credential acts as this member.";

    fn harness() -> Harness<SqliteStore> {
        let session = |id: &str, epoch: u64| {
            json!({"session_id": id, "member_id": "alice", "driver_id": DRV, "epoch": epoch,
            "binding": {"kind": "paseo", "agent_id": id}})
        };
        authority_harness(&json!({
            "clock": {"now_utc_ms": 1_700_000_000_000_u64},
            "policy": {"format": 2, "roles": [{"role_id": "r"}],
                "members": [{"member_id": "alice", "role_id": "r"},
                    {"member_id": "bob", "role_id": "r"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM, REGISTERED]},
                "driver": {"kind": "driver", "id": DRV, "scopes": [SWARM], "operator": OP}},
            "authority": {
                SWARM: {"origin": "created", "created_title": "Release\u{1b}[2J \"one\"\u{9b}2J\u{202e}\u{e9}",
                    "authority": "kernel", "native_mode": "off"},
                REGISTERED: {"authority": "kernel", "native_mode": "off", "mode_revision": 1}},
            "sessions": [session(OLD, 1), session(ALICE, 2)]
        }))
        .unwrap()
    }

    fn request(method: &str, params: &Value) -> operator::Request {
        let file = json!({"format": 1, "operator": OP, "kind": "operation",
            "method": method, "params": params});
        operator::parse_request(file.to_string().as_bytes()).unwrap()
    }

    fn issue(session: &str, epoch: u64, over: Value) -> operator::Request {
        let mut p = json!({"swarm_id": SWARM, "operation_id": "i-1",
            "session": {"session_id": session, "epoch": epoch}});
        for (k, v) in over.as_object().unwrap() {
            p[k] = v.clone();
        }
        request("session.credential.issue", &p)
    }

    fn open(member: &str, expected: Value, over: Value) -> operator::Request {
        let mut p = json!({"swarm_id": SWARM, "operation_id": "o-1", "member_id": member,
            "expected_session": expected});
        for (k, v) in over.as_object().unwrap() {
            p[k] = v.clone();
        }
        request("session.open", &p)
    }

    /// The facts between the fixed head and the digest.
    fn facts(h: &Harness<SqliteStore>, r: &operator::Request) -> Vec<String> {
        let shown = operator::summary_of(h.service.store(), r).unwrap();
        let mut lines: Vec<&str> = shown.lines().collect();
        let digest = lines.pop().unwrap();
        assert!(digest.starts_with("  request digest: sha256:"), "{digest}");
        let issues = r.method.as_str() != "session.open" || r.params.contains_key("credential");
        let (head, facts) = lines.split_at(if issues { 6 } else { 5 });
        let method = format!("  method:         {}", r.method.as_str());
        let id = format!("  operation_id:   {}", r.params["operation_id"]);
        let op = format!("  operator:       {OP}");
        let mut want = vec![HEAD, &op, "  kind:           operation", &method, &id];
        want.extend(issues.then_some(ACTS));
        assert_eq!(head, want);
        assert_eq!(shown.contains("Whoever"), issues);
        facts.iter().map(|l| (*l).to_owned()).collect()
    }

    fn swarm() -> String {
        format!(
            "  swarm:          {SWARM} title \"Release\\u001b[2J \\\"one\\\"\\u{{9b}}2J\\u{{202e}}\u{e9}\""
        )
    }

    #[test]
    fn an_issue_names_the_member_the_session_and_the_power() {
        let h = harness();
        let session = format!("  session:        {ALICE} epoch 2 owner {DRV}");
        assert_eq!(
            facts(&h, &issue(ALICE, 2, json!({}))),
            [
                &swarm(),
                "  member_id:      \"alice\"",
                &session,
                "  ceiling:        follows the member's grants",
                "  ttl_ms (absent: default): 86400000 (about 24 h 0 min, from the issue on)",
            ]
        );
        let r = issue(ALICE, 2, json!({"ceiling": [], "ttl_ms": 5_430_000}));
        assert_eq!(
            facts(&h, &r)[3..],
            [
                "  ceiling:        receive only",
                "  ttl_ms (given): 5430000 (about 1 h 30 min, from the issue on)",
            ]
        );
        let r = issue(
            ALICE,
            2,
            json!({"ceiling": [{"capability": "team.message", "scope": ["bob"]},
                {"capability": "web.search"}]}),
        );
        assert_eq!(
            facts(&h, &r)[3..6],
            [
                "  ceiling:",
                "    \"team.message\" scope [\"bob\"]",
                "    \"web.search\" unscoped",
            ]
        );
    }

    #[test]
    fn an_open_names_what_it_replaces() {
        let h = harness();
        assert_eq!(
            facts(&h, &open("bob", Value::Null, json!({}))),
            [
                &swarm(),
                "  member_id:      \"bob\"",
                "  session:        a new pull-only session",
                "  replaces:       none",
                "  credential:     none is issued",
            ]
        );
        let r = open(
            "alice",
            json!({"session_id": ALICE, "epoch": 2}),
            json!({"credential": {"ttl_ms": 60_000}}),
        );
        let replaces = format!("  replaces:       {ALICE} epoch 2 owner {DRV}");
        assert_eq!(
            facts(&h, &r),
            [
                &swarm(),
                "  member_id:      \"alice\"",
                "  session:        a new pull-only session",
                &replaces,
                "  ceiling:        follows the member's grants",
                "  ttl_ms (given): 60000 (about 0 h 1 min, from the issue on)",
            ]
        );
    }

    struct Closed(String);

    impl Terminal for Closed {
        fn show(&mut self, text: &str) -> Result<(), TerminalError> {
            self.0.push_str(text);
            Ok(())
        }

        fn secret(&mut self, _prompt: &str) -> Result<Secret, TerminalError> {
            panic!("asked for the passphrase")
        }
    }

    struct Zero;

    impl RandomSource for Zero {
        fn fill(&self, buf: &mut [u8]) -> Result<(), RandomError> {
            buf.fill(0);
            Ok(())
        }
    }

    /// What cannot be shown is not approved: nothing is asked, stored or written.
    #[test]
    fn a_request_that_points_to_nothing_is_not_approved() {
        let mut h = harness();
        let mut elsewhere = json!({"swarm_id": REGISTERED});
        let other = issue(ALICE, 2, elsewhere.clone());
        elsewhere["swarm_id"] = json!("swarm_2123456789ABCDEFGHJKMNPQRS");
        for (r, why) in [
            (issue(OLD, 1, json!({})), "no longer current"),
            (issue(ALICE, 1, json!({})), "does not have"),
            (
                issue("sess_7123456789ABCDEFGHJKMNPQRS", 1, json!({})),
                "does not have",
            ),
            (other, "does not have"),
            (issue(ALICE, 2, elsewhere.clone()), "does not have"),
            (open("alice", Value::Null, json!({})), "expected_session"),
            (
                open("alice", json!({"session_id": OLD, "epoch": 1}), json!({})),
                "expected_session",
            ),
            (
                open("bob", json!({"session_id": ALICE, "epoch": 2}), json!({})),
                "expected_session",
            ),
            (open("bob", Value::Null, elsewhere), "does not have"),
        ] {
            let mut t = Closed(String::new());
            let e = operator::approve(
                h.service.store_mut(),
                &mut t,
                &Zero,
                &r,
                Path::new("/receipt"),
                300_000,
                Kernel {
                    node: NodeId::from_u128(5),
                    instance: KernelInstanceId::from_u128(6),
                },
                WallMs(1_700_000_000_000),
                &mut |_, _| panic!("wrote a receipt"),
            )
            .unwrap_err();
            assert!(e.contains(why), "{e}: {:?}", r.params);
            assert_eq!(t.0, "");
        }
    }
}
