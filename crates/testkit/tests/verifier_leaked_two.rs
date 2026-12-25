//! What `principal rotate --leaked` of a driver ends beside its credentials (SPEC §12.2 "A
//! leaked token"): written from the design before the code. "Holder" is whoever had the
//! token of driver A; driver B is honest. On both stores and without Paseo.

#[cfg(test)]
mod tests {
    use serde_json::{Map, Value, json};
    use swarm_kernel_core::credential::{Credential, CredentialState, NewCredential};
    use swarm_kernel_core::delivery::DeliveryState;
    use swarm_kernel_core::ids::{CredentialId, Epoch};
    use swarm_kernel_core::lineage::{
        Intent, IntentKind, IntentState, LineageState, ProposalState, SettlementReason,
    };
    use swarm_kernel_core::operator::{Acceptance, SeenSession};
    use swarm_kernel_core::traits::{AuditEvent, StoreError, WallMs};
    use swarm_kernel_proto::handshake::Version;
    use swarm_kernel_server::auth::token_hash;
    use swarm_kernel_server::caller::{Caller, ConnectionId};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRV_A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const DRV_B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const DRV_C: &str = "drv_2123456789ABCDEFGHJKMNPQRS";
    const LEAD: &str = "sess_0123456789ABCDEFGHJKMNPQRS";
    const ALICE: &str = "sess_1123456789ABCDEFGHJKMNPQRS";
    const BOB: &str = "sess_2123456789ABCDEFGHJKMNPQRS";
    const CAROL: &str = "sess_3123456789ABCDEFGHJKMNPQRS";
    const WORK: &str = "int_0123456789ABCDEFGHJKMNPQRS";
    const NOW: u64 = 1_700_000_000_000;
    const KIND: &str = "acme.chat";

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
        no_text_of_the_holder_is_handed_out => handed_out;
        an_unknown_outcome_ends_and_stays_ended => unknown;
        what_the_holder_called_handed_off_leaves_the_inbox => inbox;
        honest_mail_waits_for_a_suspended_member => waits;
        work_that_the_driver_ever_leased_ends => ever_leased;
        a_rebind_does_not_free_a_suspended_member => rebound;
        every_credential_for_a_session_of_the_driver_ends => credentials;
        members_that_the_driver_asked_for_end => spawned;
        a_native_session_ends_as_at_a_revocation => native;
        accepted_or_replaced_a_member_gets_its_mail_in_order => ways_out;
        mail_from_a_member_that_the_driver_asked_for_ends => below;
        an_old_member_counts_for_whoever_asked_for_it => long_ago;
        the_mail_of_an_ended_member_is_over_too => ended_before;
        an_id_of_the_holder_stays_its_own_in_the_policy => named_again;
        a_rebind_that_waited_keeps_the_mark_and_its_number => rebind_waited;
        only_what_was_seen_is_accepted => accepted;
        a_driver_can_refuse_an_agent_that_it_did_not_start => key_in_use;
        an_ended_message_answers_as_ended => answers;
        each_rotation_is_complete_by_itself => repeated;
        a_rejected_proposal_of_another_driver_spares_nobody => rejected;
        work_that_waits_for_ended_work_ends_too => dependents;
        random_steps_let_nothing_of_the_holder_through => random;
    }

    fn harness<S: FixtureStore>() -> Harness<S> {
        harness_in("kernel")
    }

    fn harness_in<S: FixtureStore>(authority: &str) -> Harness<S> {
        harness_with(authority, &["ack", "lifecycle", "ext.paseo"])
    }

    fn harness_with<S: FixtureStore>(authority: &str, capabilities: &[&str]) -> Harness<S> {
        let revision = u64::from(authority == "kernel");
        let driver = |id: &str| {
            json!({"kind": "driver", "id": id, "scopes": [SWARM], "operator": OP,
                "capabilities": capabilities})
        };
        let session = |id: &str, member: &str, driver: &str| {
            json!({"session_id": id, "member_id": member, "driver_id": driver, "epoch": 1,
                "binding": {"kind": KIND, "handle": format!("h-{member}")}})
        };
        let members: Vec<Value> = ["lead", "alice", "bob", "carol", "dave", "erin"]
            .iter()
            .map(|m| json!({"member_id": m, "role_id": "w", "provider": "codex"}))
            .collect();
        authority_harness::<S>(&json!({
            "clock": {"now_utc_ms": NOW},
            "policy": {"format": 1, "orchestrator_member_id": "lead",
                "roles": [{"role_id": "w",
                    "grants": [{"capability": "team.message", "scope": "*"},
                        {"capability": "swarm.spawn"}]}],
                "spawn_policy": {"auto_approve": true, "max_generated_members": 16,
                    "max_depth": 2, "allowed_providers": ["codex"], "out_of_policy": "propose"},
                "members": members,
                "concurrency": {"per_provider": {"codex": 32}, "expiry_minutes": 30}},
            "authority": {SWARM: {"authority": authority, "native_mode": "off",
                "mode_revision": revision}},
            "principals": {
                "operator": {"kind": "operator", "id": OP, "scopes": [SWARM]},
                "driver_a": driver(DRV_A), "driver_b": driver(DRV_B),
                "driver_c": driver(DRV_C)},
            "sessions": [session(LEAD, "lead", DRV_A), session(ALICE, "alice", DRV_A),
                session(BOB, "bob", DRV_B), session(CAROL, "carol", DRV_B)],
            "grants": []
        }))
        .expect("harness")
    }

    struct Driver {
        caller: Caller,
        ops: u64,
    }

    impl Driver {
        fn unattached<S: FixtureStore>(h: &Harness<S>, label: &str, conn: u64) -> Self {
            let caller = h.caller(label).expect("caller").on(ConnectionId(conn));
            Self { caller, ops: 0 }
        }

        fn attached<S: FixtureStore>(h: &mut Harness<S>, label: &str, conn: u64) -> Self {
            let caller = h.caller(label).expect("caller").on(ConnectionId(conn));
            let mut d = Self { caller, ops: 0 };
            let op = d.operation();
            d.ok(
                h,
                "driver.attach",
                json!({"swarm_id": SWARM, "worker_generation": conn,
                    "binding_kinds": [KIND, "paseo"], "operation_id": op}),
            );
            d
        }

        fn operation(&mut self) -> String {
            self.ops = self.ops.saturating_add(1);
            format!("op-{:?}-{}", self.caller.connection, self.ops)
        }

        fn ask<S: FixtureStore>(
            &self,
            h: &mut Harness<S>,
            method: &str,
            params: &Value,
        ) -> Result<Map<String, Value>, String> {
            let r = h.call_at(&self.caller, Version::V0_3, method, params);
            r.ok()
                .cloned()
                .ok_or_else(|| r.code().unwrap_or("none").to_owned())
        }

        fn ok<S: FixtureStore>(
            &self,
            h: &mut Harness<S>,
            method: &str,
            params: Value,
        ) -> Map<String, Value> {
            match self.ask(h, method, &params) {
                Ok(r) => r,
                Err(e) => panic!("{method}: {e}"),
            }
        }

        /// Sends `body` and returns the delivery.
        fn send<S: FixtureStore>(
            &mut self,
            h: &mut Harness<S>,
            from: &str,
            to: &str,
            body: &str,
        ) -> String {
            let key = self.operation();
            let sent = self.ok(
                h,
                "message.send",
                json!({"swarm_id": SWARM, "from": {"session_id": from, "epoch": 1}, "to": to,
                    "thread_id": "t", "summary": "s", "body": body, "idempotency_key": key}),
            );
            sent["delivery_id"].as_str().expect("id").to_owned()
        }

        /// Everything that is handed out now: delivery, lease epoch and text.
        fn lease<S: FixtureStore>(&self, h: &mut Harness<S>) -> Vec<(String, u64, String)> {
            let got = self.ok(h, "driver.lease", json!({"max": 16}));
            let all = got["leases"].as_array().expect("leases");
            all.iter()
                .map(|l| {
                    (
                        l["delivery_id"].as_str().expect("id").to_owned(),
                        l["lease_epoch"].as_u64().expect("epoch"),
                        l["message"]["body"].as_str().expect("body").to_owned(),
                    )
                })
                .collect()
        }

        fn report<S: FixtureStore>(
            &self,
            h: &mut Harness<S>,
            delivery: &str,
            epoch: u64,
            outcome: &str,
        ) -> Result<Map<String, Value>, String> {
            let p = json!({"delivery_id": delivery, "lease_epoch": epoch,
                "outcome": {"kind": outcome}});
            self.ask(h, "driver.report", &p)
        }

        fn work<S: FixtureStore>(&self, h: &mut Harness<S>) -> Vec<Value> {
            let got = self.ok(h, "driver.intents", json!({"swarm_id": SWARM}));
            got["intents"].as_array().expect("intents").clone()
        }
    }

    /// The rotation, as the command does it: in the store, beside the service.
    fn rotate<S: FixtureStore>(h: &mut Harness<S>, label: &str) {
        let who = h.principal_ref(label).expect("principal");
        // Every token is a new one.
        let n = u8::try_from(h.service.store().audit_view().len() % 250).expect("small");
        let mut hash = token_hash(&[n; 32]);
        hash[0] = *label.as_bytes().last().expect("label");
        let done = h.service.store_mut().rotate_leaked(
            &who,
            hash,
            WallMs(NOW + 1),
            &swarm_kernel_testkit::fakes::forms(),
        );
        done.expect("rotate").expect("stored");
    }

    fn state<S: FixtureStore>(h: &Harness<S>, delivery: &str) -> (DeliveryState, bool) {
        let r = h.record(&delivery.parse().expect("id")).expect("record");
        (r.status.state, r.status.outcome_unknown)
    }

    /// Credential `n` for the session of `member`, issued by `issuer`.
    fn credential<S: FixtureStore>(
        h: &mut Harness<S>,
        n: u8,
        (member, session): (&str, &str),
        issuer: &str,
    ) -> Caller {
        let id = CredentialId::from_u128(u128::from(n));
        let new = NewCredential {
            credential: Credential {
                credential_id: id,
                swarm: SWARM.parse().expect("swarm"),
                member: member.parse().expect("member"),
                session: session.parse().expect("session"),
                epoch: Epoch::new(1).expect("epoch"),
                ceiling: None,
                issued_by: h.principal_ref(issuer).expect("principal"),
                issued_at: WallMs(NOW),
                expires_at: WallMs(NOW + 86_400_000),
                state: CredentialState::Live,
            },
            token_hash: token_hash(&[n; 32]),
            audit: AuditEvent {
                kind: "credential.issued",
                detail: String::new(),
            },
            operation: None,
        };
        let store = h.service.store_mut();
        store.issue_credential(new, WallMs(NOW)).expect("issue");
        let mut c = Caller::session(id, SWARM.parse().expect("swarm"));
        c.credential_epoch = Some(1);
        c
    }

    /// A session credential of `bob`, issued by the honest driver.
    fn bob<S: FixtureStore>(h: &mut Harness<S>) -> Caller {
        credential(h, 7, ("bob", BOB), "driver_b")
    }

    /// The texts in the inbox of `who`.
    fn shown<S: FixtureStore>(h: &mut Harness<S>, who: &Caller) -> Vec<String> {
        let r = h.call_at(who, Version::V0_4, "message.inbox", &json!({}));
        let Some(ok) = r.ok() else {
            panic!("inbox: {:?}", r.code())
        };
        let items = ok["items"].as_array().expect("items");
        items
            .iter()
            .map(|i| i["message"]["body"].as_str().expect("body").to_owned())
            .collect()
    }

    // ------------------------------------------------------------ R1

    fn handed_out<S: FixtureStore>() {
        let mut h = harness::<S>();
        let mut a = Driver::attached(&mut h, "driver_a", 1);
        let mut b = Driver::attached(&mut h, "driver_b", 2);
        let mut foreign = Vec::new();
        for (from, member) in [(LEAD, "lead"), (ALICE, "alice")] {
            for to in ["alice", "lead", "bob", "carol", "dave"] {
                if to == member {
                    continue;
                }
                foreign.push(a.send(&mut h, from, to, "of the holder"));
            }
        }
        let honest = b.send(&mut h, BOB, "carol", "honest");
        rotate(&mut h, "driver_a");
        let a = Driver::attached(&mut h, "driver_a", 3);
        let mut texts: Vec<String> = Vec::new();
        for d in [&b, &a, &b] {
            texts.extend(d.lease(&mut h).into_iter().map(|l| l.2));
        }
        assert_eq!(texts, ["honest"]);
        for id in &foreign {
            assert_eq!(state(&h, id), (DeliveryState::Expired, false));
        }
        assert_eq!(state(&h, &honest).0, DeliveryState::Dispatching);
    }

    // ------------------------------------------------------------ D3

    fn unknown<S: FixtureStore>() {
        let mut h = harness::<S>();
        let mut a = Driver::attached(&mut h, "driver_a", 1);
        let b = Driver::attached(&mut h, "driver_b", 2);
        // One that B has at this moment, and one of which B does not know the outcome.
        let first = a.send(&mut h, LEAD, "bob", "of the holder 1");
        let lost = b.lease(&mut h);
        assert_eq!(lost.len(), 1);
        b.report(&mut h, &first, lost[0].1, "uncertain")
            .expect("uncertain");
        let second = a.send(&mut h, LEAD, "bob", "of the holder 2");
        let open = b.lease(&mut h);
        assert_eq!(open.len(), 1);
        assert_eq!(state(&h, &first).0, DeliveryState::Uncertain);
        assert_eq!(state(&h, &second).0, DeliveryState::Dispatching);
        let bob = bob(&mut h);
        rotate(&mut h, "driver_a");
        for id in [&first, &second] {
            assert_eq!(state(&h, id), (DeliveryState::Expired, true));
        }
        assert_eq!(shown(&mut h, &bob), Vec::<String>::new());
        // Late evidence of the honest driver changes nothing.
        let late = b.report(&mut h, &second, open[0].1, "handed_off");
        assert_eq!(late.err().as_deref(), Some("conflict"));
        let mut h = h.restart().expect("restart");
        h.tick().expect("tick");
        for id in [&first, &second] {
            assert_eq!(state(&h, id), (DeliveryState::Expired, true));
        }
        assert_eq!(shown(&mut h, &bob), Vec::<String>::new());
    }

    // ------------------------------------------------------------ D4

    fn inbox<S: FixtureStore>() {
        let mut h = harness::<S>();
        let mut a = Driver::attached(&mut h, "driver_a", 1);
        let mut b = Driver::attached(&mut h, "driver_b", 2);
        let foreign = a.send(&mut h, LEAD, "bob", "of the holder");
        let honest = b.send(&mut h, CAROL, "bob", "honest");
        for (id, epoch, _) in b.lease(&mut h) {
            b.report(&mut h, &id, epoch, "handed_off").expect("report");
        }
        // The per-member order hands out one at a time.
        for (id, epoch, _) in b.lease(&mut h) {
            b.report(&mut h, &id, epoch, "handed_off").expect("report");
        }
        let bob = bob(&mut h);
        rotate(&mut h, "driver_a");
        assert_eq!(state(&h, &foreign), (DeliveryState::HandedOff, false));
        assert_eq!(state(&h, &honest), (DeliveryState::HandedOff, false));
        assert_eq!(shown(&mut h, &bob), ["honest"]);
        let mut h = h.restart().expect("restart");
        assert_eq!(shown(&mut h, &bob), ["honest"]);
    }

    // ------------------------------------------------------------ R2

    fn waits<S: FixtureStore>() {
        let mut h = harness::<S>();
        let mut b = Driver::attached(&mut h, "driver_b", 2);
        let to_a = b.send(&mut h, BOB, "alice", "honest, to alice");
        let to_b = b.send(&mut h, BOB, "carol", "honest, to carol");
        rotate(&mut h, "driver_a");
        let a = Driver::attached(&mut h, "driver_a", 3);
        assert_eq!(a.lease(&mut h), Vec::new());
        assert_eq!(state(&h, &to_a), (DeliveryState::Queued, false));
        assert_eq!(b.lease(&mut h).len(), 1);
        assert_eq!(state(&h, &to_b).0, DeliveryState::Dispatching);
        // Nor does the member act.
        let p = json!({"swarm_id": SWARM, "from": {"session_id": ALICE, "epoch": 1},
            "to": "bob", "thread_id": "t", "summary": "s", "body": "x",
            "idempotency_key": "k"});
        let sent = a.ask(&mut h, "message.send", &p);
        assert_eq!(sent.err().as_deref(), Some("forbidden"));
    }

    // ------------------------------------------------------------ D1, R3, R5

    /// The same agent in a new session is still one that nobody has accepted.
    fn rebound<S: FixtureStore>() {
        let mut h = harness::<S>();
        let mut b = Driver::attached(&mut h, "driver_b", 2);
        let honest = b.send(&mut h, BOB, "alice", "honest");
        rotate(&mut h, "driver_a");
        let mut a = Driver::attached(&mut h, "driver_a", 3);
        h.seed_intents(
            &json!({"intents": [{"intent_id": WORK, "kind": "rebind", "member_id": "alice",
            "origin": "placement", "replay_key": "rk", "binding_kind": KIND,
            "expected_session": {"session_id": ALICE, "epoch": 1}}]}),
        )
        .expect("seed");
        assert_eq!(a.work(&mut h).len(), 1);
        let op = a.operation();
        let bound = a.ok(
            &mut h,
            "session.bind",
            json!({"swarm_id": SWARM, "member_id": "alice", "intent_id": WORK,
                "binding": {"kind": KIND, "handle": "h-alice"}, "operation_id": op}),
        );
        assert_ne!(bound["session"]["session_id"], json!(ALICE));
        assert_eq!(a.lease(&mut h), Vec::new());
        assert_eq!(state(&h, &honest), (DeliveryState::Queued, false));
    }

    fn credentials<S: FixtureStore>() {
        let mut h = harness::<S>();
        let mut issued = Vec::new();
        for (n, (whose, issuer)) in (10..).zip([
            (("alice", ALICE), "driver_a"),
            (("alice", ALICE), "operator"),
            (("lead", LEAD), "driver_b"),
            (("bob", BOB), "driver_a"),
            (("bob", BOB), "operator"),
            (("carol", CAROL), "driver_b"),
        ]) {
            let c = credential(&mut h, n, whose, issuer);
            assert!(matches!(h.service.credential_current(&c), Ok(true)));
            issued.push((format!("{} by {issuer}", whose.0), c));
        }
        rotate(&mut h, "driver_a");
        let live: Vec<&str> = issued
            .iter()
            .filter(|(_, c)| matches!(h.service.credential_current(c), Ok(true)))
            .map(|(name, _)| name.as_str())
            .collect();
        assert_eq!(live, ["bob by operator", "carol by driver_b"]);
    }

    /// `member.spawn` as `d` below its member `parent`; another provider than the policy
    /// allows makes a proposal.
    fn spawn<S: FixtureStore>(
        h: &mut Harness<S>,
        d: &mut Driver,
        parent: &str,
        name: &str,
        provider: &str,
    ) -> Map<String, Value> {
        let op = d.operation();
        let digest = |b: &str| format!("sha256:{}", b.repeat(32));
        d.ok(
            h,
            "member.spawn",
            json!({"swarm_id": SWARM, "parent": {"session_id": parent, "epoch": 1},
                "member_id": name, "provider": provider,
                "grants": [{"capability": "team.message", "scope": "*"},
                    {"capability": "swarm.spawn"}],
                "request_digest": digest("aa"), "launch_digest": digest("bb"),
                "prompt_digest": digest("cc"), "replay_key": format!("rk-{name}"),
                "operation_id": op}),
        )
    }

    fn approve<S: FixtureStore>(h: &mut Harness<S>, spawned: &Map<String, Value>) {
        let proposal = &spawned["proposal"];
        let p = json!({"swarm_id": SWARM, "proposal_id": proposal["proposal_id"],
            "proposal_digest": proposal["proposal_digest"],
            "operation_id": proposal["member_id"]});
        h.approve("operator", "member.approve", &p).expect("grant");
        let operator = h.caller("operator").expect("caller");
        let r = h.call_at(&operator, Version::V0_3, "member.approve", &p);
        assert_eq!(r.code(), None, "member.approve");
    }

    fn spawned<S: FixtureStore>() {
        let mut h = harness::<S>();
        let mut a = Driver::attached(&mut h, "driver_a", 1);
        let mut b = Driver::attached(&mut h, "driver_b", 2);
        // A generated member that runs already.
        let active = spawn(&mut h, &mut a, LEAD, "active", "codex");
        assert_eq!(a.work(&mut h).len(), 1);
        let op = a.operation();
        a.ok(
            &mut h,
            "session.bind",
            json!({"swarm_id": SWARM, "member_id": "active", "intent_id": active["intent_id"],
                "binding": {"kind": "paseo", "agent_id": "h-active"}, "operation_id": op}),
        );
        let mut proposals = Vec::new();
        for (d, parent, who) in [(&mut a, LEAD, "a"), (&mut b, BOB, "b")] {
            spawn(&mut h, d, parent, &format!("{who}-direct"), "codex");
            let approved = spawn(&mut h, d, parent, &format!("{who}-approved"), "other");
            approve(&mut h, &approved);
            let open = spawn(&mut h, d, parent, &format!("{who}-open"), "other");
            let id = open["proposal"]["proposal_id"].as_str().expect("id");
            proposals.push(id.parse().expect("proposal"));
        }
        rotate(&mut h, "driver_a");
        let swarm = SWARM.parse().expect("swarm");
        let store = h.service.store();
        let live: Vec<(String, LineageState)> = store
            .live_lineage(&swarm)
            .expect("lineage")
            .into_iter()
            .map(|m| (m.member_id.to_string(), m.state))
            .collect();
        let stays = |m: &str, s| (m.to_owned(), s);
        let mut sorted = live;
        sorted.sort_by(|x, y| x.0.cmp(&y.0));
        assert_eq!(
            sorted,
            [
                stays("active", LineageState::Active),
                stays("b-approved", LineageState::Admitted),
                stays("b-direct", LineageState::Admitted),
            ]
        );
        let states: Vec<ProposalState> = proposals
            .iter()
            .map(|id| store.proposal(id).expect("read").expect("row").state)
            .collect();
        assert_eq!(states, [ProposalState::Rejected, ProposalState::Pending]);
        // Its driver starts none of them, and the ID stays used.
        let mut a = Driver::attached(&mut h, "driver_a", 3);
        for i in a.work(&mut h) {
            let member = i["member_id"].as_str().expect("member");
            assert!(!member.starts_with("a-"), "{member}");
        }
        let op = a.operation();
        let again = json!({"swarm_id": SWARM, "parent": {"session_id": BOB, "epoch": 1},
            "member_id": "a-direct", "provider": "codex", "grants": [],
            "request_digest": format!("sha256:{}", "aa".repeat(32)),
            "launch_digest": format!("sha256:{}", "bb".repeat(32)),
            "prompt_digest": format!("sha256:{}", "cc".repeat(32)),
            "replay_key": "rk-again", "operation_id": op});
        let refused = b.ask(&mut h, "member.spawn", &again);
        assert_eq!(refused.err().as_deref(), Some("conflict"));
    }

    /// Driver B asked for the same member ID, a human said no, and A spawned it in the same
    /// millisecond: the refusal does not make it a member of B.
    fn rejected<S: FixtureStore>() {
        let mut h = harness::<S>();
        let mut a = Driver::attached(&mut h, "driver_a", 1);
        let mut b = Driver::attached(&mut h, "driver_b", 2);
        let asked = spawn(&mut h, &mut b, BOB, "twin", "other");
        let id = &asked["proposal"]["proposal_id"];
        let p = json!({"swarm_id": SWARM, "proposal_id": id, "operation_id": "no"});
        let operator = h.caller("operator").expect("caller");
        let r = h.call_at(&operator, Version::V0_3, "member.reject", &p);
        assert_eq!(r.code(), None, "{}", String::from_utf8_lossy(&r.raw));
        spawn(&mut h, &mut a, LEAD, "twin", "codex");
        let id = id.as_str().expect("id").parse().expect("proposal");
        let row = h.service.store().proposal(&id).expect("read").expect("row");
        let swarm = SWARM.parse().expect("swarm");
        let twin = |h: &Harness<S>| {
            let live = h.service.store().live_lineage(&swarm).expect("lineage");
            live.into_iter().find(|m| m.member_id.as_str() == "twin")
        };
        let member = twin(&h).expect("admitted");
        assert_eq!(row.decided_at, Some(member.admitted_at));
        rotate(&mut h, "driver_a");
        assert!(twin(&h).is_none());
        let mut a = Driver::attached(&mut h, "driver_a", 3);
        assert!(a.work(&mut h).iter().all(|i| i["kind"] == "cleanup"));
        let _ = a.operation();
    }

    /// The state of the honest mail of driver B to a member of A, by what A had done with it.
    fn native<S: FixtureStore>() {
        let mut seen = Vec::new();
        for revoke in [true, false] {
            let mut states = Vec::new();
            for step in ["queued", "leased", "uncertain"] {
                let mut h = harness_in::<S>("native");
                let mut a = Driver::unattached(&h, "driver_a", 1);
                let mut b = Driver::unattached(&h, "driver_b", 2);
                let honest = b.send(&mut h, BOB, "alice", "honest");
                if step != "queued" {
                    let got = a.lease(&mut h);
                    assert_eq!(got.len(), 1, "{step}");
                    if step == "uncertain" {
                        a.report(&mut h, &honest, got[0].1, "uncertain")
                            .expect("report");
                    }
                }
                let who = h.principal_ref("driver_a").expect("principal");
                if revoke {
                    h.service.revoke_principal(&who).expect("revoke");
                } else {
                    rotate(&mut h, "driver_a");
                }
                let mut h = h.restart().expect("restart");
                h.tick().expect("tick");
                let r = h.record(&honest.parse().expect("id")).expect("record");
                states.push((
                    step,
                    r.status.state,
                    r.status.outcome_unknown,
                    r.domain.stranded,
                ));
                let _ = a.operation();
            }
            seen.push(states);
        }
        assert_eq!(seen[0], seen[1], "after a revocation, after the rotation");
    }

    // ------------------------------------------------------------ R4

    /// Who leases the work, in this order; each but the last gives it back.
    const LEASED: [(&[&str], bool); 9] = [
        (&[], false),
        (&["driver_b"], false),
        (&["driver_a"], true),
        (&["driver_a", "driver_b"], true),
        (&["driver_b", "driver_a"], true),
        (&["driver_a", "driver_a"], true),
        // The row names only the last driver, so nobody can say that A was not the first.
        (&["driver_b", "driver_c"], true),
        (&["driver_a", "driver_b", "driver_c"], true),
        (&["driver_b", "driver_b"], true),
    ];

    fn ever_leased<S: FixtureStore>() {
        let mut kept = Vec::new();
        for (who, ends) in LEASED {
            for last in ["open", "given back"] {
                if who.is_empty() && last == "open" {
                    continue;
                }
                if !one::<S>(who, last == "given back", ends) {
                    kept.push(format!("{who:?} {last}"));
                }
            }
        }
        assert_eq!(kept, Vec::<String>::new(), "still open after the rotation");
    }

    /// The second waits for the first, the third for the second, and the fourth for nothing.
    fn dependents<S: FixtureStore>() {
        let mut h = harness::<S>();
        let a = Driver::attached(&mut h, "driver_a", 1);
        let id = |n: usize| format!("int_{n}123456789ABCDEFGHJKMNPQRS");
        let digest = |b: &str| format!("sha256:{}", b.repeat(32));
        let mut all = Vec::new();
        for (n, member, waits) in [
            (1, "dave", vec![]),
            (2, "erin", vec![id(1)]),
            (3, "erin", vec![id(2)]),
            (4, "erin", vec![]),
        ] {
            all.push(
                json!({"intent_id": id(n), "kind": "create", "member_id": member,
                "origin": "apply", "replay_key": id(n), "binding_kind": KIND,
                "depends_on": waits, "launch_digest": digest("bb"),
                "prompt_digest": digest("cc")}),
            );
        }
        // The fourth comes later, so that A does not lease it.
        let fourth = all.split_off(3);
        h.seed_intents(&json!({"intents": all})).expect("seed");
        assert_eq!(a.work(&mut h).len(), 1);
        h.seed_intents(&json!({"intents": fourth})).expect("seed");
        rotate(&mut h, "driver_a");
        let read = |n| {
            let row = h.service.store().intent(&id(n).parse().expect("id"));
            let row = row.expect("read").expect("row");
            (row.state, row.reason)
        };
        let waited = (
            IntentState::Cancelled,
            Some(SettlementReason::DependencyFailed),
        );
        assert_eq!(
            [read(1), read(2), read(3), read(4)],
            [
                (IntentState::Failed, Some(SettlementReason::Superseded)),
                waited,
                waited,
                (IntentState::Pending, None)
            ]
        );
    }

    /// Whether the work is as it has to be after the rotation.
    fn one<S: FixtureStore>(who: &[&str], given_back: bool, ends: bool) -> bool {
        let case = format!("{who:?}, given back {given_back}");
        let mut h = harness::<S>();
        let digest = |b: &str| format!("sha256:{}", b.repeat(32));
        h.seed_intents(&json!({"intents": [{"intent_id": WORK, "kind": "create",
            "member_id": "dave", "origin": "apply", "replay_key": "rk", "binding_kind": KIND,
            "launch_digest": digest("bb"), "prompt_digest": digest("cc")}]}))
            .expect("seed");
        let drivers: Vec<Driver> = ["driver_a", "driver_b", "driver_c"]
            .iter()
            .zip(1..)
            .map(|(l, n)| Driver::attached(&mut h, l, n))
            .collect();
        let named = |l: &str| {
            &drivers[["driver_a", "driver_b", "driver_c"]
                .iter()
                .position(|x| *x == l)
                .expect("driver")]
        };
        for (n, l) in who.iter().enumerate() {
            let got = named(l).work(&mut h);
            assert_eq!(got.len(), 1, "{case}: {l}");
            if given_back || n.saturating_add(1) < who.len() {
                let p = json!({"intent_id": WORK, "lease_epoch": got[0]["lease_epoch"],
                    "outcome": {"kind": "refused", "retryable": true, "reason": "x"}});
                named(l).ok(&mut h, "driver.intent_report", p);
            }
        }
        let read = |h: &Harness<S>| -> Intent {
            let id = WORK.parse().expect("id");
            h.service.store().intent(&id).expect("read").expect("row")
        };
        let before = read(&h);
        assert_eq!(before.lease_epoch, who.len() as u64, "{case}");
        rotate(&mut h, "driver_a");
        let after = read(&h);
        let swarm = SWARM.parse().expect("swarm");
        let open = h.service.store().open_intents(&swarm).expect("open");
        if !ends {
            assert_eq!(after, before, "{case}");
            assert_eq!(open, [before], "{case}");
            return true;
        }
        if after.state != IntentState::Failed {
            return false;
        }
        assert_eq!(after.reason, Some(SettlementReason::Superseded), "{case}");
        assert_eq!(open.len(), 1, "{case}");
        assert_eq!(open[0].kind, IntentKind::Cleanup, "{case}");
        assert_eq!(open[0].replay_key, before.replay_key, "{case}");
        // Only the last driver gets the clean-up, and nobody gets the work again.
        let a = Driver::attached(&mut h, "driver_a", 9);
        for (l, d) in [
            ("driver_a", &a),
            ("driver_b", named("driver_b")),
            ("driver_c", named("driver_c")),
        ] {
            let kinds: Vec<Value> = d.work(&mut h).iter().map(|i| i["kind"].clone()).collect();
            let want: &[&str] = if who.last() == Some(&l) {
                &["cleanup"]
            } else {
                &[]
            };
            assert_eq!(kinds, want, "{case}: {l}");
        }
        true
    }

    // ------------------------------------------------------------ the ways out, D1, D2

    /// The current session of `member`, as `session accept` compares it.
    fn seen<S: FixtureStore>(h: &Harness<S>, member: &str) -> Option<SeenSession> {
        let member = member.parse().expect("member");
        let now = h.service.store().current_session(&h.swarm, &member);
        let now = now.expect("read").expect("session");
        Some(SeenSession {
            member,
            session: now.session_id,
            epoch: now.epoch,
            suspended: now.suspended?,
        })
    }

    fn accept<S: FixtureStore>(h: &mut Harness<S>, seen: &[SeenSession]) -> Acceptance {
        let (op, swarm) = (OP.parse().expect("operator"), h.swarm);
        let store = h.service.store_mut();
        let done = store.accept_sessions(&op, 1, &swarm, seen, WallMs(NOW + 2));
        done.expect("accept")
    }

    /// Work for `alice` that replaces her session.
    fn replace<S: FixtureStore>(h: &mut Harness<S>, kind: &str) {
        let digest = |b: &str| format!("sha256:{}", b.repeat(32));
        let mut work = json!({"intent_id": WORK, "kind": kind, "member_id": "alice",
            "origin": "placement", "replay_key": "rk", "binding_kind": KIND,
            "expected_session": {"session_id": ALICE, "epoch": 1}});
        if kind == "reset" {
            work["origin"] = json!("reset");
            work["launch_digest"] = json!(digest("bb"));
            work["prompt_digest"] = json!(digest("cc"));
        }
        h.seed_intents(&json!({"intents": [work]})).expect("seed");
    }

    fn bind<S: FixtureStore>(h: &mut Harness<S>, d: &mut Driver, handle: &str) {
        assert_eq!(d.work(h).len(), 1);
        let op = d.operation();
        let p = json!({"swarm_id": SWARM, "member_id": "alice", "intent_id": WORK,
            "binding": {"kind": KIND, "handle": handle}, "operation_id": op});
        d.ok(h, "session.bind", p);
    }

    /// Hands over everything that waits, one after the other, and returns the texts.
    fn drain<S: FixtureStore>(h: &mut Harness<S>, drivers: &[&Driver]) -> Vec<String> {
        let mut texts = Vec::new();
        loop {
            let before = texts.len();
            for d in drivers {
                for (id, epoch, text) in d.lease(h) {
                    d.report(h, &id, epoch, "handed_off").expect("report");
                    texts.push(text);
                }
            }
            if texts.len() == before {
                return texts;
            }
        }
    }

    fn ways_out<S: FixtureStore>() {
        for way in ["accept", "reset"] {
            let mut h = harness::<S>();
            let mut a = Driver::attached(&mut h, "driver_a", 1);
            let mut b = Driver::attached(&mut h, "driver_b", 2);
            b.send(&mut h, BOB, "alice", "honest 1");
            a.send(&mut h, LEAD, "alice", "of the holder");
            b.send(&mut h, CAROL, "alice", "honest 2");
            rotate(&mut h, "driver_a");
            b.send(&mut h, BOB, "alice", "honest 3");
            let mut a = Driver::attached(&mut h, "driver_a", 3);
            assert_eq!(drain(&mut h, &[&a, &b]), Vec::<String>::new());
            if way == "accept" {
                let alice = seen(&h, "alice").expect("suspended");
                let done = accept(&mut h, &[alice]);
                // lead still waits for the human.
                assert_eq!(done, Acceptance::Done { still_suspended: 1 });
            } else {
                replace(&mut h, "reset");
                bind(&mut h, &mut a, "h-new");
            }
            assert_eq!(seen(&h, "alice"), None, "{way}");
            let got = drain(&mut h, &[&a, &b]);
            assert_eq!(got, ["honest 1", "honest 2", "honest 3"], "{way}");
            let c = seen(&h, "lead").expect("still suspended");
            assert_eq!(c.suspended, 1);
        }
    }

    /// `driver_a` asked for `kid` below its `lead`, and `kid` runs at `driver_b`. The holder can
    /// have asked for it, so what it sent ends at the rotation, and its own session waits for the
    /// human. What becomes of `lead` changes neither.
    fn below<S: FixtureStore>() {
        for lost in [false, true] {
            let mut h = harness::<S>();
            let mut a = Driver::attached(&mut h, "driver_a", 1);
            let mut b = Driver::attached(&mut h, "driver_b", 2);
            let kid = spawn(&mut h, &mut a, LEAD, "kid", "codex");
            assert_eq!(b.work(&mut h).len(), 1);
            let op = b.operation();
            let bound = b.ok(
                &mut h,
                "session.bind",
                json!({"swarm_id": SWARM, "member_id": "kid", "intent_id": kid["intent_id"],
                    "binding": {"kind": "paseo", "agent_id": "h-kid"}, "operation_id": op}),
            );
            let session = bound["session"]["session_id"].as_str().expect("id");
            let id = b.send(&mut h, session, "bob", "of the kid");
            rotate(&mut h, "driver_a");
            let a = Driver::attached(&mut h, "driver_a", 3);
            assert_eq!(drain(&mut h, &[&a, &b]), Vec::<String>::new());
            assert_eq!(state(&h, &id), (DeliveryState::Expired, false));
            if lost {
                let p = json!({"swarm_id": SWARM, "session": {"session_id": LEAD, "epoch": 1},
                    "reason": "lost", "operation_id": "end"});
                a.ask(&mut h, "session.end", &p).expect("end");
            } else {
                let lead = seen(&h, "lead").expect("suspended");
                accept(&mut h, &[lead]);
            }
            assert!(seen(&h, "kid").is_some());
            assert_eq!(drain(&mut h, &[&a, &b]), Vec::<String>::new());
            assert_eq!(state(&h, &id), (DeliveryState::Expired, false));
        }
    }

    /// Two old members, one that each driver asked for; `driver_b` runs both. Retention has
    /// removed the work that started them. That alone makes nobody the holder's.
    fn long_ago<S: FixtureStore>() {
        let mut h = harness::<S>();
        let mut a = Driver::attached(&mut h, "driver_a", 1);
        let mut b = Driver::attached(&mut h, "driver_b", 2);
        let mut asked = Vec::new();
        for (theirs, parent, name) in [(true, LEAD, "of-a"), (false, BOB, "of-b")] {
            let new = spawn(
                &mut h,
                if theirs { &mut a } else { &mut b },
                parent,
                name,
                "codex",
            );
            assert_eq!(b.work(&mut h).len(), 1);
            let op = b.operation();
            let p = json!({"swarm_id": SWARM, "member_id": name, "intent_id": new["intent_id"],
                "binding": {"kind": "paseo", "agent_id": format!("h-{name}")},
                "operation_id": op});
            b.ok(&mut h, "session.bind", p);
            asked.push(new["intent_id"].as_str().expect("id").to_owned());
        }
        h.clock.advance(40 * 24 * 3_600_000);
        for _ in 0..4 {
            h.tick().expect("tick");
            h.clock.advance(3_600_000);
        }
        for id in asked {
            let id = id.parse().expect("id");
            let row = h.service.store().intent(&id).expect("read");
            assert!(row.is_none(), "retention keeps {row:?}");
        }
        rotate(&mut h, "driver_a");
        assert!(seen(&h, "of-a").is_some(), "one that the driver asked for");
        assert_eq!(seen(&h, "of-b"), None, "one of another driver");
    }

    /// `driver_b` ran `kid`, which `driver_a` asked for. Before the rotation the holder, or a
    /// human who did not know the agent, ended it: one message was handed over, one is with
    /// `driver_b`, one waits. The end saves nothing of what it sent.
    fn ended_before<S: FixtureStore>() {
        for by_the_holder in [true, false] {
            let mut h = harness::<S>();
            let mut a = Driver::attached(&mut h, "driver_a", 1);
            let mut b = Driver::attached(&mut h, "driver_b", 2);
            let kid = spawn(&mut h, &mut a, LEAD, "kid", "codex");
            assert_eq!(b.work(&mut h).len(), 1);
            let op = b.operation();
            let bound = b.ok(
                &mut h,
                "session.bind",
                json!({"swarm_id": SWARM, "member_id": "kid", "intent_id": kid["intent_id"],
                    "binding": {"kind": "paseo", "agent_id": "h-kid"}, "operation_id": op}),
            );
            let session = bound["session"]["session_id"].as_str().expect("id");
            let honest = b.send(&mut h, CAROL, "bob", "honest");
            let read = b.send(&mut h, session, "bob", "read");
            for _ in 0..2 {
                for (id, epoch, _) in b.lease(&mut h) {
                    b.report(&mut h, &id, epoch, "handed_off").expect("report");
                }
            }
            let with_b = b.send(&mut h, session, "bob", "with B");
            assert_eq!(b.lease(&mut h).len(), 1);
            let waits = b.send(&mut h, session, "bob", "waits");
            if by_the_holder {
                let p = json!({"swarm_id": SWARM, "scope": "one",
                    "actor": {"session_id": LEAD, "epoch": 1}, "target_member_id": "kid",
                    "operation_id": "ends"});
                a.ask(&mut h, "member.terminate", &p).expect("terminate");
            } else {
                let p = json!({"swarm_id": SWARM, "scope": "remove",
                    "target_member_id": "kid", "operation_id": "ends"});
                let operator = h.caller("operator").expect("caller");
                let r = h.call_at(&operator, Version::V0_3, "member.terminate", &p);
                assert_eq!(r.code(), None);
            }
            assert_eq!(state(&h, &waits), (DeliveryState::Expired, false));
            assert_eq!(state(&h, &with_b), (DeliveryState::Uncertain, true));
            let who = bob(&mut h);
            rotate(&mut h, "driver_a");
            assert_eq!(shown(&mut h, &who), ["honest"], "holder: {by_the_holder}");
            assert_eq!(state(&h, &read), (DeliveryState::HandedOff, false));
            assert_eq!(state(&h, &with_b), (DeliveryState::Expired, true));
            assert_eq!(state(&h, &honest), (DeliveryState::HandedOff, false));
        }
    }

    /// `d` asked for `kid` and `driver_b` ran it. Its mail and that of `below`, which
    /// `driver_b` asked for under it, was handed over to bob. Then a human stopped them.
    /// Returns the delivery of each.
    fn stopped<S: FixtureStore>(
        h: &mut Harness<S>,
        b: &mut Driver,
        a: Option<&mut Driver>,
    ) -> [String; 2] {
        let kid = match a {
            Some(a) => spawn(h, a, LEAD, "kid", "codex"),
            None => spawn(h, b, BOB, "kid", "codex"),
        };
        let start = |h: &mut Harness<S>, b: &mut Driver, name: &str, of: &Value| {
            assert_eq!(b.work(h).len(), 1);
            let op = b.operation();
            let p = json!({"swarm_id": SWARM, "member_id": name, "intent_id": of,
                "binding": {"kind": "paseo", "agent_id": format!("h-{name}")},
                "operation_id": op});
            let bound = b.ok(h, "session.bind", p);
            bound["session"]["session_id"]
                .as_str()
                .expect("id")
                .to_owned()
        };
        let top = start(h, b, "kid", &kid["intent_id"]);
        let below = spawn(h, b, &top, "below", "codex");
        let below = start(h, b, "below", &below["intent_id"]);
        let sent = [
            b.send(h, &top, "bob", "of kid"),
            b.send(h, &below, "bob", "of below"),
        ];
        for (id, epoch, _) in b.lease(h) {
            b.report(h, &id, epoch, "handed_off").expect("report");
        }
        let p = json!({"swarm_id": SWARM, "scope": "stop_all", "operation_id": "stops"});
        let operator = h.caller("operator").expect("caller");
        let r = h.call_at(&operator, Version::V0_3, "member.terminate", &p);
        assert_eq!(r.code(), None);
        sent
    }

    /// Whether the rotation took this message out of the inbox.
    fn withdrawn<S: FixtureStore>(h: &Harness<S>, delivery: &str) -> bool {
        let found = h.service.store().delivery(&delivery.parse().expect("id"));
        let d = found.expect("read").expect("row");
        assert_eq!(d.status.state, DeliveryState::HandedOff);
        d.withdrawn
    }

    /// Long enough for retention to remove an ended member and what started it.
    fn forget<S: FixtureStore>(h: &mut Harness<S>) {
        h.clock.advance(40 * 24 * 3_600_000);
        for _ in 0..6 {
            h.tick().expect("tick");
            h.clock.advance(3_600_000);
        }
        let member = "kid".parse().expect("member");
        let row = h.service.store().latest_lineage(&h.swarm, &member);
        assert!(row.expect("read").is_none(), "retention keeps the member");
    }

    /// The ID of a member that `driver_a` asked for names the same member for good, so it is
    /// still the one that the holder asked for when a human puts it into the policy after it
    /// ended. What retention has removed by then changes nothing.
    fn named_again<S: FixtureStore>() {
        let mut wrong = Vec::new();
        for by_a in [true, false] {
            for again in [false, true] {
                for pruned in [false, true] {
                    let mut h = harness::<S>();
                    let mut a = Driver::attached(&mut h, "driver_a", 1);
                    let mut b = Driver::attached(&mut h, "driver_b", 2);
                    let sent = stopped(&mut h, &mut b, by_a.then_some(&mut a));
                    if again {
                        let who = h.caller("operator").expect("caller");
                        let of = json!({"swarm_id": SWARM});
                        let r = h.call_at(&who, Version::V0_3, "policy.get", &of);
                        let now = r.ok().expect("policy").clone();
                        let mut policy = now["policy"].clone();
                        let kid = json!({"member_id": "kid", "role_id": "w", "provider": "codex"});
                        policy["members"].as_array_mut().expect("members").push(kid);
                        let p = json!({"swarm_id": SWARM, "expected_revision": now["revision"],
                            "digest": format!("sha256:{}", "dd".repeat(32)), "policy": policy,
                            "plan": [], "operation_id": "again"});
                        h.approve("operator", "policy.commit", &p).expect("grant");
                        let r = h.call_at(&who, Version::V0_3, "policy.commit", &p);
                        assert_eq!(r.code(), None, "policy.commit");
                    }
                    if pruned {
                        forget(&mut h);
                    }
                    rotate(&mut h, "driver_a");
                    let gone = sent.map(|id| withdrawn(&h, &id));
                    if gone != [by_a; 2] {
                        wrong.push(format!(
                            "by A {by_a}, in the policy {again}, pruned {pruned}: {gone:?}"
                        ));
                    }
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// A switch to `kernel` retired `kid`. An earlier one may have brought it, of which nothing
    /// is kept: without an answer that names it, its mail stays. An answer to `driver_a` ends
    /// it all the same, and so does any other end without an answer.
    #[test]
    fn a_retired_member_that_nobody_asked_for_keeps_its_mail() {
        for (by_a, answered, reason, ends) in [
            (false, false, "switch_retired", false),
            (false, false, "stop_all", true),
            (false, true, "switch_retired", false),
            (true, true, "switch_retired", true),
        ] {
            let mut h = harness::<SqliteStore>();
            let mut a = Driver::attached(&mut h, "driver_a", 1);
            let mut b = Driver::attached(&mut h, "driver_b", 2);
            let sent = stopped(&mut h, &mut b, by_a.then_some(&mut a));
            let file = h.service.store().dir().expect("dir").join("ledger.sqlite3");
            let db = rusqlite::Connection::open(file).expect("open");
            let sql = "UPDATE lineage SET terminated_reason = ?1";
            assert_eq!(db.execute(sql, [reason]), Ok(2));
            if !answered {
                let sql = "DELETE FROM operations WHERE method = 'member.spawn'";
                assert_eq!(db.execute(sql, []), Ok(2));
            }
            rotate(&mut h, "driver_a");
            let gone = sent.map(|id| withdrawn(&h, &id));
            assert_eq!(gone, [ends; 2], "{by_a} {answered} {reason}");
        }
    }

    /// Mail of a member that `driver_a` asked for and that ended long ago is still in an inbox,
    /// and its sender or its Swarm cannot be read. Nobody can say that it is not from that
    /// member, so it leaves the inbox: a repair brings it back to nobody.
    #[test]
    fn old_mail_that_names_nobody_can_be_the_holders() {
        let mut wrong = Vec::new();
        for column in ["sender", "swarm"] {
            let mut h = harness::<SqliteStore>();
            let mut a = Driver::attached(&mut h, "driver_a", 1);
            let mut b = Driver::attached(&mut h, "driver_b", 2);
            let [id, _] = stopped(&mut h, &mut b, Some(&mut a));
            forget(&mut h);
            let file = h.service.store().dir().expect("dir").join("ledger.sqlite3");
            let db = rusqlite::Connection::open(file).expect("open");
            db.execute_batch("PRAGMA ignore_check_constraints = 1; PRAGMA foreign_keys = 0")
                .expect("sql");
            let of = format!("deliveries WHERE delivery_id = '{id}'");
            let was: String = db
                .query_row(&format!("SELECT {column} FROM {of}"), [], |r| r.get(0))
                .expect("value");
            let set = |to: &str| {
                let sql = format!("UPDATE deliveries SET {column} = ?1 WHERE delivery_id = '{id}'");
                assert_eq!(db.execute(&sql, [to]), Ok(1));
            };
            set("!");
            rotate(&mut h, "driver_a");
            set(&was);
            if !withdrawn(&h, &id) {
                wrong.push(column);
            }
        }
        assert!(wrong.is_empty(), "back in the inbox: {wrong:?}");
    }

    /// The `rebind` was open and never leased when the token was rotated. Whoever completes
    /// it, the new session is the same agent, so it needs the human as the old one did.
    fn rebind_waited<S: FixtureStore>() {
        for by in ["driver_a", "driver_b"] {
            let mut h = harness::<S>();
            let mut b = Driver::attached(&mut h, "driver_b", 2);
            b.send(&mut h, BOB, "alice", "honest");
            // The second rotation gives number 2, so that a new number would be seen.
            rotate(&mut h, "driver_a");
            replace(&mut h, "rebind");
            rotate(&mut h, "driver_a");
            let old = seen(&h, "alice").expect("suspended");
            assert_eq!(old.suspended, 2);
            let mut a = Driver::attached(&mut h, "driver_a", 3);
            let who = if by == "driver_a" { &mut a } else { &mut b };
            bind(&mut h, who, "h-alice-again");
            let new = seen(&h, "alice").expect("still suspended");
            assert_ne!(new.session, old.session);
            assert_eq!(new.suspended, old.suspended, "{by}");
            assert_eq!(drain(&mut h, &[&a, &b]), Vec::<String>::new(), "{by}");
            // Whoever looked before the bind did not see this session.
            let alice = old.member.clone();
            assert_eq!(accept(&mut h, &[old]), Acceptance::Changed(vec![alice]));
            assert!(seen(&h, "alice").is_some());
            assert_eq!(drain(&mut h, &[&a, &b]), Vec::<String>::new(), "{by}");
            accept(&mut h, &[new]);
            assert_eq!(drain(&mut h, &[&a, &b]), ["honest"], "{by}");
        }
    }

    /// Each value that a human saw is compared by itself, and one difference accepts nobody.
    fn accepted<S: FixtureStore>() {
        let mut h = harness::<S>();
        rotate(&mut h, "driver_a");
        let (lead, alice) = (seen(&h, "lead"), seen(&h, "alice"));
        let (lead, alice) = (lead.expect("suspended"), alice.expect("suspended"));
        let with = |f: &dyn Fn(&mut SeenSession)| {
            let mut s = alice.clone();
            f(&mut s);
            s
        };
        let changes = [
            with(&|s| s.session = LEAD.parse().expect("id")),
            with(&|s| s.epoch = Epoch::new(2).expect("epoch")),
            with(&|s| s.suspended = 2),
            with(&|s| s.member = "bob".parse().expect("member")),
            with(&|s| s.member = "dave".parse().expect("member")),
        ];
        for c in changes {
            let done = accept(&mut h, &[lead.clone(), c.clone()]);
            assert_eq!(done, Acceptance::Changed(vec![c.member.clone()]), "{c:?}");
            assert!(
                seen(&h, "lead").is_some() && seen(&h, "alice").is_some(),
                "{c:?}"
            );
        }
        // Nor by an operator of another epoch, one that does not exist or for another Swarm.
        let (op, swarm) = (OP.parse().expect("operator"), h.swarm);
        let stranger = "op_7123456789ABCDEFGHJKMNPQRS".parse().expect("operator");
        let other = "swarm_7123456789ABCDEFGHJKMNPQRS".parse().expect("swarm");
        for (who, epoch, of) in [(op, 2, swarm), (stranger, 1, swarm), (op, 1, other)] {
            let one = std::slice::from_ref(&alice);
            let store = h.service.store_mut();
            let done = store.accept_sessions(&who, epoch, &of, one, WallMs(NOW + 2));
            assert_eq!(done, Err(StoreError::Conflict), "{who} {epoch} {of}");
        }
        let done = accept(&mut h, std::slice::from_ref(&lead));
        assert_eq!(done, Acceptance::Done { still_suspended: 1 });
        // The second time it is suspended no more.
        let done = accept(&mut h, &[lead.clone(), alice.clone()]);
        assert_eq!(done, Acceptance::Changed(vec![lead.member]));
        // One that ended while the human compared is not brought back.
        let p = json!({"swarm_id": SWARM, "session": {"session_id": ALICE, "epoch": 1}, "reason": "lost",
            "operation_id": "end"});
        let a = Driver::attached(&mut h, "driver_a", 3);
        a.ok(&mut h, "session.end", p);
        let done = accept(&mut h, std::slice::from_ref(&alice));
        assert_eq!(done, Acceptance::Changed(vec![alice.member.clone()]));
        let row = h.service.store().session(&alice.session).expect("read");
        assert!(row.expect("row").ended.is_some());
        let left = accept(&mut h, &[]);
        assert_eq!(left, Acceptance::Done { still_suspended: 0 });
    }

    // ------------------------------------------------------------ C10

    /// The kernel cannot see an agent that the holder started under the `replay_key` of work
    /// that nobody leased. A driver that finds one refuses for good; here is what the kernel
    /// makes of that (SPEC §14.7), whether or not a lease without an effect came before.
    fn key_in_use<S: FixtureStore>() {
        for case in ["first", "a lapse", "back after", "back before"] {
            let caps = ["ack", "lifecycle", "ext.paseo", "idempotent_lifecycle"];
            let mut h = harness_with::<S>("kernel", &caps);
            let mut b = Driver::attached(&mut h, "driver_b", 2);
            let create = |n: u8| {
                let digest = |b: &str| format!("sha256:{}", b.repeat(32));
                json!({"intents": [{"intent_id": format!("int_{n}123456789ABCDEFGHJKMNPQRS"),
                    "kind": "create", "member_id": "dave", "origin": "apply",
                    "replay_key": format!("rk-{n}"), "binding_kind": KIND,
                    "launch_digest": digest("bb"), "prompt_digest": digest("cc")}]})
            };
            h.seed_intents(&create(1)).expect("seed");
            let refuse = |h: &mut Harness<S>, d: &Driver, i: &Value, retryable, reason: &str| {
                let p = json!({"intent_id": i["intent_id"], "lease_epoch": i["lease_epoch"],
                    "outcome": {"kind": "refused", "retryable": retryable, "reason": reason}});
                d.ok(h, "driver.intent_report", p);
            };
            if case == "back before" {
                let got = b.work(&mut h);
                refuse(&mut h, &b, &got[0], true, "x");
            }
            rotate(&mut h, "driver_a");
            if case == "back after" {
                let got = b.work(&mut h);
                refuse(&mut h, &b, &got[0], true, "x");
            }
            let mut a = Driver::attached(&mut h, "driver_a", 3);
            if case == "a lapse" {
                assert_eq!(a.work(&mut h).len(), 1);
                h.clock.advance(300_000);
                h.tick().expect("tick");
                a = Driver::attached(&mut h, "driver_a", 4);
                b = Driver::attached(&mut h, "driver_b", 5);
            }
            let got = a.work(&mut h);
            assert_eq!(got.len(), 1, "{case}");
            let epoch = if case == "first" { 1 } else { 2 };
            assert_eq!(got[0]["lease_epoch"], json!(epoch), "{case}");
            assert_eq!(got[0]["replay_key"], json!("rk-1"), "{case}");
            refuse(&mut h, &a, &got[0], false, "replay_key_in_use");
            let id = got[0]["intent_id"].as_str().expect("id");
            let row = h.service.store().intent(&id.parse().expect("id"));
            assert_eq!(
                row.expect("read").expect("row").state,
                IntentState::Failed,
                "{case}"
            );
            let dave = h
                .service
                .store()
                .current_session(&h.swarm, &"dave".parse().expect("id"));
            assert_eq!(dave.expect("read"), None, "{case}");
            // Only the lease whose outcome nobody knows leaves something to look for.
            let mut cleanups = 0_usize;
            for d in [&a, &b] {
                for i in d.work(&mut h) {
                    assert_eq!(i["kind"], "cleanup", "{case}: {i}");
                    cleanups = cleanups.saturating_add(1);
                    let p = json!({"intent_id": i["intent_id"], "lease_epoch": i["lease_epoch"],
                        "outcome": {"kind": "done"}});
                    d.ok(&mut h, "driver.intent_report", p);
                }
            }
            assert_eq!(cleanups, usize::from(case == "a lapse"), "{case}");
            h.seed_intents(&create(2)).expect("seed");
            let again = a.work(&mut h);
            assert_eq!(again.len(), 1, "{case}");
            assert_eq!(again[0]["replay_key"], "rk-2", "{case}");
        }
    }

    // ------------------------------------------------------------ D3, D4

    /// What a recipient and an operator get for a message that the rotation ended.
    fn answers<S: FixtureStore>() {
        let mut h = harness::<S>();
        let mut a = Driver::attached(&mut h, "driver_a", 1);
        let mut b = Driver::attached(&mut h, "driver_b", 2);
        let taken = a.send(&mut h, LEAD, "bob", "of the holder 1");
        assert_eq!(drain(&mut h, &[&b]).len(), 1);
        let lost = a.send(&mut h, LEAD, "bob", "of the holder 2");
        let got = b.lease(&mut h);
        b.report(&mut h, &lost, got[0].1, "uncertain")
            .expect("report");
        b.send(&mut h, CAROL, "bob", "honest");
        let bob = bob(&mut h);
        let before = shown(&mut h, &bob);
        assert!(before.iter().any(|t| t.starts_with("of the holder")));
        rotate(&mut h, "driver_a");
        assert_eq!(shown(&mut h, &bob), ["honest"]);
        let operator = h.caller("operator").expect("caller");
        let listed = h.call_at(
            &operator,
            Version::V0_3,
            "message.list",
            &json!({"swarm_id": SWARM}),
        );
        let listed = listed.ok().expect("list")["messages"].clone();
        let message = |d: &str| {
            let all = listed.as_array().expect("messages");
            let one = all
                .iter()
                .find(|m| m["delivery"]["delivery_id"] == json!(d));
            one.unwrap_or_else(|| panic!("{listed}"))["message_id"].clone()
        };
        for (d, state) in [(&taken, "handed_off"), (&lost, "expired")] {
            let id = message(d);
            let r = h.call_at(
                &bob,
                Version::V0_4,
                "message.ack",
                &json!({"message_ids": [id]}),
            );
            let raw = String::from_utf8_lossy(&r.raw).into_owned();
            assert!(raw.contains("\"result\":\"closed\""), "{state}: {raw}");
            let p = json!({"message_id": id});
            let got = h.call_at(&operator, Version::V0_3, "message.get", &p);
            let got = got.ok().expect("get").clone();
            assert_eq!(json!(got)["message"]["delivery"]["state"], state, "{got:?}");
        }
        // The operator cannot queue it again either.
        let p = json!({"swarm_id": SWARM, "delivery_id": lost, "action": "requeue", "accept_duplicate": true,
            "operation_id": "again"});
        h.approve("operator", "delivery.resolve", &p)
            .expect("grant");
        let r = h.call_at(&operator, Version::V0_3, "delivery.resolve", &p);
        assert_eq!(r.code(), Some("conflict"));
        assert_eq!(drain(&mut h, &[&b]), ["honest"]);
    }

    // ------------------------------------------------------------ more than one rotation

    /// Two drivers whose tokens leaked, in both orders; the second holder goes on until its
    /// own is rotated. And a plain rotation before.
    fn repeated<S: FixtureStore>() {
        for (first, second) in [("driver_a", "driver_b"), ("driver_b", "driver_a")] {
            let mut h = harness::<S>();
            let mut a = Driver::attached(&mut h, "driver_a", 1);
            let mut b = Driver::attached(&mut h, "driver_b", 2);
            a.send(&mut h, LEAD, "bob", "x");
            b.send(&mut h, BOB, "lead", "x");
            let plain = h.principal_ref(first).expect("principal");
            let store = h.service.store_mut();
            store
                .rotate_principal(&plain, [7; 32], WallMs(NOW))
                .expect("rotate");
            rotate(&mut h, first);
            let (from, to) = if second == "driver_a" {
                (LEAD, "bob")
            } else {
                (BOB, "lead")
            };
            let other = if second == "driver_a" { &mut a } else { &mut b };
            other.send(&mut h, from, to, "x again");
            rotate(&mut h, second);
            // Twice changes nothing but the number of the mark.
            rotate(&mut h, first);
            let a = Driver::attached(&mut h, "driver_a", 3);
            let b = Driver::attached(&mut h, "driver_b", 4);
            for m in ["lead", "alice", "bob", "carol"] {
                let s = seen(&h, m).expect("suspended");
                accept(&mut h, &[s]);
            }
            assert_eq!(drain(&mut h, &[&a, &b]), Vec::<String>::new(), "{first}");
            let mut a = a;
            a.send(&mut h, LEAD, "bob", "honest");
            assert_eq!(drain(&mut h, &[&a, &b]), ["honest"], "{first}");
        }
    }

    // ------------------------------------------------------------ random steps

    struct Dice(u64);

    impl Dice {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            usize::try_from(self.0 >> 11)
                .expect("64 bits")
                .checked_rem(n)
                .expect("n")
        }

        fn of<'a, T>(&mut self, all: &'a [T]) -> &'a T {
            &all[self.below(all.len())]
        }
    }

    /// Any order of what holder and honest driver do before the rotation, and of what the
    /// honest side does after it. No text of the holder is handed out or shown, no member of
    /// it starts, and no session of A acts unaccepted; and all honest mail arrives, once.
    fn random<S: FixtureStore>() {
        for seed in 1..=20 {
            walk::<S>(seed);
        }
    }

    fn walk<S: FixtureStore>(seed: u64) {
        let mut dice = Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let mut h = harness::<S>();
        let mut a = Driver::attached(&mut h, "driver_a", 1);
        let mut b = Driver::attached(&mut h, "driver_b", 2);
        let creds = [
            credential(&mut h, 30, ("alice", ALICE), "driver_a"),
            credential(&mut h, 31, ("alice", ALICE), "operator"),
            credential(&mut h, 32, ("bob", BOB), "driver_b"),
        ];
        let all = ["lead", "alice", "bob", "carol"];
        let mut open: Vec<(bool, String, u64, String)> = Vec::new();
        let mut honest: Vec<String> = Vec::new();
        let mut arrived: Vec<String> = Vec::new();
        let mut conn = 2_u64;
        let steps = dice.below(40).saturating_add(10);
        for n in 0..steps {
            let own = dice.below(2) == 0;
            let d = if own { &mut a } else { &mut b };
            match dice.below(11) {
                0..=3 => {
                    let from = *dice.of(if own { &[LEAD, ALICE] } else { &[BOB, CAROL] });
                    let member = all[[LEAD, ALICE, BOB, CAROL]
                        .iter()
                        .position(|s| *s == from)
                        .expect("known")];
                    let to = *dice.of(&all);
                    if to != member {
                        let text = format!("{} {n}", if own { "holder" } else { "honest" });
                        d.send(&mut h, from, to, &text);
                        if !own {
                            honest.push(text);
                        }
                    }
                }
                4 => {
                    let c = dice.below(3);
                    let text = format!("{} {n}", if c < 2 { "holder" } else { "honest" });
                    let p = json!({"to": "carol", "thread_id": "t", "summary": "s",
                        "body": text, "idempotency_key": format!("c{n}")});
                    let r = h.call_at(&creds[c], Version::V0_4, "message.send", &p);
                    assert_eq!(r.code(), None);
                    if c == 2 {
                        honest.push(text);
                    }
                }
                5 | 6 => {
                    let got = d.lease(&mut h);
                    open.extend(got.into_iter().map(|(i, e, t)| (own, i, e, t)));
                }
                7 | 8 if !open.is_empty() => {
                    let (of_a, id, epoch, text) = open.swap_remove(dice.below(open.len()));
                    let theirs = text.starts_with("holder");
                    // An unknown outcome of honest mail waits for a human, which is not the
                    // subject here.
                    let how = if theirs && dice.below(2) == 0 {
                        "uncertain"
                    } else {
                        "handed_off"
                    };
                    let d = if of_a { &a } else { &b };
                    if d.report(&mut h, &id, epoch, how).is_ok() && how == "handed_off" {
                        arrived.push(text);
                    }
                }
                9 => {
                    let label = if own { "a" } else { "b" };
                    let parent = if own { LEAD } else { BOB };
                    let provider = *dice.of(&["codex", "other"]);
                    let name = format!("{label}{n}");
                    let made = spawn(&mut h, d, parent, &name, provider);
                    if provider == "other" && dice.below(2) == 0 {
                        approve(&mut h, &made);
                    }
                }
                _ => {
                    h.clock.advance(1_000);
                    h.tick().expect("tick");
                }
            }
        }
        rotate(&mut h, "driver_a");
        // Nobody can say what became of those that a driver had at the rotation.
        let had: Vec<String> = open.iter().map(|o| o.3.clone()).collect();
        let mut names: Vec<String> = Vec::new();
        for n in 0..steps {
            if dice.below(4) == 0 {
                h = h.restart().expect("restart");
                conn = conn.saturating_add(2);
                a = Driver::attached(&mut h, "driver_a", conn);
                b = Driver::attached(&mut h, "driver_b", conn.saturating_add(1));
            } else if n == 0 {
                conn = conn.saturating_add(1);
                a = Driver::attached(&mut h, "driver_a", conn);
            }
            for d in [&a, &b] {
                if dice.below(3) == 0 {
                    names.extend(
                        d.work(&mut h)
                            .iter()
                            .filter(|i| i["kind"] != "cleanup")
                            .map(|i| i["member_id"].as_str().expect("member").to_owned()),
                    );
                }
            }
            for (member, session) in [("lead", LEAD), ("alice", ALICE)] {
                let p = json!({"swarm_id": SWARM, "from": {"session_id": session, "epoch": 1},
                    "to": "bob", "thread_id": "t", "summary": "s", "body": format!("late {n}"),
                    "idempotency_key": format!("late {member} {n}")});
                let sent = a.ask(&mut h, "message.send", &p);
                let waits = seen(&h, member);
                assert_eq!(sent.is_err(), waits.is_some(), "{seed}: {sent:?}");
                if sent.is_ok() {
                    honest.push(format!("late {n}"));
                }
                if let Some(s) = waits
                    && dice.below(8) == 0
                {
                    accept(&mut h, &[s]);
                }
            }
            for c in &creds[..2] {
                assert!(!matches!(h.service.credential_current(c), Ok(true)));
            }
            for text in shown(&mut h, &creds[2]) {
                assert!(!text.starts_with("holder"), "{seed}: {text}");
            }
            for d in [&a, &b] {
                for (id, epoch, text) in d.lease(&mut h) {
                    assert!(!text.starts_with("holder"), "{seed}: {text}");
                    d.report(&mut h, &id, epoch, "handed_off").expect("report");
                    arrived.push(text);
                }
            }
        }
        for m in ["lead", "alice"] {
            if let Some(s) = seen(&h, m) {
                accept(&mut h, &[s]);
            }
        }
        // What a driver still had is honest mail with a lease that is over by now.
        for (of_a, id, epoch, text) in open {
            if text.starts_with("honest") {
                let d = if of_a { &a } else { &b };
                if d.report(&mut h, &id, epoch, "handed_off").is_ok() {
                    arrived.push(text);
                }
            }
        }
        arrived.extend(drain(&mut h, &[&a, &b]));
        assert!(
            names.iter().all(|m| !m.starts_with('a')),
            "{seed}: {names:?}"
        );
        arrived.retain(|t| !t.starts_with("holder"));
        // None twice, none that nobody sent, and each other one is still open.
        for text in &arrived {
            let at = honest.iter().position(|t| t == text);
            honest.swap_remove(at.unwrap_or_else(|| panic!("{seed}: {text} twice")));
        }
        for text in &honest {
            assert!(had.contains(text), "{seed}: {text} did not arrive");
        }
        if !honest.is_empty() {
            let operator = h.caller("operator").expect("caller");
            let p = json!({"swarm_id": SWARM, "limit": 200});
            let r = h.call_at(&operator, Version::V0_3, "message.list", &p);
            let all = r.ok().expect("list")["messages"].clone();
            for m in all.as_array().expect("messages") {
                if honest.iter().any(|t| m["body"] == json!(t)) {
                    let state = &m["delivery"]["state"];
                    assert!(
                        state == "uncertain" || state == "dispatching",
                        "{seed}: {m}"
                    );
                }
            }
        }
    }
}
