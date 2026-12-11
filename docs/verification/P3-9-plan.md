# P3-9 readiness — member lifecycle, intents and Apply plan vectors

Prepared before kernel-dev's P3-9 handoff (SPEC §14.3–§14.8, §14.14 groups 6–9;
`kernel/docs/phase3-member-lifecycle.md` a0a7113 and its §6 test obligations; ATK-034,
ATK-037–ATK-041, ATK-016). The vectors below are the cases to write against the P3-9
runner fixtures; no implementation is read. Lead #1140 approved the split and #1141
accepted this plan (17cd286); the cases are grouped so each half can be handed off
separately.

## 0. Scope split and Lead rulings (Lead #1140/#1141)

- **9a** (first handoff): lineage, members, intent core, `driver.intents`, and the
  `session.bind` that completes `create`.
- **9b** (second): `driver.intent_report`, `driver.reconcile`, `intent.resolve`,
  intent listing, dependencies, the Apply plan, `member.reset` and `placement.change`.
- Case mapping: all of §2 and §3, plus `intent-issue`, `intent-lease-order`,
  `intent-bind-completes`, `intent-supersede-cleanup` and `intent-expiry` are 9a.
  `intent-dependencies`, `intent-lapse`, `intent-report`, `intent-resolve`,
  `intent-reconcile`, the intent list and all of §5 are 9b. V8 fault obligations
  follow the half that writes them; the migration test lands with 9a.
- **Ruling: `member.*` on a native Swarm** gets `conflict` / `not_kernel_primary` in a
  0.3 session, for both a revision-0 native Swarm and a managed native Swarm
  (SPEC §14.3 admission gate; §14.2 managed rule). Lower sessions keep their own
  behaviour: §14 methods are unknown (`protocol_error`, then close, before any Swarm
  check), and known 0.1/0.2 requests that name a `kernel` Swarm get `forbidden` with
  no `data`.
- **Ruling: 0.3 `session.bind` on a `kernel` Swarm requires `intent_id`** (SPEC §14.2).
  The bind must complete a `dispatching` `create`, `reset` or `rebind` intent leased
  to the attached connection at the current `driver_epoch` for that member and
  generation; otherwise `conflict` / `intent_required` or `intent_stale`. For the 9a
  handoff, kernel-dev lists every existing kernel-Swarm vector or test whose
  `session.bind` previously succeeded without `intent_id`, with the old and new
  expectation. Verify each change against SPEC §14.2/§14.7, and confirm that 0.1/0.2
  and native-Swarm bind vectors are unchanged (0.3 on a revision-0 native Swarm keeps
  the 0.1/0.2 bind rule).
- **Ruling (Lead #1188): kernel-made delivery settlements never go `queued → failed`.**
  They follow §8's authorization-loss rule: `queued` → `expired`, or `uncertain`
  when `outcome_unknown` is set; `dispatching` → `uncertain`; the reason
  (`member_terminated`, `downgraded`, `switch_abandoned`) stays in the audit event
  and the counts. This covers termination (§14.6), the offline downgrade (§12.5) and
  switch abandonment at the drain deadline (§14.9). Intents keep `pending` → `failed`.
  `state-machine/illegal-from-queued.json` stays unchanged. kernel-dev amends the
  SPEC prose in the 9a diff.
- **Ruling (Lead #1188): hard lineage depth cap 16, approvals included.** Approving a
  proposal at depth 16 is allowed; at depth 17 it is `conflict` / `depth_exceeded` (a
  new closed reason). A kernel-made `stop_all` policy revision keeps the old plugin
  `digest`; `policy.get` must return `auto_approve: false` regardless.
- **Ruling (Lead #1325): retrying a non-idempotent lease without
  `accept_duplicate` is `conflict` / `accept_duplicate_required`** (a new
  `error_v0_3` reason). Add it to the 9b `intent-resolve` case; it applies to a
  retry of an intent whose last lease did not declare `idempotent_lifecycle`.
- **Ruling (Lead #1325): `plan` is required on a `kernel` Swarm.** The existing
  9a `policy.commit` vectors that omit it gain `plan: []`; kernel-dev sends the
  exact vector list with the 9b HANDOFF. This is a vector amendment, not a
  relaxation of the plan validation cases in §5.
- **Ruling (Lead #1324, Q2): intent leases lapse on every attachment change.**
  Attach, supersede, close and restart revoke every `dispatching` intent leased
  under another `driver_epoch`; it becomes `uncertain`, or `pending` with
  `outcome_unknown` when the lease was idempotent. The 9a
  `authority/attach-generations` vector now seeds its create intent as `pending`
  (`lease_epoch` 0, no `driver_epoch`) and leases it on w1 at epoch 5 before
  `w1_bound`; `attached-only` keeps its epoch-1 seed. The attach-generations
  fixture is the Q2 regression: its old `dispatching` epoch-5 seed lapsed on the
  first epoch-1 attach (`intent_stale` at `w1_bound`), and the fixed case leases
  on w1 after the epoch-5 attach, so it covers the stale-driver_epoch
  revocation without changing its worker-generation/reattach/supersede purpose.
  The detailed `uncertain`/`pending outcome_unknown` assertions remain in
  `intent-lapse`.

## 1. Runner fixtures needed (request to kernel-dev with the handoff)

- `authority`/`attach` as in P3-7; `lineage` rows (member, generation, parent, state,
  grants, depth, provider); `proposals`; `intents`; `spawn_policy` in the fixture
  policy; `deliveries[].member` or sender/recipient for termination effects;
  `lifecycle` capability/`idempotent_lifecycle`; a fake clock for `never_bound`,
  proposal expiry (24 h), intent expiry and the spawn rate window.
- `tick` with `advance_ms` (already present) must run the lineage/proposal/intent
  expiries in the same step.
- Step results need `intents`, `lineage`, `proposals` reads and the
  `intent.list`/`lineage.get`/`member.proposals` pages; `driver.intents` leases and
  `driver.intent_report`.
- A `bind` step that carries `intent_id`, member, generation, lease epoch and
  `driver_epoch`, plus a lower-version (`0.2`) variant and a revision-0 native
  variant, so the intent-required rule can be exercised in every direction.
- V8 write points: the exact point names from `AUTHORITY_WRITE_POINTS`-style
  `LIFECYCLE_WRITE_POINTS` (spawn/approve/reject/terminate/bind/intent/plan/
  expiry), plus the V7→V8 migration test.
- 9b runner support: step expectations accept `events` (for example
  `["lifecycle.available", ...]`, routed with a successful reply, in order);
  `use_results` paths accept numeric array indices (`"l1.intents.0.intent_id"`);
  fixture intents accept `idempotent`, `driver_epoch`, `depends_on`,
  `publication_digest` and `expected_session`. `lifecycle.available` is per
  Swarm, paced to at most one per 100 ms, and dropped for a Swarm without an
  attachment.

## 2. §3.6 member methods (`member/`)

| id | steps | expected |
|---|---|---|
| `member-spawn-check-order` | non-live parent; existing member; chain not granted/delegation/invalid; duplicate proposal; caps | `not_live`, `member_exists`, `not_granted`/`delegation_exceeds`/`invalid_chain`, pending/`proposal_exists`, `busy`, in that order |
| `member-spawn-routing` | absent policy → every spawn pending; count/depth/provider/rate at boundaries; fake clock; manual approval not counted | `admitted` or proposal with exactly the routing reason; history only on automatic admissions |
| `member-spawn-repeat` | identical repeat; differing repeat | same proposal; `proposal_exists` |
| `member-approve` | digest mismatch; closed; parent changed/died; `member_id` taken; caps; gated | `digest_differs`, `proposal_closed`, `forbidden` (spawn reasons/`not_live`), `superseded`+`member_exists`, `busy`, `approval_required` |
| `member-approve-depth` | approve at lineage depth 16; at depth 17 | admitted; `conflict`/`depth_exceeded` |
| `member-reject` | pending; closed; ungated | `rejected`; `proposal_closed`; no grant required |
| `member-terminate-checks` | configured target; unknown/terminated; self; non-ancestor; driver calling remove/stop_all; operator calling one | `configured_target`, `not_found`, `self_target`, `not_ancestor`, `forbidden`; actor/scope gate |
| `member-terminate-cascade` | target generated chain; `one`/`remove`/`stop_all`; `auto_approve` true | deepest first; descendants `ancestor_terminated`; stop_all all lineage; policy revision flips `auto_approve:false`, keeps the old plugin `digest`, and `policy.get` reports `auto_approve:false` |
| `member-terminate-deliveries` | queued/dispatching/uncertain/terminal in both directions; queued with `outcome_unknown`; counts | queued → `expired member_terminated` (or `uncertain` with `outcome_unknown`); `dispatching`→`uncertain`; terminal unchanged; counters released; audit counts |
| `member-native-refusal` | `member.spawn`/`approve`/`reject`/`terminate` on revision-0 native and managed native; lower session (unknown method); a known 0.1/0.2 method naming a kernel Swarm; kernel control | `conflict`/`not_kernel_primary` with reason in 0.3; lower session `protocol_error` then close; `forbidden` without `data` for the known lower method; kernel Swarm accepted |

## 3. §3.7 member state (`member/`)

| id | steps | expected |
|---|---|---|
| `member-recipient-state` | send to `admitted`, `terminated`, unbound `active`, policy; lease-time recheck | `not_found`, `not_found`, queued; termination after lease → authorization-loss `member_terminated` |
| `member-bind-window` | first bind of `admitted`; bind after terminate; terminate after bind; both interleavings | `active` + revision; `not_found`; new epoch revoked; single-writer order |
| `member-never-bound` | fake clock 15 min; bind at the deadline both orders; restart | `never_bound` + intents settled + cap freed; bind survives if first; tick resumes after restart |
| `member-generation` | terminated member re-spawn; old generation bind/lease; new generation | new generation; old `not_found`/`intent_stale`; no cross-generation claim |
| `bind-intent-required` | 0.3 kernel bind with no `intent_id`; naming another member/generation; stale lease epoch; plain bind; 0.3 bind on revision-0 native; 0.3 bind on managed native; 0.2 bind on kernel | `intent_required`; `intent_stale`; `intent_stale`/`epoch_advanced`; no epoch registered; 0.1/0.2 bind accepted on revision-0 native; `not_kernel_primary` on managed native; `forbidden` without `data` in 0.2 |

## 4. §3.8 intents (`intent/`)

| id | steps | expected |
|---|---|---|
| `intent-issue` | spawn/approve/plan/reset/placement/terminate | kind, member, generation, origin, digests, replay key |
| `intent-dependencies` | publish+create; workspace+create; dependency fails; workspace done | dependents wait; `dependency_failed`; `done` sets placement and raises `placement_revision` |
| `intent-lease-order` | two intents one member; cap 8/1024; max leases | one `dispatching`; later waits; `busy` at caps |
| `intent-bind-completes` | create/reset/rebind bind names the intent; plain bind; stale intent | intent `done`; `intent_required`; `intent_stale` |
| `intent-supersede-cleanup` | terminate/epoch change while a create is dispatching; archive dispatching | create `failed superseded` + cleanup; archive continues |
| `intent-lapse` | connection close/switch/attach/supersede/restart with `idempotent_lifecycle` true/false | `pending outcome_unknown` vs `uncertain`; no revival; reconcile |
| `intent-report` | done for archive/cleanup/publish/workspace; done for create; refused retryable/non-retryable | accepted with placement where required; `bind_required`; `pending`/`failed` |
| `intent-resolve` | uncertain abandon/retry; non-idempotent retry without accept | `failed`, `pending`; `conflict`/`accept_duplicate_required` when the lease was not idempotent |
| `intent-expiry` | fake clock; lineage create expiry | `failed expired`; lineage create terminates `never_bound` |
| `intent-reconcile` | reconnect with open intent leases | `driver.reconcile` `intents` evidence; no automatic retry |

## 5. §3.9 Apply plan (`policy/`)

| id | steps | expected |
|---|---|---|
| `plan-complete` | create/reset/archive/publication/workspace | intents + dependencies; one atomic result |
| `plan-incomplete` | removed member with a session, no archive | `invalid_params/plan_incomplete` |
| `plan-invalid` | wrong member/expected session/digests; restore plan with archive/reset | `invalid_params/plan_invalid` |
| `plan-member-busy` | member with a non-terminal intent | `conflict/member_busy` |
| `plan-parent-removed` | remove a configured parent | descendants terminated `parent_removed` + archive/cleanup intents |
| `plan-native-refused` | plan on a native Swarm | `invalid_params` |
| `plan-generated-in-policy` | policy member with `parent_member_id` on kernel | `invalid_params/generated_member_in_policy` |

## 6. V8 fault obligations (ATK-016)

Deterministic in-process failpoints on both stores; a few SIGKILL runs on the
kernel-primary state machine. Exact write-point names requested with the handoff.

| Area | Obligation |
|---|---|
| Spawn/proposal | admit or proposal row + audit + lineage_revision in one transaction; approve/reject/expire/supersede; crash between proposal and row leaves no partial; V8 migration from V7 |
| Bind/activation | epoch + member activation + intent `done` in one transaction; bind after terminate; terminate after bind; crash points |
| Termination | target + descendants + delivery states + intents + superseded proposals + stop_all policy revision in one transaction; queue counters; archive intent |
| never_bound/proposal expiry | tick transaction; restart resumes; no double expiry; cap release |
| Intents | issue + dependencies; lease/epoch; bind/report completion; `outcome_unknown` journal; resolve; supersede/cleanup; expiry; crash before/after native effect |
| Apply plan | policy revision + terminations + intents atomic; crash leaves whole plan or nothing; publication/workspace dependencies |
| Publish/workspace | content bundle published before dependents lease; workspace done sets placement atomically |

## 7. Closing evidence

- Both-store vector run for groups 6–9 with zero failures; V7→V8 migration test.
- Focused Rust tests for the member/intent/Apply write points and SIGKILL recovery.
- Plugin `apply-intent.test.ts`/`fence`/`settlement`/operator panel integration; no
  real Paseo adapter until the live phase.
- `swarm.status` intent/member counts and `as_of` provenance once the read fixtures
  land.

## 8. Open questions for kernel-dev with the handoff

1. Exact V8 write-point names and the V7→V8 migration fixture.
2. Whether the member/intent runner shares the `authority` step engine or needs a new
   area, and the fixture keys for lineage/proposals/intents/spawn_policy.
3. `intent.list`/`lineage.get`/`member.proposals` pagination fields for the vector
   assertions.
4. Whether `driver.intents` in the runner can lease with `idempotent_lifecycle` both
   ways.
5. The list of existing kernel-Swarm vectors/tests whose `session.bind` now needs
   `intent_id`, with old and new expectations (the 9a ruling in §0).

## 9. 9a verification result (verifier, 2026-12-10)

**Status: Passed** for P3-9a on Linux aarch64.

- Snapshot: detached worktree at HEAD `7e87c11` plus the 43 files of HANDOFF
  #1270; all 43 SHA-256 values matched before and after the runs. The snapshot
  also carried the verifier's vector edits.
- Vectors added/updated (SHA-256):
  - `protocol/vectors/authority/attached-only.json` `55aaa8ed258812869197f2c6e3d72d3b4b14814394e78d1c5518893795cdfc0a`
    — create intent for alice at `driver_epoch` 1, `intent_id` on every kernel
    bind, final `intents_of` done and `approved_launch` generation 0.
  - `protocol/vectors/authority/attach-generations.json` `5a0c7f3a7b10cdbe3bc6fb798591a8a4f56ffcf03d7cee9ff9fbf5d5fa2e6004`
    — create intent at `driver_epoch` 5, `intent_id` on the binds, final
    `intents_of` done and `approved_launch` generation 0.
  - 9b Q2 update: `attach-generations.json` is now
    `e383c1a81f99daefcfb849657e77c44b29b80fe200e0924cc201e33b52933a76`
    (pending seed, `lifecycle` capability, `lease_w1` step); the `5a0c7f3a…`
    value is the 9a byte.
  - `protocol/vectors/member/member-spawn-bind.json` `f3624c16f8d2d5576dd0b1aeb596a1fa1d4071af28989460aaa70bc99eb35df4`
    — spawn → lease → intent bind; plain bind `intent_required`, unleased
    `intent_stale`, a done-intent rebind `intent_stale`, missing lifecycle
    capability `forbidden`, approved launch generation 1, intent done and spawn
    history.
  - `protocol/vectors/member/member-native-refusal.json` `9cd65cfc0f00dbe12d2911b7fc84dd5885b73dad9da2d838ecb9a289676344b2`
    — member methods refused with `conflict`/`not_kernel_primary` on revision-0
    native and managed native; the kernel control is `member-spawn-bind`.
- Commands/results (aarch64 Linux, cargo/rustc 1.100.1):
  - `cargo fmt --all -- --check` OK.
  - `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`
    OK.
  - `cargo test --workspace --locked --no-fail-fast`: **353 passed, 0 failed,
    2 ignored** across 25 binaries; the vector suite passed 2/2 on memory and
    sqlite; focused `testkit --test lifecycle` 12/12 and `--test authority`
    14/14. Logs: `/tmp/opencode/p39a-test-verifier.log`,
    `/tmp/opencode/p39a-vectors-verifier.log`,
    `/tmp/opencode/p39a-clippy-verifier.log`.
  - `sh scripts/check-release-hygiene.sh` OK
    (`/tmp/opencode/p39a-hygiene-verifier.log`).
  - The two ignored tests are the `durability.rs` timing measurement and its
    SIGKILL child harness; the parent recovery test runs.
- Bind change verified: only 0.3 kernel-Swarm binds gained the `intent_id`
  requirement; the two authority vectors and the two
  `testkit/tests/authority.rs` bind tests carry a pending Create intent with
  unchanged expectations. Native-Swarm and 0.1/0.2 binds are unchanged and
  green.
- #1221/#1222: approval at depth 16 is admitted and 17 is
  `conflict`/`depth_exceeded` (`Reason::ALL` 40, `error.json`, schema maxima 16);
  configured-member generation 0 and generated-member generation 1 approved
  launches pass in the 12 lifecycle tests.
- The settlement prose, depth row, `stop_all` digest and design doc match the
  #1188/#1226 rulings (SPEC and design-doc diff).
- Coverage gaps: the remaining 9a plan vectors (`member-spawn-check-order`,
  `member-spawn-routing`, `member-spawn-repeat`, `member-approve`,
  `member-reject`, `member-terminate-checks`/`cascade`/`deliveries`,
  `member-recipient-state`, `member-bind-window`, `member-never-bound`,
  `member-generation`, `intent-issue`, `intent-lease-order`, `intent-expiry`,
  and the lower-session 0.1/0.2 native bind cases) are exercised by the Rust
  tests but are not yet independent vectors. 9b methods stay out of scope.
  Cross clippy for non-host targets is the HANDOFF's check-only evidence, not
  rerun here.

### Gate-integrity note (Lead #1577/#1579)

The verifier snapshots for 9a/9b were populated with `cp -p` from the
development worktree, so they were exposed to shared-`CARGO_TARGET_DIR` artifact
reuse by mtime. No anomaly was observed: the counts and behaviour matched the
frozen bytes, and the vectors and parity expectations held. These runs are
recorded as **mtime-exposed (`cp -p`), consistent evidence, not re-gated**; every
merged commit also passed the Lead's merge gate, which used a fresh worktree,
plain `cp` and a `touch` of the tracked files before the first cargo command.
From P3-10b3 on, verifier snapshots use a fresh `git worktree add`, plain `cp`,
`git ls-files -z kernel | xargs -0 touch` plus the candidate files, logged with
`touch` and `git status` before the first cargo command.
