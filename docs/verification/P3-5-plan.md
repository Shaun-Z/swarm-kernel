# P3-5 plan — phase-3 conformance vectors and test obligations

Derived from SPEC 0.3-draft `1ecdcc4` (§12.4, §12.5, §14, §14.14),
`kernel/docs/phase3-plugin-contracts.md` (§9), ADR 261209-140000 §9, and
ATK-020–ATK-042. Written **before** the implementation; no production code is read
or changed. The vector JSON will be added under `kernel/protocol/vectors/phase3/`
once the runner extensions below exist; this plan is the obligation map.

## 1. Final permit model this plan assumes

`driver.attach {swarm_id, worker_generation, expected_mode_revision, operation_id}`
is the only execution permit: at most one attached connection per Swarm; each accept
advances `driver_epoch` and revokes the previous attachment; a lower
`worker_generation` is `stale_worker`, an equal one reattaches, a higher one replaces.
`session.bind`, `message.send`, `message.get/list` with `viewer`, `driver.lease`,
`driver.intents`, `member.spawn`, `member.terminate one`, `capability.check`,
`driver.report` and `driver.intent_report` are accepted only on the attached
connection at the current epoch. Closing or superseding the attachment lapses every
lease: no revival on reconnect. A reattach during `draining_out` may settle only the
frozen manifest. Ignore earlier permit designs.

`member.reset` is token-only, pinned to the member's last completed `create`/`reset`
launch digests; no approved launch → `conflict` / `launch_unknown`. Operator
`message.get`/`message.list` are token-only on every Swarm; member-scoped reads use
the Driver `viewer` proof. `swarm.reconcile` is gated.

## 2. Runner capability and extension request (kernel-dev)

Existing language-neutral runner (0.1/0.2): handshake/version, principals, policy,
delivery/lease, driver report/reconcile, shadow. It has no 0.3 authority, attachment,
grant, lineage, intent, transition or hand-back fixtures, and no fake clock for the
new TTLs.

**Requested extensions** (all test-only; no production behaviour):
1. **0.3 session + `authority` fixture**: an authority record per Swarm
   (`native`/`kernel`, `mode_revision`, `driver_epoch`, `worker_generation`,
   `placement`), 0.3 error object (`error_v0_3`), and version-gated method dispatch.
2. **Attachment harness**: multiple named connections per Swarm, `driver.attach`
   with worker generations/epochs, connection close, supersede, and assertions on
   `not_attached`/`attachment_revoked`/`epoch_advanced`.
3. **Grant fixtures** (**decided #990**, lands with P3-8): a test-only `seed_grant`
   behind the store's `test-fixtures` feature: `{principal, kind, method or read set,
   swarm_id, operation_id?, request_digest?, issued_at, expires_at,
   kernel_instance_id: current|stale}`. It seeds a grant row without Argon2 and covers
   consumed, future-issued, over-900 s, foreign-instance and read-set cases. The
   `test-fixtures` feature is never enabled in release builds and the release-hygiene
   script must check that. The real CLI (Argon2, terminal, backoff, approve,
   downgrade, receipt consume) stays a separate CLI harness; the request-digest
   canonicalization is its own language-neutral vector.
4. **Fake clock**: admission deadline (`never_bound`), lease TTL/lapse, switch
   `drain_timeout_ms`, proposal expiry (24 h), spawn rate window, grant TTL.
5. **Transition fixture**: `swarm.mode.begin/settle/commit/abort`, manifest
   digest/count, import/bindings, drain deadline, attachment revocation, hand-back.
6. **Lineage/intent fixture**: members, generations, proposals, intents,
   dependencies, replay keys, `driver.intents`/`intent_report`/`reconcile`, caps.
7. **Pagination and reads**: `swarm.list`, `member.proposals`, `intent.list`,
   `swarm.handback.get` cursors, `as_of`, `capability.check`.
8. **Store V6 + fault hooks**: named write points for lineage/proposal/intent/
   transition/hand-back transactions for ATK-016 tests.
9. **CLI harness** (outside the language-neutral runner): `operator approve`,
   `swarm downgrade`, `swarm receipt show/consume`; Argon2 fixed-salt PHC,
   non-dumpable/TTY behaviour, request file parsing, receipt files.

Until these exist, only the version/error and some read vectors can run in the
existing runner; the rest are specified but deferred.

## 3. Vector plan by SPEC §14.14 group

Format: `id` — steps → expected. `R` = existing runner, `X` = needs extension,
`CLI` = CLI/store harness.

### 3.1 Version (`version/`)

| id | steps | expected |
|---|---|---|
| `phase3-version-negotiate` | 0.3 client offers `["0.3"]`; kernel offers 0.1/0.2/0.3 | negotiated 0.3; `swarm.mode.get` and 0.3 methods available |
| `phase3-version-0-2-kernel-swarm` | 0.2 session; every method naming a `kernel` Swarm | `forbidden`, **no `data`**; native Swarms unchanged |
| `phase3-version-0-3-method-in-0-2` | 0.2 session calls a §14 method | `protocol_error`, close |
| `phase3-version-native-unchanged` | 0.3 session on a `native` Swarm; 0.1/0.2 methods | 0.1/0.2 verdicts; no `as_of`/intent fields needed |

### 3.2 Grants (`operator/`)

| id | steps | expected |
|---|---|---|
| `phase3-grant-digest-canonical` | canonical `{method,params}` for fixed params | pinned `sha256:` digest; key order/strings/ints match RFC 8785 restricted |
| `phase3-grant-consume-before` | valid grant; operation fails `invalid_params`/`conflict`; retry same action | grant consumed and **not** restored; retry `forbidden`/`approval_required` |
| `phase3-grant-replay-operation` | consume grant; commit; retry same `operation_id` | stored result, no grant needed |
| `phase3-grant-future-and-over-900` | rows with `issued_at` in the future / TTL > 900 | `forbidden`/`approval_required`; row ignored |
| `phase3-grant-uniform-deny` | missing, mismatched, expired, consumed, future, over-900, foreign instance | identical `forbidden` with `data.reason: "approval_required"` |
| `phase3-grant-read-set` | read grant for `shadow.report/windows/stages` | those reads pass; any write or other method `forbidden`/`approval_required` |
| `phase3-grant-message-reads` | operator `message.get/list` without a grant on any Swarm | token-only success; feed filtering still applies |
| `phase3-grant-instance-purge` | grant issued, `serve` restart | grant gone; audit `operator.grant.purged`; request needs a fresh approval |
| `phase3-grant-gating-table` | per §12.4 table: any/kernel/managed-native/never-switched; passphrase-less operators | exact gated vs ungated outcome; never-switched passphrase-less unchanged |
| `phase3-grant-phc-pinned` (CLI) | fixed salt, m/t/p, PHC string | deterministic PHC; below-floor hash corrupt; wrong secret uniform failure |

### 3.3 Authority and attachment (`authority/`)

| id | steps | expected |
|---|---|---|
| `phase3-authority-mode-get` | `swarm.mode.get` on revision 0 and >0 | record, revisions, last transition, `auth_method`; no content |
| `phase3-authority-list-bootstrap` | `swarm.list` by `team_id`, cursor, limit | oldest first, registration refs or absent, never creates/rebinds |
| `phase3-authority-operation-lookup` | committed and absent `operation_id` | committed result/`params_digest` vs `absent` |
| `phase3-authority-registration-refs` | `swarm.register` with `registration`; natural-key hit | refs recorded; hit does not change them |
| `phase3-reconcile-gated` | `swarm.reconcile` without a grant; wrong node; stale expected revision | `approval_required`; `revision_mismatch`; no authority change |
| `phase3-attach-cas` | `driver.attach` with wrong `expected_mode_revision` | `conflict`/`revision_mismatch` |
| `phase3-attach-worker-generations` | lower / equal / higher `worker_generation`, including during `draining_out` | `stale_worker` + audit / same worker reattach / new worker supersedes, epoch advances; the frozen manifest is kept |
| `phase3-attach-single-connection` | second connection attaches; first calls an attached-only method | first gets `not_attached`/`attachment_revoked`; second succeeds |
| `phase3-attach-close-lapses` | attached connection closes with open leases; reconnect | leases lapse (`uncertain` or queued/pending `outcome_unknown`); no revival |
| `phase3-attach-old-epoch` | report/bind under an old `driver_epoch` | `conflict`/`epoch_advanced`; claim stays uncertain |
| `phase3-managed-native-refusal` | managed native Swarm; retained Driver calls bind/send/lease/report at 0.2 and 0.3 | lower `forbidden`; 0.3 `conflict`/`not_kernel_primary`; operator reads still available |
| `phase3-admission-gate` | native/transition-open Swarm calls §14.6–§14.8 or attach | `not_kernel_primary` / `transition_in_progress` |

### 3.4 Switch (`switch/`)

| id | steps | expected |
|---|---|---|
| `phase3-switch-begin-kernel` | gated `to: kernel` with manifest/import/parentless/result digest/confirmations | `fencing_in`, transition id, epoch; grant digest covers all |
| `phase3-switch-import-mismatch` | `import` not equal to policy generated set | `conflict`/`import_mismatch` |
| `phase3-switch-parentless` | `parentless_generated` non-empty | `conflict`/`parentless_member` |
| `phase3-switch-result-digest` | wrong `resulting_policy_digest` | `conflict`/`digest_differs` |
| `phase3-switch-settle` | settle items; duplicate same content; other content; >16,384 | recorded/duplicate/`operation_conflict`/`busy` |
| `phase3-switch-settlement-incomplete` | commit with missing/extra/digest-mismatched settlement | `conflict`/`settlement_incomplete`; transition stays open |
| `phase3-switch-draining-out` | `to: native`; leases outside the manifest; before/after deadline | only manifest leases; before deadline `drain_pending`; after deadline queued `expired` (or `uncertain` with `outcome_unknown`), dispatching `uncertain`, reason `switch_abandoned` |
| `phase3-switch-commit-revokes` | commit while leases open | attachment revoked, epoch advanced, leases lapse |
| `phase3-switch-import-active-admitted` | commit import with/without bindings | bound member `active`; unbound `admitted` + deadline |
| `phase3-switch-reattach-draining` | `draining_out`; attach any generation not lower than the highest; old attachment has open leases | attach accepted, epoch advances, old leases lapse, only frozen-manifest items leasable |
| `phase3-switch-abort` | abort `fencing_in`/`draining_out` | authority unchanged; `draining_out` reopens admission |
| `phase3-switch-replay` | replay each begin/settle/commit/abort by `operation_id` | idempotent stored result |
| `phase3-switch-shadow-close` | commit to kernel with an open shadow window | window closed `switched` |
| `phase3-switch-confirmed-differences` | `confirmed_differences` with the five closed §13.5 codes; a duplicate; an unknown code | recorded/audited; duplicate or unknown → `invalid_params` (P3-6 schema) |

### 3.5 Downgrade and hand-back (`switch/`, CLI)

| id | steps | expected |
|---|---|---|
| `phase3-downgrade-online` | `mode.begin to native` + commit | hand-back record; authority native; managed native |
| `phase3-downgrade-offline-kernel-running` (CLI) | `swarm downgrade` while `serve` holds the lock | `kernel_running` |
| `phase3-downgrade-offline-cas` (CLI) | wrong expected revision | `conflict`; nothing changes |
| `phase3-downgrade-offline-settle` (CLI) | commit; inspect deliveries/intents/proposals | queued `expired`/`downgraded` (or `uncertain` with `outcome_unknown`), dispatching `uncertain`, proposals superseded, no replay |
| `phase3-handback-digest` (CLI) | fixed record | pinned digest; consumption fields excluded |
| `phase3-handback-get-paging` | pages of policy/lineage/intents/deliveries | digest on every page; cursor params-bound |
| `phase3-handback-consume` | consume once; same consumer retry; other consumer; wrong digest | first records; same returns same; other `already_consumed`; wrong `digest_differs` |
| `phase3-downgrade-restart` | restart after offline commit | authority honoured; pre-downgrade reports invalidated by epoch; nothing replayed |

### 3.6 Member methods (`member/`)

| id | steps | expected |
|---|---|---|
| `phase3-member-spawn-check-order` | non-live parent; existing member; chain/grants; duplicate proposal; caps | `not_live`, `member_exists`, `not_granted`/`delegation_exceeds`/`invalid_chain`, pending/conflict, `busy` |
| `phase3-member-spawn-repeat` | identical repeat; differing repeat | same proposal; `proposal_exists` |
| `phase3-member-spawn-caps-rate` | count/depth/provider/rate at boundaries, fake clock | `admitted` vs proposal with the right reason; manual approval not counted |
| `phase3-member-approve` | digest mismatch; closed; parent changed/died; member taken; caps; gated | `digest_differs`, `proposal_closed`, `forbidden`, superseded+`member_exists`, `busy`, `approval_required` |
| `phase3-member-reject` | pending; closed; ungated operator | rejected; `proposal_closed`; no grant needed |
| `phase3-member-terminate` | one/remove/stop_all; configured/non-ancestor/self/unknown; cascade order; stop_all policy revision | exact reasons; deepest first; `auto_approve:false` revision; intents |
| `phase3-member-terminate-deliveries` | queued/dispatching/uncertain in both directions; queued with `outcome_unknown` | queued `expired member_terminated` (or `uncertain` with `outcome_unknown`), dispatching `uncertain`, terminal unchanged; counters released |

### 3.7 Member state (`member/`)

| id | steps | expected |
|---|---|---|
| `phase3-member-recipient-state` | send to admitted/terminated/unbound active/known policy | `not_found`, `not_found`, queued, normal |
| `phase3-member-lease-recheck` | terminate after lease, before delivery | authorization-loss rule, reason `member_terminated` |
| `phase3-member-bind-terminate` | bind/terminate in both orders | bind after terminate `not_found`; terminate after bind revokes epoch |
| `phase3-member-never-bound` | fake clock past 15 min; bind at the deadline both orders | `never_bound`, open intents settled, cap freed; bind survives if first |

### 3.8 Intents (`intent/`)

| id | steps | expected |
|---|---|---|
| `phase3-intent-issue` | spawn/approve/plan/reset/placement/terminate | expected kind, member, generation, origin |
| `phase3-intent-dependencies` | publish + create; workspace + create; dependency fails | dependents cancelled `dependency_failed`; workspace done sets placement |
| `phase3-intent-lease-order` | two intents for one member; max/caps | one dispatching; later waits; caps `busy` |
| `phase3-intent-bind-completes` | create/reset/rebind leased; bind names the intent | intent done; bind without intent `intent_required`; stale `intent_stale` |
| `phase3-intent-supersede-cleanup` | member terminated / epoch changes while dispatching create | failed `superseded` + cleanup intent; archive continues |
| `phase3-intent-lapse` | connection close/switch with `idempotent_lifecycle` true/false | pending `outcome_unknown` vs `uncertain`; no revival |
| `phase3-intent-resolve` | uncertain abandon/retry; non-idempotent retry without accept | `failed`, `pending`, conflict |
| `phase3-intent-report` | done for archive/cleanup/publish/workspace; done for create | accepted with placement where needed; `bind_required` |
| `phase3-intent-expiry` | fake clock | pending `failed expired`; lineage create terminates `never_bound` |

### 3.9 Apply plan (`policy/`)

| id | steps | expected |
|---|---|---|
| `phase3-plan-complete` | create/reset/archive/publication/workspace | intents, dependencies, atomic result |
| `phase3-plan-incomplete` | removed member with a session, no archive | `invalid_params`/`plan_incomplete` |
| `phase3-plan-invalid` | wrong member/expected session/digest | `invalid_params`/`plan_invalid` |
| `phase3-plan-member-busy` | member with a non-terminal intent | `conflict`/`member_busy` |
| `phase3-plan-parent-removed` | remove a configured parent | descendants terminated `parent_removed`; archive/cleanup intents |
| `phase3-plan-native-refused` | plan on a native Swarm | `invalid_params` |
| `phase3-plan-generated-in-policy` | policy member with `parent_member_id` on kernel | `invalid_params`/`generated_member_in_policy` |

### 3.10 Reads (`authority/`)

| id | steps | expected |
|---|---|---|
| `phase3-capability-check` | allow; deny by scope; non-live actor; narrowing chain | `allowed`/`not_live`; `as_of`; audit |
| `phase3-status-counts` | provider/member/intent counts, occupancy vs state; `queued_in/queued_out` | exact counts; occupancy is concurrency only; `queued_in`/`queued_out` count the member's non-terminal deliveries (`queued`, `dispatching`, `uncertain`) as recipient/sender, as §7.1 rule 6 (P3-6); `as_of` |
| `phase3-feed-operator-token` | operator message reads on kernel/managed native | token-only; every message; no member view |
| `phase3-feed-viewer` | driver `message.get/list` with viewer; member ID/agent ID/plugin field | own member only; other proofs rejected |
| `phase3-feed-cursor` | cursor with different params/principal | rejected/not valid |

### 3.11 Separation (server tests)

| id | steps | expected |
|---|---|---|
| `phase3-separation-observer` | observer calls every §14 method; submits contrary facts/stage data | `forbidden`; authoritative decision unchanged |
| `phase3-separation-shadow` | kernel Swarm with shadow tables/windows; compare | no shadow read, no comparison influence; `shadow.window.open` `not_native` |
| `phase3-fail-closed-table` | each §14.12 row | exact refusal (`forbidden`/`not_found`/`internal`), never allow |

## 4. Fault-injection obligations (ATK-016)

Every durable write and every Driver call around the new transactions: in-process
deterministic failpoints, plus a few real SIGKILL runs on the kernel-primary state
machine.

| Area | Obligation |
|---|---|
| Delivery | admit/lease/report/reconcile/expiry/consume: one delivery key, no double dispatch, no loss, monotonic state; lapsed leases become uncertain/outcome_unknown and are never revived |
| Lineage | admit/activate/terminate/never_bound/proposal approve/reject in one transaction; V6 durability; caps/history/revisions survive restart |
| Switch | begin/settle/commit/abort crash points; host fence vs kernel commit; `operation.lookup` recovery by the original id; no state-unknown replay; attachment/lease lapse at commit |
| Downgrade | online and offline transaction; hand-back write + receipt; commit stands if the receipt write fails (recover by show); restart honours the record; no replay |
| Hand-back | digest over the full record, consumption fields excluded; consume/retry/crash; paging with digest; restart |
| Kernel-primary delivery/expiry | kernel clock/queue only; attach close/switch/commit lapses; no shadow input |

Evidence: named write-point tests on both stores; SIGKILL e2e on the switch,
downgrade and hand-back; the vectors above on both stores.

## 5. Plugin-side test obligations (contracts §9)

| Contracts area | Obligation | Gap to add |
|---|---|---|
| Existing shadow/native tests | Preserve Off/Shadow; primary Feed/status/hooks cannot wake the old queue; direct/capped submits share the kernel admission seam | none |
| control/operator/approvals | Primary scope/receipt fixtures; Shadow receipts cannot authorize primary; unprovisioned Off stays as today | none |
| Apply/spawn/rename/parent | Native helpers + primary dispatch at the RPC/tool boundary; operation identity | none |
| verifier/kernel-client/messages | 0.3 wire/translation/schema; preserve 0.1/0.2 | none |
| `fence.test.ts` | Two workers, atomic generation, stale re-attach, kill/disconnect, replacement, stale epoch, settlement-only leasing, wake points, missing control | Add `driver.attach` equal/higher generation and `epoch_advanced` |
| `settlement.test.ts` | Clock, frozen admissions, dispositions, deadline, restart, visible lists | Add switch-abandon/uncertain and manifest-digest failure |
| `downgrade.test.ts` | CLI/store, consume idempotency, crash, stale/foreign receipt, mirror recovery | Add offline `kernel_running`/CAS and hand-back paging |
| `feed-proof.test.tsx` | RPC/UI proof expiry/revocation, cursor/export, cache isolation | Add managed-native token-only operator reads |
| `staging.test.ts` | Guide receipt, stale capability, outage, isolated import | none |
| `apply-intent.test.ts` | Plan/Driver effect faults, stable keys, generation fencing | Add `plan_incomplete`/`plan_invalid` and `bind_required` |
| `operator-panel.test.tsx` | Transition/outage states, review/receipt, abandonment, no fallback | Add passphrase-gated approve/switch and offline rollback copy |
| `live.e2e.test.ts` | Pinned dev kernel: parity, switch/rollback, SIGKILL, bypass report | Add hand-back consume and managed-native refusal |

**Gaps I see**: no explicit plugin test for `swarm.list` bootstrap/no-create,
registration refs, `operation.lookup` recovery, `capability.check` narrowing,
`member.reset` `launch_unknown`, `worker_generation` lower/equal, `intent_report`
`idempotent_lifecycle`, or `confirmed_differences`/`parentless_generated` review.
Add them to the files above.

## 6. Phase-3 closing evidence checklist (ADR §9)

| ADR item | Evidence that satisfies it |
|---|---|
| Human approves a specific Swarm switch | the switch begin grant/digest, the recorded `auth_method: token+passphrase`, the human's approval reference |
| Operator auth `token+passphrase` | CLI PHC/consume tests, gating-table vectors, `auth_method` on committed records |
| Shadow report no unexplained mismatch / coverage | phase-2 closing + a fresh shadow window before the switch; expected-difference confirmations |
| Switch fence tests | `switch/` vectors + fault injection + `settlement.test.ts` |
| ATK-011 socket/discovery owner-only, no TCP | kernel home/socket mode tests, discovery mode, listener inspection |
| ATK-015 ledger reads via kernel | feed view proof tests, operator token-only, viewer proof, no shadow reads |
| ATK-016 kernel-primary crash recovery | failpoints + SIGKILL on delivery/lineage/switch/downgrade/hand-back |
| §4 separation / fail-closed | `phase3-separation-*` tests; each §14.12 row |
| `member.*` consistency vectors | `member/` vectors + plugin `fence`/`apply-intent` tests |
| ATK-020–042 testable entries | each testable ATK has a vector/test or live evidence; including ATK-037–042 |
| One full switch/run/rollback dry run | opt-in dev daemon live run (P3-6/live) with pinned kernel, no production daemon |

## 7. 0.1/0.2 error-data vector call

> **Superseded by SPEC §15.15 (H1-7 part 5).** The vector is now
> `errors/unknown-data-ignored.json`: a 0.4 client goes by the `code` and ignores
> unknown `data`. The text below is kept as the record of the decision for 0.1/0.2.

`errors/unexpected-data-field-rejected.json` is correct for 0.1/0.2: the root
`error.json` defines `data` only for `unsupported_version` and `busy`, and those
codes are the only ones whose `if/then` requires it. The description is misleading
after 0.3: §14.1 lets `forbidden`, `conflict` and `invalid_params` carry
`data.reason` in a **0.3 session** (`error_v0_3`). I will change only the
description to say "In a 0.1/0.2 session, ..." and add the 0.3 exception; the input
and expected stay unchanged. No new vector is needed for the 0.1/0.2 rule; the 0.3
reason shapes are covered by the group vectors.

## 8. Answers from kernel-dev (#984) and open rulings

1. **`driver.attach` during `draining_out`** — **decided** (P3-6, #987): the
   `worker_generation` rules apply unchanged, so a worker with a generation not
   lower than the highest accepted may attach (a higher one supersedes; an equal one
   reattaches); each accepted attach advances `driver_epoch` and revokes the
   previous attachment, its leases lapse, and the frozen manifest is kept; only
   manifest items are leasable. During `fencing_in` an attach gets
   `conflict`/`transition_in_progress`.
2. **`confirmed_differences`** — **decided** (P3-6, #987): a closed enum of exactly
   `member_level_lease_authorization`, `label_routing_recovery`,
   `manual_approval_pending`, `round_robin_order`, `native_provider_block`; at most
   five distinct codes, duplicate or unknown → `invalid_params`, enforced by the
   schema. Vectors can assert the full set and both failures.
3. **Pinned digests** — answered: `member.approve` pins the proposal's
   `launch_digest`, `prompt_digest` and `replay_key` exactly; a spawn admits from
   its params and a reset uses the member's stored approved launch. The kernel
   never sees the native launch and has no verdict if the Driver launches
   differently (ATK-038 residual). Vectors assert the intent carries the pinned
   digests and that no token-only caller can change them (a reset with digests is
   `invalid_params` by schema).
4. **Grant fixtures** — answered: language-neutral vectors seed grant rows with a
   test-only `seed_grant` (store `test-fixtures`, never production), including
   future/over-900/foreign-instance/read-set cases; the real CLI is a separate
   harness; request-digest canonicalization is its own vector.
5. **Read shapes** — answered: `capability.check.scope` is one optional string,
   1–1,024 UTF-8 bytes without C0/C1 controls (member ID, tool name, path or URL
   by capability). `swarm.status` `queued_in`/`queued_out` are uint53 counts of the
   member's non-terminal deliveries (`queued`, `dispatching`, `uncertain`) as
   recipient/sender, as §7.1 rule 6 (**decided**, P3-6 #987).

**Remaining dependency**: none for the SPEC. `seed_grant` is **decided** (#990) and
lands with P3-8; the §3.2 gated vectors are written then. The P3-7 runner extension
covers the authority/attachment and remaining version vectors.

## 9. Deliverables and sequencing

- This plan (uncommitted) is the obligation map; vector JSON follows when the runner
  extensions land.
- Kernel-dev owns the runner extensions; the CLI harness is a separate test-only
  piece.
- Plugin tests are integration-dev's; the gaps above are additions to §9.
- The 0.1/0.2 description fix is vector-side and can be committed with the plan.
