# Phase 2 closing evidence — shadow mode

Draft for the Lead's review, against ADR 261208-034153 §2 **Phase 2 (Shadow)**, §2a
(evidence rules), §2b (platform scope) and the Operator decision in ADR
261208-201500. Written from the committed tree and the P2 reports. **Status: final —
P2-13 (`a6465cb`) completes the 17-class live coverage row; P2-14 (`41eb814`) and
P2-15 (`1facfec`) add the generated-lineage overlay/projection; P2-16 is the
fixed-build live repeat that closes `spawn`, `spawn_approval` and `terminate`.**
P2-7 (`dcf728f`), P2-8 (`a1046bc`), P2-9 (`5e7dd1a`), P2-10 (`71c3f6d`), P2-11
(`331932d`), P2-12 (`1d9570c`), P2-13 (`a6465cb`), P2-14 (`41eb814`) and P2-15
(`1facfec`) are committed; P2-16 is the fixed-build live evidence.

- **Host**: Linux aarch64 (Raspberry Pi kernel), Node v26.14.0, Paseo 0.19.3.
- **Shadow scope**: Linux only; macOS `/dev/fd` probe failed (see §4), other hosts
  continue on native delivery.
- **Verification levels**: *Verified in a run* = observed on this host or in the
  named CI job; *Code-reviewed* = read in the committed source; *Assumed* = outside
  the repository.

## 1. Acceptance criteria and evidence

| # | ADR 034153 Phase-2 criterion | Evidence | Level |
|---|---|---|---|
| 1 | Mode switch, default `off`, human-only; shadow observes asynchronously; comparisons are stored in the kernel, never `feed.jsonl`. | `shadow.state` starts `off`/unenrolled in every live run; mode changes and Apply go through `shadow.operator.prepare`/`consume` host-local approvals (P2-4, P2-6, P2-9, P2-12); comparisons live in the kernel SQLite store (`shadow.report`), and the native `feed.jsonl` format is unchanged (P2-6/P2-9 native equivalence). | Verified in runs (live); mode gating code-reviewed (`server/shadow/operator.ts`) |
| 2 | Operator decision implemented: enable kernel, Apply baseline, Diagnostics via the Operator path; a baseline not submitted through it is untrusted and cannot count as phase-3 evidence. | ADR 261208-201500 (human decision 2026-12-09: phase-2 plugin-held Operator token); P2-4/P2-6/P2-9/P2-12 every privileged action used a fresh host approval and Operator credential; `baseline_trusted`/`control_rollback` are kernel-computed window fields and untrusted or rolled-back windows are excluded in reports. | Verified in runs (live); trust fields code-reviewed |
| 3 | `off` mode: every existing test unchanged; no capture, guard or connection. | P2-4 off-mode guard (30/30) and exclusive provisioning; P2-8 `native-equivalence.test.ts` compares `off` with the native baseline; the full npm suite is green on the same tree (P2-11 1815/25/0). | Verified in runs |
| 4 | Kernel unavailable — reachable but refusing, slow, absent, version mismatch, queue full — native results and delivery unchanged; the kernel is never on the delivery critical path. | **Live**: absent (P2-6 outage: same sender/recipient delivered with the same ledger shape, `kernel_unavailable`, five `plugin_queue_age` drops, restart recovered the window with `queue_overflow` gaps); overflow (same path); version mismatch (P2-13 0.1-only peer returned `unsupported_version`, native direct send still delivered, recovery in the same window); refusing (P2-13 revoked Observer returned `unauthenticated`, native direct send still delivered); P2-9/P2-12 off baseline. **Fake-kernel only (test-only)**: `slow`, `pending`, `unregistered`, `healthy` in `native-equivalence.test.ts`, each compared with the `off` baseline. | Live absent/overflow/version/refusing: verified in runs; slow/pending/unregistered: test-only |
| 5 | Report gives non-zero paired coverage for every critical operation class and lists missing/late/expired separately; "0 comparisons, 0 mismatches" is not evidence. | P2-13 selected window: 14 decision classes have paired evidence and the three agent lifecycle classes have recorded outcomes; 32 rows, 360 match, 1 expected, 2 mismatch (#718), 2 incomplete (`scope_changed`), 0 missing/late/expired/dropped. P2-9/P2-12 add the earlier windows. **P2-16 fixed-build repeat:** one 1facfec window, spawn 3 expected (`manual_approval_pending`), approvals 3 match, terminate 2 match, drain 4 match; totals 26 match, 3 expected, 20 recorded-only, 0 mismatch/incomplete/missing/late/expired/dropped. | Verified in runs (P2-13 + P2-16) |
| 6 | §2a trust: every window carries host trust labels, `baseline_trusted`, `control_rollback` and capture summaries; untrusted/rolled-back windows are not evidence; Feed and status evaluators exist before any switch. | Window metadata in P2-6/P2-9/P2-12 (`trust.host`, `members_sandboxed`, `operator_approved_baseline`, `baseline_trusted`, `control_rollback`, `captures`); P2-7 implements and verifies the Feed and status evaluators (vectors + live P2-9/P2-12 `feed`/`status` matches and `scope_changed`/`provider_set_differs`/`policy_stale` codes); P2-10 completes the queued-only row. | Verified in runs (live windows + vectors) |
| 7 | OVERVIEW and README Limitations updated for the phase-2 behaviour change. | `README.md` "Shadow mode" and "Limitations" (Linux/procfs only, same-UID Operator impersonation, native `send_agent_prompt` bypass, outage delivery unchanged, missing/late/expired reporting); `OVERVIEW.md` phase-2 description. | Code-reviewed (docs) |
| 8 | §2b platform: shadow only on Linux; other hosts fail with a reason and leave native delivery unchanged; README states it; a low-cost macOS CI probe is run. | P2-4 unsupported-platform path (`supported:false`, `shadow_unsupported_platform`, daemon home untouched); `kernel/docs/macos-directory-fd-probe.md` (CI run 48289866206, all seven probes failed); README/OVERVIEW state Linux/procfs only. | Verified in runs (Linux) + CI probe (macOS, not supported) |
| 9 | Shadow provides independent audit evidence outside the checkout and makes deviations observable; delivery, native bypass and old-session issues remain (ATK-002/003/005/014). | P2-6/P2-9/P2-12: kernel store outside the Project, 32-row reports, `match`/`mismatch`/`incomplete`/`recorded_only`; P2-9 found and ruled #632/#642/#635; P2-12 confirms the fixes. Native bypass and same-UID limits remain in README Limitations. | Verified in runs; residuals accepted |
| 10 | Definition of Done: verifier Passed, Lead approval, checks, docs/state. | P2-2 (`fa256fc`), P2-4 (`267623d`), P2-6 (`7a2c1d7`), P2-7 (`dcf728f`), P2-8 (`a1046bc`), P2-9 (`5e7dd1a`), P2-10 (`71c3f6d`), P2-11 (`331932d`), P2-12 (`1d9570c`), P2-13 (`a6465cb`), P2-14 (`41eb814`), P2-15 (`1facfec`) and P2-16, with verifier reports and Lead dispositions. | Met |

## 2. Critical-operation coverage

Rows keep the report's `(operation, stage)` granularity. Counts are from the
sanitized live reports of P2-9 and P2-12; `missing`, `late` and `expired` were
**0** in every observed row (they are listed explicitly here so the table is not
read as a pairs-only claim). `recorded_only` rows are decision stages that §13.8
designates as observed effects, never paired.

| Operation / stage | P2-9 first window | P2-9 rebaselined | P2-12 (normal / dead / rebaselined) | missing / late / expired |
|---|---|---|---|---|
| `capped_send/submit` | 2 match | — | 2 match | 0 / 0 / 0 |
| `capped_send/enqueue` | 2 match | — | 2 match | 0 / 0 / 0 |
| `capped_send/outcome` | 2 recorded_only (§13.8) | — | 2 recorded_only | 0 / 0 / 0 |
| `drain/drain` | 159 match, 1 incomplete (`occupancy`) | — | 66 match (normal), 69 match + 1 incomplete (dead) | 0 / 0 / 0 |
| `drain/handoff`, `drain/outcome` | 1 recorded_only each (§13.8) | — | 1 recorded_only each | 0 / 0 / 0 |
| `expiry/expiry` | 2 mismatch (`decision_differs`, #642) | — | 2 recorded_only (P2-10/P2-11) | 0 / 0 / 0 |
| `expiry/outcome` | 2 recorded_only (§13.8) | — | 2 recorded_only | 0 / 0 / 0 |
| `apply/submit`, `apply/outcome` | 1 match each | 1 match each | 1 match each | 0 / 0 / 0 |
| `reconnect/submit` | 1 match | — | 1 match | 0 / 0 / 0 |
| `reconnect/outcome` | 1 recorded_only (§13.8) | — | 1 recorded_only | 0 / 0 / 0 |
| `agent_turn/outcome`, `agent_archive/outcome` | — | — | 1–2 recorded_only (§13.8) | 0 / 0 / 0 |
| `feed/outcome` | 310 match, 4 incomplete (`scope_changed`) | 30 match | 30 match (normal), 33 + 4 incomplete (pre-rebaseline) | 0 / 0 / 0 |
| `status/outcome` | 37 match, 1 mismatch (`provider_set_differs`, #632), 4 incomplete | 30 match | 35 match (dead, P2-10), 30 match (rebaseline) | 0 / 0 / 0 |

### P2-13 selected window

P2-13 report committed `a6465cb`; the Lead re-checked its totals against the gate
snapshot, and the verifier independently parsed the same snapshot. Window
`win_70MX3GA2CAF0491B2SC1KSD74E`, Project `prj_23aff36850f65954`,
Workspace `wks_7589fc57620b27d5`, plugin/kernel `331932d`, kernel SHA-256
`583744e97d1d1ea28f068b68f6534142f1539b4f80e72c81a0b5b01ba632d489`. Trust
`mixed`, `members_sandboxed:false`, `operator_approved_baseline:true`,
`baseline_trusted:true`, `control_rollback:false`. The pre-fault report has 32
rows, 643 observations at ordinals 0–642 with no gaps or duplicates, and zero
gaps/overflow. The verifier parsed the sanitized snapshot and reproduced the
totals: **360 match, 1 expected difference, 2 mismatch, 2 incomplete, 0
missing/late/expired/dropped**, with recorded-only outcomes for the three agent
lifecycle classes. The earlier trial (173 Feed + 4 status `scope_changed`) is
excluded.

| Operation / stage | Paired | Match | Expected difference | Mismatch | Incomplete | Recorded only | Missing | Late | Expired | Dropped | `by_code` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `direct_send/submit` | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | — |
| `direct_send/handoff` | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | — |
| `direct_send/outcome` | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | — |
| `capped_send/submit` | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | — |
| `capped_send/enqueue` | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | — |
| `capped_send/outcome` | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 | — |
| `drain/drain` | 142 | 142 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | — |
| `drain/handoff` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | — |
| `drain/outcome` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | — |
| `expiry/expiry` | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | — |
| `expiry/outcome` | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 | — |
| `agent_open/outcome` | 0 | 0 | 0 | 0 | 0 | 3 | 0 | 0 | 0 | 0 | — |
| `agent_turn/outcome` | 0 | 0 | 0 | 0 | 0 | 9 | 0 | 0 | 0 | 0 | — |
| `agent_archive/outcome` | 0 | 0 | 0 | 0 | 0 | 3 | 0 | 0 | 0 | 0 | — |
| `spawn/submit` | 2 | 0 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | `decision_differs` ×1, `manual_approval_pending` ×1 |
| `spawn/outcome` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | — |
| `spawn_approval/submit` | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | — |
| `spawn_approval/outcome` | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 | — |
| `terminate/submit` | 2 | 1 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | `decision_differs` ×1 |
| `terminate/outcome` | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 | — |
| `model_guide/submit` | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | — |
| `model_guide/outcome` | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | — |
| `apply/submit` | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | — |
| `apply/outcome` | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | — |
| `reset/submit` | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | — |
| `reset/outcome` | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | — |
| `reconnect/submit` | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | — |
| `reconnect/outcome` | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 | — |
| `restore/submit` | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | — |
| `restore/outcome` | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | — |
| `feed/outcome` | 197 | 197 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | `scope_changed` ×1 |
| `status/outcome` | 4 | 4 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | `scope_changed` ×1 |

Those P2-13 rows are kept as history on the pinned `331932d` binary; **P2-16 is the
fixed-build closure** for `spawn`, `spawn_approval` and `terminate` (see below).

The one expected difference is the registered `manual_approval_pending` for the
lead's valid spawn. The two mismatches are the generated-lineage finding #718:
the generated child's grandchild spawn and the cascade terminate were denied by
the kernel (`not_authorized`) because the committed comparison policy lacks the
generated members; SPEC `817f8c4` is the ruling. Both live sessions were archived
by native delivery. `spawn_approval/submit` paired 2/2. The two `scope_changed`
incompletes follow the Workspace Restore/Reconnect and are specified.

`drain/handoff` has no recorded outcome in this window; the handoff evidence used
above comes from the P2-9 window (1 recorded_only) and the P2-13 trial, which is
excluded from the selected-window counts.

### P2-16 fixed-build repeat

One fresh approved window on the `1facfec` release binary
(`07aa6f3b8a426098e060973a5647faec60ee42f6b880d902a8a20ab20266e268`), window
`win_3XPTCBNM60294EEEQA3K8NE8TX`, Project/Workspace
`prj_fc72c60b578405b9`/`wks_02c72391b2d66639`. The verifier independently parsed
`sanitized-report-fixed.json`: 32 rows, 84 observations at ordinals 0–83 with no
gaps/duplicates, trust `baseline_trusted:true`, no rollback, one `other` gap
(`restart_unknown_tail`; checkpoint-before-restore false positive, follow-up P2-17
— classified below), zero overflow.

| Class | Result |
|---|---|
| `spawn/submit` | 3 expected (`manual_approval_pending`; native queued, kernel allow) |
| `spawn_approval/submit` | 3 match |
| `terminate/submit` | 2 match (native cascade archived child+grandchild; non-empty Stop All archived the third member) |
| `drain/drain` | 4 match (3 queued + 1 allow), real handoff/outcome recorded_only |
| Window totals | **26 match, 3 expected, 20 recorded_only, 0 mismatch/incomplete/missing/late/expired/dropped** |

No `decision_differs` or `lineage_unknown` remained. Cleanup removed the fixture
Project/sessions/checkout/control/marker/kernel home/native store, stopped the exact
kernel, restored the registry byte-identically (1 Project/1 Workspace), and reloaded
the plugin `running`. The earlier provisional rows are closed.
P2-13 found that a spawn by a generated child and a cascade terminate of generated
members classified `decision_differs` because the committed policy had no generated
members. Lead ruling SPEC `817f8c4` (#718): the baseline includes live verified
generated members, and the kernel keeps a window-local simulated lineage overlay
built from allowed spawn approvals/spawns plus `session_bound`; a terminate
`outcome` removes the target and its recorded descendants; a live endpoint in
neither policy nor overlay is `incomplete`/`lineage_unknown`. P2-14 (kernel) and
P2-15 (plugin projection, `new_member_id`) commit together; the three classes are
re-run against the overlay before this table closes. The Lead's truncation ruling
(#728): the terminate decision is the actor's authorization over the target, and the
overlay removal uses the kernel's own lineage (target plus every descendant known
through policy ∪ overlay parent links), never the native cascade list. A truncated
cascade therefore never changes the decision or the removal; a native entry outside
policy ∪ overlay is ignored and stays `lineage_unknown` wherever it later appears; a
baseline generated member removed by a terminate is marked terminated in the overlay
for the rest of the window. Vector rulings (#746): there is no depth field on the
wire (the kernel derives depth from the parent chain; the plugin omits a generated
member whose receipt depth or parent disagrees with live ancestry); `new_member_id`
is optional on a denied spawn/approval and expected on an allow — an allow without
it adds no overlay entry and is never bound by timing, so a later member reads
`lineage_unknown`; parentless historical generated approvals are excluded from the
baseline and read `lineage_unknown` (accepted residual).

## 3. Fault matrix (kernel unavailable)

`tests/shadow/native-equivalence.test.ts` compares each fault with the `off`
baseline: `off`, `unregistered`, `healthy`, `absent`, `slow`, `pending`,
`refusing`, `version`, `overflow`. Native feed/outbox/notification/lifecycle
effects are identical to `off`; the kernel never enters the delivery path. P2-6
adds the live outage: native delivery succeeded while the kernel was down, drops
were counted, and the same window resumed after restart with `queue_overflow`
gaps.

## 4. Platform table

| Platform | Shadow | Level |
|---|---|---|
| Linux aarch64 | Supported, live P2-6/P2-9/P2-12 | **Tested** |
| Linux x86_64 | Same code path; kernel CI tests | **Tested** for the kernel; shadow UI/live not run |
| macOS | Unsupported (`/dev/fd` probe failed) | Probe run; native delivery unaffected |
| Windows | Unsupported | Native delivery unaffected |

## 5. Residual gaps and accepted risks

- Same OS UID without a sandbox can impersonate the Operator, read the kernel home, or
  replace a writable kernel binary; accepted under `R1` and documented in README
  Limitations. The phase-3 entry condition is the human-decided **terminal
  passphrase** — an Argon2id hash and a **single-use grant** bound to the SHA-256 of
  the canonical `{method, params}`, consumed in its own transaction before the
  operation, and recorded as `auth_method: "token+passphrase"` (ADR 261208-201500,
  `9ec0c40`; accepted design revision `16fa6b7`). There is no session. OS isolation is
  optional hardening, not the gate. Its threat basis is `ATK-020`–`ATK-025` and the
  `ATK-019` binary-replacement note (`26adfc9`).
- Native `send_agent_prompt` bypasses capture, so its volume is unknown; comparisons
  cover instrumented plugin decisions only (ATK-002/003).
- `scope_changed` is conservative (any Workspace-scoped reconnect/restore, any
  outcome); a new window is a manual Operator Apply.
- P2-9 also found a pre-existing **native** defect, `#635`: the configured-member
  create idempotency key omitted the Workspace, so Apply after Reconnect to another
  Workspace failed with `agent_request_key_conflict` while the original sessions were
  live. It is fixed in P2-11 (`331932d`) and affects released plugin versions before
  that commit; P2-12 confirms the fix with the original sessions still live.
- The live Provider-set probe that produced a false `provider_set_differs` is fixed in
  P2-10; P2-12 confirms it. The synthetic dead-endpoint drain `occupancy` incomplete
  remains expected.
- Full cross-platform kernel CI is Phase-1 evidence; the TypeScript suite is
  host-only.
- P2-13's 17-class window found the generated-lineage gap (#718, SPEC `817f8c4`):
  generated children and cascade terminates compared against a policy without them.
  The overlay (P2-14) and plugin projection/`new_member_id` (P2-15) are the fix; the
  three classes are re-run before the close.
- P2-13's fault probes add live `version` and `refusing` evidence: a 0.1-only peer
  returned `unsupported_version` and a revoked Observer returned `unauthenticated`,
  while the native direct send still delivered; the same window recovered after
  approved Start. Native bypass volume remains unknown (the fixture only counts
  instrumented admissions).
- Parentless historical generated approvals are excluded from the baseline and read
  `lineage_unknown`; this is an accepted residual for the phase-2 close (#746).
- P2-13's 14 decision classes and three lifecycle classes are covered; P2-16
  closes `spawn`, `spawn_approval` and `terminate` on the `1facfec` binary with no
  mismatches or incompletes. The repeat used generated members admitted in the
  window; parentless historical approvals are covered by the accepted residual and
  P2-15 tests, not by this live window.
- **P2-16 `restart_unknown_tail`: identified false positive (follow-up P2-17).**
  In the same worker, `flush()` wrote a `clean:false` checkpoint before `restore()`
  ran, so `restore()` read the worker's own checkpoint as an unclean prior one
  (`observer.ts:108`). It was **not a restart** and **not an Apply recovery**
  (`run.sh:22–24` reloads before setup; the control directory is absent twice after
  that reload; no plugin load or daemon restart occurs between setup/window open and
  the report; the single Apply has matching submit/outcome rows from normal
  publication). The gap over-reports and never hides captures, and the observed
  ordinals have **no holes** (84 observations, 0–83, zero gaps/duplicates). The
  P2-13 trial counter is probably the same cause. This is an identified defect with
  follow-up **P2-17** (integration-dev; tracked in PROJECT_STATE and the
  P2-13 closing thread), not a blocker. P2-17 regression cases: a fresh process
  that offers and flushes before `restore()` reports none; a prior process that
  wrote `clean:false` reports exactly one; a prior process that wrote `clean:true`
  reports none.

## 6. Recommended closing actions

1. §2, criteria 5 and 10 are complete with P2-13 + P2-16; no further repeat is
   required.
2. Lead commits this report with the P2-14 (`41eb814`), P2-15 (`1facfec`) and P2-16
   evidence and presents Phase 2 to the human.
3. Keep the accepted `R1` residuals explicit in the phase-3 gate: the entry
   condition is the terminal passphrase with an Argon2id hash and a single-use grant
   bound to the SHA-256 of the canonical `{method, params}`, consumed before the
   operation and recorded as `token+passphrase` (ADR 261208-201500 / `9ec0c40`;
   design revision `16fa6b7`), with the `ATK-020`–`ATK-025` and `ATK-019` threat basis
   (`26adfc9`). No session; OS isolation is optional hardening, not the gate.

## Lead disposition (2026-12-09)

Accepted. Phase 2 meets its ADR 261208-034153 criteria on the evidence above, with the residuals in §5. The Lead re-totalled the P2-13 gate snapshot (a6465cb) and checked the P2-16 trigger against `observer.ts`. Open follow-ups do not block the close:
- P2-17, the false-positive `restart_unknown_tail`;
- code-point sorting of generated members in `livePolicyProjection`;
- in phase 3, checking recipient and target liveness from real state.
Entry into phase 3 still requires the phase-3 ADR and SPEC, the terminal passphrase, and the human's approval per Swarm.

## Human acceptance (2026-12-09)

The human accepted the phase-2 close with the residuals in §5, and approved starting the phase-3 design. That design includes a disposable ACP driver feasibility spike; the Paseo plugin stays the phase-3 driver (ADR 261208-034152 §1).
