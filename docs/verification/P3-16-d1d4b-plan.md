# D1d-4a1 and D1d-4b verification plan — header proof, online memory, delivery during the drain

Status: **verified with one Minor finding** (2026-12-12; results in §5), from
Lead #2442/#2478/#2486 and the rulings in #2401. 4a1 is test-only on
`8e3ddaf`; 4b sits on 4a1 and 4a. Base commit and patch are confirmed with each
handoff; the snapshot stays frozen until merge. No Rust change and no kernel
re-pin in either slice. The finding's fix is in the final 4b patch
(`06210e8e…`, on top of 4a1) and is checked read-only; integration-dev's tests
pass, and the Lead's full gate passed (typecheck, focused 880/14/0, real kernel
12/6/0 on `be588db4`, `npm test` 2445/36/0, `frame_limits` 22/0).

## 0. Scope

- **4a1 (test only).** (a) The online header negatives recompute the digest after
  each change, so the header comparison is proved on its own; (b) a memory
  measurement for the online record path at the largest record the fixture can
  build. No product change.
- **4b.** Deliver eligible queued work during the drain, admit an effect only
  for a verified manifest item with a current lease, and stop the Driver before
  commit. The production Paseo message and intent adapters stay in D2 (an
  activation blocker); 4b ends at the interface, and the adapters look up the
  sender's agent ID.

## 1. 4a1 cases

### 1.1 Header comparison without the digest check

The permanent cases at `tests/primary/enrolment.test.ts:482` and `:771` change
a header field after the digest was computed, so the digest check alone refuses
them. 4a1 must add the cases that recompute `handback_digest` after the change:

- field for field, the same set as my temporary probe: `offline`, `operation_id`,
  `transition_id`, `handback_id`, the mode/policy/lineage/placement `before`
  and `after`, the driver epoch `before` and `after`, and a wrong header digest;
  the page digest, Swarm, node, missing transition and the earlier set already
  exist;
- every field case recomputes the digest from the mutated parts (diff the test
  to confirm), otherwise the digest comparison refuses it first and the header
  comparison stays unproved;
- valid but different IDs, as before (malformed IDs are rejected by the client
  schema before the plugin);
- **mutation:** with the header comparison removed (or inverted), **all 18**
  cases fail, including the wrong-header-digest case: `digestHandback` hashes
  the header without `handback_digest` and `consumed`
  (`server/primary/downgrade.ts:28`), so only the header comparison reads that
  field.

### 1.2 Online record memory (the fixture maximum)

- Opt-in `SWARM_P316D1_MEMORY=1`; build the largest record the fixture can make
  from valid fields — **18,617,652 bytes** on integration-dev's probe, not the
  nominal 20 MiB, because a socket reply has no padding — and run it through
  the **online** `consumeHandback`/`finish`, not the offline path; print
  `recordBytes`, `beforeKiB`, `peakKiB`, `increaseKiB`.
- Compare with the offline case (peak 273,264 KiB, increase 72,416 KiB on
  `457340c`). 4a holds the whole record in memory and the fake kernel runs in
  the same process, so the increase is an upper bound that still matters for
  activation.
- The case is opt-in and changes no default gate result.

## 2. 4b cases

### 2.1 Delivery within this hand-back's manifest

- Every eligible queued message is delivered **once**, in order; the Driver
  detaches; only then may the hand-back continue. The result reports each
  message as delivered, uncertain or failed.
- An effect is admitted only for a verified manifest item with a current lease.
  A lease outside this hand-back's manifest (another Swarm with the same Driver
  credential, a closed hand-back, a stale revision, a different
  `manifest_digest`, a wrong transition or receipt) is returned unsent, with
  `retryable: true` and the reason named — never `failed` or `uncertain` — and
  the other Swarm's message stays queued with unchanged `outcome_unknown`.
- Three consecutive refusals stop trying that kind of work (messages or
  intents); if only such work remains, the drain ends `stalled` and the rest
  settles at the deadline.

### 2.2 An unknown outcome is never resent

- A message whose earlier attempt is unknown is never sent again: not on a
  retry, not after an Operator requeue, and not after a restart. It ends
  `uncertain` and the drain result names `earlier_outcome_unknown`.
- The drain's Driver does not declare `idempotent_deliver`; if the kernel ever
  puts such a message back to `queued`, the next drain must not lease it again.
- A late report for the still-open lapsed lease **may** settle it: a
  `handed_off` report moves `uncertain` → `handed_off`, and `driver.reconcile`
  does the same with evidence (SPEC §7.1). The drain uses that after a lost
  report — the saved record shows Paseo accepted the message — and sends
  nothing again. The rule to test is: never resend after an unknown outcome,
  and never claim delivery without that saved evidence. A report after an
  Operator requeue (the lease is closed) gets `stale_lease` and does not
  apply.

### 2.3 Workspace intents during the drain

- Refused with `switch_in_progress`; `failed` only when no effect can have
  started, `uncertain` when an earlier attempt may have run.
- A Workspace intent that reaches `done` during the drain anyway (for example a
  late report) makes every commit of that hand-back fail for good: the caller
  gets `handback_restart_required`, not a retry, and dependents end
  `dependency_failed` (listed in the result). The restart does not work yet:
  abort succeeds, `cancel` refuses, and the Swarm stays closed (activation
  blocker #2403), so the test documents today's behaviour and the code comment
  must not promise a way out that does not exist.

### 2.4 Quiescence before commit

- A commit toward native while the kernel still shows a Driver attached is
  refused `driver_not_quiesced` (one extra `swarm.status` request when the
  deadline has not passed).
- The deadline is **not** proof of quiescence: claims expire before the call
  starts, so a call started just before the deadline can still be running after
  it. Code and docs must not describe it as proof; another worker's quiescence
  stays a separate activation blocker.
- A newer worker attaching during the drain stops it without sending.

### 2.5 The ordinary effect route stays closed

- The ordinary effect route and Reset stay closed during the drain; a
  non-manifest effect is refused through the permit (`drain-permit.ts`).
- A definite refusal is recorded `failed` and the drain goes on.

### 2.6 Real kernel

- Two queued messages are delivered during the drain and handed back as
  delivered; a message of another Swarm that shares the Driver credential is
  returned unsent; the hand-back commits and consumes on the pinned
  `be588db4…`.

## 3. Gate and evidence

- **4a1:** typecheck; focused; real-kernel files **sequentially**
  (`--maxWorkers=1 --fileParallelism=false`): `reset-wire`, `handback-wire`,
  `kernel-client/e2e` (6/6, any failure counts); full `npm test`; the online
  online memory case with its four numbers (18,617,652 bytes on the current
  fixture). `task-046-stress` is not triggered (outbox,
  spawn, migration and generated layers unchanged) unless the Lead asks.
- **4b:** the same, plus the real-kernel drain case; no Rust change, so no
  cargo run and no new pin.
- **Mutation controls** (each restored, hashes verified), at least: admit a
  non-manifest lease; resend after an unknown outcome; commit while the Driver
  is attached; treat the deadline as quiescence. For 4a1: remove the header
  comparison.
- **Old code:** on `8e3ddaf` without the patch, the 4b tests for delivery during
  the drain, the foreign lease, the unknown-outcome rule and the quiescence
  refusal must fail for the documented reason, not by compile error.
- **Abuse cases covered:** forged/foreign lease, replay of an unknown-outcome
  message, escalation of a Workspace intent, early commit, non-manifest effect,
  a Driver credential shared across Swarms, and the header/digest bypass in
  4a1.

## 4. Verdict

Passed when 4a1 proves the header comparison without the digest and records the
online record peak (the fixture maximum, 18,617,652 bytes); 4b admits only
verified manifest items with a current
lease, never resends an unknown outcome, refuses Workspace intents with the
documented outcomes, refuses commit before quiescence without overclaiming,
keeps the ordinary effect route closed, passes on the real kernel, the old
code fails the new cases, and the docs name no unproved guarantee.

## 5. Verification results

Snapshot: `/tmp/p316d1d4a1b-verify.3IK7kLoW/tree` at `8e3ddaf` plus
`d1d4a1.patch` (`f358d517…`) and `d1d4b.patch` (`bee409f7…`); **17/17** file
hashes unchanged before and after every run; pinned `be588db4…` untouched.

- **Gate** (09:02–09:12 MDT, aarch64): typecheck 0; focused **578 passed /
  9 skipped**; real-kernel **12/12** sequentially; full `npm test` **2442
  passed / 36 skipped / 0 failed**; the tree state was unchanged. A first run
  exported `SWARM_KERNEL_BIN` to every step, so the real-kernel files also ran
  inside focused and full (584/3 and 2454/24); the default numbers above are
  the gate's.
- **Memory:** online 18,617,652 bytes, 90 pages, before 195,520 → peak 294,592
  KiB (**increase 99,072**); offline 20,971,520, 216,768 → 268,672 (51,904).
  The Lead accepted the online increase, which includes the in-process fake
  kernel.
- **4a1:** 17 field cases that recompute the digest (the fixture does so at
  `online-handback.test.ts:64`) plus the wrong header digest and two
  post-consume header re-reads; the field set matches my temporary probe. With
  the header comparison removed, **18** fail, including the wrong-digest case,
  because `digestHandback` excludes `handback_digest` and `consumed`.
- **Mutations, 8/8 caught:** unknown-outcome send; idempotent capability
  refusal (2 tests); detached check; permit deadline; workspace-intent
  decline; the placement-change reason; header comparison (18); commit
  quiescence (1 of 2; the after-deadline case still passes by design).
- **Recipient gone after the lease (point 4):** with `message.get` refused,
  nothing is sent and the delivery is returned `refused, retryable:
  not_attempted` three times, then the drain is `stalled` — the message stays
  queued and `outcome_unknown` unchanged.

**Finding (Minor, reproduced).** After a completed or declined intent, a
release failure throws from `EffectGate.run` after the pending marker was
removed. `IntentExecutor`'s catch uses "no pending marker" as proof that
nothing ran and then sends `driver.intent_report refused, retryable:
not_attempted` for an intent that already finished. Probe: the expected one
`switch_in_progress` report became six (three `switch_in_progress` and three
`not_attempted`), and in the fake kernel the intent ended `pending` instead of
`failed`. The real kernel should refuse a report for a closed lease, so the
impact is low, but the Lead's rule — impossible after the native call starts —
is violated. **Fix verified:** declare `started` before the `try` in
`IntentExecutor.runNext`, set it at the top of `invoke` (mirroring
`message-executor`'s `invoked`), and add `!started` to the catch condition;
with that the probe passes (one report, state `failed`).

**Fix for the finding.** The final 4b patch (`06210e8e…`, on top of 4a1;
its delta `0ec0525d…` from `bee409f7`) keeps the production change read in
`f061e3c1`: `let started = false;` before the `try`, set first in `invoke`,
and `!started` in the catch while keeping the marker check; the comment says
why a missing marker alone proves nothing. Only
`server/primary/intent-executor.ts` and `tests/primary/drain.test.ts` differ
from `bee409f7` (the other 15 files are unchanged). The permanent test is
`it.each(["declined intent", "completed intent", "message"])` with the gate
failing after its marker is gone: the declined case asserts one
`switch_in_progress` and `failed`; the completed `cleanup` case asserts one
`done` report, state `done` and one native call; the message case asserts one
`handed_off` and one send, guarding the existing `invoked`. Checked by reading
only: 14 files with pre/post blobs matching the base and the final tree, the
final tree's 17 hashes match its log, and the delta applies to the frozen
snapshot. Removing `!started` fails both intent cases; removing `!invoked`
fails the message case.

**Old-code control.** 4b adds new modules, so its tests cannot compile on
`8e3ddaf`; the controls are the mutations above (including the new
`transition.ts` check, whose removal makes a 4b test fail) and the real-kernel
cases. 4a1 is test-only; its control is the header mutation.

**Gaps.** Lost reports, unknown outcomes and intents during the drain are
fake-only (no production Paseo adapter; D2 activation blocker). Quiescence of
a worker in another process is unproved. The placement restart is blocked
(#2403). The real kernel covers the foreign lease only with `outcome_unknown:
false`. `task-046-stress` was not triggered (outbox, spawn, migration and
generated layers unchanged).

Verdict: **Passed with one Minor finding** (the intent error path); 4a1 and 4b
otherwise pass at the declared scope. The fix is verified by reading; the
developer tests and the Lead's full gate pass.
