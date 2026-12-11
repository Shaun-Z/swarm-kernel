# P3-15 verification plan — settlement lane, marker repair, journal retention

Independent plan for integration-dev's P3-15 (TASK #1133; contracts §3,
`kernel/docs/phase3-plugin-contracts.md`; ADR 261209-140000 §6.3/§6.4). The
implementation is library-only and not wired into Apply or the daemon; the native
adapter is injectable. Files under test: `server/primary/settlement.ts`,
`server/primary/journal-retention.ts`, the `server/primary/effect-gate.ts` delta and
`tests/primary/settlement.test.ts`. No production change while the kernel is off.

## 1. Obligations from contracts §3

| Area | Obligation |
|---|---|
| Freeze | Old admission set frozen after the barrier; only enumerated items settle; manifest count and digest must match; unfenced worker blocks |
| Budget | 60 s from the effective barrier, bounded by item deadline and approved transition; persist absolute cutoff; monotonic while active; restart/clock change never grants a new period; recover only a demonstrably valid remainder |
| Dispositions | queued proven unattempted drains with the original key or retires with reason/time; direct/sending finishes or reconciles by original ID (empty inbox is not proof); accepted stays native handoff; prior uncertain stays; proposals retired; reservations verified or cleaned; parentless live members block |
| Records | Safe refs, workspace/revision/authority, original delivery/operation/reservation ID, attempt status, proof reference, disposition, time and reason; append-only evidence |
| Lists | Abandoned and uncertain listed separately to Operators, paginated, with counts; unresolved never omitted from completeness |
| Recovery | Reconcile by original ID after a crash; continue only enumerated work; never resend uncertain work |
| Settle | Pages bounded (≤256); idempotent per (transition, item_ref); lost reply retried with the same operation; conflicting kernel disposition surfaces |
| Markers | Resolution only from exact original evidence or an audited, single-use operator decision bound to the journal; quiescence rechecked; `EEXIST` never accepts a different decision; resume-first after a crash |
| Retention | Full records bounded to a tail; compaction only with kernel settlement evidence; append-only exact operation-key tombstones; pending effects never compacted; tombstones still block replay |

## 2. Checks to run at handoff

- `npm run typecheck`, `git diff --check`, the focused suite
  (`tests/primary tests/kernel-client tests/shadow --maxWorkers=1`) and the Lead's
  accepted full gate if required; keep complete logs.
- Adversarial cases to confirm (add a focused test only where a gap is real):
  clock rollback, reboot and forward-then-back never reopen the budget; item
  deadline shorter than the cutoff; restart inside and after the budget; freeze
  count/digest/ref/duplicate/evidence mismatches; empty manifest and caps; page
  lost reply, partial/out-of-order pages and count mismatch; conflicting kernel
  disposition; marker wrong operation/request key, unknown evidence, active old
  worker, wrong actor/scope/revision/continuation, consumed approval, resume-first
  and `EEXIST`; retention without proof, wrong digest, pending marker, corrupt
  index, crash between tombstone and unlink, `retain=0`; placement floor (old claim
  rejected, exact post-Restore placement accepted).
- Abuse cases: forged evidence strings; `item_ref`/`operation_id` never used as raw
  paths (hashed names only); owner-only/symlink checks; oversized manifest and
  outcome records; corrupted/same-user-planted tombstone fails closed.

## 3. Known residuals (to record, not silently pass)

- **Tombstone scan is unbounded (Lead residual R-P3-15-1).** `EffectGate.reserve`
  calls `hasCompactedOperation`, which reads and hashes every `settled-effects-*`
  segment. integration-dev confirms the current per-reservation cost is linear in
  all compacted keys and is unsuitable for a large live Swarm. Lead #1162 ruled
  option (a): P3-15 may pass with this recorded, and a bounded lookup lands as
  **P3-15b**, a hard prerequisite before any Apply, daemon or user-path wiring of
  the effect gate (hash-prefix-partitioned protected index, or an equivalent bound
  with cross-worker coherence).
- **Resume-first repair is an acceptance point (implemented as `repair()`).**
  `PendingMarkerSettlement.repair()` returns `clear`, `decision_needed`, `resumed`
  or `blocked`; `resolvePending` refuses a second decision with `resume_required`
  when a durable resolution exists, and `#pendingForDecision` blocks a new approval
  until the saved decision is resumed. Startup wiring must call `repair()` before
  preparing or consuming another decision; `EEXIST` must never substitute a
  different proposed decision, and a release receipt without the marker unlinked
  still requires proof the earlier finalizer stopped.
- **Release-receipt crash window (R-P3-15-2, Major, fail-closed).** If a process
  dies, or the intervening `pending` read or `unlink` fails, after `#release`
  publishes `released-<journalId>.json` but before it unlinks
  `pending-effect.json`, both the marker and the receipt are durable. Every later
  path calls `#release` again: the exclusive write gets `EEXIST`, the pending
  marker still matches, and the gate throws `EffectsBlocked("release_pending")`.
  `repair()` propagates that throw instead of returning `blocked`; a new
  `prepare` is refused with "Resume"; no API path proves the earlier finalizer
  stopped or unlinks the marker. The Swarm stays permanently blocked until a
  manual host-file recovery. A scratch test outside the frozen 17-case candidate
  reproduced it: write the receipt after an unknown effect, then `resolveNative`
  and `repair()` both reject with `reason: "release_pending"` and the marker is
  unchanged. P3-15 is library-only, so existing swarms are unaffected; this must
  be fixed or explicitly accepted as a hard prerequisite before any effect-gate
  wiring. Integration-dev disclosed the refusal in #1159; the plan records it
  rather than passing it silently.
- **Operator abandonment is not proof of no attempt.** The native outcome stays
  `unknown`, the key stays blocked from replay, and compaction still requires
  kernel settlement evidence.
- **No real adapter.** The native settlement adapter is injectable in tests only;
  Paseo/daemon wiring and any real native lookup remain later work.
- Timing and fsync tests assume the shared-host I/O budget (15 s); platform
  behaviour outside aarch64 Linux stays unverified.

## 4. Verdict criteria

Passed only when the focused (and required full) suites are green after the final
edit, every obligation above is covered by a test or an explicit inspected
argument, the residuals are recorded for the Lead, and existing swarms behave as
before with the kernel off.

## 5. Verification evidence (frozen candidate)

integration-dev froze the candidate in #1167; these hashes matched the verifier's
before/after check:

- `effect-gate.ts` `8a83c3959b03…`
- `settlement.ts` `dabdcb37e526…`
- `journal-retention.ts` `979418e91dae…`
- `settlement.test.ts` `d5bb59243df8…`

**Independent verifier run (held slot granted by Lead #1250).** The four
candidate files were copied into a detached worktree at HEAD
`ea96db3a35be05d4d571c40663d54db72b9b8846`, `node_modules` was symlinked, and
the SHA-256 values above were re-recorded before the gate. The main checkout's
four files stayed at those hashes throughout; the worktree was removed after the
runs. Complete logs are in `/tmp`.

- `npm run typecheck` clean (`/tmp/verifier-p3-15-typecheck.log`);
  `git diff --check` on `effect-gate.ts` and `git diff --no-index --check
  /dev/null` on the three new files produced no output
  (`/tmp/verifier-p3-15-diffcheck.log`).
- Focused: `env -u SWARM_KERNEL_BIN -u PASEO_HOME -u PASEO_RESEARCH_E2E npx
  vitest run tests/primary tests/kernel-client tests/shadow --maxWorkers=1` →
  **421 passed / 4 skipped** (16 passed, 1 skipped files), 34.36 s,
  `/tmp/verifier-p3-15-focused-new.log`.
- Full serial: `env -u SWARM_KERNEL_BIN -u PASEO_HOME -u
  PASEO_RESEARCH_E2E npm test -- --maxWorkers=1 --reporter=verbose` → **158
  passed / 4 skipped files, 1960 passed / 25 skipped tests, 0 failed**, 233.19 s,
  exit 0, `/tmp/verifier-p3-15-full.log`. This is the counting held-slot run
  under Lead #1207 ruling (b); the four candidate hashes were unchanged.
- `tests/task-035-route-speed.test.ts` in isolation: **8 passed**, 1.89 s,
  `/tmp/verifier-p3-15-task035.log` (supporting evidence; the earlier timeout
  did not reproduce).
- Acceptance point 1 (resume-first): `resumes a durable audited decision after a
  crash before release` — a competing audit published after the preflight makes the
  exclusive write fail `EEXIST`, the saved decision stays byte-identical,
  `prepare` refuses with "Resume", `repair()` applies the saved decision, and the
  operation key stays replay-blocked.
- Acceptance point 2 (operator abandonment): `audits an approved uncertain decision
  and reopens the gate` and `audits an approved abandoned decision and reopens the
  gate` — the saved outcome is `{outcome: "unknown"}`, reusing the released key gets
  `operation_already_recorded`, and a different operation proceeds.

**Gate history.** Runs 1 and 2 from the earlier shared tree remain non-counting:
run 1 was 1958 passed / 25 skipped / 2 failed (369.94 s; task-020-phase1-apply
afterEach timeout and team-launch-catalog timeout with cleanup ENOTEMPTY; both
files passed 47/47 in isolation; `/tmp/paseo-p3-15-npm.l8AUhLRd.log`); run 2 was
1959 passed / 25 skipped / 1 failed (307.54 s; task-035-route-speed timed out at
7.8 s under the 5 s limit with a lifecycle Cargo/rustc overlap;
`/tmp/paseo-p3-15-rerun.KSg6Uu55.log`). integration-dev's detached snapshot run
was green: 1960 passed / 25 skipped / 0 failed in 250.87 s
(`/tmp/paseo-p3-15-snapshot.yRBHE4jS.log`). The verifier's independent snapshot
run above is the second green run on exactly the frozen bytes; all 17 P3-15
cases passed in both green runs.

**Verdict: Passed on the two Lead acceptance points and the required full gate;
the final approval is pending the Lead's R-P3-15-2 ruling.** integration-dev
confirmed the release-receipt finding and is holding the frozen candidate
(#1256); no new handoff or review request while it is open. Recorded residuals:
**R-P3-15-1** (unbounded tombstone membership scan; Lead #1162 accepted it with
P3-15b as a hard prerequisite before any Apply, daemon or user-path wiring) and
**R-P3-15-2** (release-receipt crash window, Major but fail-closed; see §3;
requires a fix or an explicit Lead acceptance with a hard prerequisite before
wiring). The verifier changed no production code; the scratch reproduction for
R-P3-15-2 is not part of the frozen 17-case candidate.

### Gate-integrity note (Lead #1577/#1579)

The verifier snapshots for P3-15 were populated with `cp -p` from the
development worktree, so they were exposed to shared-`CARGO_TARGET_DIR` artifact
reuse by mtime. No anomaly was observed: the counts and behaviour matched the
frozen bytes, and the vectors and parity expectations held. These runs are
recorded as **mtime-exposed (`cp -p`), consistent evidence, not re-gated**; every
merged commit also passed the Lead's merge gate, which used a fresh worktree,
plain `cp` and a `touch` of the tracked files before the first cargo command.
From P3-10b3 on, verifier snapshots use a fresh `git worktree add`, plain `cp`,
`git ls-files -z kernel | xargs -0 touch` plus the candidate files, logged with
`touch` and `git status` before the first cargo command.
