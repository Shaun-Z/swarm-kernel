# D2-5 plugin verification gate results — 2026-12-13

Status: **Passed** (agent host, `aarch64-unknown-linux-gnu`, Node `v26.15.0`; additional 14 faults and follow-up tests on remote build host (`x86_64`, Node `v20.20.2`)).

Base: `b74e4585` (`com-kernel`).
Handoff patch: `/tmp/handoff/d25-final/all.patch` (SHA-256 `ddf6e22cc424486a1ace59f90c2cb506696e1dd1a297aab07e3e4b972031eb73`), giving handoff tree `023b8bacdafcffddb45c7202f521c5a6db54cffc`.
Pinned kernel binary: `kernel/target/release/swarm-kernel` (SHA-256 `5bcef9a4898d5b6242f0ff36ba95e0e541b0c43500ff92f30a47144cbff47475`).
Plan: `kernel/docs/verification/P3-16-d2-5-plan.md` (v3, `/tmp/opencode/verifier-d25-plan-v3.patch`, SHA-256 `0adcf8014f84b774c96b64499ebd85dad75b8530b6ac229d54f3f7a154847007`).

## Verifier tests

- Patch: `/tmp/opencode/verifier-d25.patch` (SHA-256 `d5fc7146740c9c7a18556d0ff2cc868c9d210bd5d4afa84ab18db1f7bf3d2939`), adding `tests/primary/verifier-d25.test.ts` (5 tests).
- Final merged tree (base + `all.patch` + `verifier-d25.patch`): `e1afb30258dbadb8e62c1d8c694abed2650b5e23` (strengthened test 1 to run real `SwitchedSwarm.terminate` and assert zero kernel sends; `npx tsc --noEmit` PASS and `tests/primary/verifier-d25.test.ts` 5 passed / 0 failed).

## Full gate run (`/tmp/opencode/d25-plugin-gate-result.txt`)

Run on the agent host (`aarch64-unknown-linux-gnu`, Node `v26.15.0`) on `b74e4585` + `all.patch` + prior `verifier-d25.patch` (`f3876fccd536463ff229be3c2d287b24ad5524f0a23c0d70f91f8881d7eb3d56`), tree `5fc5431c9a68b232322d2dbba4ef948543d8a056`:

- `npx tsc --noEmit`: **PASS** (exit 0).
- Focused unit suites (13/13 PASS):
  - `tests/primary/enrolment.test.ts`: **132 passed / 0 failed**
  - `tests/primary/kernel-stop.test.ts`: **13 passed / 0 failed**
  - `tests/primary/stop-requests.test.ts`: **8 passed / 0 failed**
  - `tests/primary/stop-click.test.ts`: **5 passed / 0 failed**
  - `tests/primary/switch-stop.test.ts`: **18 passed / 0 failed**
  - `tests/kernel-stops.test.ts`: **34 passed / 0 failed**
  - `tests/primary/switched.test.ts`: **11 passed / 0 failed**
  - `tests/primary/runtime.test.ts`: **60 passed / 0 failed**
  - `tests/primary/driver-loop.test.ts`: **28 passed / 0 failed**
  - `tests/primary/mirror-apply.test.ts`: **23 passed / 0 failed**
  - `tests/client/kernel-stop-notice.test.ts`: **12 passed / 0 failed**
  - `tests/messages.test.ts`: **11 passed / 0 failed**
  - `tests/primary/verifier-d25.test.ts`: **5 passed / 0 failed**
- Real-kernel suites with pinned `swarm-kernel` (`5bcef9a4898d5b6242f0ff36ba95e0e541b0c43500ff92f30a47144cbff47475`, `SWARM_KERNEL_TEST_ROOT=/dev/shm`, 42 passed / 0 failed):
  - `tests/primary/stop-wire.e2e.test.ts`: **7 passed / 0 failed**
  - `tests/primary/handback-wire.e2e.test.ts`: **11 passed / 0 failed**
  - `tests/primary/reset-wire.e2e.test.ts`: **2 passed / 0 failed**
  - `tests/primary/loop-wire.e2e.test.ts`: **14 passed / 0 failed**
  - `tests/primary/message-numbers.e2e.test.ts`: **2 passed / 0 failed**
  - `tests/kernel-client/e2e.test.ts`: **6 passed / 0 failed**
- Full `npm test -- --maxWorkers=1`: **2926 passed / 0 failed / 67 skipped** (`198 passed | 10 skipped` files).
- Mutations caught in full run (8/10):
  - `d25_matches_receipt_loosen_handback` — **CAUGHT** (`enrolment.test.ts`: 130/2)
  - `d25_matches_receipt_skip_digest_check` — **CAUGHT** (`enrolment.test.ts`: 126/6; `verifier-d25.test.ts`: 4/1)
  - `d25_agent_terminate_on_corrupt_record` — **CAUGHT** (`verifier-d25.test.ts`: 4/1)
  - `d25_allow_switch_with_saved_click` — **CAUGHT** (`runtime.test.ts`: 58/2)
  - `d25_archive_when_session_list_unwritable` — **CAUGHT** (`stop-click.test.ts`: 4/1)
  - `d25_q1b_approved_after_click` — **CAUGHT** (`verifier-d25.test.ts`: 4/1)
  - `d25_remove_in_gap_wrong_reason` — **CAUGHT** (`switch-stop.test.ts`: 17/1)
  - `d25_q1a_skip_save_click_before_abort` — **CAUGHT** (`switch-stop.test.ts`: 16/2)

## Focused rerun after test & mutation fix (`/tmp/opencode/d25-plugin-rerun-result.txt`)

Run on the agent host (`aarch64-unknown-linux-gnu`, Node `v26.15.0`) on `b74e4585` + `all.patch` + `verifier-d25.patch` (`b62b5d19dee5ae26aff38538098865661812d33a5ebdf2b496ca321b593c394e`), tree `cd4ac4808793fd8ddcb6c52773148870b2977d28` (zero production code changes; `d25_q1b_reuse_stale_targets` retargeted to `server/primary/stop-click.ts` `saveTargets`):

- `npx tsc --noEmit`: **PASS** (exit 0).
- `tests/primary/stop-click.test.ts`: **5 passed / 0 failed**.
- `tests/primary/verifier-d25.test.ts`: **5 passed / 0 failed**.
- Remaining 2/10 gate mutations:
  - `d25_matches_receipt_allow_lower_rev` — **CAUGHT** (`verifier-d25.test.ts`: 4/1)
  - `d25_q1b_reuse_stale_targets` — **CAUGHT** (`stop-click.test.ts`: 4/1)

## Additional 14 planned faults (remote build host, `x86_64`, Node `v20.20.2`)

Run on `e1afb30258dbadb8e62c1d8c694abed2650b5e23` (snapshot SHA-256 `233f574c98aacab8148d89e4c07cf41751ad82b64aab99e0d620ac238fd207e7`):

- Baselines on Node `v20.20.2` (8/8 PASS): `kernel-stops.test.ts` 34/0, `stop-requests.test.ts` 8/0, `switch-stop.test.ts` 18/0, `stop-click.test.ts` 5/0, `verifier-d25.test.ts` 5/0, `mirror-apply.test.ts` 23/0, `runtime.test.ts` 60/0, `messages.test.ts` 11/0.
- Fault results (13/14 CAUGHT, 1/14 SURVIVED):
  - `d25_fallback_to_paseo` — **CAUGHT** (`tests/kernel-stops.test.ts`: 1 failed)
  - `d25_new_op_id_on_retry` — **CAUGHT** (`tests/primary/stop-requests.test.ts`: 5 failed)
  - `d25_q1a_native_without_abort` — **CAUGHT** (`tests/primary/switch-stop.test.ts`: 3 failed)
  - `d25_q1a_abort_after_commit` — **CAUGHT** (`tests/primary/switch-stop.test.ts`: 6 failed)
  - `d25_q1a_archive_on_unreachable` — **CAUGHT** (`tests/primary/switch-stop.test.ts`: 2 failed)
  - `d25_q1a_blind_after_abort_loss` — **CAUGHT** (`tests/primary/switch-stop.test.ts`: 3 failed; `tests/primary/verifier-d25.test.ts`: 1 failed)
  - `d25_q1a_lost_abort_as_unknown` — **CAUGHT** (`tests/primary/switch-stop.test.ts`: 1 failed)
  - `d25_q1b_forget_click_on_crash` — **CAUGHT** (`tests/primary/stop-click.test.ts`: 3 failed; `tests/primary/switch-stop.test.ts`: 4 failed)
  - `d25_q1b_cross_swarm_or_wrong_handback` — **CAUGHT** (`tests/primary/switch-stop.test.ts`: 4 failed; `tests/primary/verifier-d25.test.ts`: 1 failed)
  - `d25_agent_terminate_during_switch` — **CAUGHT** (`tests/kernel-stops.test.ts`: 1 failed)
  - `d25_q2_fail_on_manual_archive` — **CAUGHT** (`tests/primary/mirror-apply.test.ts`: 3 failed)
  - `d25_missing_feed_notice` — **CAUGHT** at `NativeMirror.apply` (`tests/primary/mirror-apply.test.ts`: exit 1) and at `paseoMirrorWriter.recordEnded` (`tests/primary/native-mirror.test.ts`: 9/0 baseline, both `recordEnded_skip` and `recordEnded_rethrow` **CAUGHT** in follow-up patch)
  - `d25_stop_blocks_spawn_on_unarchivable` — **SURVIVED** in initial run (`tests/primary/runtime.test.ts`: 60/0); **CAUGHT** in follow-up patch (`tests/primary/runtime.test.ts`: 61/0 baseline, fault caught)
  - `d25_missing_i18n_keys` — **CAUGHT** (`tests/messages.test.ts`: 6 failed)

## Known gaps

- **Accepted for D2-5 (deferred to D2-6d):** no test joins plugin runtime, real kernel, and the native run after `finish`.
