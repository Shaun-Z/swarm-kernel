# D2-6a and D2-6b verification results — 2026-12-13

Status: **Passed** (agent host `aarch64-unknown-linux-gnu`, Node `v26.15.0`; 16 planned faults on remote build host `x86_64`, Node `v20.20.2`).

- **Base:** `bdf0e1d06a92171fcde44490d9ac4b91e13c9fd1` (`com-kernel`)
- **Handoff patches:** `/tmp/handoff/d26/9a-request-files.patch` (`9ab2e3ce101811abd44792a9a13c7f67164f92a972c5ee5eade0ffe16b262854`), `/tmp/handoff/d26/9b-switch-check.patch` (`44ab22947cb2a0e48d05c97091085265cffdb8b61b1beeec5fa0b4401fda9a98`) -> handoff tree `2091f4d1472f3d8d6a058f7e2fd449308ac20c07`
- **Verifier patch:** `/tmp/opencode/verifier-d26ab.patch` (`ca800f834646f276573feb4eac1af4925c63c948b703831d8bdebf6a012c983d`) -> final tree `2396410c6ff731a6a829a9aa2a6089752add05c2`
- **Pinned kernel binary:** `kernel/target/release/swarm-kernel` (`1e2028f02481e2321ad0de31a333666a9366308187b956f2acb31db609e144cc`)
- **Plan:** `kernel/docs/verification/P3-16-d2-6a-6b-plan.md`

## Agent host (`aarch64-unknown-linux-gnu`, Node `v26.15.0`)

1. `npm run typecheck`: **PASS** (exit 0).
2. **Focused unit suites (15/15 PASS):**
   - `tests/shadow/kernel-approval.test.ts`: **9 passed / 0 failed**
   - `tests/shadow/passphrase.test.ts`: **15 passed / 0 failed**
   - `tests/shadow/native-writers.test.ts`: **41 passed / 0 failed**
   - `tests/shadow/operator.test.ts`: **8 passed / 0 failed**
   - `tests/shadow/verifier-d26a.test.ts`: **4 passed / 0 failed**
   - `tests/primary/driver-loop.test.ts`: **30 passed / 0 failed**
   - `tests/primary/runtime.test.ts`: **63 passed / 0 failed**
   - `tests/primary/switch-check.test.ts`: **44 passed / 0 failed**
   - `tests/primary/enrolment.test.ts`: **132 passed / 0 failed**
   - `tests/primary/native-reader.test.ts`: **18 passed / 0 failed**
   - `tests/primary/transition.test.ts`: **15 passed / 0 failed**
   - `tests/primary/stop-click.test.ts`: **5 passed / 0 failed**
   - `tests/primary/verifier-d25.test.ts`: **5 passed / 0 failed**
   - `tests/primary/verifier-d26b.test.ts`: **2 passed / 0 failed**
   - `tests/messages.test.ts`: **11 passed / 0 failed**
3. **Real-kernel suites** (`SWARM_KERNEL_BIN` = `1e2028f0...`, `SWARM_KERNEL_TEST_ROOT=/dev/shm`, **47 passed / 0 failed / 0 skipped**):
   - `tests/kernel-client/e2e.test.ts`: **6 passed / 0 skipped**
   - `tests/primary/reset-wire.e2e.test.ts`: **2 passed / 0 skipped**
   - `tests/primary/handback-wire.e2e.test.ts`: **11 passed / 0 skipped**
   - `tests/primary/loop-wire.e2e.test.ts`: **14 passed / 0 skipped**
   - `tests/primary/stop-wire.e2e.test.ts`: **7 passed / 0 skipped**
   - `tests/primary/message-numbers.e2e.test.ts`: **2 passed / 0 skipped**
   - `tests/shadow/passphrase.e2e.test.ts`: **5 passed / 0 skipped**
4. **Full `npm test -- --maxWorkers=1` (without `SWARM_KERNEL_BIN`):**
   - Initial run: **3004 passed / 2 failed / 72 skipped** (`202 passed | 1 failed | 11 skipped` files). Both failures were `5000ms` test timeouts in `tests/primary/verifier-d2.test.ts` (Rules A–E boundary guards) (the slow SD card is the suspected cause, not a proven one).
   - Immediate rerun of `tests/primary/verifier-d2.test.ts` after `sync` on the same tree: **12 passed / 0 failed** (exit 0).
   - Rerun by `lead` on the same tree, test files on the card: types clean, real-kernel suites 47 passed / 0 failed, but 3 failed / 3003 passed / 72 skipped in `npm test`. Two were time limits in files that this change does not touch (`tests/team-launch-catalog.test.ts`) or that wait for the disk (`tests/primary/runtime.test.ts`). The third was a race in `tests/shadow/verifier-d26a.test.ts`, which looked at a row before the plugin had written it.
   - Corrected afterwards, tests only: the race (proved with an artificial delay of 300 ms: the old test fails, the new one passes) and the time limit in `verifier-d2.test.ts`. Final tree `cab1769331abe2bbf017668344aaca9c9109eda4`.
   - Second rerun by `lead` on the final tree with `TMPDIR` in `/dev/shm`: types clean, 2983 passed / 23 failed / 72 skipped in `npm test`, no time limit reached. All 23 are in `tests/primary/downgrade.test.ts`, which uses the product's own check that hand-back files are on a disk and not in memory (`unsafe_handback_files`). The same file on the card, on the same tree: first 32 passed / 2 failed at their limit of 15 s (the card stalled; the file took 50 s), then, after `sync`, 34 passed / 0 failed / 1 skipped in 12 s.
5. **Tree integrity:** All patched and untracked verifier files remained unchanged (`node_modules` symlink was the only extra entry in the worktree).

## Planned faults (16/16 CAUGHT on remote build host, `x86_64`, Node `v20.20.2`)

Run on identical plugin source tree (`5baad5a2...`, snapshot `7bf2bb7e...`):

| Fault | Result | Caught By |
|---|---|---|
| `6a_mutate_params_after_request` | **CAUGHT** | `tests/shadow/passphrase.test.ts` |
| `6a_send_grant_id_on_wire` | **CAUGHT** | `tests/shadow/verifier-d26a.test.ts` |
| `6a_trust_forged_receipt` | **CAUGHT** | `tests/shadow/verifier-d26a.test.ts`, `tests/shadow/passphrase.test.ts` |
| `6a_non_private_request_file` | **CAUGHT** | `tests/shadow/verifier-d26a.test.ts` |
| `6a_credential_rejected_as_unavailable` | **CAUGHT** | `tests/primary/verifier-d26b.test.ts`, `tests/primary/switch-check.test.ts` |
| `6a_break_no_passphrase_shadow` | **CAUGHT** | `tests/shadow/passphrase.test.ts` |
| `6a_clear_baseline_without_kernel` | **CAUGHT** | `tests/shadow/verifier-d26a.test.ts` |
| `6a_skip_post_wait_check` | **CAUGHT** | `tests/shadow/verifier-d26a.test.ts`, `tests/shadow/passphrase.test.ts` |
| `6a_send_before_receipt` | **CAUGHT** | `tests/shadow/verifier-d26a.test.ts`, `tests/shadow/kernel-approval.test.ts` |
| `6b_first_reason_only` | **CAUGHT** | `tests/primary/verifier-d26b.test.ts`, `tests/primary/switch-check.test.ts` |
| `6b_write_during_check` | **CAUGHT** | `tests/primary/verifier-d26b.test.ts` |
| `6b_allow_check_before_activation` | **CAUGHT** | `tests/primary/verifier-d26b.test.ts`, `tests/primary/switch-check.test.ts` |
| `6b_hide_missing_session_in_settings` | **CAUGHT** | `tests/primary/switch-check.test.ts` |
| `6b_count_policy_not_members` | **CAUGHT** | `tests/primary/switch-check.test.ts` |
| `6b_refuse_on_background_work` | **CAUGHT** | `tests/primary/switch-check.test.ts` |
| `6b_skip_comparison_gate` | **CAUGHT** | `tests/primary/switch-check.test.ts` |
