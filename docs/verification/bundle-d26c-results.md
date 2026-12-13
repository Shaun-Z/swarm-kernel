# D2-6c, P3-38, 9e, and 9f Verification Results — 2026-12-13

Status: **Passed** on `aarch64-unknown-linux-gnu` (agent host) and `x86_64-unknown-linux-gnu` (remote build host).

- **Code tree (before verifier patch):** `7a17b36cd0714833c8ef1d84e39e90d201624358` (`75bc2f22` + `9c` `a9d2186e` + `9d` `28653c2d` + `9e` `374970fd` + `verifier-d26b-for-6c` `c116331e` + `9f` `08d144f1` + `9g` `94dbe401`)
- **Kernel binary (pinned, `aarch64-unknown-linux-gnu`):** `kernel/target/release/swarm-kernel` (SHA-256 `1e2028f02481e2321ad0de31a333666a9366308187b956f2acb31db609e144cc`)
- **Plan:** `kernel/docs/verification/P3-16-d2-6c-p338-plan.md`
- **Verifier tests:** `tests/primary/verifier-d26c.test.ts` (6 tests), `tests/shadow/verifier-d26a.test.ts` (4 tests), `tests/primary/verifier-d26b.test.ts` (2 tests)

## Platforms & Commands

### Agent host (`aarch64-unknown-linux-gnu`, Node `v26.15.0`)
1. `npm run typecheck`: **PASS** (exit `0`, re-run after final edit to `tests/primary/verifier-d26c.test.ts`)
2. Focused verifier files (`tests/shadow/verifier-d26a.test.ts`, `tests/primary/verifier-d26b.test.ts`, `tests/primary/verifier-d26c.test.ts` before 6th test): **3 files passed (11/11)**; final `tests/primary/verifier-d26c.test.ts` after adding the 6th test: **6/6 passed**
3. Real-kernel files (`SWARM_KERNEL_BIN=... SWARM_KERNEL_TEST_ROOT=/dev/shm npx vitest run ... --maxWorkers=1 --fileParallelism=false` across 8 files):
   - Initial run: **7 passed, 1 failed (`tests/primary/handback-wire.e2e.test.ts`: 3 `request_timeout` failures, 59 passed / 3 failed)**
   - Idle-card rerun (`sync` + `tests/primary/handback-wire.e2e.test.ts --maxWorkers=1`): **11/11 passed (exit `0`)**
4. Full `npm test -- --maxWorkers=1` with `TMPDIR` in `/dev/shm`: **206 files passed, 12 skipped, 1 failed (`tests/primary/downgrade.test.ts`: 23 failed in tmpfs as intended for `unsafe_handback_files`; 3103 passed / 23 failed / 87 skipped)**
5. Card rerun (`sync` + `tests/primary/downgrade.test.ts --maxWorkers=1`): **1 file passed (34 passed, 1 skipped)**
6. Tree integrity: `before.sum` and `after.sum` matched byte-for-byte after the gate run (`end-tree 836507c379138ae4248c3c2e00ac73a96ce7f7ce` before adding the 6th test and this results document).

### Remote build host (`x86_64-unknown-linux-gnu`, Node `v20.20.2`)
- `./node_modules/.bin/tsc --noEmit`: **PASS**
- 13 focused 6c + P3-38 test files (`switched`, `verifier-d26c`, `verifier-d26b`, `transition`, `session-reload`, `confirmation`, `verifier-d26a`, `switch-stop`, `settlement`, `runtime`, `passphrase`, `drain`, `driver-loop`): **13 files passed (398/398)**

### Lead's rerun on the agent host (`aarch64-unknown-linux-gnu`, Node `v26.15.0`)
On the merged tree with P3-39 and its kernel binary (SHA-256 `448e5028551450527d19cda92f17c3a97d9c631c11d653544e2c26fef06394d3`):
- `npm run typecheck`: **PASS**
- Real-kernel files (8): **62 passed (62)**
- Full `npm test` with `TMPDIR` in memory: **23 failed | 3106 passed | 87 skipped (3216)**; only `tests/primary/downgrade.test.ts` failed there, as intended
- That file on disk: **34 passed | 1 skipped (35)**
- The three `request_timeout` failures above came from a kernel build on the same host at that time.

## Planned Faults (22/22 caught)

| Mutation | Host | Result | Caught By |
|---|---|---|---|
| `6c_cutoff_ignores_begin_drain` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/settlement.test.ts` |
| `6c_resend_uncertain_outbox` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/settlement.test.ts` |
| `6c_send_after_cutoff_or_fence` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/settlement.test.ts` |
| `6c_trust_client_report` | Remote (`x86_64`) | **CAUGHT** | `tests/shadow/confirmation.test.ts` |
| `6c_accept_unexplained_diff` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/switch-check.test.ts` |
| `6c_restart_auto_settle_unproven` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/runtime.test.ts` |
| `6c_restart_wait_after_proven_commit` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/runtime.test.ts` |
| `6c_reload_ignores_own_uncertain` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/session-reload.test.ts` |
| `6c_reload_skips_pre_check` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/session-reload.test.ts` |
| `6c_reload_hang_blocks_delivery` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/session-reload.test.ts` |
| `6c_maintain_error_silent_or_flood` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/driver-loop.test.ts` |
| `38_one_swarm_blocks_others` | Remote (`x86_64`) | **CAUGHT** | `tests/shadow/passphrase.test.ts` |
| `38_recover_ignores_mid_loop_waiting` | Remote (`x86_64`) | **CAUGHT** | `tests/shadow/passphrase.test.ts` |
| `6c_leak_secret_or_message` | Remote (`x86_64`) | **CAUGHT** | `tests/shadow/passphrase.test.ts` |
| `6c_active_when_disabled` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/verifier-d26c.test.ts` |
| `6c_crash_between_send_and_result` | Agent (`aarch64`) | **CAUGHT** | `tests/primary/switch-run.e2e.test.ts` |
| `6c_begin_before_approval` | Agent (`aarch64`) | **CAUGHT** | `tests/primary/switch-run.e2e.test.ts` |
| `6c_begin_changed_request` | Agent (`aarch64`) | **CAUGHT** | `tests/primary/switch-run.e2e.test.ts` |
| `6c_accept_all_missing_pairs` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/verifier-d26c.test.ts`, `tests/shadow/confirmation.test.ts` |
| `6c_cancel_after_commit` | Agent (`aarch64`) | **CAUGHT** | `tests/primary/verifier-d26c.test.ts` |
| `9f_send_held_message` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/driver-loop.test.ts` |
| `9f_held_message_blocks_other` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/driver-loop.test.ts` |
