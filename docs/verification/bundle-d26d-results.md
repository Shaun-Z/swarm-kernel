# D2-6d, D2-6d-2, and 6d-2a Verification Results — 2026-12-13

Status: **Passed** on `aarch64-unknown-linux-gnu` (agent host) and `x86_64-unknown-linux-gnu` (remote build host).

- **Base:** `e31678027cf6786260cd0c3153abe29f1edddfcb` (`com-kernel`)
- **Code tree:** `e1e01bc0adfa3c5addbc41ba09dea7f899046e14` (`e316780` + `6d` `fe574f46` + `6d-2` `d72ba930` + `6d2a` `dcaf5855`)
- **Kernel binary (pinned, `aarch64-unknown-linux-gnu`):** `kernel/target/release/swarm-kernel` (SHA-256 `448e5028551450527d19cda92f17c3a97d9c631c11d653544e2c26fef06394d3`)
- **Plan:** `kernel/docs/verification/P3-16-d2-6d-plan.md`
- **Verifier tests:** `tests/primary/verifier-d26d.test.ts` (9 tests)

## Platforms & Commands

### Agent host (`aarch64-unknown-linux-gnu`, Node `v26.15.0`, pin `448e5028...`)
- `npm run typecheck`: **PASS** (exit `0`)
- `tests/primary/verifier-d26d.test.ts --maxWorkers=1`: **9/9 passed**
- `SWARM_KERNEL_BIN=... SWARM_KERNEL_TEST_ROOT=/dev/shm npx vitest run tests/primary/handback-run.e2e.test.ts tests/primary/runtime.e2e.test.ts --maxWorkers=1 --fileParallelism=false`: **2 files passed (22/22)**

### Remote build host (`x86_64-unknown-linux-gnu`, Node `v20.20.2`)
- `./node_modules/.bin/tsc --noEmit`: **PASS**
- `tests/primary/verifier-d26d.test.ts`: **9/9 passed**
- `tests/primary/downgrade.test.ts`: **68 passed, 1 skipped**
- `tests/primary/offline-kernel.test.ts`: **6/6 passed**

### Full runs on the agent host
- By `integration-dev` on the code tree: types **PASS**, real kernel **86 passed / 0 failed** (10 files), full `npm test` in memory **3196 passed / 0 failed / 111 skipped**
- By `lead` with the verifier's tests (tree `4db6c218e0f52c076ad68747dcbc8f647bdca8c0`): types **PASS**, real kernel **1 failed | 85 passed (86)** in the first run, full `npm test` in memory **3205 passed | 111 skipped (3316)**
- The failure was `runtime.e2e.test.ts`: `principal create` reached its 10 s limit, because this test keeps its kernel home on the SD card. The file passed three times in a row after `sync` (42 s each).

## Lead #3307 Additions Coverage

| Addition | Requirement | Proving Test(s) |
|---|---|---|
| 1 | Before commit, Cancel returns Swarm to kernel with no transition and protected row; after commit, Cancel changes nothing | `tests/primary/handback-run.e2e.test.ts`: `"gives the kernel the Swarm again if the user cancels during the drain"`, `"changes nothing if the user cancels before the approval, or if the kernel's state changes meanwhile"` |
| 2 | Kernel state changes while user types: `begin` refused, run cancelled, kernel stays in charge | `tests/primary/handback-run.e2e.test.ts`: `"changes nothing if the user cancels before the approval, or if the kernel's state changes meanwhile"` |
| 3 | Native message numbers > kernel numbers after hand-back and after a second switch/hand-back; no duplicates | `tests/primary/runtime.e2e.test.ts`: `"numbers every message once, and keeps the kernel's messages in the Feed"`; `tests/primary/handback-run.e2e.test.ts`: `"switches a second time, and gives the Swarm back a second time"`; `tests/primary/verifier-d26d.test.ts`: `"saveKernelFeed and endKernelPeriod keep unique increasing numbers across a second switch and hand-back"` |
| 4 | 5 s drain only when period proves another Driver owns all sessions; 60 s in every doubt (no file, other mode revision, extra session) | `tests/primary/handback-run.e2e.test.ts`: `"waits only 5 seconds if another Driver owns every session, with the new one connected"` / `"unavailable"`; `tests/primary/verifier-d26d.test.ts`: `"ownedByAnother returns false (60 s drain) when period file is missing, modeRevision differs, or an extra session exists"` |
| 5 | 6d-2 refuses with `kernel_required` for unfinished switch and kernel-committed hand-back, changing nothing | `tests/primary/downgrade.test.ts`: `"needs a running kernel for a switch that this host never finished"`; `tests/primary/verifier-d26d.test.ts`: `"takeOverOffline refuses with kernel_required for an online hand-back that the kernel committed"` |
| 6 | Failed `spawn` (EMFILE) gives `command_failed` and does not end plugin process | `tests/primary/offline-kernel.test.ts`: `"fails alone if the plugin has no file descriptor left, and works again afterwards"` |

## Planned Faults (20/20 caught)

| Mutation | Host | Result | Caught By |
|---|---|---|---|
| `6d_closed_at_uses_commit_time` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/verifier-d26d.test.ts` |
| `6d_close_before_approval` | Agent (`aarch64`) | **CAUGHT** | `tests/primary/handback-run.e2e.test.ts` |
| `6d_resend_drain_uncertain` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/drain.test.ts` |
| `6d_restart_takes_other_op` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/verifier-d26d.test.ts` |
| `6d_restart_auto_continues_unproven` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/runtime.test.ts` |
| `6d_feed_wrong_order_or_missing` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/verifier-d26d.test.ts` |
| `6d_adopt_operator_rejected` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/verifier-d26d.test.ts` |
| `6d_unquoted_terminal_paths` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/downgrade-commands.test.ts` |
| `6d_downgrade_new_op_on_repeat` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/downgrade-commands.test.ts` |
| `6d_allow_terminal_cmds_in_native` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/downgrade-commands.test.ts` |
| `6d_held_cap_or_backoff_missing` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/message-executor.test.ts` |
| `6d_active_when_disabled` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/runtime.test.ts` |
| `6d2_run_on_cancel_or_restart` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/runtime.test.ts` |
| `6d2_skip_sha256_or_allow_shell` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/offline-kernel.test.ts` |
| `6d2_allow_extra_command_or_principal_list` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/downgrade.test.ts` |
| `6d2_parser_accepts_bad_output` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/downgrade.test.ts` |
| `6d2_accept_changed_ledger_or_foreign` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/downgrade.test.ts` |
| `6d2_save_on_bad_consume_or_move_fence` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/verifier-d26d.test.ts` |
| `6d2_concurrent_with_takeover` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/verifier-d26d.test.ts` |
| `6d2_spawn_error_unhandled` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/offline-kernel.test.ts` |
