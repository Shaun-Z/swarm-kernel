# D2-6f Verification Results

## Scope
- Base: `ad7ba9f` + `6f-panel.patch` (`7e098d12`).
- Verifier additions: `kernel/docs/verification/P3-16-d2-6f-plan.md`, `tests/primary/verifier-d26f.test.ts`, `tests/verifier-d26f-panel.test.tsx`.

## Remote Build Host Results (`x86_64-unknown-linux-gnu`, Node `v20.20.2`)
- `tsc --noEmit`: 0 errors.
- Focused unit suite (9 files, 383 tests): `tests/messages.test.ts` (11), `tests/verifier-d26f-panel.test.tsx` (1), `tests/primary/panel.test.ts` (1), `tests/primary/verifier-d26f.test.ts` (4), `tests/primary/mirror-apply.test.ts` (24), `tests/primary/decisions.test.ts` (51), `tests/kernel-panel.test.tsx` (135), `tests/shadow/native-writers.test.ts` (41), `tests/primary/runtime.test.ts` (115) — 383 passed, 0 failed.

## Agent Host Gate (`aarch64-unknown-linux-gnu`, Node `v26.15.0`, pin `448e5028`)
- `npm run typecheck` (`tsc --noEmit`): 0 errors.
- `vitest run --maxWorkers=1 --fileParallelism=false tests/primary/verifier-d26f.test.ts tests/verifier-d26f-panel.test.tsx`: 2 files passed, 5 tests passed, 0 failed.
- `SWARM_KERNEL_BIN=/home/xiangyu/Documents/paseo-agent-swarm/kernel/target/release/swarm-kernel SWARM_KERNEL_TEST_ROOT=/dev/shm vitest run --maxWorkers=1 --fileParallelism=false tests/primary/runtime.e2e.test.ts tests/primary/decisions.e2e.test.ts`: 2 files passed, 8 tests passed, 0 failed.

## Single-Guard Fault Matrix (20/20 Caught)

| Mutation | Status | Detecting Test |
|---|---|---|
| `6f_active_rpc_when_disabled` | Caught | `tests/primary/runtime.test.ts`: "answers unavailable before activation, and reads no settings and no kernel" |
| `6f_panel_polls_when_disabled` | Caught | `tests/kernel-panel.test.tsx`: "shows one sentence, offers nothing and asks for nothing but the state, once" |
| `6f_start_ignores_digest` | Caught | `tests/primary/runtime.test.ts`: "starts only what the user saw, and only with every difference confirmed" |
| `6f_start_ignores_unconfirmed_diff` | Caught | `tests/primary/runtime.test.ts`: "starts only what the user saw, and only with every difference confirmed" |
| `6f_start_ignores_refusal_reason` | Caught | `tests/primary/runtime.test.ts`: "starts only what the user saw, and only with every difference confirmed" |
| `6f_concurrent_start_two_runs` | Caught | `tests/primary/runtime.test.ts`: "shows a run from the click to its result, and keeps the result after a restart" |
| `6f_cancel_offered_after_commit` | Caught | `tests/kernel-panel.test.tsx`: "moving after the commit" |
| `6f_cancel_carried_out_after_commit` | Caught | `tests/primary/verifier-d26f.test.ts`: "finishes a committed switch instead of cancelling when run.ending is set after commit (6f_cancel_carried_out_after_commit)" |
| `6f_unexpected_error_as_unavailable` | Caught | `tests/primary/runtime.test.ts`: "reads an unexpected answer as a failure, logs it once and never goes to the ledger with it" |
| `6f_settings_leak_token` | Caught | `tests/primary/verifier-d26f.test.ts`: "never leaks token contents in checkSettings or readSettings results or console logs (6f_settings_leak_token)" |
| `6f_settings_home_while_protected` | Caught | `tests/primary/runtime.test.ts`: "suggests the Shadow setup, and keeps the kernel home of a protected Swarm" |
| `6f_settings_home_during_open_run` | Caught | `tests/primary/verifier-d26f.test.ts`: "refuses another kernelHome with home_in_use during an open run before primaryFence is set (6f_settings_home_during_open_run)" |
| `6f_gone_workspace_other_project` | Caught | `tests/primary/runtime.test.ts`: "lists a switched Swarm whose Workspace is gone, but not one that cannot be read" |
| `6f_gone_workspace_offers_switch` | Caught | `tests/kernel-panel.test.tsx`: "serves a Swarm whose Workspace is gone under that Workspace's ID" |
| `6f_unreadable_workspace_as_gone` | Caught | `tests/primary/runtime.test.ts`: "lists a switched Swarm whose Workspace is gone, but not one that cannot be read" |
| `6f_handback_message_fields_missing` | Caught | `tests/kernel-panel.test.tsx`: "lists what the last one left, without empty groups" |
| `6f_panel_reload_skips_second_click` | Caught | `tests/kernel-panel.test.tsx`: "asks before commands end, and offers nothing while the session's own message is unclear" |
| `6f_server_reload_skips_consent` | Caught | `tests/primary/runtime.test.ts`: "takes a session off the reload list when it opens, and reads nothing before activation" |
| `6f_reload_accepts_own_unclear` | Caught | `tests/primary/verifier-d26f.test.ts`: "refuses session reload when the session has its own unclear message (6f_reload_accepts_own_unclear)" |
| `6f_decision_new_continuation_on_retry` | Caught | `tests/kernel-panel.test.tsx`: "repeats the same request after a lost answer, and starts again after a changed item" |

### Full run by `lead` on the agent host (tree `f4e04a324a378c6c465ef19c9468e8b957a83f2b`)
- types **PASS**, real kernel **93 passed (93)** (11 files), full `npm test` in memory: 1 failed | 3426 passed | 118 skipped (3545)
- The one failure was `ENOTEMPTY`: the cleanup of `tests/primary/runtime.test.ts` removed its directory before the plugin had stopped. No assertion failed.
- The whole file was then repeated on the SD card. First repeat: **3 failed | 112 passed (115)**. One test hit its 20 s limit (the card stalled), one had the same `ENOTEMPTY`, and the next one saw the run that this cleanup had left behind. After `sync`, three more repeats: **115 of 115 passed, each time**.
- The flaw is in the test's cleanup, not in the product. D2-6g corrects it.
