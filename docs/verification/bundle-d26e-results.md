# D2-6e Verification Results — 2026-12-13

Status: **Passed** on `aarch64-unknown-linux-gnu` (agent host) and `x86_64-unknown-linux-gnu` (remote build host).

- **Base:** `576f7cf` (`com-kernel`)
- **Code tree:** `afa82cfa035b082fdee927a038f7b4b6b6480e23` (`576f7cf` + `6e-decisions.patch` `55917777`)
- **Kernel binary (pinned, `aarch64-unknown-linux-gnu`):** `kernel/target/release/swarm-kernel` (SHA-256 `448e5028551450527d19cda92f17c3a97d9c631c11d653544e2c26fef06394d3`)
- **Plan:** `kernel/docs/verification/P3-16-d2-6e-plan.md`
- **Verifier tests:** `tests/primary/verifier-d26e.test.ts` (5 tests)

## Platforms & Commands

### Agent host (`aarch64-unknown-linux-gnu`, Node `v26.15.0`, pin `448e5028...`)
- `npm run typecheck`: **PASS** (exit `0`)
- `tests/primary/verifier-d26e.test.ts --maxWorkers=1`: **5/5 passed**
- `SWARM_KERNEL_BIN=... SWARM_KERNEL_TEST_ROOT=/dev/shm npx vitest run tests/primary/decisions.e2e.test.ts tests/primary/runtime.e2e.test.ts --maxWorkers=1 --fileParallelism=false`: **2 files passed (8/8)**

### Remote build host (`x86_64-unknown-linux-gnu`, Node `v20.20.2`)
- `./node_modules/.bin/tsc --noEmit`: **PASS**
- `tests/primary/decisions.test.ts`: **51/51 passed**
- `tests/primary/runtime.test.ts`: **106/106 passed**
- `tests/shadow/native-writers.test.ts`: **41/41 passed**
- `tests/primary/verifier-d26e.test.ts`: **5/5 passed**

### Full run by `lead` on the agent host (tree `ce32a825db1e11753f25c78cea5f366921c6fd54`)
- types **PASS**, real kernel **93 passed (93)** (11 files), full `npm test` in memory **3276 passed | 118 skipped (3394)**

## Lead #3332 Checks
- After a saved outcome `accepted`, recording "unknown" keeps `accepted`: proved by `tests/primary/runtime.test.ts:1042-1054`.
- Resolution of a click without a kernel names nobody (`actor` absent): proved by `tests/primary/runtime.test.ts:1053` (`decision: { source: "unverified", disposition: "uncertain", reason: "user_recorded_unknown_without_kernel" }`).

## Planned Faults (12/13 caught on `x86_64`; `6e_offline_running_kernel` covered by `runtime.test.ts:1064`)

| Mutation | Host | Result | Caught By |
|---|---|---|---|
| `6e_reuse_approval_across_items` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/decisions.test.ts` |
| `6e_resend_without_explicit_choice` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/decisions.test.ts` |
| `6e_decide_without_answer` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/decisions.test.ts` |
| `6e_offline_no_downgrade_yet` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/runtime.test.ts` |
| `6e_offline_mode_rev_not_above` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/verifier-d26e.test.ts` |
| `6e_offline_running_kernel` | Remote (`x86_64`) | *Covered* | `tests/primary/runtime.test.ts:1064` (`kernel_running`) |
| `6e_offline_new_journal_id` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/verifier-d26e.test.ts` |
| `6e_offline_process_alive` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/verifier-d26e.test.ts` |
| `6e_offline_digest_without_offline` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/verifier-d26e.test.ts` |
| `6e_lost_answer_duplicates_decision` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/decisions.test.ts` |
| `6e_damaged_journal_claims_not_sent` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/decisions.test.ts` |
| `6e_active_when_disabled` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/verifier-d26e.test.ts` |
| `6e_list_mutates_state` | Remote (`x86_64`) | **CAUGHT** | `tests/primary/verifier-d26e.test.ts` |
