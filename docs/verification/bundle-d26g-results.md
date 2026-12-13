# D2-6g Verification Results

## Scope
- Base: `04f45db` + `6g-1-baseline-revision.patch` (`347bc69f`) + `6g-2-kernel-home.patch` (`b8ef70f8`) -> tree `d1a5264616ae2383f2f2cd3f5984d552d7f1aa4b`.
- Verifier additions: `kernel/docs/verification/P3-16-d2-6g-plan.md`, `tests/primary/verifier-d26g.test.ts`.

## Remote Build Host Results (`x86_64-unknown-linux-gnu`, Node `v20.20.2`)
- `tsc --noEmit`: 0 errors.
- Focused unit suite (5 files, 420 tests): `tests/messages.test.ts` (11), `tests/kernel-panel.test.tsx` (138), `tests/primary/enrolment.test.ts` (153), `tests/primary/runtime.test.ts` (116), `tests/primary/verifier-d26g.test.ts` (2) — 420 passed, 0 failed.
- Updated `tests/primary/verifier-d26g.test.ts` (4 tests, adding Req 3 crash recovery & Req 5 no-writes): `tsc --noEmit` 0 errors, 4 passed, 0 failed.

## Agent Host Gate (`aarch64-unknown-linux-gnu`, Node `v26.15.0`, pin `448e5028`)
- `npm run typecheck` (`tsc --noEmit`): 0 errors.
- `vitest run --maxWorkers=1 --fileParallelism=false tests/primary/verifier-d26g.test.ts tests/primary/runtime.test.ts`: 2 files passed, 118 tests passed, 0 failed.
- `SWARM_KERNEL_BIN=/home/xiangyu/Documents/paseo-agent-swarm/kernel/target/release/swarm-kernel SWARM_KERNEL_TEST_ROOT=/dev/shm vitest run --maxWorkers=1 --fileParallelism=false tests/primary/runtime.e2e.test.ts tests/primary/handback-run.e2e.test.ts`: 2 files passed, 29 tests passed, 0 failed.

## Requirements Coverage Map (`#3362`)

| Requirement | Covering Test |
|---|---|
| 1. Online hand-back `baseline` revision & `trusted: false` | `tests/primary/enrolment.test.ts`: "takes over the kernel's policy revision and ends the trust in the old baseline"; `tests/primary/verifier-d26g.test.ts`: "declarePublication takes policy_revision from verified authority, not row.baselineRevision" |
| 1. Offline hand-back `baseline` revision (ledger) | `tests/primary/handback-run.e2e.test.ts`: "takes over the ledger's policy revision without any kernel" |
| 2. No Shadow window after hand-back (incl. Shadow off/on) & second switch | `tests/primary/runtime.e2e.test.ts`: "names the recorded kernel home" |
| 3. Crash (a) after `declarePublication` before row write and (b) after row write before release end | `tests/primary/verifier-d26g.test.ts`: "recovers from crashes (a) after declarePublication before row write and (b) after row write before release completion without writing twice or raising modeRevision" |
| 4. `kernel_home_changed` vs `fence_untrusted` | `tests/primary/runtime.test.ts`: "tells another kernel home from damaged records, and warns before it leaves a Swarm behind" |
| 5. Recorded home never adopted (no connection, no writes under either home) | `tests/primary/verifier-d26g.test.ts`: "never opens a connection or writes below recorded or new kernel home when kernel_home_changed" |
| 6. Form names left-behind Swarms, second click for same home, new home asks again | `tests/kernel-panel.test.tsx`: "names the Swarms that a new folder leaves behind, and saves only on a second click for the same folder" |
| 7–8. Activation-off & 4 languages | `tests/primary/runtime.test.ts`, `tests/kernel-panel.test.tsx`, `tests/messages.test.ts` |

## Single-Guard Fault Matrix (9/9 Caught)

| Mutation | Status | Detecting Test |
|---|---|---|
| `6g_drop_trusted_false` | Caught | `tests/primary/enrolment.test.ts`: "takes over the kernel's policy revision and ends the trust in the old baseline" |
| `6g_drop_policy_revision` | Caught | `tests/primary/enrolment.test.ts`: "takes over the kernel's policy revision and ends the trust in the old baseline" |
| `6g_baseline_on_every_write` | Caught | `tests/primary/enrolment.test.ts`: "takes over the kernel's policy revision and ends the trust in the old baseline" |
| `6g_revision_from_row_not_authority` | Caught | `tests/primary/verifier-d26g.test.ts`: "declarePublication takes policy_revision from verified authority, not row.baselineRevision (6g_revision_from_row_not_authority)" |
| `6g_damaged_evidence_as_home_changed` | Caught | `tests/primary/runtime.test.ts`: "tells another kernel home from damaged records, and warns before it leaves a Swarm behind" |
| `6g_home_mismatch_as_untrusted` | Caught | `tests/primary/runtime.test.ts`: "tells another kernel home from damaged records, and warns before it leaves a Swarm behind" |
| `6g_home_mismatch_passes_check` | Caught | `tests/primary/runtime.test.ts`: "tells another kernel home from damaged records, and warns before it leaves a Swarm behind" |
| `6g_panel_skips_second_click` | Caught | `tests/kernel-panel.test.tsx`: "names the Swarms that a new folder leaves behind, and saves only on a second click for the same folder" |
| `6g_left_empty` | Caught | `tests/primary/runtime.test.ts`: "tells another kernel home from damaged records, and warns before it leaves a Swarm behind" |

### Full run by `lead` on the agent host (tree `a2952af6607b2375841ae5f43a3bbb14851a1448`)
- types **PASS**, real kernel **1 failed | 94 passed (95)** (11 files), full `npm test` in memory **3434 passed | 120 skipped (3554)**
- The one failure was in `tests/primary/runtime.e2e.test.ts`, whose kernel home has to be on the SD card: the enrolment did not end in time, and the kernel needed more than 5 s to end after SIGKILL, which fits a process that waits for the disk. After `sync`, the whole file was repeated three times: **7 of 7 passed, each time**.
- final tree `1a6ab3e9` (two more tests of the verifier, no other change): types **PASS**, `tests/primary/verifier-d26g.test.ts` **4 passed (4)**
