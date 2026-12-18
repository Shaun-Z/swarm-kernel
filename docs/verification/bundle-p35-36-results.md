# Bundle gate results (P3-35 v2 + P3-36 + P3-36 plugin) — 2026-12-13

Status: **Passed**. Base `d028b57655eb5f727bca32fc9d701e15efa91b98` (`aarch64` & plugin; `x86_64` remote kernel gate ran earlier on `e7eae8e`, whose `kernel/crates` `905cec7a6885ed9bccccc520f01774549689a8ee` and `kernel/protocol` `cb5a3e69365e6c2d6030c7bc2409a9c598e4e8b7` match).
Verified kernel tree (`d028b576…` + `p335v2` + `p336` + `verifier-p336-tests.patch`): **`26e2979d0cc0f9592c46bbb5a7e867283a919475`**.
Pinned `aarch64-unknown-linux-gnu` release binary: `/tmp/swarm-kernel-5bcef9a4` (**`5bcef9a4898d5b6242f0ff36ba95e0e541b0c43500ff92f30a47144cbff47475`**), verified against `kernel-dev` subtree **`0832297469f44bb72009c022fae543379a6bee13`**.
Handoff plugin tree (`d028b576…` + `p335v2` + `p336` + `7-p336-plugin.patch`): **`883ed1f913cf3f7d0c125469cf1047908f4ac014`**; verified final tree with verifier test patches: **`92bef46488546354d793bc91a981f7c4ceff1bd8`**.

Plans: `P3-35-plan.md`, `P3-36-plan.md`.
Logs: `/tmp/opencode/p35-36-remote-result.txt` (`x86_64` remote kernel gate), `/tmp/opencode/p35-36-aarch64-gate-result.txt` (`aarch64` kernel workspace/disk run), `/tmp/opencode/p35-36-plugin-final-result.txt` (`aarch64` release parity, typecheck, plugin unit suites, 9 plugin mutations, 5 real-kernel suites, full `npm test`).

## Inputs

| Part | Patch | SHA-256 |
| --- | --- | --- |
| P3-35 v2 | `/tmp/p335v2.patch` | `5615d2ccae8f3188ca7d46b6a02fd1158ca7e0b5e0b5c48089512f5703d26d3f` |
| P3-36 kernel | `/tmp/p336.patch` | `74f764f749e8a9fefb0afb270c41f066240d54a4471dd1cf57425e53ccade2cc` |
| P3-36 kernel tests (verifier) | `/tmp/opencode/verifier-p336-tests.patch` | `90dccb0aaa87802d460bf102aab323e5261d9b6972ba815866910b6b6b139a15` |
| P3-36 plugin | `/tmp/handoff/7-p336-plugin.patch` | `5b89aa5ad2264c27a7547193abaeaf6d3dff99e5b6f6454aa1ef4d641b9ab906` |
| P3-36 plugin tests (verifier) | `/tmp/opencode/verifier-p336-plugin-tests.patch` | `d482e0a14c5ae2141acc86f03d7e314e97a764b442fc1e9ab18d071100b2aaff` |

## Remote kernel gate (the remote build host, `x86_64-unknown-linux-gnu`, `rustc 1.100.1`)

| Step | Scope | Result | Mutations (`CAUGHT`) |
| --- | --- | --- | --- |
| P3-35 layer | `intent_evidence` **16/0**, `vectors` **2/0**, `lifecycle` **24/0**, `downgrade` **36/0** | **PASS** | `35_ignore_flag_dispatching` (13/3), `35_use_flag_on_uncertain` (14/2), `35_no_cleanup_from_uncertain` (13/3), `35_cleanup_other_kinds` (15/1), `35_no_cleanup_on_report` (12/4), `35_no_cleanup_on_evidence` (13/3), `35_sets_reason_on_refused` (12/4) |
| P3-36 layer | `message_numbers` **6/0**, `vectors` **2/0**, `adopt` **22/0**, `downgrade_cli` **8/0**, `downgrade` **36/0**, `manifest` **11/0**, `switch` **7/0**, `termination` **84/0** | **PASS** | `36_read_missing_header_as_zero` (0/1), `36_overwrite_higher_counter` (4/2), `36_skip_begin_limit` (0/2), `36_handback_zero_seq` (0/2), `36_store_skip_counter_check_sqlite` (0/1), `36_store_skip_counter_check_mem` (0/1) |
| `TOP` (`x86_64`) | `fmt`, `clippy -D warnings`, `workspace (disk)` **670/0**, `hygiene`, `release (x86_64)` | **PASS** | — |
| Control | Old `intents.rs` (`e7eae8e`) with `intent_evidence.rs` | **expected failure**, exit 101, **10 passed / 6 failed** | — |

## Agent-host gate (agent host, `aarch64-unknown-linux-gnu`, `rustc 1.100.1`, `Node v26.15.0`)

| Step | Scope | Result | Binary |
| --- | --- | --- | --- |
| `AARCH64 workspace tests` | Final stacked kernel tree `26e2979d…` in `/dev/shm` | **673 passed / 0 failed** | — |
| `DISK e2e (once)` | `swarm-kernel --test e2e` on disk | **15 passed / 0 failed** | — |
| `DISK durability (once)` | `swarm-kernel-store --test durability` on disk | **31 passed / 0 failed** | — |
| `RELEASE PROD SUBTREE` | `p335v2` + `p336` without verifier test patches (`08322974…`) | **PASS** | `5bcef9a4…` |
| `RELEASE SOURCE PARITY` | Non-test crates (`core`, `proto`, `store`, `server`, `transport`, `kernel`) | **PASS** | `5bcef9a4…` |
| `RELEASE BINARY SHA256` | `/tmp/swarm-kernel-5bcef9a4` | **PASS** | `5bcef9a4…` |
| `PLUGIN HANDOFF TREE CHECK` | `d028b576…` + `p335v2` + `p336` + `7-p336-plugin.patch` (`883ed1f9…`) | **PASS** | — |
| `PLUGIN typecheck` | `npx tsc --noEmit` on `92bef464…` | **PASS** | — |
| `PLUGIN focused` | `kernel-client-schema-wire` **282/0**, `native-reader` **18/0**, `enrolment` **118/0**, `mirror-apply` **23/0**, `downgrade` **34/0**, `online-handback` **55/0**, `transition` **15/0**, `runtime` **53/0**, `verifier-p336` **4/0** | **PASS** | — |
| `PLUGIN mutations` (9/9 `CAUGHT`) | `36p_skip_maybe_lost` (17/1), `36p_optional_outbox` (17/1), `36p_skip_continue_numbers` (3/20), `36p_skip_begin_last_seq_recheck` (114/4), `36p_skip_commit_last_seq_recheck` (114/4), `36p_allow_over_max_native_seq` (117/1 & 3/1), `36p_hide_offline_number_missing` (33/1), `36p_hide_saved_offline_number_missing` (3/1), `36p_hide_online_number_missing` (54/1) | **9/9 CAUGHT** | — |
| `PLUGIN real-kernel` | `message-numbers.e2e.test.ts` **2/0**, `handback-wire.e2e.test.ts` **11/0**, `reset-wire.e2e.test.ts` **2/0**, `loop-wire.e2e.test.ts` **14/0**, `e2e.test.ts` **6/0** | **PASS** (35 passed / 0 failed, `SWARM_KERNEL_TEST_ROOT=/dev/shm`) | `5bcef9a4…` |
| `PLUGIN full npm` | `npm test -- --maxWorkers=1` (`191 passed \| 9 skipped` files) | **2804 passed / 0 failed / 60 skipped** | — |

## Verifier additions

- `kernel/crates/testkit/tests/verifier_message_numbers.rs` (`/tmp/opencode/verifier-p336-tests.patch` `90dccb0a…`, already approved in `#3047`): idempotent `swarm.mode.commit` replay after messages, `2^40` boundary hand-off/hand-back, and non-zero `offline_downgrade` `last_origin_seq` + pre-P3-36 conflict.
- `tests/primary/verifier-p336.test.ts` (`/tmp/opencode/verifier-p336-plugin-tests.patch` `d482e0a1…`): corrupt/schema-invalid outbox refusal (`integration-dev` Known Limitation #3), `continueNumbers` newline restoration without duplicate lines when `feed.jsonl` lacks a trailing `\n`, `PrimaryTransition.lastNativeSeq` exact `2^40` acceptance vs `2^40 + 1` refusal, and `readOfflineSavedRecord` throwing `HandbackNumberMissing` when an offline saved record lacks `last_origin_seq`.

## Prior runs (fixture fixes before final pass)

- Run 1 (`/tmp/opencode/p35-36-aarch64-gate-result.txt`, `verifier-p336-plugin-tests.patch` `bd187595…`): `aarch64` kernel tests (`673/0`, `15/0`, `31/0`), release parity, 7/7 executed mutations, and 5 real-kernel suites (`35/0`) passed; `PLUGIN typecheck` (`lastSeq` assigned instead of `mockResolvedValue`), `verifier-p336` (`1/3`: `FenceStore` UUID/ID format and `status: "delivered"` line), and `full npm` (`2801/3`) failed due to fixture errors in `verifier-p336.test.ts`, causing 2 mutations (`36p_allow_over_max_native_seq`, `36p_hide_saved_offline_number_missing`) to be skipped by the baseline guard.
- Run 2 (`/tmp/opencode/p35-36-plugin-rerun-result.txt`, `b8b4f49f…`): `typecheck` passed, `verifier-p336` (`3/1`) and `full npm` (`2803/1`) failed on `saveOfflineRecord` missing `fence.initialize(...)` (`ENOENT` on `fence.directory`), again skipping the same 2 mutations. Fixed with `fence.initialize(...)` in `d482e0a1…`, after which Run 3 (`/tmp/opencode/p35-36-plugin-final-result.txt`) passed completely (`DONE`).

## Limits

- Kernel evidence covers `aarch64-unknown-linux-gnu` (agent host) and `x86_64-unknown-linux-gnu` (the remote build host, local IPC tests only). Plugin checks and real-kernel suites ran on `aarch64-unknown-linux-gnu` (`Node v26.15.0`) only. Other platforms remain unverified.
- `tests/swarm-daemon.e2e.test.ts` (development daemon `PASEO_E2E=1`) and `Check A` were not run in this round.
- Existing swarms remain on Paseo's native path (`primaryActivationEnabled = false`).
