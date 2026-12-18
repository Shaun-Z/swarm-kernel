# Bundle gate results — 2026-12-13

Status: **Passed**. Base `8bf518c` (docs-only commits above `e99b9c7`/`255ae31`).
Verified kernel tree **`f96edcf057df9aeeae41b194f9735c4e59822452`**; verified plugin tree **`c759cbfe367a0c39413ec75495bf2ebea55b4967`** (32 changed files); pinned `aarch64-unknown-linux-gnu` release binary **`3717c5a4c0a2a8711d9738c738cd7305e236cc0afafe2ec964820d2f6d3f19c7`** (`/tmp/p334-release.target/release/swarm-kernel`, verified by source parity of non-test crates against `kernel-dev` tree `d8be0121`).

Plans: `P3-30-31-plan.md`, `P3-29-plan.md`, `P3-33-plan.md`, `P3-34-plan.md`.
Gate logs: `/tmp/opencode/remote-kernel-gate-result.txt` (`x86_64`, `58ac7b3b…`), `/tmp/opencode/p330-31-plugin-gate-result.txt` (`aarch64`, `ef5fdf99…`).

## Inputs

| Part | Patch | SHA-256 |
| --- | --- | --- |
| P3-32 | `/tmp/p332v3.patch` | `c69aaa35a56409aa63354214159029c77282d1fc817fe84f626f95f356386c15` |
| P3-30 | `/tmp/p330v3.patch` | `b47abe4c1fafb2246ede6cc4014add9dc84e025a08d6c758f7ac57b27e0cbdf2` |
| P3-29 | `/tmp/p329.patch` | `1af6195af864a044dae270d5f30bee2b06e59d773a7f88ff7aa302f67f862350` |
| P3-29 tests (verifier) | `/tmp/opencode/verifier-p329-tests.patch` | `84e9dbd2031ad1bc92f923c7d5067775ef9d27ea3912d05f14633d0aa54b927e` |
| P3-33 | `/tmp/p333.patch` | `d4249f824da5d18ce01453bb7af3029c17be2882ea3cdf36687b14abe20cc14c` |
| P3-33 tests (verifier) | `/tmp/opencode/verifier-p333-limits.patch` | `6ae95a3c1401bd988293a5a3254a9307d57ede778b95950933247738c2a946d1` |
| P3-34 | `/tmp/p334.patch` | `7daab53336b658aface7ca7f58135a5fdd33eaab4c9a9ac27b93bd96ecad8cae` |
| P3-34 tests (verifier) | `/tmp/opencode/verifier-p334-tests.patch` | `177236050fbc8e2d5e6143cdb02c0bfb72f1fcbeeb55cfc7faeccb885990c971` |
| P3-31 | `/tmp/p331.patch` | `7de1ccd691944d489c1c4aa655dbfef2ca2305e652741a5c2c2e364ad015cce6` |
| P3-31b | `/tmp/p331b-rotation-test.patch` | `05c9d3c5baf309a2bc732a0ea3b7a7466ac5320e436c1dcc66d3bcd3dc1af620` |
| P3-32b | `/tmp/p332b-test-root.patch` | `b627282a0bbce5fe99742fc2a4a544efd2307f422946afb616eef450f8f47746` |
| P3-29t | `/tmp/p329t.patch` | `d214ed783f6dcd1efdd066f100bedd9b8bc1ed4c06d6811eafc34376b80fe720` |

## Remote kernel gate (the remote build host, `x86_64-unknown-linux-gnu`, `rustc 1.100.1`)

| Layer | Tree | Own tests | Mutations |
| --- | --- | --- | --- |
| P3-32 (Run 1) | `8bf518c`+32 | `e2e` **8× 15/0** | — |
| P3-30 (Run 1) | +30 | `e2e` **15/0**, `transport` **13/0** | `30_audience`, `30_lifecycle`, `30_in_flight`, `30_reply` all caught |
| P3-29 | `b38dba4f…` | `core` **48/0**, `operator_stop` **6/0**, `verifier_stop` **4/0**, `lifecycle` **24/0**, `termination` **84/0**, `downgrade` **36/0**, `shadow` **76/0**, `operator_cli` **10/0**, `vectors` **2/0** | `29_still_gated` (3/1), `29_needs_grant` (gate table + `always`, `core operator` 3/1 and `operator_stop` 1/5), `29_no_op_auth` (4/2), `29_no_audit_auth` (5/1), `29_committer_sqlite` (4/2), `29_committer_mem` (4/2) all caught |
| P3-33 | `ae6c544a…` | `limits` **10/0**, `e2e` **15/0** | `30_no_close` (14/1), `30_epoch` (0/1), `33_no_deadline_recheck` (0/1), `33_stale_limit_decode` (0/1), `33_drop_deadline_for_all` (0/1), `33_raise_preauth_limit` (0/1) all caught |
| P3-34 | `f96edcf0…` | `intent_evidence` **10/0**, `verifier_intent_reconcile` **4/0**, `vectors` **2/0**, `lifecycle` **24/0**, `downgrade` **36/0** | `34_dispatching_only`, `34_without_lifecycle`, `34_ignore_lease_epoch_on_uncertain`, `34_not_attempted_or_unknown_acts`, `34_done_binds_intent`, `34_timer_removed_before_commit`, `34_allow_pending_uncertain` all caught (0/1 each) |
| Control | `255ae31`+33 tests | `P3-33 old reader`: **expected failure**, exit 101, **6 passed / 4 failed** (4/4 named tests failed) | — |
| TOP (`x86_64`) | `f96edcf0…` | `fmt` pass, `clippy -D warnings` pass, `workspace` **656/0**, `hygiene` pass, `release` (`5426c580…`) pass | `cross`: `x86_64-unknown-linux-gnu` (`core/proto`, `server`) pass; 6 non-host targets (`aarch64`/`x86_64` musl, Darwin, Windows) **SKIP** (target not installed on host) |

## Agent-host gate (agent host, `aarch64-unknown-linux-gnu`, `rustc 1.100.1`, `Node v26.15.0`)

| Step | Scope | Result | Binary |
| --- | --- | --- | --- |
| `AARCH64 workspace tests` | Final kernel tree `f96edcf0…` in `/dev/shm` | **656 passed / 0 failed** | — |
| `DISK e2e (once)` | `swarm-kernel --test e2e` on disk | **15 passed / 0 failed** | — |
| `DISK durability (once)` | `store_durability` on disk | **31 passed / 0 failed** | — |
| `RELEASE SOURCE PARITY` | Production non-test crates (`core`, `proto`, `store`, `server`, `kernel` minus `tests/`) | **PASS** (matches `kernel-dev` tree `d8be0121`) | `3717c5a4…` |
| `PLUGIN mutations` | P3-31 (`definition-mirror.ts`) | `31_old_rule` (24/1), `31_record_on` (22/3), `31_no_flag` (19/2), `31_file_wins` (23/2) all caught | — |
| `PLUGIN rotation old pin` | `tests/kernel-client/e2e.test.ts` | **expected failure**, exit 1, **5 passed / 1 failed** (1/1 named failed) | `1c8cb843…` |
| `PLUGIN typecheck` | `npx tsc --noEmit` on `c759cbfe…` | **PASS** | — |
| `PLUGIN focused` | `tests/primary tests/kernel-client tests/shadow tests/steward.test.ts tests/task-037-spawn.test.ts` | **1040 passed / 0 failed** | — |
| `PLUGIN rotation new pin` | `tests/kernel-client/e2e.test.ts` | **6 passed / 0 failed** | `3717c5a4…` |
| `PLUGIN real-kernel` | `reset-wire.e2e.test.ts`, `handback-wire.e2e.test.ts`, `kernel-client/e2e.test.ts` | **14 passed / 0 failed** | `3717c5a4…` |
| `PLUGIN full npm` | `npm test -- --maxWorkers=1` | **2606 passed / 0 failed** | — |

## Notes and findings

1. **`29_needs_grant` (fixed in gate config).** Mutating `needs_grant`'s `always` list alone is an equivalent mutant because `operator.rs:244` (`if gate_kind(method).is_none() { return false; }`) returns first. Updated `gate_common.py` to mutate both `gate_kind` and `always` together (`29_needs_grant`), verified caught by both `swarm-kernel-core operator` (3/1) and `operator_stop` (1/5).
2. **`34_allow_pending_uncertain` (fixed in gate config).** The first Run 2 attempt failed to compile (`E0004` non-exhaustive match) because `_ => false,` was omitted. Fixed `_ => false,` fallback in `gate_common.py` and re-ran to clean `DONE` (`0/1 CAUGHT`).
3. **`34_dispatching_ignores_driver_epoch` (removed from gate config).** `driver.attach` calls `revoke_intent_leases` immediately, so no attached connection can have a `dispatching` intent with `l.driver_epoch != current`. Kept `34_ignore_lease_epoch_on_uncertain` and `34_dispatching_only`.
4. **Verifier test fixes before green run.** `verifier_stop.rs` initial fixture used `"prop-1"` instead of `prop_` + 26 Crockford chars; `limits.rs` opened 10 observer connections with one token instead of 3 tokens respecting SPEC §13.7's 4-connection-per-principal limit, and wrapped over-limit writes in `send_raw_or_closed` per Lead portability review (`#2979`); `verifier_intent_reconcile.rs` removed an unused `ControlStore` import.
5. **Pre-existing threat-model wording note (`#2939`).** `kernel/docs/threat-model.md` (`ATK-039`) still refers to queued deliveries becoming `failed` on `stop_all`, while `SPEC.md` specifies `expired`. Left untouched in this round; flagged for Lead follow-up.

## Limits

- Runtime evidence covers `aarch64-unknown-linux-gnu` and `x86_64-unknown-linux-gnu` (kernel local IPC tests only on remote). Linux musl, macOS, and Windows remain unverified; remote `cross` skipped all six non-host targets (`target not installed on host`).
- `limits.rs` macOS `BrokenPipe` toleration (`send_raw_or_closed`) is inspected by review only; macOS was not run.
- Existing swarms remain on Paseo's native path; primary activation remains off by default.
