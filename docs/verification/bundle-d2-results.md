# D2 plugin gate results — 2026-12-13

Status: **Passed**. Base `e7eae8e` (also checked cleanly above `71e4915`; the two differ only by `P3-36-plan.md`).
Stacked handoff tree **`0756888b5a2d9d3854349c378500007ac2abb8c2`**; verified tree with verifier tests **`b045937d7d6e1c8f1a22666295dd55f90dd89ffb`** (`tests/primary/verifier-d2.test.ts` added).
Pinned `aarch64-unknown-linux-gnu` release kernel: `/tmp/p334-release.target/release/swarm-kernel` (**`3717c5a4c0a2a8711d9738c738cd7305e236cc0afafe2ec964820d2f6d3f19c7`**).

Plans: `P3-16-d2-1-plan.md`, `P3-16-d2-2-plan.md`, `P3-16-d2-3-plan.md`, `P3-16-d2-4-plan.md`.
Gate runner: `tools/d2_gate.py`. Logs: `/tmp/opencode/d2-plugin-gate-result.txt` (`D2-1`..`D2-4`), `/tmp/opencode/d2-plugin-gate-rerun.txt` (`D2-3`, prior `verifier-d2`, 4 real-kernel suites, `npm test`), `/tmp/opencode/d2-plugin-gate-muts.txt` (`D2-2c`, `D2-2b`), `/tmp/opencode/d2-verifier-final-result.txt` (final `verifier-d2` `12/0`, 12/12 mutations, and `typecheck`).

## Inputs

| Layer | Patch | SHA-256 | Tree after layer |
| --- | --- | --- | --- |
| D2-1 | `/tmp/handoff/1-d21.patch` | `6a0505ca7350eb5361788bd9e5465ed841297649fee344c198e3a0a0260c42c5` | `7fafb85674f192291aa9724285d0ea7c4e27f6d3` |
| D2-3 | `/tmp/handoff/2-d23.patch` | `493a407c2dcc4166714ee92da6bbb6c53b4367e5da0b5696e5e0a10ebbd1a844` | `c4948047d7b000341564242631fcc3e6a54912a5` |
| D2-2 | `/tmp/handoff/3-d22.patch` | `90ed70ec5ec65ade376a4014fe92be0c90a39935491dcea68f8949ed6b946b91` | `07d97f41b3f9797298c808d42c6bd32a11ccb726` |
| D2-2c | `/tmp/handoff/4-d22c.patch` | `ab30f1b95e20c87c101010dfbe972399c1a0fd2d921ede2caeef79721f997c9f` | `02cac5be45da48e8865f763248a1f8eea655b006` |
| D2-2b | `/tmp/handoff/5-d22b.patch` | `81bd0b2261c147d4021e61bc44a16ad6800339d45c71a0b8aa431d84c790b0d9` | `63caff050f1b1eaf9ac2adf0d578bbc38f9451d8` |
| D2-4 | `/tmp/handoff/6-d24.patch` | `d69a07793b3c32145cd8956a634aa29cb100fa9a4fd466c1d1836d72d2c85d62` | `0756888b5a2d9d3854349c378500007ac2abb8c2` |
| verifier-d2 | `/tmp/opencode/verifier-d2.patch` | `155ef31dd2f4d500a73f4365c47748d19d6bd5a2ae5458bba1a6621c010a2191` | `b045937d7d6e1c8f1a22666295dd55f90dd89ffb` |

## Agent-host gate (agent host, `aarch64-unknown-linux-gnu`, `Node v26.15.0`)

| Layer / Step | Own / Suite Tests | Mutations (`CAUGHT`) | Binary |
| --- | --- | --- | --- |
| D2-1 | `paseo-adapter` **38/0** | `d21_archive_bound_session` (37/1), `d21_skip_queue_proof` (37/1), `d21_skip_timeline_proof` (34/4), `d21_skip_verify_bound` (36/2), `d21_stale_policy_rev` (37/1), `d21_unreadable_as_not_found` (35/3) | — |
| D2-3 | `fence-store` **15/0**, `enrolment` **113/0**, `transition` **15/0**, `definition-copies` **3/0**, `downgrade` **31/0**, `online-handback` **54/0** | `d23_accept_unknown_row` (112/1), `d23_skip_consume_retry` (110/3), `d23_adopt_unconfirmed_placement` (111/2) | — |
| D2-2 | `driver-loop` **11/0**, `drain` **72/0**, `runtime` **43/0** | `d22_report_on_older_attachment` (9/2), `d22_skip_paseo_lookup` (10/1), `d22_resend_without_lookup` (10/1) | — |
| D2-2c | `driver-loop` **17/0**, `drain` **74/0** | `d22c_release_ended_create_intent` (72/2), `d22_release_intents` (16/1) | — |
| D2-2b | `runtime` **50/0**, `swarm-host` **3/0** | `d22_start_when_disabled` (49/1) | — |
| D2-4 | `switched` **9/0**, `driver-loop` **24/0**, `runtime` **53/0**, `native-guard` **39/0**, `native-writers` **41/0**, `kernel-notice` **3/0**, `messages` **11/0** | `d24_refusal_after_lost_answer` (20/4), `d24_fallback_to_paseo` (37/2), `d24_accept_unbound_session` (8/1), `d24_feed_outage_hidden` (38/1), `d24_status_outage_hidden` (38/1), `d24_keep_native_fallback_prompt` (38/1), `d24_keep_model_guide_prompt` (38/1), `d24_model_guide_unprotected` (40/1) | — |
| verifier-d2 | `verifier-d2` **12/0** | `d23_allow_online_in_row3_6` (57/1 on `downgrade`, `transition`, `verifier-d2`), `d22c_never_release_closed_uncertain` (108/2 on `driver-loop`, `drain`, `verifier-d2`), `d23_skip_transition_id` (11/1), `d22_release_while_dispatching` (11/1), `d22_skip_stale_reread` (11/1), `d22_release_without_mode_get_check` (11/1), `d22_not_found_without_scope` (11/1), `d22_foreign_principal_skips_b` (11/1), `d22_use_wall_clock` (9/3), `d22_msg_exec_release_intents` (11/1), `d22_wake_when_disabled` (11/1), `d24_managed_missing_handback_hint` (11/1) | — |
| `D2 typecheck` | `npx tsc --noEmit` on `b045937d…` | **PASS** (exit 0) | — |
| `D2 real-kernel` | `e2e.test.ts` **6/0**, `reset-wire.e2e.test.ts` **2/0**, `handback-wire.e2e.test.ts` **11/0**, `loop-wire.e2e.test.ts` **14/0** | **PASS** on `7dcdd9d3…` (33 passed / 0 failed, `SWARM_KERNEL_TEST_ROOT=/dev/shm`; repeat waived by Lead `#3062` after test-only update) | `3717c5a4…` |
| `D2 full npm` | `npm test -- --maxWorkers=1` (`190 passed \| 8 skipped` files) | **2784 passed / 0 failed / 58 skipped** on `7dcdd9d3…` (repeat waived by Lead `#3062` after test-only update) | — |

## Notes and findings

1. **Fake kernel audit (`#2955`, `#3047`).** `tests/primary/driver-loop.test.ts` validates all fake kernel replies against `wireV03[method].result.safeParse(...)`, refuses `message.send` before checking `idempotency_key` (`SPEC.md §7.1`), and delegates `driver.report` / `driver.reconcile` / `driver.intent_report` / `driver.reconcile(intents)` to `tests/primary/delivery-rules.ts` matching `SPEC.md §7.1`, `§14.2` (`epoch_advanced` vs `stale_lease`, lapse on revocation), and `§14.7`.
2. **Test gaps closed in `tests/primary/verifier-d2.test.ts`.** Closed-lease same-attachment `stale_lease` (`d22c_never_release_closed_uncertain`: 108/2 across `driver-loop`, `drain`, `verifier-d2`), online row 3–6 guard (`d23_allow_online_in_row3_6`: 57/1 across `downgrade`, `transition`, `verifier-d2`), saved-resolution intent guard in `MessageExecutor.settleUnknown` (`d22_msg_exec_release_intents`: 11/1), disabled `PrimaryRuntime.wake` with `primaryFence: true` enrolment (`d22_wake_when_disabled`: 11/1), partial-`ours` `switchOutcome`, foreign `principalId` + `workerGeneration` fast/slow paths, out-of-scope `not_found`, Rule A1 `stale_lease` + `dispatching`, Rule A3 `swarm.mode.get` epoch mismatch guard, wall-clock independence, Rule D `effect-<hash>` write order before release, `findDelivery` other-session isolation, and protected RPC `HAND_BACK_FIRST` text were added and verified.
3. **Gate hardening (`d2_gate.py`).** Removed `swarm-host.test.ts` from `D2-3` (introduced in `D2-2b`, where it passed `3/0`), retargeted `d22_release_intents` to `IntentExecutor.#decide` (`driver-loop.test.ts` 16/1 `CAUGHT`) and `d22_start_when_disabled` to `runtime.test.ts` (49/1 `CAUGHT`), widened `d23_allow_online_in_row3_6` and `d22c_never_release_closed_uncertain` detectors across their layer files, and added a guard refusing to run or count mutations if any baseline test in the layer fails.
4. **First log (added by the Lead).** Catches from `verifier-d2.test.ts` in `d2-plugin-gate-result.txt` do not count, because two of its tests failed without any fault. The later logs replace them. The Lead ran the type check, the four real-kernel files and the full `npm test` again on the merged code before the merge.

## Limits

- Verified on `aarch64-unknown-linux-gnu` (`Node v26.15.0`) only; other platforms remain unverified.
- Development daemon (`Check A`), interactive UI/client flows beyond unit tests, and P3-35/P3-36 kernel changes are outside this gate (P3-35 + P3-36 `aarch64` pass runs in the next round per `#3052`).
- Existing swarms remain on Paseo's native path (`primaryActivationEnabled = false`).
