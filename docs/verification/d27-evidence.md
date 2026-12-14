# D2-7 Activation Evidence

## Part 1: Opt-in Stress, Memory, and Client E2E (`1049e6f`, `aarch64-unknown-linux-gnu`, Node `v26.15.0`)

Tree tested: `f3625d55c8c9057ce1d41828fb8d0516d25487a3` (`1049e6f`, clean worktree).
Kernel binary: `kernel/target/release/swarm-kernel` (SHA-256 `448e5028551450527d19cda92f17c3a97d9c631c11d653544e2c26fef06394d3`).
Runner options: `--maxWorkers=1 --fileParallelism=false`, `sync` before each file. No Paseo daemon, no `PASEO_E2E`, no `PASEO_RESEARCH_E2E`, no tokens.

1. **`PASEO_STRESS=1 tests/task-046-stress.test.ts`**:
   - Result: `14` passed, `0` failed.
   - Duration: `141.22s` (tests `139.69s`).
2. **`SWARM_P316D1_MEMORY=1 tests/primary/downgrade.test.ts`**:
   - Result: `68` passed, `0` failed (`28.21s`).
   - Reported peak RSS (`--disableConsoleIntercept`): `recordBytes = 16,903,828` B (~16.1 MiB), `beforeKiB = 217,776`, `peakKiB = 335,472` (~327.6 MiB), `increaseKiB = 117,696` (~114.9 MiB).
   - Comparison with earlier measurements:
     - `P3-16-d1d4b-plan.md` offline baseline: peak `273,264` KiB, increase `72,416` KiB -> current peak is `+62,208` KiB higher (`+45,280` KiB larger increase).
     - `P3-16-d1d4d-plan.md` (20,971,520 B): before `248,352` -> peak `288,384` KiB, increase `40,032` KiB -> current peak is `+47,088` KiB higher (`+77,664` KiB larger increase).
3. **`SWARM_KERNEL_TEST_ROOT=/dev/shm tests/kernel-client/e2e.test.ts`**:
   - Result: `6` passed, `0` failed (`1.28s`).

### Lead's assessment of the memory growth

Accepted. The two figures do not measure the same work. The earlier offline case read one file that was padded with blanks to 20 MiB. Since D2-6d-2 the case has no file: it takes the Swarm over from two answers of the kernel command, and the test makes both answers inside the measured process. The earlier online case, which also had its fake kernel in the process, grew by 99,072 KiB.

The peak is bounded, because one answer may have at most 25,165,824 bytes (`receiptBytes`), and it happens once, when a hand-back is finished without a kernel. The plugin's own share was not measured separately.

## Part 2: ATK-041 on the development daemon

Proved. The raw `part2.log` shows ATK-041 passed in 8.2 s, with five cases skipped and `remainingAgents: []` after cleanup. Integration-dev reported a Vitest name-filtered run and said the drill worktree put Pi first in `chooseLaunch` (#3381 and `REPORT.md`). The log records the result and cleanup. The invocation and provider come from the runner's account.

## Part 3: Live switch and hand-back

Linux aarch64, development daemon, Pi with `deepseek/deepseek-flash`, four sessions, one daemon restart. The pinned kernel matched Part 1. Build 1 (`1a384195`) ran steps 1–8. Build 2 (`e97c7f9b`, D2-7b) completed step 9 and began step 10. Build 3 (`bc73fd3d`, D2-7b and D2-7d) completed step 10. D2-7c was outside these builds. Times below are UTC on 2026-12-14.

| Step | Verdict | Evidence |
| --- | --- | --- |
| 1. Setup | Proved with deviation | `console-full.txt`, 02:14:53 and 02:16:52. The unsafe home was refused before saving. The valid settings and four sessions appear in the subsequent checks. Workspace creation used local isolation and the successful spawn used Pi's codemode. |
| 2. Shadow | Proved with deviation | `console-full.txt`, 02:16:47–52. No differences in observed operations. The operator accepted 12 named operations without observations, after which the check was clean. |
| 3. Switch | Proved with deviation | `console-full.txt`, 02:18:23–02:19:29. The check had no waiting messages. The Swarm closed, awaited approval and switched. The 02:18:58 snapshot showed #2 accepted in the Feed with no inbound event yet. The worker received it at 02:19:24, and the next proof counted one arrival. The background-work deferral was unproved. Step 10 covered a message waiting at switch time. |
| 4. Work | Proved with deviation | `console-full.txt`, 02:19:44–02:20:58, and Pi transcripts. #3–#8 arrived once, #6 replied to #3, and the initial burst had two messages waiting. The three recipients finished their initial message turns in sequence. The generated sessions reloaded after their first messages. |
| 5. Plugin reload | Proved with deviation | `console-full.txt`, 02:21:11–02:23:35. The first pair had one message briefly waiting and both arrived. For the repeat, two messages were waiting across reload and #11–#12 arrived in order. Delivery was running again in about 41 s. |
| 6. Daemon restart | Proved | `console-full.txt`, 02:23:46–02:26:03, and `plugin.log`. The kernel PID was unchanged. #13 waited across the restart and arrived once, about 109 s after the plugin was ready. State polling continued during the wait. The logs do not establish what triggered recovery. |
| 7. Kernel away | Proved with deviation | `say.log`, `plugin.log` and `console-full.txt`, 02:26:25–02:32:28. The first attempt stopped at the console estimate and the operator restarted the kernel to repeat the scenario. On the repeat, the tool refused D27-7-2, the state said the kernel did not answer, and #14 arrived once about 26 s after restart. |
| 8. Remove and Stop All | Proved with deviation | `console-full.txt`, 02:32:39–56, and the worker transcript. Both operations returned `stopped`, both sessions were archived, and D27-8-1 was refused. The status ledger omitted the ended members, so it did not show the requested `terminated` state. |
| 9. Online hand-back | Proved with deviation | `console-full.txt`, 02:33:02 and 03:41:12–45, and the `step9-*` snapshots. Build 1 refused with `definition_copy_missing` before changing authority. With D2-7b, Paseo resumed, one ended event appeared per generated member and #15 followed #14. |
| 10. Second switch and offline hand-back | Proved with deviation | `console-full.txt`, 03:41:50–03:43:30 and 04:33:18–04:35:34, plus the final `step10-feed-*` copies. The changed kernel home blocked the switch until restored. #16 waited at switch time and arrived once. Build 2 attributed #4, #5 and #7 to placeholders. Build 3 restored their session IDs without new deliveries. After the kernel kill, the offline return listed #17 as `not_sent`. About 70 s after restart, the saved Feed gained only #17, marked `expired`. |

### Independent message reconciliation

The native and kernel Feed files contain 17 unique delivery IDs, with sequence numbers #1–#17 exactly once after excluding the native hand-back fence row. The saved kernel file has the same first 12 rows before and after the final return. The last proof snapshot (`proof-1797222964475.json`) agrees with the raw Feed on each ID, marker, sender, recipient, thread and reply. The four Pi transcripts independently record inbound envelopes in this order:

- Lead: #6, #8
- Worker: #1, #2, #3, #9–#16
- Gen-a: #4
- Gen-b: #5, #7

Each of #1–#16 occurred once across those sessions. #17 and the two refused markers never appeared as inbound envelopes. This verifies what reached the recorded sessions. It gives no continuous view of provider execution or work outside those sessions. The console samples only the newest 400 entries per known session, matches markers only in the expected session, and checks other sessions by delivery ID. A failed timeline read or a full page logs a failure without incrementing the aggregate counter. The final raw transcript check avoids treating the aggregate label as proof.

### Findings and activation disposition

- The 02:18:58 snapshot met the sheet's literal stop condition before approval, even though it sampled a queued Paseo handoff before the message reached the transcript. The eventual single arrival proves the delivery outcome. A read of a busy session can produce this transient failure.
- `plugin.log` records delivery disconnections at the planned stops and the build 1 hand-back refusal. The console also records two generated reload failures that cleared after the first messages, and a `research.open` handler error before the successful retry of step 9. The console capture ends before the last read-only proof and state commands in `drill.log`. No credential material was found in the supplied evidence. The raw Pi usage totals match `usage.py` and `usage-final.txt` across 57 metered requests, below the agreed budget. The interrupted request has no usage record.
- Before D2-9, verify the background-work deferral with a provider that reports background commands, or obtain an explicit waiver. Pi's transcript records the background launch, while the switch check had no background count and the worker left the reload list well before 240 s. This establishes the Pi limitation and leaves process survival unknown. `switch-check.test.ts` and `session-reload.test.ts` cover reported counts and reload consent with a stand-in.
- The missing literal `terminated` rows do not require another live run. The stop receipts, archived sessions and subsequent message refusal establish the live outcome. `stop-wire.e2e.test.ts` covers the kernel termination receipts. Steps 1–8 remain live evidence for build 1. The final merged-tree gate and targeted real-kernel checks on D2-7b and D2-7d cover the changed paths without repeating the full live drill. Part 4 remains a separate human panel check.

### D2-7f: Background work reported by Claude

**Proved** on build `45895676` with one Claude session on the development daemon. At 05:50:58 UTC the check showed one background command and the switch used the default that waits for it. The kernel took charge while the session still showed `background_commands: 1`. The 420-second process ended naturally with exit 0 at 05:57:51.269. Claude reached `end_turn` by 05:57:52.589, before the daemon began refreshing its session at 05:57:52.730. The reload list was empty on the next poll, with no reload request in the console trace. The raw session transcript has one inbound #18 and the Feed and ledger confirm one delivery, with no matching delivery ID in another session. Evidence: `05-check-switch.txt`, `06-after-switch.txt`, `sleep-process.txt`, the Claude transcript, `daemon-log-reload.txt`, `reloads.log` and `07-proof.txt`. This covers automatic deferral and reload after a reported command exits normally. Providers without background-work reporting, forced reload and abnormal command exits were outside the run.

### Independent regression checks

- **D2-7b.** Remote build host (x86_64), Node 20.20.2, base `ab170c7` plus `3a217260`. Typecheck clean, 187 focused tests and four real-kernel hand-back cases passed. All five deliberate faults were caught. Verifier patch `df253114`.
- **D2-7d.** Remote build host (x86_64), Node 20.20.2, combined verification tree `aefa56ad`. Typecheck clean, 164 focused tests and all three selected real-kernel cases passed. Eight deliberate faults were caught. The real-kernel control failed at the second-switch Feed assertion when a placeholder replaced the historical recipient session. Verifier patch `9f0b3f55`.
- **D2-7c.** Remote build host (x86_64), Node 20.20.2, Rust 1.100.1 and the pinned kernel. Typecheck clean, 249 focused tests and both independent real-kernel cases passed on `f531448f` (verifier patch `e603de35`). All 12 cases in `runtime.e2e.test.ts` passed in the preceding run on the same product tree. One Apply sufficed after Stop All. An edit before kernel commit produced `definition_changed` and `baseline_missing`. Restoring the bytes removed the former and a fresh Apply cleared the latter. The pre-Apply digest, unchecked edit, and mismatched recovery digest controls each failed at their intended assertion after the unchanged case passed.

### Full run by `lead` on the agent host (tree `5b297236`)
- D2-7b, D2-7d, the verifier's tests and the changed ATK-041 test together: types **PASS**, real kernel **100 passed (100)** in 12 files, full `npm test` in memory **3461 passed, 125 skipped (3586)**. No failure and no repeat.

### Full run by `lead` on the agent host, D2-7c
- First verifier patch (tree `cb91439c`): types **PASS**, real kernel **100 passed, 1 failed (101)** in 12 files, full `npm test` in memory **3466 passed, 126 skipped (3592)**. The failure was the verifier's first version of its test, which expected trust in the baseline after an edit. It was replaced.
- Final verifier patch (tree `4513f140`, only that test file differs): types **PASS**, the replaced file with the real kernel **2 passed (2)**.

### D2-7e and D2-7g: start the delivery, finish a decided switch (recorded by `lead` from the reports)
- **Verifier.** Remote build host (x86_64), Node 20.20.2, pinned kernel, verification tree `bde63e8a`. Typecheck clean, 207 focused tests and three independent real-kernel cases passed (switch, hand-back, passphrase with expiry). Six deliberate faults were caught. Verifier patches `51516813` and `61593a4e`.
- **Timing gap in `decisions.e2e.test.ts`.** The first run on the agent host failed there with an extra item of kind `earlier`. The test read the list again in the milliseconds between the end of an unclear send and the settling of its record. With that gap widened (400 ms and 250 ms) the old test failed in every run, with and without the product patch: integration-dev 16 of 16 each, verifier 4 of 4. With the corrected test (`ab1fd330`) integration-dev saw 16 of 16 runs pass and the verifier 8 of 8. A record that never settles still fails the test. With normal timing the unchanged test never failed on the remote build host.

### Full run by `lead` on the agent host, D2-7e and D2-7g (tree `b2ac4525`)
- Types **PASS**, real kernel **108 passed (108)** in 12 files, full `npm test` in memory **3514 passed, 133 skipped (3647)**. No failure and no repeat.
- An earlier run without the corrected test (tree `c2d6ca0b`) had types **PASS** and real kernel **107 passed, 1 failed (108)**, see above. It was stopped before the full run ended.

### Part 4: the human used the panel (2026-12-14, build 4, tree `45895676`)
- **Seen in the records:** passphrase set, kernel paths saved, switch approved and in charge at 07:27:41 UTC, hand-back approved at 07:30:43 and finished at 07:30:51. The final mode was `shadow`, `stable`. The human reported no major problem.
- **Asked for by the human (D2-7h):** commands in a framed code box, and "Cancel" instead of "Back" on buttons that cancel.
- **Not shown:** a hand-back cancelled before its approval (step 6a) leaves no record, so it is unknown whether it was tried. The same holds for phone width and the dark theme. No Swarm message was sent while the kernel was in charge.
- The development daemon was put back afterwards without a restart. A search for seven known tokens and for token and hash patterns in the evidence found nothing.

### D2-7h and D2-9a (recorded by `lead` from the reports)
- **Verifier, D2-7h.** Remote build host (x86_64), Node 20.20.2, tree `e8fe7b89`: 443 focused tests, 8 real-kernel tests and the full suite (3550 passed, 134 skipped). Its source review of the first version found that a withdrawal could delete the request of another Swarm. The second version withdraws only what the plugin itself remembers. Verifier patch `b64f1633`.
- **Verifier, D2-9a.** Same host, tree `505f6ab5`: 334 focused tests, full suite (3562 passed, 134 skipped), 5 real-kernel tests and the targeted check of the ledger size. Panel tests `8fa9837c` (154 passed; a first version `1e4e2d89` failed the type check and was replaced).
- **Full run by `lead` on the agent host** (tree `505f6ab5`): types **PASS**, real kernel **1 failed | 108 passed (109)** in 12 files, full `npm test` in memory **3562 passed | 134 skipped (3696)**. The failed test is a timing gap in the test: it killed the kernel before the kernel had taken the report of a sent message (`pending_effect`). Test-only fix `463cedb7`, checked by the verifier on the remote build host (with a delay of 2.5 s the old test fails with `pending_effect` and the new one passes in all four variants; 20/20 without a delay); the four variants and four related tests then passed on the agent host (8/8, tree `f7edb579`). The merged tree `b1acd670` differs from that only in the panel test file: types **PASS**, panel tests 154/154 on the agent host.
- **Not shown:** nobody has seen the command box on a real screen or at phone width.
