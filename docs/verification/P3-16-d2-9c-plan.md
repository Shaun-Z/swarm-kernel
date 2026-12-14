# D2-9c Verification Plan: Activation and Never-Switched Swarms

Sources: Lead task #3777, `kernel/docs/phase3-activation.md` §8, ADR 261212-193000, user docs patch `9cbc253c`.
Base: `04bed8fa`. No real daemon; remote host only.

## 1. Requirements and Coverage

1. **Switching is available without a hidden switch.** Removing `primaryActivationEnabled` leaves no environment variable, setting or build flag between the user and a switch. Panel RPCs and `runtime.start` reach their real code paths; the single-use terminal grant stays the gate.
2. **A never-switched Swarm behaves as before on three hosts.**
   - H1: no kernel settings.
   - H2: complete settings, no enrolled Swarm.
   - H3: settings and a Swarm in Shadow (`mode: shadow`, no `primaryFence`).
   On H1–H3, plugin start (`called`), an RPC (`state`, `check-settings`, `held`), a hook/tool/turn-end wake, and Apply start start no `DriverLoop`, create no 30 s retry timer, open no `KernelClient` connection for switching and create/modify no file under the plugin control/home tree. A fourth positive case builds a stable `kernel_primary` fence for a switched Swarm and verifies that `wake` starts its `DriverLoop`.
3. **The panel explains requirements and reads no token.** `state` on H1 returns `available: true`, `charge: "paseo"`, `enrolled: false` and every name in `primarySettingNames` under `missing`. With complete settings (H2/H3), `state` reads the settings values, the control snapshot, `ledgerSize` when `kernelHome` is absolute, and Workspace/agent state for stranded entries; it does not call `readPrimaryToken` and opens no connection or process. A spy on `readPrimaryToken` asserts no token read on H1, H2 and H3.
4. **Server refusals still hold.**
   - wrong or missing binary digest: `checkSettings` reports `sha_mismatch` / `required`; switch check returns `kernel_configuration_invalid` (existing `switch-check.test.ts`).
   - missing Shadow report/window: confirmation returns `unusable` and switch check reports `comparison_missing` / `comparison_unconfirmed` (existing `confirmation.test.ts`, `switch-check.test.ts`).
   - unexplained differences: saved differences make switch check return `comparison_differs` / `comparison_incomplete` (existing `switch-check.test.ts`; new confirmation check).
   - Operator without a passphrase: kernel refuses gated `swarm.mode.begin` with `forbidden/approval_required`; no grant can be issued without a passphrase (kernel vectors/testkit; plugin start surfaces refusal, never falls back).
   - changed check digest: `start` compares `checkDigest` and returns `changed` before launching (existing `runtime.test.ts`).
   - stale/missing Shadow view: `confirmComparison` refuses instead of saving (new check).
5. **No agent tools for switching.** `kernel.start`, `kernel.run`, `kernel.reload`, `kernel.decide` stay app-only RPCs. `tests/shadow/native-writers.test.ts` classifies every RPC/hook/tool and compares the exact opened tool set; a tool with one of these names fails the completeness test. The switch still needs the terminal `operator approve` grant bound to the exact begin digest.

## 2. Tests To Run

- Replaced tests (from the three tests that only proved the constant):
  - `verifier-d2.test.ts`: three host cases for criterion 2/3 and the positive switched-loop case. A second three-host case mounts the real `index.server.ts` default export with a stand-in server (as `tests/shadow/native-writers.test.ts` does) and calls one RPC (`kernel.state`), Apply (`research.apply`), one tool from the opened session, the turn-end hook and the session-open hook, with the same four assertions. The direct-runtime case stays for start/wake/RPC but does not cover Apply: the link from Apply to the runtime is `reportCalls` in `index.server.ts`, so the entry-level case is the proof.
  - `verifier-d26c.test.ts`: `confirmComparison` pass-through and refusal of a non-current Shadow view.
  - `verifier-d26e.test.ts`: `decide` reaches a never-switched host (`changed`, no connection) and refuses a configured Swarm without settings (`kernel_home_not_configured`).
- On HANDOFF_TO_TEST: read the whole diff against criteria 1–5; run `npx tsc --noEmit`; run focused `verifier-d2`, `verifier-d26c`, `verifier-d26e`, `kernel-panel`, `switch-check`, `runtime`, `shadow/native-writers`, `shadow/confirmation`; run the panel file on the final tree.
- Real-kernel checks stay with the later full gate; no daemon on this host.

## 3. Deliberate Faults (one each, restored, expected caught)

1. `wake`/`startMissing` starts a loop or retry timer for a row without `primaryFence` or at plugin start → host test fails.
2. `serveSwitched` opens a connection for a Shadow-only row / skips `primaryFence` check → host test fails (openV03/connect spy).
3. Panel `state` reads a token (on any host) or starts a process without complete settings → H1–H3 token spy / open spy fails.
4. One server refusal removed (e.g. `start` ignores changed check digest, or `confirmComparison` saves with a stale continuation) → replacement/refusal test fails.
5. `confirmComparison` or `decide` returns `unavailable` again (constant restored) → replacement tests fail.
6. One of `kernel.start/run/reload/decide` registered as an agent tool → `native-writers` classification test fails.
7. Positive loop fault: `wake` does nothing for a switched row → positive test fails.
8. The retry timer starts for a never-switched Swarm through `called` as well as through `wake` → host/entry timer assertion fails.

## 4. What Stays Unproved / Out of Scope

- No real daemon, real kernel binary, or human switch is run here; the per-Swarm grant, terminal approval and kernel admission are covered by the existing real-kernel gate.
- Operator without a passphrase is verified by existing kernel/operator vectors and the existing Shadow/passphrase scenarios, not by a new live kernel run; the plugin cannot manufacture a grant without it.
- Windows/macOS and non-Linux platform behavior are not run here.
- Timing of user-visible rendering on a screen is not verified; only RPC output and file/process side effects are asserted.
- Tests must not assert the literal absence of the constant symbol; they assert the accepted behavior after the patch.
