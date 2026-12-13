# D2-6d and D2-6d-2 Verification Plan

Sources: `#3144`, `#3149`, `#3220`, `#3241`, `kernel/docs/phase3-activation.md` § D2-6, Handoffs `#3284`, `#3295`, `#3305`, Lead `#3288`, `#3302`, `#3307`.

---

## Part I: D2-6d (Hand-Back Run, Kernel Feed Period, Terminal Commands, and 9f Limits)

1. **Sequence, non-blocking approval, and `closed_at_ms`:** Check (`NativeMirror.check` + open publishes) → request file & passphrase approval **while the kernel keeps serving (nothing closes before the approval)** → stop Driver loop → `begin` → drain until `drain_deadline_ms` → `commit` → consume, mirror, `finish` → save Feed of kernel period → reload. `closed_at_ms` in the `begin` request is the time of the request, not of the commit, and `begin` is sent only for the exact approved bytes.
2. **Cancel, state-change refusal, and lost answer at every step:**
   - Before commit: Cancel gives the Swarm back to the kernel, with no transition left in the kernel and the row still protected; if `begin` answer was lost on the same kernel process, Cancel refuses with `begin_unresolved`.
   - After commit: Cancel changes nothing; the run can only finish.
   - If the kernel's state changes while the user types (policy, members, placement, Driver epoch): `begin` is refused, the run ends as cancelled, and the kernel stays in charge.
   - Lost answer at every step (`begin`, `commit`, `finish`) recovers from kernel authority without duplicating operations or resending uncertain messages.
3. **Drain duration, message numbers, and no resend:**
   - The 5 s drain applies only if the saved period proves that another Driver owns every session; in every doubt (no file, another mode revision, one session more) it is 60 s.
   - Messages delivered during drain complete; remaining open/uncertain messages at the deadline are listed and never resent by the plugin.
   - After the hand-back, the first native message has a higher number than the last kernel message, also after a second switch and a second hand-back; no number appears twice in the Feed.
4. **Restart table (`#3220`, `#3307`):**
   - A hand-back saves its run file only after approval; a restart while the user still types leaves nothing open and the kernel stays in charge.
   - `begin` certainly never sent (after approval): waits for the rest of the at most 60 s from approval (`approveBefore` in the run file), or cancels after expiry.
   - `begin` sent or unknown without proven commit: waits for `"Continue"` or `"Cancel"`, sends nothing by itself.
   - Kernel proves exact operation committed (`switchOutcome`): finishes by itself without taking another operation for this one.
5. **Kernel period in the Feed (`feed-kernel.jsonl`):** Messages from the kernel period are persisted to `feed-kernel.jsonl` and rendered between pre-switch and post-handback native Feed entries. Missing/corrupt `feed-kernel.jsonl` never fabricates native rows or crashes Feed reads.
6. **Terminal downgrade with running kernel (`settleAuthority`):** Reads the kernel's record, validates it, and consumes it. Serves another Operator after `swarm adopt` (fixing the 6c defect). Rejects unproven, mismatched, or tampered records.
7. **Terminal commands & `downgrade/operation.json`:** Panel data holds `status`, `prepare`, and `downgrade` with shell-safe quoted paths (spaces, quotes, `$()`, metacharacters). Operation ID is saved in `downgrade/operation.json` so repeats reuse the same ID. Refused only for a stable fence that is not `kernel_primary`.
8. **9f held-message bounds & activation guard:** At most 64 held messages per pass; after 6 idle looks, wait grows to 30 s. With `primaryActivationEnabled = false`, hand-back run entry points refuse and write nothing. No secret, passphrase, or message text leaks.

## Part II: D2-6d-2 and 6d-2a (Offline Terminal Downgrade Without a Running Kernel)

9. **Trigger gating & `kernel_required`:** `swarm show`, `swarm receipt show`, and `swarm receipt consume` run **only** after the user clicks `"Finish hand-back"` when no kernel answers. Never on `"Cancel"`, never automatically after a restart, never once a kernel has answered, and never while `primaryActivationEnabled = false`. Refuses with `kernel_required` (and changes nothing) for a switch that this host never finished and for a hand-back that the kernel itself committed.
10. **Closed command set & binary/process safety:**
    - Only the three named commands (`swarm show`, `swarm receipt show`, `swarm receipt consume`) are ever spawned; no other command (including `principal list` on `ledger_older`) is ever run.
    - Spawned without a shell (`shell: false`), minimal `PATH`-only environment, binary SHA-256 verified before **each** start, 120 s timeout, output byte limits, and killed on `"Cancel"` or plugin stop. A kill during `swarm receipt consume` is repeatable.
    - A failed `spawn` (e.g. EMFILE / no file descriptor left) returns `command_failed`, leaves no dangling timer or abort listener, and does not crash the plugin process.
11. **Parser & refusal-code strictness (`#3241`):**
    - Only the closed refusal code is read; the binary's own error text is never surfaced.
    - Rejects/handles safely: empty stdout / no line, two lines, unknown refusal code, exit status 2, output over the byte limit, truncated/halfway output, and a binary that hangs or cannot be started.
12. **Snapshot consistency & foreign-record rejection:**
    - Every `swarm show` must match the first one in `mode` and `policy` (ledger changing between two commands refuses without moving the fence).
    - A record belonging to another Swarm, node, or digest is rejected before consume/save.
    - A wrong record before `consume`: nothing is consumed or saved. A wrong answer to `consume`: nothing is saved locally. If state changes after `consume`, a verified copy of the record stays on disk, but the fence does not move.
13. **Concurrency / session-safety (`#3307`):** `takeOver` and `takeOverOffline` refuse while this process may still change a session (a running loop, or a native call that has not ended).

## Part III: Planned Faults

| Mutation | Fault Injected | Expected Detector |
|---|---|---|
| `6d_closed_at_uses_commit_time` | Set `closed_at_ms` at `begin`/commit instead of request time | Hand-back request/approval parity test |
| `6d_close_before_approval` | Close Driver/Swarm before passphrase approval in hand-back | Hand-back non-blocking approval test |
| `6d_resend_drain_uncertain` | Re-send a message left uncertain at hand-back drain deadline | Hand-back drain & `finish` test |
| `6d_restart_takes_other_op` | Finish using a different operation ID after restart | Restart `switchOutcome` operation-ID test |
| `6d_restart_auto_continues_unproven` | Auto-continue unproven `begin` after restart without `"Continue"` | Restart table row 2 test |
| `6d_feed_wrong_order_or_missing` | Drop `feed-kernel.jsonl` or order kernel messages outside the period | Kernel Feed period ordering test |
| `6d_adopt_operator_rejected` | Reject adopting Operator in `settleAuthority` / settlement read | `swarm adopt` hand-back finish test |
| `6d_unquoted_terminal_paths` | Interpolate paths unquoted into terminal commands | Adversarial path quoting test |
| `6d_downgrade_new_op_on_repeat` | Generate a fresh operation ID instead of reading `downgrade/operation.json` | Repeated downgrade command test |
| `6d_allow_terminal_cmds_in_native` | Expose terminal downgrade commands on stable non-`kernel_primary` fence | Stable-native refusal test |
| `6d_held_cap_or_backoff_missing` | Exceed 64 held messages per pass or skip 30 s backoff after 6 idle looks | 9f cap & backoff tests |
| `6d_active_when_disabled` | Allow hand-back run while `primaryActivationEnabled` is false | Activation-off regression test |
| `6d2_run_on_cancel_or_restart` | Run offline CLI commands on `"Cancel"`, restart, or after kernel answered | Offline trigger-gating tests |
| `6d2_skip_sha256_or_allow_shell` | Skip binary SHA-256 check before each start or enable shell | Binary verification & spawn-args tests |
| `6d2_allow_extra_command_or_principal_list` | Run `principal list` on `ledger_older` or another unlisted subcommand | Closed-command-set test |
| `6d2_parser_accepts_bad_output` | Accept two-line, unknown-code, status-2, truncated, or oversized output | Parser-bounds & refusal-code tests |
| `6d2_accept_changed_ledger_or_foreign` | Accept `swarm show` change between commands or foreign Swarm/node/digest | Ledger-change & foreign-record tests |
| `6d2_save_on_bad_consume_or_move_fence` | Save/move fence on wrong `consume` answer or post-consume state change | Consume-failure & post-consume tests |
| `6d2_concurrent_with_takeover` | Allow `takeOver` or `takeOverOffline` while a loop or native call is still running | Offline/takeOver concurrency test |
| `6d2_spawn_error_unhandled` | Attach `error` listener late or skip `clearTimeout` on EMFILE spawn failure | `offline-kernel.test.ts` EMFILE test |
