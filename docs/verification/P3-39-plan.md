# P3-39 Verification Plan: `swarm show` and read-only `swarm receipt show`

Specification: `/tmp/p339-spec.patch` (`e2e0854d7fb5904b946a3be5d93ea24e9c5cba74951956d3e727a3c4a1704d2e`), SPEC §12.3, §12.5, `schema/authority.json` `swarm_show_record`.

## 1. Adversarial Cases (beyond `p339-tests.md`)

1. **Interleaved attacker across all four steps of "Order for a program" (§12.5):**
   - *Between step 1 (`swarm show`) and step 2 (`receipt show`):* `serve` starts and switches back or commits a policy; step 4 detects the change (or `kernel_running`). Also test when `receipt show` returns a record whose `header.swarm_id` belongs to another Swarm -> caller rejects before step 3.
   - *Between step 2 (`receipt show`) and step 3 (`receipt consume`):* `serve` starts and switches the Swarm back to `kernel` or commits a new policy (`receipt consume` still commits against the immutable record, and step 4 detects the changed `mode`/`policy` or `kernel_running`); or a foreign consumer consumes first with a different `consumer_operation_id`, so step 3 fails with `conflict` / `already_consumed` and stops (and if consumed before step 2, `receipt show` already shows `consumed != null`).
   - *Between step 3 (`receipt consume`) and step 4 (`swarm show`):* `serve` changes the Swarm -> step 4 fails the equality check against step 1, caller restarts from step 1, and repeating step 3 with the same `consumer_operation_id` is idempotent.
2. **Live WAL recovery followed by `serve`:**
   - `SIGKILL` `serve` with committed `mode` and `policy` rows only in `ledger.sqlite3-wal` (and optional partial trailing frame).
   - Run `swarm show` and `receipt show` twice in a row; verify `ledger.sqlite3` and `-wal` keep exact bytes and both commands return the WAL state.
   - Start `serve` again on that home and verify `serve` exposes every committed row from the WAL.
3. **Binary refusal format & size bounds (§12.5):**
   - Every refusal of `swarm show` / `receipt show` prints nothing on stdout, exits with status 1, and writes **exactly one line** on stderr of the form `swarm-kernel: <code>: <text>` with `<code>` from the closed 11-code table.
   - `swarm show` output stays below 1,114,112 bytes; `receipt show` / `receipt consume` output stays below 25,165,824 bytes.
   - Broken stdout pipe: exits 1, writes `swarm-kernel: output_failed: ...` on stderr.
   - **For 6d-2 (TypeScript parser):** test empty stderr (no line), two lines on stderr, an unknown code (`swarm-kernel: unknown_code: ...`), exit status 2, stdout exceeding the byte limit, and truncated JSON output stopping halfway — all treated as unknown failure without acting on the record.
4. **No secret or message text disclosure:**
   - Seed ledger with sentinel passphrase hash, recovery code, token, and message `summary`/`body`/`thread_title`; assert none appear on stdout or stderr of `swarm show` or `receipt show`.

## 2. Planned Faults

| Mutation | Fault Injected | Expected Detector |
|---|---|---|
| `39_rw_open_show` | Open ledger read-write in `swarm show` | Byte-for-byte WAL/DB & `ledger_missing`/`ledger_older` tests (`offline_show_cli`, `verifier_p339`) |
| `39_rw_open_receipt` | Open ledger read-write in `receipt show` | Byte-for-byte WAL/DB & `ledger_missing`/`ledger_older` tests (`offline_show_cli`, `verifier_p339`) |
| `39_no_read_snapshot` | Read `mode` and `policy` in separate transactions | Concurrent-writer snapshot test (`offline_show_cli`) |
| `39_skip_lock_show` | Skip instance lock in `swarm show` | `serve` contention & lock-until-exit tests (`offline_show_cli`) |
| `39_lock_leak_receipt` | Refuse `receipt show` beside `serve` | `receipt show` beside `serve` test (`offline_show_cli`) |
| `39_refusal_order_swapped` | Swap order of refusal checks (e.g. `not_found` before `corrupt_store` or `kernel_running`) | Dual-cause refusal order tests (`offline_show_cli`, `verifier_p339`) |
| `39_refusal_code_missing` | Omit `<code>:` prefix on stderr refusal | Refusal format test (`offline_show_cli`, `verifier_p339`) |
| `39_refusal_status_2` | Exit with status 2 instead of 1 on refusal | Refusal exit-code test (`offline_show_cli`, `verifier_p339`) |
| `39_refusal_on_stdout` | Write refusal line to stdout instead of stderr | Empty-stdout-on-refusal test (`offline_show_cli`, `verifier_p339`) |
| `39_leak_canary` | Print message text or secret hash in `swarm show` / `receipt show` | Canary scan test (`offline_show_cli`, `verifier_p339`) |
| `39_ignore_broken_stdout` | Exit 0 or omit `output_failed` on broken stdout | Broken-stdout test (`offline_show_cli`, `verifier_p339`) |
| `39_omit_null_policy` | Omit `"policy": null` instead of serializing `null` | Schema vector & `policy: null` test (`offline_show_cli`, TS schema) |
| `39_omit_last_handback` | Omit `last_handback` on native downgraded Swarm | `mode.last_handback` parity test (`offline_show_cli`) |
| `39_policy_digest_field` | Use `policy_digest` instead of `digest` in `policy` | Schema vector & `policy.get` parity test (`offline_show_cli`, TS schema) |
