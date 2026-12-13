# P3-37 Verification Plan: `swarm downgrade prepare`

Specification: `/tmp/opencode/p337-spec.patch` (`48366af7a5585014d3c4cc02a28f56f9de48c70b945f3c23447c48e5331007a3`), SPEC §12.3, §12.5, §12.6.
Goal: prove that a human whose kernel cannot start always gets a valid request for `swarm downgrade`, and that `swarm downgrade prepare` changes nothing in the ledger.

## 1. Functional & Crash-Recovery Cases

1. **Uncheckpointed WAL after SIGKILL (core requirement):**
   - Start `serve`, connect a Driver (raising `driver_epoch` in `ledger.sqlite3-wal` without checkpointing), then `SIGKILL` `serve` so the newest `driver_epoch` exists only in `ledger.sqlite3-wal`.
   - Run `swarm downgrade prepare` and verify:
     - `driver_epoch` in stdout JSON and the written `--out` file matches the WAL value, not the stale main DB value.
     - `swarm downgrade --request <out> --receipt <rcpt>` accepts the prepared file (with passphrase) and succeeds.
2. **Incomplete trailing WAL frame:**
   - Append a partial/unfinished transaction to `ledger.sqlite3-wal` after a committed `driver_epoch`; `prepare` ignores the unfinished tail, reads the latest committed state, and writes a valid request.
3. **Byte-for-byte ledger immutability & lock retention:**
   - Record SHA-256 of `ledger.sqlite3` and `ledger.sqlite3-wal` before `prepare`.
   - After `prepare` (both success and refusal, including older-schema refusal), both files keep their exact bytes.
   - An older-schema refusal leaves the ledger byte-identical, and the same `prepare` command succeeds after `swarm-kernel principal list` upgrades it.
   - When `-shm` is created/rewritten or an empty `-wal` is created (when none existed), both are owner-only (`0600`) and contain no ledger transactions; no audit event, grant row, operation record, or schema upgrade is added.
   - The instance lock is held until `prepare` exits: a `serve` started while `prepare` is running fails with lock contention.
4. **Summary stdout, stderr, and broken stdout:**
   - Verify stdout is one JSON object with `format: 1`, `request` (absolute path), `operator`, `passphrase_set`, `swarm_id`, `operation_id`, `native_mode`, `request_digest`, `authority`, `mode_revision`, `policy_revision`, `lineage_revision`, `placement_revision`, `driver_epoch`, `open_deliveries`, `open_intents`, and `open_transition` (`{transition_id, to, phase, operation_id}`) present iff a transition is open.
   - Verify `request_digest` in stdout equals the digest `swarm downgrade` prints before prompting for the passphrase.
   - Verify stderr includes the JSON-encoded team title (testing a title containing control characters / an escape sequence so it arrives escaped, never raw), the next `swarm downgrade --home ... --request ...` command, and `operator passphrase set` when `passphrase_set` is `false`.
   - When stdout cannot be written (broken pipe / `/dev/full`), the `--out` file remains valid on disk, stderr notes the stdout error, and exit code is `0`.
5. **Stale request across all five revisions & same `operation_id` retry:**
   - Prepare a request, then mutate each of the five revisions (`mode_revision`, `policy_revision`, `lineage_revision`, `placement_revision`, `driver_epoch`) individually after `prepare`. For each, `swarm downgrade` refuses with `conflict` / `revision_mismatch` before prompting for a passphrase and counts no failed passphrase attempt.
   - Re-running `prepare` with the same `operation_id` and a new `--out` succeeds and `swarm downgrade` accepts it.
   - After `swarm downgrade` commits, re-running `prepare` with that `operation_id` fails with `conflict` / `operation_conflict` and names `handback_id`.
6. **`swarm adopt` needs no `prepare`:**
   - Confirm `swarm adopt` continues to work directly without a `prepare` step (§12.6).

## 2. Security & Attack Cases

7. **Refusal table order (dual-cause pairs) & no output file:**
   - Test simultaneous causes in SPEC order and assert the earlier cause wins, exit is non-zero, and `--out` does not exist afterwards:
     - `serve` running (`kernel_running`) + existing `--out` -> `kernel_running`, existing `--out` untouched.
     - Missing ledger + unknown Swarm -> refuses without creating a ledger or `--out`.
     - Older schema + unknown Swarm -> names `swarm-kernel principal list`, no schema upgrade, no `--out`.
     - Damaged ledger (`corrupt_store`) + existing `--out` -> `corrupt_store`, existing `--out` untouched.
     - Invalid `config.json` + unknown Swarm -> names the bad member, no `--out`.
     - Unknown Swarm (`not_found`) + existing `--out` -> `not_found`, existing `--out` untouched.
     - No live operator (`forbidden`, names `swarm adopt`) + Swarm in `native` -> `forbidden`, no `--out`.
     - Two live operators (`corrupt_store`) + `native` Swarm -> `corrupt_store`, no `--out`.
     - Already committed `operation_id` (`operation_conflict`, names `handback_id`) + `native` Swarm -> `operation_conflict`, no `--out`.
     - `native` Swarm or open `fencing_in` transition (`already_in_mode`) + exceeded §14.10 cap -> `already_in_mode`, no `--out`.
     - Exceeded §14.10 cap (`invalid_params` with counts) + existing `--out` -> `invalid_params`, existing `--out` untouched.
8. **Exclusive, owner-only, symlink-safe output file:**
   - Existing regular file at `--out`: refused, original contents preserved.
   - Symlink at `--out` (both dangling and pointing to a writable file): refused, target untouched.
   - Unwritable parent directory / failed write: refused, no partial file left behind.
   - Created file has mode `0600`, contains only `format`, `operator`, `kind`, `method`, `params` (no `receipt`), and a simulated truncated file is rejected by `swarm downgrade`.
9. **No secret or message text disclosure:**
   - Seed ledger with sentinel passphrase hash, recovery code, driver/operator token, and message `summary`/`body` text.
   - Assert none of those sentinel strings (or hashes) appear on stdout, stderr, or in `--out`.

## 3. Planned Mutations

| Mutation | Fault Injected | Expected Detector |
|---|---|---|
| `37_skip_wal_read` | Ignore `-wal` or checkpoint `-wal` during `prepare` | WAL-only `driver_epoch` + byte-for-byte WAL/DB immutability test |
| `37_write_ledger_on_prepare` | Open ledger read-write or write an audit/operation row | Byte-for-byte `ledger.sqlite3` / `-wal` check |
| `37_wrong_refusal_order` | Check `--out` or `already_in_mode` before `not_found` / `forbidden` / `operation_conflict` | Dual-cause refusal order tests |
| `37_overwrite_or_follow_symlink` | Omit `O_EXCL` / `O_NOFOLLOW` or use non-`0600` mode on `--out` | Existing-file, symlink, and `0600` permission tests |
| `37_leak_secret_or_message` | Print or write secret hash, token, or message text | Sentinel scan on stdout, stderr, and `--out` |
| `37_allow_native_or_fencing_in` | Allow `prepare` for `native` or `fencing_in` Swarm | `already_in_mode` refusal tests |
| `37_fail_on_broken_stdout` | Exit non-zero or unlink `--out` on stdout write failure | Broken-stdout test |
| `37_skip_caps_check` | Skip §14.10 caps check in `prepare` | `invalid_params` cap test |
| `37_release_lock_early` | Release the instance lock before `--out` is written | Concurrent `serve` contention test |
| `37_swap_revisions` | Swap two of the five expected revisions in the written request | Five-revision `revision_mismatch` / `swarm downgrade` tests |
| `37_unescaped_team_title` | Print team title raw on stderr instead of JSON-encoded | Control-character / escape-sequence team title test |
| `37_allow_schema_upgrade` | Upgrade older ledger schema during `prepare` | Older-schema byte-identical refusal test |
| `37_create_missing_ledger` | Create a new ledger when home has no `ledger.sqlite3` | Missing-ledger refusal test |
