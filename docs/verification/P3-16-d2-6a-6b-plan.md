# D2-6a and D2-6b Verification Plan

Sources: `kernel/docs/phase3-operator-passphrase.md` §2.8, `kernel/docs/phase3-activation.md` §D2-6 (design note `d26-note.patch`, `#3144`), Lead rulings `#3153`, `#3157`, `#3187`, base `962fd94`.

## Part A: D2-6a (Approval through request files, `credential_rejected`, Shadow panel with a passphrase)

### Cases

1. **Request file format, permissions, and digest parity:**
   - The request helper writes format 1 (`{ format: 1, operator, kind, method, params, receipt }`, no secret/passphrase; SPEC §12.4 allows optional `receipt`) exclusively (`0600`, no symlink following) in the kernel control directory, and shows `operator approve --request <path> --ttl-seconds <n>` (without `--receipt`).
   - Exact serialized bytes and digest match the kernel's conformance vectors (`grant-request.json` / `operator approve`).
   - After approval writes the receipt file, the plugin waits for `<receipt>`, checks `{ operationId, digest }` (keeping `grantId` for UI/logs only, never on the wire), and sends the exact same `{ method, params }` bytes once on the Operator connection with a stable `operation_id`.
2. **No-passphrase regression:**
   - When the Operator has no passphrase set, Shadow actions (`swarm.register`, `policy.commit`, window open/close, report) and requests remain byte-for-byte identical to the pre-6a flow.
3. **Approval trigger (`forbidden` / `approval_required`), expired, consumed, and foreign receipts:**
   - Shadow requests run on protocol 0.2 where the kernel answers `forbidden` without a reason (`approval_required` applies to 0.3); both trigger the approval prompt without trusting a receipt alone.
   - Expired TTL, consumed grant, or forged receipt triggers re-approval; a receipt with a mismatched `operationId`, `digest`, or `operator` is rejected by the plugin (and by the kernel if sent).
4. **End of wait (timeout & Cancel) and single host-wide approval:**
   - After 5 minutes without a receipt, or on Cancel, the request ends, its files are removed, the panel names the reason, and nothing is sent to the kernel.
   - Only one approval runs at a time on the host: a second action in another Workspace is refused immediately without queueing; Cancel succeeds only with the matching ID and Workspace.
5. **Changes during the wait:**
   - If the saved Swarm, Operator token, or enrolment changes while waiting for the human, the plugin does not send even when a valid approval receipt arrives.
6. **Recovery after a stop/crash (including first baseline):**
   - On wake, a pending baseline is cleared **only** if a request file for that exact operation exists **and** the kernel still has the old revision.
   - If the kernel already has the new baseline, it is taken over rather than cleared.
   - Covers the very first baseline where `policy.get` answers `not_found` (tested against the real kernel).
7. **Shadow reads & slow window approval:**
   - One approval covers Shadow reads of one Swarm for 15 minutes; nothing waits for it.
   - A window opened too late is marked `apply_before_window`, and the report states that the Apply is not covered.
8. **`credential_rejected` and wrong-operator `not_found`:**
   - `unauthenticated` from the Operator or Driver connection maps to `credential_rejected` (naming the role: Operator or Driver) in `#withFence`, loop reason, and Reset reasons, replacing `"kernel unavailable"`.
   - `not_found` for the Swarm on an accepted Operator connection maps to `foreign_operator` (without the "Continue with this Operator" button).
9. **Real-kernel Shadow flow with a passphrase:**
   - Using the kernel's test terminal (no Paseo daemon): `swarm.register`, `policy.commit` (first and subsequent baselines), window open/close, and Shadow report succeed with `operator approve --request ...`, and fail with `forbidden` without a valid grant.

### Planned Mutations (6a)

| Mutation | Fault Injected | Expected Detector |
|---|---|---|
| `6a_mutate_params_after_request` | Modify `params` or `operation_id` after writing `--request` | Vector / wire digest parity & real-kernel tests |
| `6a_send_grant_id_on_wire` | Include `grantId` in wire `params` | Request-bytes / real-kernel schema test |
| `6a_trust_forged_receipt` | Accept a receipt without a kernel grant or ignore `forbidden` / `approval_required` | Real-kernel passphrase & forged-receipt tests |
| `6a_non_private_request_file` | Create `--request` with non-`0600` mode or follow symlinks | Request-file permissions & symlink tests |
| `6a_credential_rejected_as_unavailable` | Map `unauthenticated` to `kernel_unavailable` | `credential_rejected` tests (`#withFence`, loop, Reset) |
| `6a_break_no_passphrase_shadow` | Alter Shadow flow when Operator has no passphrase | No-passphrase Shadow regression tests |
| `6a_clear_baseline_without_kernel` | Clear pending baseline on wake without checking the kernel revision | Recovery-after-stop tests (new baseline already committed vs old revision) |
| `6a_skip_post_wait_check` | Send approved request without re-checking Swarm, token, and enrolment after wait | Mid-wait change tests |
| `6a_send_before_receipt` | Send request before receipt file appears | Wait/timeout/Cancel tests |

---

## Part B: D2-6b (`kernel.check`, new refusal reasons, ports in `index.server.ts`, background work helper)

*(Note: `comparison_differs` and `comparison_incomplete` belong to 6c, where confirmation is saved; 6b covers `comparison_missing`, `comparison_unconfirmed`, and `confirmation.applyCovered`.)*

### Cases

1. **Activation off:**
   - With `primaryActivationEnabled` `false`, `kernel.check` answers `{ available: false }` only, and enrolment ports are never built in any entry point.
2. **Read-only guarantee & damaged Stop All:**
   - Run `kernel.check` against a fake host/Paseo/storage layer that throws on every write (filesystem write, `apply`, `send`, `archive`, settings save); `kernel.check` succeeds and returns all applicable reasons without performing any write.
   - A damaged saved Stop All record is left untouched on disk by `kernel.check`.
3. **Multi-reason aggregation:**
   - With several simultaneous issues present (e.g. `member_without_session`, `member_without_parent`, `too_many_members`, `comparison_missing`, `credential_rejected`, `stop_unfinished`), `kernel.check` returns **all** applicable reasons (not just the first) and names the affected members, settings, or files.
4. **Individual new and wired reasons:**
   - `member_without_session`: member has no active session (not hidden under `settings_changed`) -> names the member(s).
   - `member_without_parent`: live generated member whose approval names no valid parent -> names the member(s).
   - `too_many_members`: > 256 live generated members, chain depth > 16, or > 512 other members -> counted on actual members (even if `spawnPolicy` was lowered), reports actual count and limit.
   - `baseline_missing`: a Swarm without any baseline returns `baseline_missing`, not `kernel_unavailable`.
   - `comparison_missing`: enrolment row has no Shadow window for the current baseline.
   - `comparison_unconfirmed`: window exists, but no saved confirmation for `(window, baselineDigest)`; includes `confirmation.applyCovered`.
   - `credential_rejected`: `unauthenticated` from kernel connection, naming role; when both Operator and Driver tokens are refused at once, returns **two** entries, one for each role.
   - Existing reasons wired through `index.server.ts` enrolment ports (`spawn_policy_limit`, `spawn_policy_outdated`, `stop_unfinished`, `message_numbers_unreadable`, `message_numbers_exhausted`, `definition_changed`, untrusted baseline, `update_pending`, `settings_changed`, `placement_*`, `native_unverified`, `pending_effect`, open run).
5. **Informational listings (non-refusals) & `sessionsWithBackgroundWork`:**
   - Waiting messages and sessions with `backgroundWork.count > 0` do **not** cause `kernel.check` to refuse; they are listed in the check output (`sessionsWithBackgroundWork` in `server/session-sync.ts`), distinguishing providers that report background command counts from providers that do not.
6. **Ports wired in `index.server.ts` with activation off:**
   - `index.server.ts` connects enrolment ports to the runtime when activation is on, leaves them unbuilt when activation is off, and existing Swarms behave identically to today.

### Planned Mutations (6b)

| Mutation | Fault Injected | Expected Detector |
|---|---|---|
| `6b_first_reason_only` | Return early on first refusal in `kernel.check` | Multi-reason aggregation & dual-token tests |
| `6b_write_during_check` | Perform any write/mutation inside `kernel.check` (including removing damaged Stop All) | Fail-on-write fake host & damaged Stop All tests |
| `6b_hide_missing_session_in_settings` | Classify `member_without_session` as `settings_changed` | `member_without_session` test |
| `6b_count_policy_not_members` | Check `spawnPolicy` limit instead of live member count for `too_many_members` | `too_many_members` count test |
| `6b_refuse_on_background_work` | Refuse `kernel.check` when `backgroundWork.count > 0` or messages are waiting | Informational-listing test |
| `6b_skip_comparison_gate` | Omit `comparison_missing` / `comparison_unconfirmed` / `baseline_missing` | Shadow comparison & `baseline_missing` tests |
