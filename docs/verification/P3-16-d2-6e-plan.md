# D2-6e Verification Plan: User Decisions (`kernel.decide`)

Sources: Lead `#3330`, `#3332`, rulings `#3297`, `#3298`, `#3308`, `#3325`, `kernel/docs/phase3-activation.md` § D2-6.

## 1. Item-Bound Approvals & Explicit Resend (`#3297`)
1. **One approval per item:** An approval obtained for item A cannot be reused for item B, for a different choice on item A, for another mode/window/revision, or after the item's state/content changed.
2. **No resend without explicit sentence:** Re-sending a message requires the explicit user choice/confirmation; no automatic or implicit resend occurs.
3. **Nothing decided without an answer:** If the kernel/authority does not answer, the item is not marked decided and no state advances.

## 2. Online / Offline Decision Boundary & Open Markers (`#3298`, `#3308`, `#3332`)
4. **Online ↔ offline mismatch:**
   - An item shown while a kernel answered, then clicked when no kernel answers, is refused/re-evaluated safely rather than blindly applied.
   - An item shown when no kernel answered, then clicked when a kernel answers, routes through or re-checks the running kernel cleanly.
5. **Open marker without a kernel (6 separate guards):** Refused cleanly when:
   - no downgrade has occurred yet;
   - `record.mode_revision` is not above `marker.modeRevision`;
   - a kernel is actually running;
   - a new marker (`journalId`) appeared between showing and clicking;
   - the calling process is still alive (`gate.callEnded(marker)` is false);
   - the state digest lacks `offline` (e.g. online state reused offline).
   - Also: after a saved outcome `accepted`, recording "unknown" keeps `accepted`; and a click without a kernel names no `actor`.

## 3. Idempotency, Journal Integrity, and Activation Guard
6. **Lost answer:** A lost answer to a decision is retried/settled with the same operation ID so it is carried out at most once, never twice.
7. **Journal integrity (`#3332`):** `not_sent` ("This plugin did not send it") never appears if any journal file is damaged, if no record exists for the delivery, if one record of several says something else, or while a marker for it is open. `paseo_accepted` requires a saved `accepted` record.
8. **Activation & read-only listing:** With `primaryActivationEnabled = false`, `kernel.decide` refuses and writes nothing. Reading/listing pending decisions never mutates the fence, journal, or kernel.

## 4. Planned Faults

| Mutation | Fault Injected | Expected Detector |
|---|---|---|
| `6e_reuse_approval_across_items` | Reuse one item's approval for another item, choice, or changed state | Item-bound approval test |
| `6e_resend_without_explicit_choice` | Re-send an uncertain message without the explicit resend choice | Explicit-resend guard test |
| `6e_decide_without_answer` | Mark an item decided when the kernel/authority did not answer | Lost-answer / no-answer test |
| `6e_offline_no_downgrade_yet` | Allow offline marker resolution when `outcome.kind === "unchanged"` | `runtime.test.ts` (`stays if the kernel is still in charge`) |
| `6e_offline_mode_rev_not_above` | Omit `record.mode_revision <= marker.modeRevision` check | `verifier-d26e.test.ts` |
| `6e_offline_running_kernel` | Enter `#decideOffline` on non-`kernel_unavailable` errors or ignore `kernel_running` | `runtime.test.ts` (`stays if a kernel runs`) |
| `6e_offline_new_journal_id` | Omit `journalId` check in `recordOffline` / `resolvePending` | `verifier-d26e.test.ts` |
| `6e_offline_process_alive` | Skip `gate.callEnded(marker)` in `markerItem` | `verifier-d26e.test.ts` |
| `6e_offline_digest_without_offline` | Omit `"offline"` from `markerItem` state digest | `verifier-d26e.test.ts` |
| `6e_lost_answer_duplicates_decision` | Generate a new operation ID on retry after a lost decision answer | Decision idempotency test |
| `6e_damaged_journal_claims_not_sent` | Report `"not sent"` when journal is damaged, empty, conflicting, or open | Journal integrity test |
| `6e_active_when_disabled` | Allow `kernel.decide` while `primaryActivationEnabled` is false | Activation-off regression test |
| `6e_list_mutates_state` | Write/mutate fence or journal during decision listing | Read-only listing test |
