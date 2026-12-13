# D2-6g Verification Plan: Kernel Home & Second Switch

Sources: Lead task `#3362`, `#3364`, `6g-handoff.md`.

## 1. Requirements & Coverage
1. **Hand-back baseline & trust:** The row write ending a hand-back takes the verified authority's policy revision (online kernel or offline ledger) and sets `baselineTrusted: false`. Other row writes keep both fields unchanged. Saved writes without `baseline` stay readable.
2. **Second switch:** After a hand-back, no Shadow window opens from the old trust (including Shadow off/on), a new baseline commits, and a second switch succeeds.
3. **Crash recovery:** Crash between declaration and row write, or between row write and end, finishes with the same values without writing twice.
4. **`kernel_home_changed` vs `fence_untrusted`:** `kernel_home_changed` only when settings name another home and all checkpoints pass strict verification for the recorded home; damaged/missing/foreign records stay `fence_untrusted` or their mismatch reason.
5. **No adoption:** Recorded home is never adopted (no read, connection, or write to it beyond checking this host's checkpoints).
6. **Left-behind warning:** Form names Swarms left behind and saves only after a second click for the same home and no new Swarm; changing home asks again.
7. **Activation-off & i18n:** Before activation nothing changes; all four languages (`en`, `ko`, `ja`, `zh`) complete.

## 2. Single-Guard Fault Matrix (9/9)
- `6g_drop_trusted_false`, `6g_drop_policy_revision`, `6g_baseline_on_every_write`, `6g_revision_from_row_not_authority`, `6g_damaged_evidence_as_home_changed`, `6g_home_mismatch_as_untrusted`, `6g_home_mismatch_passes_check`, `6g_panel_skips_second_click`, `6g_left_empty`.
