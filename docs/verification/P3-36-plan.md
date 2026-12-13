# P3-36 verification plan — message numbers across a switch

Status: **plan only** (2026-12-13), written from the specification (`#3004`,
`ADR 261208-034151` §1, `SPEC.md` §12.5 / §14.9 / §14.10) before reading
`/tmp/p336.patch`.

## 0. Specification & security invariants

1. **`swarm.mode.begin` `last_native_seq` input & grant binding:**
   - With `to: kernel`, `last_native_seq` is required and MUST be an integer in
     `0..=2^40` (`0..=1_099_511_627_776`). Missing, negative, non-integer, or
     `> 2^40` returns `invalid_params`.
   - With `to: native`, `last_native_seq` MUST NOT be present (`invalid_params`).
   - `params_digest` covers `last_native_seq`: an Operator grant approved for
     one `last_native_seq` MUST be rejected (`forbidden` / `approval_required`)
     if committed/begun with another value, and the grant stays unconsumed.
2. **Monotonic counter watermark & isolation:**
   - On `to: kernel` commit, the message counter of `(swarm_id, own_node_id)`
     becomes `max(own_counter, last_native_seq)` atomically in the commit
     transaction; the next admitted message receives `counter + 1`. Other nodes'
     counters are untouched.
   - `begin` alone, `abort`, `swarm adopt`, a refused commit, a failed commit
     (crash/rollback between commit and reply), and an idempotent retry commit
     (same `operation_id`, even after newer messages were admitted) leave the
     counter monotonic and unchanged.
   - Store enforcement (`MemoryStore` & `SqliteStore`): attempting to commit a
     lower counter or mismatched expected counter fails (`Conflict`) and writes
     nothing.
3. **Hand-back `last_origin_seq` & round-trip continuity:**
   - Online hand-back commit and offline `swarm downgrade` record required
     `handback_header.last_origin_seq` (`0` if never set, else highest sequence
     on this node) inside the hand-back transaction, cover it with
     `handback_digest`, record it in audit, and display it in CLI outputs.
   - Full lifecycle (`switch -> messages -> hand-back -> native messages ->
     second switch -> messages`): zero duplicate `#N` numbers across switches,
     and near-`2^40` hand-off advances past `2^40` cleanly on hand-back while a
     subsequent switch requiring `> 2^40` refuses (`invalid_params`).
4. **Backward compatibility fail-closed (pre-P3-36 records never read as 0):**
   - Open transition missing `last_native_seq`: `commit` fails with `conflict`
     (no `data.reason`), keeps the transition open, and allows `abort`.
   - Stored `handback_header` missing `last_origin_seq`: `handback.get(header)`,
     `consume`, `swarm receipt show`, and re-running `swarm downgrade` return
     `conflict` (no `data.reason`), while other hand-back parts and
     `swarm.mode.get.last_handback` remain readable.

## 1. Test cases (planned)

1. **Boundary & malformed `last_native_seq`:** `0`, `2^40` accepted; missing,
   `-1`, `2^40 + 1`, non-integer, string, and `last_native_seq: 0` on `to: native`
   rejected with `invalid_params`.
2. **Grant digest mismatch (`#3004`):** approve `begin(to: kernel, last_native_seq: 10)`
   → attempt replay with `last_native_seq: 11` → `forbidden`, unconsumed.
3. **Counter watermark & crash/retry/adopt/abort invariance:**
   - native `5` → kernel messages `#6`, `#7`;
   - `begin(to: kernel, last_native_seq: 10)` then `abort`, `adopt`, refused commit,
     and faulted store commit → counter stays at prior watermark, next message
     does not skip or regress;
   - idempotent commit replay after messages were sent keeps the live counter
     unregressed;
   - store-level lower/stale counter check rejects cleanly on both SQLite & Memory.
4. **Full multi-switch continuity & `2^40` boundary (`#3004`):**
   - native `10` → switch → `#11..#13` → hand-back (`last_origin_seq: 13`) →
     native `14..15` → switch (`last_native_seq: 15`) → `#16`;
   - switch with `last_native_seq = 2^40` → send 1 message (`2^40 + 1`) →
     hand-back (`last_origin_seq = 2^40 + 1`) → next switch at `2^40 + 1`
     returns `invalid_params`;
   - verify `handback_digest` rejects tampered `last_origin_seq`.
5. **Pre-P3-36 record fail-closed:** open transition without `last_native_seq`
   → `conflict` + `abort` succeeds; hand-back header without `last_origin_seq`
   → `conflict` on `header`, `consume`, `receipt show`, `downgrade`, while
   `last_handback` and non-header parts stay readable.
6. **Per-node counter isolation:** activity on foreign node never advances or
   blocks own node's `last_native_seq` switch or `last_origin_seq`.

## 2. Planned mutations

- `36_read_missing_as_zero`: read missing `last_native_seq` or `last_origin_seq`
  as `0` instead of returning `conflict`.
- `36_overwrite_higher_counter`: set counter to `last_native_seq` directly instead
  of `max(own, last_native_seq)`.
- `36_skip_begin_validation`: allow missing or `> 2^40` `last_native_seq` or
  allow it on `to: native`.
- `36_omit_from_digest`: exclude `last_native_seq` from `params_digest` or
  `last_origin_seq` from `handback_digest`.
- `36_store_skip_counter_check`: skip SQLite/Memory expected counter CAS check.
- `36_begin_or_abort_mutates_counter`: update counter at `begin` instead of
  `commit` (unclean abort leaks higher watermark).
