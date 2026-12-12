# P3-26 verification plan — a lapsed create, reset or rebind must leave a cleanup

Status: **plan only** (2026-12-12), from Lead #2542 and #2550 (revised after
kernel-dev's analysis). Base: the HEAD at the handoff. Rust only; no schema
change and no new crate.

## 0. Defect (revised after kernel-dev's analysis)

A termination cannot meet a pending `cleanup` or `archive` of a live
generation, so the original theory is not reachable. The reachable leak is a
`create`, `reset` or `rebind` that **may have run** and can no longer be bound:

- states `dispatching`, `uncertain`, or `pending` with `outcome_unknown` (a
  retried lifecycle intent keeps that flag);
- the member is terminated (`one`, `remove`, `stop_all`, `parent_removed`,
  `never_bound`), the generation changes, `expected_session` stops being
  current, `supersede_pinned` supersedes it, or it expires.

Today such an intent is ended (`failed` / `superseded`, or `expired` on expiry)
and only a **dispatching** bind intent gets a replacement `cleanup`. An
uncertain, pending-with-unknown or lapsed one gets none, so a session that may
be running is never archived.

**Rule.** When a `create`, `reset` or `rebind` that may have run can no longer
be bound, the kernel ends it (`failed` / `superseded`; expiry keeps `expired`)
and issues a `cleanup` under its `replay_key` **in the same transaction**. An
intent that never ran is cancelled as today.

## 1. Cases

### 1.1 Reachability and end state

- Every route — terminate scope `one`, `remove`, `stop_all`, `parent_removed`,
  `never_bound` — plus `supersede_pinned`, expiry, and a `policy.commit` that
  removes a configured member with an open `create` and no session (Lead
  #2563); with and without `idempotent_lifecycle` (under it a refused lifecycle
  intent returns to `pending` with an unknown outcome); both stores (memory and
  SQLite).
- `never_bound`: a `pending` `create` ends `expired`; a `dispatching` or
  `uncertain` one ends `superseded`.
- For each: the create/reset/rebind ends `failed` / `superseded` (expiry keeps
  `expired`), and a `cleanup` with the same `replay_key` exists in the same
  transaction; running it archives the leftover session.
- An intent that never ran still becomes `cancelled`, with no cleanup.
- Failing old-code tests on both stores; unreachable combinations are recorded,
  not tested.

### 1.2 The fix

- The rule above; the dispatching replacement and the new may-have-run cleanup
  must not duplicate.
- `supersede_pinned` keeps a pending `archive` of an ended generation open,
  except when the new session has the same binding.
- `archive` and `cleanup` intents live **30 days** instead of 15 minutes. Case:
  Stop All, 16 minutes without a Driver, then attach and archive — the repair
  must still find the intent.
- Bounds: 1,791 and 2,815 must still hold; check the caps (8 per member, 1,024
  per Swarm), per-member order, the hand-back manifest bound and expiry.
- Expectations that encode 15 minutes for these two kinds may change;
  kernel-dev lists them.

### 1.3 SPEC

- §14.7 "Revocation": state the new rule (may-have-run → `failed` /
  `superseded` / `expired` plus a `cleanup` under the same `replay_key`;
  never-ran → cancelled).
- §14.10: `archive` and `cleanup` lifetime 30 days, the 1,791/2,815 bounds
  unchanged. §14.7 also gains the Driver archive rule, which the kernel cannot
  enforce; record it as a plugin/D2 obligation, not a kernel test. No schema,
  wire or version change; the wording must match the tests.

### 1.4 Switch paths

Read `begin`, `settle` and `commit` toward kernel and native for the same
cancel-without-cleanup pattern; report each finding to the Lead, change nothing
without asking.

## 2. Evidence

The failing old-code tests and the fixed results on both stores; the 16-minute
case; the bound tests. `cargo fmt --all --check`, `cargo clippy --workspace
--all-targets --locked -- -D warnings`, `cargo test --workspace --locked`; cross
checks as `kernel/AGENTS.md` requires. The old code must fail, the fixed build
pass, and no existing expectation may change except the corrected SPEC wording
and the listed 15-minute lifetime expectations.

## 3. Verdict

Passed when every reachable route and may-have-run state, with and without
`idempotent_lifecycle`, is covered by a test that fails on the old code and
passes on the fix on both stores; a may-have-run intent ends with a cleanup in
the same transaction while a never-run one cancels; `supersede_pinned` keeps
the pending archive except on the same binding; the 30-day lifetime and the
16-minute case hold; 1,791 and 2,815 still hold; SPEC §14.7 and §14.10 match;
the switch-path answer is recorded; and there is no schema, wire or version
change.

## 4. Verification results

Snapshot: `/tmp/p326-verify.uN44cPDp/tree` at `5cb8a7d` + `/tmp/p326.patch`
(`389be179…`); **7/7** file hashes unchanged before and after; `git write-tree`
= **`c0f913cd…`**; the kernel base is `4f57949` (no `kernel/crates` change
since); pinned `be588db4…` unchanged.

- **Gate** (10:47:22–11:20:39 MDT): `fmt`; `clippy --workspace --all-targets -D
  warnings`; workspace **570 passed / 0 failed / 2 ignored**; release hygiene;
  14 cross-target clippy steps; release build **outside**
  `kernel/target/release` (`8d7290cc…`); the plugin's real-kernel files
  **13/13** with that binary; 7/7 hashes after.
- **Old code** (new tests, old server methods): **6 passed / 56 failed** — the
  six are `unleased_create_then_terminate_one`,
  `expiry_of_a_reset_that_never_ran` and
  `supersede_cancels_the_archive_of_its_own_native_object` on both stores.
- **Mutations: 4 of 5 caught.** `pending_unknown` (14 failed), `ttl_15_min` (6),
  `same_object` (2), `cleanup_state` (26). `never_bound_state` survived because
  the `never_bound` filter ran only the four `lapsed_create_then_never_bound`
  cases: those are may-have-run, so `end_with_cleanup` sets `failed` before the
  swapped `if expired { … } else { … }` branch. The **non-expired half is
  covered** by the existing `unleased_create_then_terminate_one` (expects
  `cancelled` and no cleanup); the filter missed it. The **expired half — a
  never-leased `create` at the admission deadline — has no test**, so a swap to
  `cancelled` / `superseded` would pass. One-test closure:
  `unleased_create_then_never_bound` (both stores, no `lease`), asserting
  `state("rk-create", "create") == ("failed", Some("expired"))` and
  `!has("rk-create", "cleanup")`. Non-blocking by inspection; the Lead decides.
- **Notes.** A pending `archive`/`cleanup` of a live generation is unreachable
  and its test seeds it; `intent.resolve` retry/maturity and the earlier-period
  cleanup for a configured member's uncertain intent are P3-27; the §14.7 Driver
  archive rule is a plugin/D2 obligation the kernel cannot enforce.

Verdict: **Passed with one test-coverage gap** (the never-leased create at
`never_bound`); no production defect found.
