# P3-35 verification plan — `cleanup` after final refusal ("One rule")

Status: **plan only** (2026-12-13), written from `SPEC.md` §14.7 ("One rule")
and Lead rulings `#2978` / `#2979` / `#2982` / `#3000`.

## 0. Specification (`SPEC.md` §14.7)

When a `create`, `reset`, or `rebind` intent that may have run is finally
refused, it ends as `failed` (with **no** `reason`) and a `cleanup` intent
carrying the same `replay_key` is issued in the **same transaction**:

- **From `dispatching`** (`driver.intent_report { kind: "refused", retryable: false }`
  or `driver.reconcile` with `refused` evidence): issue `cleanup` iff
  `outcome_unknown == true`.
- **From `uncertain`** (`driver.reconcile` with `refused` evidence, attached
  Driver with `lifecycle`, matching `lease_epoch`): issue `cleanup` iff
  `lease_epoch > 1` (lease 1 lapsing only ever started lease 1, whereas
  `lease_epoch > 1` means an earlier lease may have run and created a session).
- **`cleanup` properties:** `origin: "superseded"`, same `replay_key`, exempt from
  swarm/member caps (512 exempt ceiling still applies to new member additions),
  leasable immediately outside `draining_out`; during `draining_out`, NOT leased
  and handed back beside the refused intent (`§14.10`).
- **Unchanged:** `archive`, `cleanup`, `publish`, `workspace` never issue a
  `cleanup` on final refusal; Operator `intent.resolve(abandon)` never issues a
  `cleanup`; repeated `driver.intent_report` after failure returns `failed` without
  issuing a second `cleanup`; failed store write leaves state unchanged and keeps
  the lease timer; `idempotent_lifecycle` retryable refusal clears
  `outcome_unknown` (so a subsequent `dispatching` final refusal issues no
  `cleanup`), whereas a final refusal directly on an `idempotent_lifecycle` lease
  still issues `cleanup` when `outcome_unknown` / `lease_epoch > 1` holds.

## 1. Test cases

1. **`dispatching` final report & evidence (`create`, `reset`, `rebind`):**
   - `outcome_unknown: false` → `failed` (no `reason`), **0** `cleanup` intents.
   - `outcome_unknown: true` → `failed` (no `reason`), **1** `cleanup` intent
     (`origin: "superseded"`, matching `replay_key`, audit `intent.refused.cleanup`),
     leasable at once.
2. **`uncertain` `refused` evidence (`lease_epoch == 1` vs `lease_epoch > 1`):**
   - `lease_epoch == 1` → `failed`, **0** `cleanup` intents.
   - `lease_epoch > 1` → `failed`, **1** `cleanup` intent (`origin: "superseded"`,
     matching `replay_key`, exempt from caps).
3. **`idempotent_lifecycle` boundary (`#3000`):**
   - Lease 1 with `idempotent_lifecycle` returns `refused(retryable: true)` →
     `pending` with `outcome_unknown: false`; Lease 2 `refused(retryable: false)`
     → `failed`, **0** `cleanup` intents.
   - Lease 2 with `idempotent_lifecycle` directly refuses while `outcome_unknown:
     true` → `failed`, **1** `cleanup` intent (safe defense-in-depth).
4. **Exclusions & idempotency:**
   - Final refusal of `archive`, `cleanup`, `publish`, `workspace` → `failed`,
     **0** `cleanup` intents.
   - Operator `intent.resolve(abandon)` on `create` with `outcome_unknown: true`
     → `failed`, **0** `cleanup` intents.
   - Repeated `driver.intent_report` on already-`failed` intent returns `failed`
     without issuing a second `cleanup`.
5. **Multi-refusal sequencing & rollback durability:**
   - Two `dispatching`/`uncertain` refusals in a single `driver.reconcile` call
     allocate distinct strictly increasing `seq` / `cleanup` rows (SQLite & memory).
   - Inject store commit fault on both `driver.intent_report` and
     `driver.reconcile`: neither `failed` nor `cleanup` commits, and the lease
     timer remains intact so the lease still lapses later.
6. **Drain / hand-back:** refusal during `draining_out` creates `cleanup` in the
   same transaction, does not lease it, and includes it beside the refused
   intent in the hand-back manifest/record.

## 2. Acceptance & planned check

- Run `kernel-dev`'s rebased P3-35 v2 patch on the remote build host (`fmt`, `clippy -D warnings`,
  `intent_evidence`, `vectors`, whole `workspace`, and fault injections covering
  `dispatching` flag check, `uncertain` `lease_epoch > 1` check, `idempotent_lifecycle`,
  kind filter, empty `reason`, multi-cleanup `seq`, and commit fault timer retention),
  plus one `aarch64` workspace pass when scheduled.
