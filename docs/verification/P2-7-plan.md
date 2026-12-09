# P2-7 verification plan — feed/status evaluators and window scope

Derived from SPEC §13 at `4561ff6` (P2-7 design, kernel-dev #495), the P2-2/P2-4 plans and
the P2-1 design. Written before the schema delta and vectors. P2-6 (live run) keeps
priority; this plan is the verification baseline once the schema is frozen.

## 1. Scope

P2-7 adds: an operator-supplied window `scope` (`project_ref`, `workspace_ref`); `feed` and
`status` outcome evaluators using that scope and the policy baseline; optional
`provider_counts` for status; `spawn_approval` capture-order pairing; and `shadow.stages`
`attempt_id`/`code` filters. It does not change the native path or any 0.1 behavior.

Acceptance: every new MUST has a vector or a Rust test; existing vectors stay unchanged
except the new fields; the schema/client suites are green; the P2-2 report is extended with
the P2-7 evidence.

## 2. Semantics to verify (from SPEC §13.3, §13.5, §13.6)

Window scope:
- `scope` is optional and operator-supplied with the same trust as the policy baseline;
  opaque `project_ref`/`workspace_ref`; returned in the window record.
- Feed/status use the window scope, not a plugin claim.
- Missing scope on the window → `incomplete` / `scope_baseline_missing`.
- Missing `project_ref` or `workspace_ref` on the stage → `incomplete` naming the missing
  reference.
- If a `reconnect` or `restore` with Workspace scope was recorded earlier in capture
  order (same run lower ordinal; otherwise earlier `observed_at`), feed/status →
  `incomplete` / `scope_changed` (the plugin must open a new window to rebaseline).
- Otherwise the kernel allows exactly when both references equal the window scope; a
  mismatch denies with `scope_mismatch`.
- A `member_id` not in the policy is denied with `unknown_member`.
- `rows`, `source`, wake and the plugin's own `placement` report are observed effects,
  never compared.

Status `provider_counts`:
- When the scope decision is allow and `provider_counts` is present:
  - provider set must equal the policy's `per_provider` keys together with the providers of
    policy members → `provider_set_differs`;
  - each `cap` must equal the policy cap → `cap_differs`;
  - `running` per provider must equal the policy members of that provider whose latest
    occupancy fact before the stage is busy and whose latest `session_bound` fact matches →
    `running_differs`;
  - if any member of a provider has no occupancy fact → `incomplete` / `facts_missing`,
    never a partial pairing.
- Without `provider_counts`, only the scope is paired and the stage is `incomplete` naming
  `provider_counts`.
- `queued` is an observed effect.

Spawn approval:
- A pending proposal counts only if its spawn was captured earlier (same run: lower
  ordinal; otherwise earlier `observed_at`); otherwise `incomplete` / `proposal_missing`.
- Once the spawn is earlier, the approval is evaluated normally (allow/match on the
  proposal identity).

Stages filters:
- `attempt_id` returns all stages of that attempt (both decisions, references; no stage
  `data`).
- `code` returns rows whose classification code or missing list contains it.

## 3. Vector plan (to serialize after the schema delta)

| Vector | Cases |
|---|---|
| `shadow-window-scope` | `shadow.window.open` with/without `scope`; the window record returns it; audit records it; missing `project_ref`/`workspace_ref` on a feed/status stage → incomplete naming it; no-scope window → `scope_baseline_missing`. |
| `shadow-feed-evaluator` | feed allow/match with matching scope; scope mismatch → deny/`scope_mismatch` + native allow → mismatch; unknown member → deny/`unknown_member`; `scope_changed` after a Workspace reconnect recorded earlier; a reconnect with Member scope does not trigger it; cross-run ordering (earlier `observed_at`); plugin `placement`/`rows`/`source` ignored. |
| `shadow-status-evaluator` | same scope cases; provider set exact/mismatch → `provider_set_differs`; cap exact/mismatch → `cap_differs`; running exact/mismatch → `running_differs` (latest occupancy busy + matching session_bound only); a member provider with no occupancy fact → incomplete/`facts_missing` (no partial); absent `provider_counts` → incomplete/`provider_counts`; `queued` ignored. |
| `shadow-spawn-approval-order` | approval before its spawn → incomplete/`proposal_missing`; approval after the spawn (same run lower ordinal) → evaluated; a later `observed_at` across runs; a spawn in a different window does not count. |
| `shadow-stages-filters` | `attempt_id` returns every stage of the attempt and no others; `code` matches a classification code and a missing-list entry; combined with operation/stage/classification; page/limit/cursor still apply; stage `data` absent from the result. |
| `shadow-report-scope-codes` | report aggregates count the new codes (`scope_baseline_missing`, `scope_changed`, `scope_mismatch`, `unknown_member`, `provider_set_differs`, `cap_differs`, `running_differs`, `facts_missing`, `provider_counts`, `proposal_missing`) in `by_code`/`missing`; `recorded_only`/no_evidence unaffected; full 32-row table. |

Vectors are kernel-only and follow the existing `vectors/shadow/README.md` conventions
(fixture policy/committer, per-step clock, ID/cursor binding, row subsets, `input_notes`).
The schema must carry `scope` in `shadow.window.open.params`/`window_record`,
`provider_counts` in the status stage data, and `attempt_id`/`code` in
`shadow.stages.params`; the exact shapes are kernel-dev's delta and will be reviewed before
serialization.

## 4. Schema pass

When the delta lands: verify the `shadow.json` hash, the `x-methods`/`x-since` keywords,
the new `$defs`/fields, strict ajv compilation, and `tests/kernel-client` (schema count and
239/4 client baseline) before writing vectors. A schema field that contradicts the SPEC
goes to the Lead.

## 5. Evidence

- Schema/client suite output and hashes.
- Vector run (both stores once kernel-dev's adapter supports the new shapes) with the
  per-vector pass/defer reasons.
- Rust tests for the feed/status evaluators, scope ordering, provider counts and stages
  filters.
- A P2-7 section appended to `P2-2.md` (or this file) with the commands, platform and
  residual gaps.

## 6. Out of scope

The P2-4 plugin changes and the live P2-6 run (separate evidence), multi-device, and any
change to the 0.1 path.

## 7. Verifier evidence (independent, after the HANDOFF_TO_TEST)

Environment: Linux aarch64 (Raspberry Pi kernel), rustc/cargo 1.100.1, Node v26.14.0.
Working tree: kernel-dev's P2-7 package plus the verifier-owned vector/adapter changes below;
no production code changed by the verifier.

### Schema

- `kernel/protocol/schema/shadow.json` sha256
  `c13419e8b660220f3e76ed000baeb0eadc5a831fb5d9673ae0477053f6fcc35d` (the addendum over
  `b8fb87f4`, with `stage.drain.prior_state` required per SPEC `1cccfe9`/`a3d3ac2`); the
  changes are additive: the comparator-version pattern at both occurrences,
  `scope`/`window_scope`/`provider_counts`, the `shadow.stages` `attempt_id`/`code`
  filters, and required `stage.drain.prior_state` (`queued|sending`).
- `tests/kernel-client` (schema part): **161 passed**; `tests/kernel-client` full:
  **245 passed / 4 skipped**.

### Vectors

Verifier-owned additions/fixes (test-only):

- `vectors/shadow/drain-cap-and-prior-state.json` — six cases: running at the cap (allow),
  awaiting_permission at the cap (allow), initializing at the cap (queued/cap), a `sending`
  retry at the cap (allow after authorization, no cap/FIFO), a later-ordinal idle fact whose
  `observed_at` is earlier than the running fact (ordinal wins → queued/cap), and an
  occupancy fact of a replaced agent (not in the run → queued/cap).
- `vectors/driver/lease-provider-cap-run-and-hold.json` — running and awaiting_permission
  bypass the cap; initializing counts itself and is blocked until idle; a `handed_off` hold
  counts toward the cap without bypassing it until a running report, and a second delivery
  to the same idle recipient waits in the same call.
- `vectors/shadow/status-provider-counts.json` — adds a live-bound member outside the
  window policy (`dave`) to assert `incomplete`/`policy_stale` (SPEC `a3d3ac2`), and a
  third window where only `alice` (codex) is live: the live-only provider set `{codex}`
  pairs (`match`), while adding `claude` with no live claude member is
  `provider_set_differs`. The earlier `status_provider_set` case covers a live member's
  provider missing from the report.
- The adapter gains only the mapping for the new driver vector; `prior_state` was added to
  every generated drain observation, and the no-scope feed expectation remains
  `scope_baseline_missing`. `vectors/shadow/README.md` records that `input.requires` is
  informational, not a skip.

Run (both stores in one invocation): `cargo test -p swarm-kernel-testkit --test vectors --
--nocapture` → **148 total, 123 passed, 0 failed, 25 deferred** for memory and SQLite.
The 3 shadow deferrals are `gap-idempotency-and-reporting`, `submit-reasons-and-limits`
(transport queue-share) and `observer-principal` (preauth/transport); both stores match.

### Delta pass (#583 B1/T1)

- **B1, `cap_differs` both directions**: `status_cap_missing` (codex has policy cap 8, the
  native counts omit `cap`) and `status_cap_uncapped` (claude is uncapped, native reports
  cap 2) both classify `mismatch`/`cap_differs`; both stores. The earlier
  `status_cap` still covers a wrong cap value, and `status_match` covers an uncapped
  provider with no cap. The comparator now compares `Option` on both sides, so a missing
  policy cap cannot pair as a false match.
- **B2, a running recipient bypasses FIFO too**: `drain_running_after_blocked` submits a
  running recipient at the cap with `position: 2` after an earlier blocked item; native
  allows and the kernel must allow (`match`). `drain_idle_after_blocked` submits an idle
  recipient under the cap (1 of 3) at `position: 2`; native queues (`block: fifo`) and the
  kernel queues/fifo (`match`). The comparator returns early on `bound_in_run == Some(true)`,
  so neither the cap nor the FIFO check applies; the idle path is unchanged. Both pass on
  both stores.
- **T1, merged placed-member bound**: `placed_members` applies the 1024 bound after merging
  the store listing, this submission's pending facts and the latest snapshot; past it the
  status stage is `incomplete[facts_missing]`, never a partial set. Verified by the new
  server test `a_status_beyond_the_placed_member_bound_is_incomplete_not_partially_paired`
  (1023 placed → match; the 1024th in the same submission → incomplete; 1024 stored →
  incomplete) and by code review; shadow suite now 50.
- `N1` was not taken; drain behaviour is unchanged, so the drain vectors still apply.
- Re-run after the B2 delta: vectors **148/123/0/25** both stores (the new case is inside
  the existing `shadow-drain-cap-and-prior-state` vector); `--test shadow` **50**;
  `--test service` **54**; `cargo fmt --all --check` clean. The schema is unchanged
  (`c13419e8`), so the client suite was not re-run; the prior result (245/4) stands.

### Rust suites

- `cargo test -p swarm-kernel-server --test shadow`: **48 passed**.
- `cargo test -p swarm-kernel-server --test service`: **54 passed** (includes the three
  lease regressions `only_a_recipient_reported_in_a_run_bypasses_the_cap`,
  `a_handoff_hold_counts_toward_the_cap_without_bypassing_it`,
  `facts_of_one_run_are_ordered_by_ordinal_not_observed_at`).
- `cargo fmt --all --check`: clean. `cargo clippy -p swarm-kernel-testkit --all-targets --
  -D warnings`: clean.
- The current tree also carries the plugin-side P2-8 work; this evidence covers the kernel
  package and its vectors only.

### Acceptance coverage

The five `f5aedfd`/`#543` drain fixtures map to the two vectors above: idle allowed and
idle cap-blocked (driver `lease-provider-cap-*`), running/awaiting_permission allowed at the
cap, initializing cap-blocked, and a `sending` retry allowed at the cap (drain vector); no
fixture expects `recipient_busy`, which the kernel no longer produces. Feed/status scope,
provider counts, spawn-approval order and stages filters remain green in
`feed-status-scope-and-feed`, `status-provider-counts`, `spawn-approval-capture-order` and
`stages-attempt-and-code-filters`.

### Residual gaps and risks

- Live evidence is P2-9 with this kernel; no live run was made for P2-7.
- The `a3d3ac2`/`#571` live-session provider set is verified at the evaluator: live-only
  set matches, a non-live extra provider is `provider_set_differs`, a foreign live member
  is `incomplete`/`policy_stale`, on both stores. The remaining part of risk 1 is native:
  the plugin builds its count provider set from live swarm sessions plus `perProvider`
  keys, so a live policy member absent from those inputs could still cause a spurious
  `provider_set_differs` (a false mismatch, never a false match). P2-8 native-equivalence
  and P2-9 live.
- `scope_changed` is raised for a Workspace reconnect/restore at any stage and with any
  native outcome. The Lead accepted this as conservative (incomplete, never a false match)
  and a known limitation to refine from P2-9 evidence.
- The `fact_members`/merged listing limit (1024, then `incomplete`/`facts_missing`) is
  covered by `a_status_beyond_the_placed_member_bound_is_incomplete_not_partially_paired`
  (pending and stored cases); no vector inserts 1025 members. Server tests cover the
  live-only, extra-provider and foreign-live behaviour on both stores.
- Parser hardening (`captures[].run_id`, `by_code`) is plugin-side and verified in P2-8.
