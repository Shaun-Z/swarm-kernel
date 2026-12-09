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
