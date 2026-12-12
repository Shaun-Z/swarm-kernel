# P3-21 verification plan — out-of-policy spawns are refused by default

Status: **plan only** (2026-12-12), from Lead #2622/#2628 and
`kernel/docs/phase3-spawn-refusal.md` (approved). Code comes after P3-26/P3-27;
one full kernel gate with P3-27, P3-28 and P3-20, plus the plugin patch P3-21a
and the regenerated wire types.

## 0. Scope

The evaluator computes the reasons of §14.5 after authorization and before the
hard caps. `out_of_policy` absent means `refuse`: any reason refuses the spawn
with every reason. `propose` routes an out-of-policy spawn to a proposal; an
approval overrides the reasons, but the §14.4 hard caps still refuse an
approval. Stop All keeps `out_of_policy` and sets `auto_approve: false`.

## 1. The refusal

- Each single reason (`disabled`, `count`, `depth`, `provider`, `rate`) and
  several, always in that order, no duplicates.
- The rate window matches main: an admission leaves the window when it is
  exactly `window_minutes` old. Test one millisecond before and exactly at the
  boundary, for `refuse` and for `propose` (the window change applies to both),
  and that a retry at `next_available_at_ms` is admitted.
- The error is `forbidden` with `data.reason: "spawn_refused"` and
  `data.reasons`; `next_available_at_ms` is present **only** with `rate` and
  `max_spawns > 0`, and is the first time the window has room again. It is
  absent for every other case.
- Authorization first: an unauthorized parent gets its own refusal, not a
  reason list.
- Checks 4 to 6 do not run with `refuse`; the hard caps are still reasons.
- `propose`: out-of-policy becomes a proposal under the existing rules
  (identical repeat, `proposal_exists`, caps 64/8, 24 h); in-policy admits.
- No operation is stored. The same `operation_id` is evaluated again: refused
  again (current reasons), admitted after the policy allows, a proposal after
  `propose`, or the stored result once admitted/pending.
- One audit `member.spawn` (parent, member, outcome refused, all reasons,
  `policy_revision`) commits before the error; a failed audit write returns the
  store error. No proposal, lineage member, intent, spawn-history or operation
  row; `lineage_revision` unchanged.

## 2. Proposals and stored policies

- A `policy.commit` with `out_of_policy: refuse` supersedes every pending
  proposal in the same transaction, each audited; a later `member.approve` is
  `conflict` / `proposal_closed`. At most 64; the result shape is unchanged.
- A stored policy without the member now refuses; the stored text and digests
  stay byte-identical and `policy.get` returns what was committed. Pending
  proposals in an old store stay approvable until their 24 h expiry; no
  migration.
- A lower-version kernel rejects the member (`invalid_params`); the plugin may
  omit it.

## 3. Shadow

- Authorization denial is final.
- No `spawn_policy`: `incomplete` / `spawn_policy_missing` (never a false
  mismatch for a spawn main allows). The **recorded decision stays `allow`**, so
  the simulated lineage keeps the member; check both, and one later stage that
  depends on that member.
- `propose`: the old decision `allow` and the expected difference
  `manual_approval_pending` stay.
- `new_member_id` is already a live generated child of the same parent:
  `incomplete` / `spawn_request_unknown`. This is reachable only with `refuse`,
  because `propose` returns first.
- Missing `provider`: `incomplete`; missing `spawned_in_window` while the policy
  has a rate: `incomplete`. Otherwise reasons deny with the first cause, and no
  reason allows.
- The count rule (counts until terminated) differs from main's live-session
  count; a session archived without a termination stays a visible mismatch.

## 4. Vectors and fixtures

- The three shadow fixtures gain `spawn_policy: {out_of_policy: "propose"}`
  (`generated-lineage-overlay`, `spawn-approval-capture-order`,
  `stage-flow-table-and-interior-missing`); their results stay the same because
  `propose` short-circuits before the reason evaluation. The other three shadow
  vectors are untouched.
- New `shadow/spawn-policy-refusal`: each reason, several in order, missing
  inputs (no `spawn_policy`, missing `provider`, missing rate window), the
  repeat-live `incomplete`, and authorization before limits.
- New `member/member-spawn-refused`: each reason, all reasons in order, the
  `next_available_at_ms` boundary, no operation (`operation.lookup` absent), the
  same `operation_id` before/after a policy change, absent member, absent
  `spawn_policy`, the audit event.
- The plugin's shadow projection (`server/shadow/policy.ts`) sends
  `spawn_policy`; without it the kernel reports `spawn_policy_missing` for every
  vector.

## 5. Evidence

Kernel fmt, clippy and workspace tests on both stores; the changed lifecycle
tests (`reasons_route_to_proposals…` use `propose`; after Stop All the spawn is
refused with `disabled`); the server shadow unit tests gain `spawn_policy` where
they expect `allow`. Old code fails the new tests. Mutations: the reason order,
the timestamp condition, the rate boundary, the `propose` short-circuit, the
pending-proposal supersede, and each shadow `incomplete` branch.

**Schema surface to check.** There are schema changes: an optional
`out_of_policy` in `policy.json`; a second form of `forbidden_data` in
`error.json`; the runner directive `error_data`; and `COMPARATOR_VERSION`
becomes `kernel-0.2.0/3`. Verify the schemas against the Rust encoder and the
plugin's regenerated types, including the negative cases: `reasons` out of order,
duplicate or unknown, and `next_available_at_ms` without `rate` (rejected). No
protocol version change; the wire shapes are additive.

## 6. Verdict

Passed when every reason and shape matches, no operation is stored and the same
`operation_id` is re-evaluated, only `rate` with `max_spawns > 0` carries the
timestamp, the rate boundary is exact, proposals and pending proposals follow the
policy changes, stored policies refuse, Shadow returns the documented
`incomplete`/`allow`/`deny` with the recorded decision and lineage intact and
the three fixtures unchanged, both new vectors pass, the schemas accept exactly
the new forms, and the plugin sends the policy.
