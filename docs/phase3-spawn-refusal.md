# P3-21: refuse out-of-policy spawns

Status: approved by the Lead (#2622); the rulings are included below. The code and SPEC change follow as their own patch after P3-27.
Basis: ADR `.forge/adr/261212-104500-*.md` §1, task #2612, SPEC §13.5, §14.5 and §14.6 at d92b4dc.

## Summary

- New optional member `spawn_policy.out_of_policy`: `"refuse"` or `"propose"`. Absent means `refuse`, also when `spawn_policy` itself is absent.
- A refusal is the error `forbidden` with `data: {"reason": "spawn_refused", "reasons": [...], "next_available_at_ms"?}`.
- It creates nothing, counts nowhere and writes one audit event. The same `operation_id` is evaluated again, like every other refusal.
- Shadow applies the same limits, so it agrees with main. This needs the plugin to send `spawn_policy`, which it does not do today (see "What the plugin must do first").
- No store migration, no new method, no new crate.

## 1. The policy member

§14.5 table, new row:

| Member | Type | Meaning |
|---|---|---|
| `out_of_policy` | optional, `refuse` \| `propose` | What happens to an authorized spawn that has at least one reason. `refuse` (also when absent): `member.spawn` is refused with every reason. `propose`: the spawn becomes a proposal (§14.6) |

Replaces the two bullets after the table:

> - Absent `spawn_policy` means `auto_approve: false`, 6, 2, `[]`, no rate and `refuse`: every spawn is refused with `disabled` and `provider`.
> - With `out_of_policy: propose`, reasons only route between automatic admission and a proposal, and an approval overrides them. With `refuse`, any reason refuses the spawn. The §14.4 hard caps refuse even approvals.

The name does not use "limit", because `disabled` and `provider` are not limits. `auto_approve` keeps its name. With `refuse` it means "spawning is on", as `autoApprove` does on main.

## 2. The refusal

`member.spawn`, after the checks 1 to 3 of §14.6 (parent, free `member_id`, authorization):

> With `out_of_policy: refuse`, the kernel computes the reasons of §14.5. If there is any, the call gets `forbidden` / `spawn_refused` and checks 4 to 6 do not run. Otherwise checks 4 to 6 run as below.

The reasons come before the hard caps on purpose. `max_generated_members` ≤ 256 and `max_depth` ≤ 16, so every request that would hit those two caps already has the reason `count` or `depth`. The caller then sees all reasons, instead of only `depth_exceeded` or a `busy` that invites a retry. The membership cap of 512 and the intent caps still answer `busy`.

**Shape** (`error.json`, `forbidden_data`):

```json
{"code": "forbidden", "message": "…",
 "data": {"reason": "spawn_refused",
          "reasons": ["count", "rate"],
          "next_available_at_ms": 1765500000000}}
```

- `reasons`: 1 to 5 distinct values from `disabled`, `count`, `depth`, `provider`, `rate`, always in this order, which is main's order. Required with `spawn_refused`, not allowed with any other reason.
- `next_available_at_ms`: present only with the reason `rate` and `max_spawns` above 0. It is the first time at which the window has room again. Main returns the same value, and the plugin cannot compute it, because the spawn history is in the kernel.
- Limits and current counts are not repeated. The plugin reads them from `policy.get` and `lineage.get`.

**Why an error and not a result.**

| | Error (chosen) | Result `{"outcome": "refused"}` |
|---|---|---|
| Same `operation_id` later | Evaluated again against the current policy | Always the first answer, also after the human has raised the limit |
| Stored row | None | One per refusal |
| Fits existing rules | Yes: `not_granted`, `busy` and `member_exists` behave this way | A new kind of result that means "nothing happened" |

**The same `operation_id` again:**

| Earlier call | Policy now | Answer |
|---|---|---|
| Refused | Still refuses | Refused again, with the current reasons |
| Refused | Now allows it | Admitted. Safe, because the earlier call created nothing |
| Refused | `propose` | A proposal |
| Admitted or pending | Anything | The stored result, as today |

One consequence: a late duplicate of a refused request can be admitted after the policy has changed. The local socket never duplicates a request. A later network transport must not do so either. §14.6 gets this text:

> A refused spawn stores no operation: the same `operation_id` is evaluated again against the current policy. A transport MUST NOT deliver a request twice, because a late duplicate of a refused spawn could be admitted after the policy has changed.

**Effects.** No proposal, lineage member, intent, spawn-history row or operation row, and no change to `lineage_revision`. One audit event `member.spawn` (parent, `member_id`, `outcome refused`, all reasons, `policy_revision`) commits in its own transaction before the error is sent. If that write fails, the caller gets the store error, so a `spawn_refused` answer always has its audit event.

**Residual.** The audit log is never pruned, so an agent that repeats refused spawns adds one short row per call. Main's feed has the same property. There is no extra bound now; it belongs to the open decision on audit retention (#2622).

## 3. The proposal path

Unchanged with `out_of_policy: propose`: identical repeats, `proposal_exists`, the caps 64 and 8, the 24 h lifetime, `member.approve` and `member.reject`.

Stop All keeps `out_of_policy` and sets `auto_approve: false`. Later spawns are then refused with `disabled` (main's behaviour) or become proposals, as the policy says.

## 4. Pending proposals when the policy changes to refuse

§14.6, "Proposals", and §14.8, `policy.commit`:

> When the committed policy has `out_of_policy: refuse` (or no such member), every pending proposal of the Swarm becomes `superseded` in the same transaction.

Each one gets the existing audit event `member.proposal_superseded`. A later `member.approve` gets `conflict` / `proposal_closed`. At most 64 rows, and no change to the result shape.

They do not stay approvable for up to 24 h, because after the commit the human has been told that nothing waits for approval. A change from `refuse` to `propose` needs no action.

The switch is not affected. Begin toward native already supersedes proposals, and a native Swarm cannot get new ones.

## 5. Older versions and stored policies

- `out_of_policy` follows `spawn_policy`: optional in the schema of every version, enforced only for `kernel` Swarms, part of the policy digest. `member.spawn` exists only in 0.3, so no lower session ever sees `spawn_refused`.
- The kernel never writes the default into a policy. Stored policies and their digests stay byte-identical, and `policy.get` returns what was committed.
- A stored policy without the member now refuses. This is the intended change of the ADR. It affects only `kernel` Swarms, which exist only in test stores today.
- Proposals still pending in such a test store stay approvable until they expire (at most 24 h). There is no migration for them.
- An earlier 0.3 draft kernel rejects a policy that carries the member (`invalid_params`). The plugin can omit it, because absent means refuse.

## 6. Shadow

**Today.** For `spawn`, the evaluator checks only authorization and grants (`compare.rs`, `spawn`). Main answers an out-of-policy request with native `deny`, so every such request is a `mismatch` / `decision_differs` today. The plugin's policy projection (`server/shadow/policy.ts`, `policyProjection`) sends no `spawn_policy`, so the kernel could not apply the limits even if it wanted to.

**New evaluator.** Authorization first, as today; a denial there is final. Then:

1. The window's policy has no `spawn_policy`: `incomplete` / `spawn_policy_missing`. Treating it as "refuse" would report a false mismatch for every spawn that main allows.
2. `out_of_policy: propose`: today's decision (`allow`) stays, and so does the expected difference `manual_approval_pending`.
3. `new_member_id` is already a live generated child of the same parent: `incomplete` / `spawn_request_unknown`. Main re-opens the member only for an identical request and refuses any other content, and a `kernel` Swarm answers `member_exists`. The stage does not say which case it is. It gains no field for this (#2622).
4. Otherwise the kernel computes the reasons. Any reason: `deny`, with the first reason as cause. None: `allow`.

| Input | Source |
|---|---|
| Provider | The stage's `provider`; missing: `incomplete` |
| Depth | The kernel's own chain (window policy and simulated lineage), not the stage's `depth` |
| Count | Generated members in the window policy and the simulated lineage |
| Rate | The stage's `spawned_in_window`; missing while the policy has a rate: `incomplete` |

Count uses the kernel's rule, under which a member counts until it is terminated. Main counts members with a live session. If a session was archived without a termination, Shadow reports a mismatch. This stays visible, because it is a real difference that users would notice after the switch.

**SPEC §13.5.** `manual_approval_pending` stays in the closed set, so stored reports and `confirmed_differences` stay valid. Its text becomes:

> `manual_approval_pending`: `spawn`, native leaves the spawn pending for human approval (`queued`) and the kernel allows it. Only when the window's policy has `out_of_policy: propose`.

`COMPARATOR_VERSION` goes from `kernel-0.2.0/2` to `/3`; stored rows keep the version that judged them.

## 7. Vectors and tests

| File | Change |
|---|---|
| `shadow/generated-lineage-overlay`, `shadow/spawn-approval-capture-order`, `shadow/stage-flow-table-and-interior-missing` | The fixture policy gains a `spawn_policy` with `propose`. Expected results stay the same |
| `shadow/gap-idempotency-and-reporting`, `shadow/report-classification-provenance-and-bounds`, `shadow/trust-baseline-and-evidence` | None: they contain only report rows for `spawn` |
| Vectors in `authority/`, `intent/` and `member/` | None: no `member.spawn` in them expects a proposal, and seeded proposals stay valid |
| New `shadow/spawn-policy-refusal` | Each reason, several reasons, missing inputs, a repeat (`spawn_request_unknown`), authorization before limits |
| New `member/member-spawn-refused` | Each reason, all reasons in order, retry before and after a policy change, absent member, absent `spawn_policy`, nothing stored |
| `testkit/tests/lifecycle.rs` | `reasons_route_to_proposals_…` uses `propose`. After Stop All, the spawn is refused with `disabled` instead of `pending`. `spawning_below_depth_sixteen_…` uses `propose` to reach the hard cap |
| `server/tests/shadow.rs`, unit tests in `compare.rs` | Policies that expect `allow` gain a `spawn_policy` |

The verifier owns the vectors; the first row needs their agreement. The list comes from reading the files, not from a run.

## 8. What the plugin must do first

For integration-dev; not part of this change. Lead rulings #2622:

1. The projection sends main's effective values for all five settings, written out, because the defaults differ: main allows spawning with six providers, while an absent `spawn_policy` refuses everything. It leaves out `out_of_policy`, because absent means refuse.
2. Values above the kernel's bounds are never lowered silently. Main has no upper bound for `maxGeneratedMembers` and `maxDepth`; the kernel accepts at most 256 and 16. In Shadow, the projection then leaves `spawn_policy` out, so spawns show as `incomplete`. A switch to the kernel refuses before begin and names the setting and the bound.
3. The projection change goes into the plugin before a kernel with P3-21 is pinned. Today's kernel ignores the values in Shadow.
4. With the kernel change: map `spawn_refused` to main's `refused` answer, and regenerate the wire types, because `forbidden_data` gains two members.

## Decisions (Lead, #2622)

1. `out_of_policy` with `refuse` and `propose`; absent means `refuse`.
2. An error, not a stored result (§2).
3. Reasons before the hard caps in refuse mode (§2).
4. Pending proposals close in the commit that switches to refuse (§4).
5. `incomplete` / `spawn_policy_missing` for a window without `spawn_policy`, and counting until termination (§6).
6. Changed from the proposal: a repeat for a live member is `incomplete`, not `allow` (§6, rule 3).
