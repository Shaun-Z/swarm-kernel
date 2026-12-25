# Phase 3 member lifecycle: design draft

Status: draft from `kernel-dev` for the Lead (#904). Design only; no code, schema or SPEC change yet. The Lead folds it into the phase-3 ADR and SPEC.

Inputs: CHALLENGE #900 and the rulings #901, #902 and #904. In short:

- Generated members get a kernel-owned lifecycle with its own persisted lineage and revision.
- Grants live on the member (`MemberOrigin::Generated { parent, grants }`) and are narrowed along the chain.
- `spawn_policy` becomes part of the committed policy, and the kernel enforces it.
- Proposal IDs are kernel-assigned, and approval binds to the stored proposal digest.
- `operation_id` is required on every mutation.
- Lineage records reserve `origin_node`.

The kernel decides and records; the plugin, as the authenticated Driver, performs the native effects (creating and archiving Paseo sessions). Where the two can diverge, the kernel's record wins and the divergence is visible.

## 1. Model

### 1.1 Lineage members

A lineage member is a generated member that is not in the human-reviewed policy:

| Field | Meaning |
|---|---|
| `member_id` | Same pattern as policy members. Unique per Swarm among non-terminated members of the policy and the lineage |
| `generation` | 1 for the first lineage record of this `member_id` in the Swarm, then +1 for each later one of the same member (a switch import, SPEC §14.4) |
| `parent_member_id` | A policy member or a non-terminated lineage member when admitted |
| `grants` | The requested grants, at most 32, in policy grant wire format. Authorization narrows them along the chain each time (§4.1) |
| `provider` | Provider ID; counts toward `spawn_policy` and `concurrency` |
| `depth` | 1 + parent depth. Configured members have depth 0. Derived and stored; never taken from the wire |
| `state` | `admitted` → `active` → `terminated` |
| `origin_node` | The node that owns the record. Always this node in phase 3 (reserved for multi-device) |
| `admitted_at`, `activated_at`, `terminated_at`, `terminated_reason`, `terminated_by` | Audit fields |

State rules:

- **`admitted`.** The kernel allowed the member (automatic spawn or approval). It counts toward caps and may bind a session. It cannot send or receive messages until it is `active` (§4.2).
- **`active`.** The first `session.bind` has succeeded.
- **`terminated`.** Final. It frees its cap slot. `session.bind`, sends and leases for it fail. Since ADR 261222-212328 no spawn gets a used `member_id`; only a `policy.commit` brings the same member back (SPEC §14.3).
- **Admission deadline.** An `admitted` member not bound within the deadline (default 15 minutes, configurable) becomes `terminated` with reason `never_bound`. This happens on the kernel tick, with an audit event. It covers a native creation that failed after the kernel admitted the member.

### 1.2 Lineage revision

- **Counter.** `lineage_revision` is a per (Swarm, node) counter, raised by every transaction that changes lineage state: admit, activate, terminate or expire.
- **Independence.** It is separate from `policy_revision`. An automatic spawn never touches the gated policy (#901).
- **Effective authorization state.** It is (`policy_revision`, `lineage_revision`). Both appear in audit events and in `lineage.get`.

### 1.3 Spawn proposals

A spawn that `spawn_policy` routes to manual approval is stored as a proposal:

| Field | Meaning |
|---|---|
| `proposal_id` | `prop_` + base32 of 128 random bits, kernel-assigned |
| `parent_member_id`, `member_id`, `provider`, `grants`, `depth` | As in the request; depth is derived |
| `request_digest` | SHA-256 of the plugin's full spawn request (prompt, Role display data, launch snapshot), supplied by the Driver. The kernel never interprets it; it binds the human's approval to what the plugin will launch |
| `reasons` | Non-empty: `disabled`, `count`, `depth`, `provider`, `rate` (the plugin's `SpawnPolicyReasonSchema`) |
| `proposal_digest` | SHA-256 over the canonical JSON of every field above plus `swarm_id`, computed by the kernel. `member.approve` must quote it |
| `state` | `pending` → `approved` / `rejected` / `expired` / `superseded` |
| `created_at`, `expires_at`, `decided_at`, `decided_by`, `decision_auth_method` | Audit fields |

Proposal rules:

- **Expiry.** A pending proposal expires after 24 hours by default (configurable, at most 7 days), on the tick.
- **Superseding.** A proposal is `superseded` when its `member_id` is admitted by another path, or when its parent is terminated.
- **Caps, required by SPEC §8 (the intent-table rule).** At most 64 pending proposals per Swarm and 8 per parent member; beyond that, `busy`. Decided proposals are kept under retention, like messages.

### 1.4 Spawn history

- **Purpose.** The rate limit counts automatic admissions in a sliding window of `spawn_policy.rate.window_minutes`.
- **Storage.** The kernel keeps `(swarm, admitted_at, member_id)` rows for automatic admissions only, matching the plugin's `rateUsed`.
- **Pruning.** Rows older than the largest allowed window (1,440 minutes) are pruned on the tick. The table is bounded by `max_spawns` ≤ 1,000 per window.
- **Clock.** The kernel's wall clock. A backward clock step can at most re-allow spawns already counted; it is documented, not defended (R1 needs no clock control).

## 2. Policy addition: `spawn_policy`

This adds an optional member to `policy.json` `policy`. It is part of the policy digest and changes only through the gated `policy.commit` (#901).

```json
"spawn_policy": {
  "auto_approve": false,
  "max_generated_members": 6,
  "max_depth": 2,
  "allowed_providers": [],
  "rate": { "window_minutes": 60, "max_spawns": 10 }
}
```

| Member | Type | Bounds | Meaning |
|---|---|---|---|
| `auto_approve` | boolean | required | `false` routes every authorized spawn to a proposal (`disabled`) |
| `max_generated_members` | integer | 0–256, required | Non-terminated lineage members (`admitted` + `active`) |
| `max_depth` | integer | 0–16, required | A spawn whose child depth would exceed it gets the `depth` reason |
| `allowed_providers` | array of provider IDs | 0–64 items, unique, required | Providers eligible for automatic spawns |
| `rate` | object | optional | `window_minutes` 1–1,440 and `max_spawns` 0–1,000 |

Policy-level rules:

- **Absent `spawn_policy`.** Equivalent to `auto_approve: false` with the plugin's defaults (6, 2, `[]`, no rate). Every spawn becomes a proposal, which is the fail-closed reading.
- **Reasons route; they never deny.** As in `spawnPolicyReasons`, the reasons decide only between automatic admission and a proposal. A manual approval overrides them.
- **Hard limits.** No spawn policy can exceed the lineage cap of 256 non-terminated members per Swarm, or 512 policy and lineage members together (§5.1). These refuse even an approval, with `busy`.
- **Generated members in the policy.** On a `kernel_primary` Swarm, `policy.commit` refuses members with `parent_member_id` (`invalid_params`). Generated members live only in the lineage, and the P2-15 baseline members move there at the switch (§6). On `off` and `shadow` Swarms the field stays accepted, as today.

## 3. Wire shapes

All methods are protocol-version gated (phase-3 revision). All mutations take `operation_id` with SPEC §7.1 semantics, scoped per (principal, method, `operation_id`). `session_ref` is the `from` form of `message.send`, `{session_id, epoch}`, attested by the calling Driver.

### 3.1 `member.spawn` (Driver, attesting the parent's session)

```json
{ "swarm_id": "swarm_…", "parent": {"session_id": "sess_…", "epoch": 3},
  "member_id": "researcher-2", "provider": "codex",
  "grants": [{"capability": "team.message", "scope": "*"}],
  "request_digest": "sha256:…", "operation_id": "…" }
```

Result:

- **Automatic admission:** `{"outcome": "admitted", "member": <lineage member view>, "lineage_revision": n}`.
- **Proposal:** `{"outcome": "pending", "proposal": <proposal view>}`.

Check order, all in one transaction:

1. **Parent session.** The `parent` session is current and belongs to a policy member or an `active` lineage member. Otherwise `forbidden`, reason `not_live`.
2. **`member_id`.** It is not a policy member and not a non-terminated lineage member. Otherwise `conflict`, reason `member_exists`.
3. **Authorization.** `MemberSpawn` with the requested grants against policy ∪ lineage: every chain link is live and grants `swarm.spawn`, and each requested grant fits every chain link. Otherwise `forbidden`, reason `not_granted`, `delegation_exceeds` or `invalid_chain`.
4. **Existing proposal.** An identical pending proposal (same parent, `member_id`, `provider`, grants and `request_digest`) is returned as `pending` without a new row; this is the plugin's `findPendingSpawns` behaviour. A pending proposal for the same `member_id` with different content gets `conflict`, reason `proposal_exists`.
5. **Hard limits** (§5.1): `busy`.
6. **Routing.** `spawn_policy` reasons from the kernel's own state: count = non-terminated lineage members; depth = parent depth + 1; provider; rate from the spawn history. No reasons → admit (state `admitted`, spawn-history row). Otherwise → a proposal, subject to the proposal caps (`busy`).

Every outcome writes an audit event: parent, `member_id`, outcome, reasons, `lineage_revision`.

### 3.2 `member.approve` (Operator; passphrase-gated on `kernel_primary`)

```json
{ "swarm_id": "swarm_…", "proposal_id": "prop_…", "proposal_digest": "sha256:…", "operation_id": "…" }
```

Result: `{"member": <lineage member view>, "lineage_revision": n}`.

Check order:

1. **Proposal state.** The proposal exists in this Swarm and is `pending`. An unknown proposal → `not_found`. An `expired`, `superseded` or `rejected` one → `conflict`, reason `proposal_closed`.
2. **Digest.** `proposal_digest` equals the stored digest. Otherwise `conflict`, reason `digest_differs`.
3. **Re-authorization against current state.** The parent is still a policy member or an `active` lineage member with a live chain, and `MemberSpawn` with the stored grants is still allowed. Otherwise `forbidden`, with the §3.1 reasons. This matches the plugin's `checkSpawn` at approval.
4. **Uniqueness.** `member_id` is still free. Otherwise the proposal becomes `superseded` and the call gets `conflict`, reason `member_exists`.
5. **Hard limits:** `busy`. `spawn_policy` reasons do not apply.
6. **Admission.** Admit the member as `admitted`, and set the proposal to `approved` with `decided_by` and the auth method. No spawn-history row is written, matching the plugin, where manual approvals don't count toward the rate.

Gating: with phase-3 gating active, a missing grant gets `forbidden`, reason `approval_required` (P3-0a ruling 3). The grant digest covers this request, including `proposal_digest`. Per-provider acknowledgements (Codex, Pi, agy) stay a plugin UI step before the approval request.

### 3.3 `member.reject` (Operator; not gated)

```json
{ "swarm_id": "swarm_…", "proposal_id": "prop_…", "operation_id": "…" }
```

Result: `{"proposal": <proposal view>}`.

- **State.** `pending` → `rejected`. A closed proposal gets `conflict`, reason `proposal_closed`.
- **Why it is not gated.** Rejecting removes authority and never grants it. The Lead may still choose to gate it for symmetry.

### 3.4 `member.terminate`

There are two principal forms:

- **Driver, attesting the actor's session:** `scope: "one"`.
- **Operator:** `scope: "remove"` or `"stop_all"`, with the Operator token alone (ADR 261212-193000 §3; earlier drafts gated them).

```json
{ "swarm_id": "swarm_…", "actor": {"session_id": "sess_…", "epoch": 3},
  "scope": "one", "target_member_id": "researcher-2", "operation_id": "…" }
```

`actor` is present only in the Driver form. `target_member_id` is absent only for `stop_all`.

Result: `{"terminated": [{"member_id", "generation"}], "lineage_revision": n}`.

- At most 256 entries, the lineage cap, so the result is never truncated.
- Entries are ordered deepest first, the plugin's archive order.

Check order:

1. **Actor (`one` only).** The actor session is current. Otherwise `forbidden`, reason `not_live`.
2. **Target.**
   - It must be a non-terminated lineage member. A configured member gets `forbidden`, reason `configured_target`.
   - An unknown or terminated `member_id` gets `not_found`. This is the phase-3 target-liveness rule (#829).
   - The actor cannot target itself: `invalid_params`, reason `self_target`.
3. **Authorization (`one`).** `MemberTerminate` against policy ∪ lineage. The Orchestrator may terminate any lineage member; another actor needs `swarm.spawn` along its chain and must be an ancestor of the target. Otherwise `forbidden`, reason `not_granted` or `not_ancestor`.
4. **Effect, in one transaction.**
   - The target and every non-terminated lineage descendant are terminated. For `stop_all`, every non-terminated lineage member.
   - Reasons: `terminated` (`one`), `removed` (`remove`), `stop_all`, and `ancestor_terminated` for descendants.
   - The deliveries change as §4.3 describes.
   - Pending proposals whose parent is terminated become `superseded`.
   - One audit event per terminated member, and one for the call.

The plugin archives the native sessions after the kernel's reply. An archive failure does not undo the termination. The kernel has already revoked the sessions, so a surviving native session can neither bind nor exchange messages through the kernel. Native `send_agent_prompt` remains a bypass (T2/T3).

### 3.5 Reads (Operator and Driver; not gated)

```text
lineage.get       { swarm_id }
                  → { lineage_revision, policy_revision,
                      members: [<lineage member view>] }   // non-terminated only, at most 256
member.proposals  { swarm_id, state?, cursor?, limit? }
                  → { proposals: [<proposal view>], next_cursor? }   // newest first, as message.list
```

- **Lineage member view:** `member_id`, `generation`, `parent_member_id`, `provider`, `grants`, `depth`, `state`, `admitted_at`, `activated_at?`.
- **Proposal view:** every §1.3 field.
- **No secrets.** Neither view carries secrets or the plugin's prompt text: `request_digest` only.
- **Who reads.** Both the Driver (recovery after a restart, rendering) and the Operator (the approval UI) read them.
- **Passphrase gating.** The Lead's read-grant list (#761) names only shadow reports, so these stay ungated. Gating them would block member rendering.

### 3.6 Error summary

| Code | `data.reason` values (new) |
|---|---|
| `forbidden` | `not_live`, `not_granted`, `delegation_exceeds`, `invalid_chain`, `not_ancestor`, `configured_target`, `approval_required` |
| `conflict` | `member_exists`, `proposal_exists`, `proposal_closed`, `digest_differs`; plus the §7.1 `operation_id` conflict |
| `not_found` | Unknown Swarm (indistinguishable as today), proposal or target |
| `busy` | Proposal caps, lineage cap; `data.retry_after_ms` |
| `invalid_params` | Schema; `self_target`; `parent_member_id` in a `kernel_primary` `policy.commit` |

Every `data.reason` is a closed enum in the schema. Following the SPEC `forbidden` rule, no reason reveals another Swarm's resources.

## 4. Interactions

### 4.1 Authorization model (core)

- **Member origin.** `MemberOrigin::Generated { parent, grants }`. A lineage member's own grants are its `grants`.
- **Narrowing.** Each chain link narrows them: a configured link through its Role's grants (#904 ruling 1), a generated link through its own `grants`.
- **Effective policy.** `authorize` takes policy ∪ non-terminated lineage as one validated snapshot. The `Policy::new` checks still apply: unique IDs, a known parent, no cycles.
- **No Roles minted.** The reviewed policy never gains synthetic Roles.
- **Liveness.** It comes only from the current session epochs (`session.bind`), never from shadow facts (#901 item 3).
- **Recipient liveness** (#829 follow-up). `message.send` requires `to` to be a policy member or an `active` lineage member. A recipient without a current session can still receive queued messages, which wait for a lease, as today. An `admitted` or `terminated` recipient gets `not_found`.

### 4.2 `session.bind`

- **Who can bind.** A member of the current policy or a non-terminated lineage member. A terminated or unknown member gets `not_found`.
- **Activation.** The first bind of an `admitted` member moves it to `active` and raises `lineage_revision`, in the same transaction as the epoch.
- **Race with terminate.** `session.bind` and `member.terminate` are serialized by the store's single writer. Each transaction re-reads the member state: a bind after a terminate gets `not_found`; a terminate after a bind revokes the new epoch.
- **Sending and receiving.** An `admitted` member can be bound but cannot be a sender or recipient until it is `active`. Activation happens on its first bind, so in practice this only closes the window before the first bind.

### 4.3 Deliveries on termination

In the same transaction as the termination, for every delivery whose sender or recipient is terminated:

| State | Result |
|---|---|
| `queued` | `expired` (`uncertain` when `outcome_unknown`), reason `member_terminated` in the audit event: the SPEC §8 authorization-loss rule; never `failed` (Lead ruling #1189) |
| `dispatching` (leased) | `uncertain`, following the SPEC §8 rule. A later `driver.report` follows the terminal rule; an operator `delivery.resolve` settles it |
| `uncertain` | Unchanged; `delivery.resolve` settles it |
| Terminal states | Unchanged |

Each changed delivery writes one audit event. A large cascade writes one summary event per member with counts, which bounds audit growth. Queue-limit counters are released accordingly.

### 4.4 `policy.commit`

- **Removed parent.** A new policy that removes a configured member with non-terminated lineage descendants terminates those descendants in the same transaction, with reason `parent_removed` and audit events.
- **Narrowed grants.** These take effect at the next authorization through chain narrowing. No lineage rewrite is needed.
- **Generated members in the policy.** `parent_member_id` is refused on `kernel_primary` Swarms (§2).

### 4.5 Passphrase gating (actor vs Operator)

| Method | Principal | Gated on `kernel_primary` |
|---|---|---|
| `member.spawn` | Driver, attesting the parent | No: an actor operation, bounded by grants and `spawn_policy` |
| `member.approve` | Operator | Yes: the Lead's recommendation, pending the human's decision (#901) |
| `member.reject` | Operator | No (§3.3) |
| `member.terminate` `one` | Driver, attesting the actor | No |
| `member.terminate` `remove`, `stop_all` | Operator | No: they only take authority away (ADR 261212-193000 §3) |
| `lineage.get`, `member.proposals` | Operator, Driver | No |

- **Audit.** Each gated call records `auth_method` and `grant_id`. An operator's `member.terminate` records `auth_method: token`. The policy revision that `stop_all` writes keeps the committer of the revision it replaces, so it never makes an untrusted baseline trusted.
- **`off` and `shadow` Swarms.** These methods are not used; the native path decides. Whether the methods are callable before the switch is a Lead decision (§7).

## 5. Store

### 5.1 Schema (migration V6, after shadow V5)

```sql
CREATE TABLE lineage_members (
    swarm_id TEXT NOT NULL,
    member_id TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK (generation >= 1),
    parent_member_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    grants BLOB NOT NULL,              -- canonical JSON grant list, at most 32
    depth INTEGER NOT NULL CHECK (depth >= 1),
    state TEXT NOT NULL CHECK (state IN ('admitted', 'active', 'terminated')),
    origin_node TEXT NOT NULL,
    admitted_at INTEGER NOT NULL,
    activated_at INTEGER,
    terminated_at INTEGER,
    terminated_reason TEXT,
    terminated_by TEXT,
    PRIMARY KEY (swarm_id, member_id, generation)
) STRICT;
CREATE UNIQUE INDEX lineage_live_member
    ON lineage_members (swarm_id, member_id) WHERE state <> 'terminated';
CREATE INDEX lineage_by_parent
    ON lineage_members (swarm_id, parent_member_id) WHERE state <> 'terminated';

CREATE TABLE lineage_revisions (
    swarm_id TEXT NOT NULL,
    origin_node TEXT NOT NULL,
    revision INTEGER NOT NULL,
    PRIMARY KEY (swarm_id, origin_node)
) STRICT;

CREATE TABLE spawn_proposals (
    swarm_id TEXT NOT NULL,
    proposal_id TEXT NOT NULL PRIMARY KEY,
    parent_member_id TEXT NOT NULL,
    member_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    grants BLOB NOT NULL,
    depth INTEGER NOT NULL,
    request_digest TEXT NOT NULL,
    proposal_digest TEXT NOT NULL,
    reasons TEXT NOT NULL,             -- canonical JSON array
    state TEXT NOT NULL CHECK (state IN ('pending', 'approved', 'rejected', 'expired', 'superseded')),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    decided_at INTEGER,
    decided_by TEXT,
    decision_auth_method TEXT
) STRICT;
CREATE INDEX spawn_proposals_pending
    ON spawn_proposals (swarm_id, state, created_at);

CREATE TABLE spawn_history (
    swarm_id TEXT NOT NULL,
    admitted_at INTEGER NOT NULL,
    member_id TEXT NOT NULL
) STRICT;
CREATE INDEX spawn_history_by_time ON spawn_history (swarm_id, admitted_at);
```

Caps:

| Limit | Value | Over the limit |
|---|---|---|
| Non-terminated lineage members per Swarm | 256 | `busy` |
| Policy + lineage members per Swarm | 512 | `busy` |
| Pending proposals per Swarm / per parent | 64 / 8 | `busy` |
| Proposal lifetime | 24 h (≤ 7 days) | `expired` on the tick |
| Admission deadline | 15 min | `never_bound` on the tick |
| Spawn history | pruned past 1,440 min | — |

Terminated members and decided proposals are retained 30 days and pruned in bounded passes (SPEC §8). Audit events are never pruned.

### 5.2 Migration sketch

- **V6 is additive.** It creates the four tables and adds no columns to existing tables. Nothing needs converting: v0.1/0.2 data has no lineage.
- **Switching a Swarm to `kernel_primary`** is one gated Operator operation, the mode switch the ADR defines. In the same transaction it imports the Swarm's live, verified generated members, as the P2-15 baseline projects them:
  - Each policy member with `parent_member_id` becomes a lineage member: `state: "active"` if it has a current session epoch, else `admitted`, starting its admission deadline. Its `grants` come from its Role's grants, its depth from the chain and its provider from the policy.
  - Those members are removed from the committed policy, giving a new policy revision. The digest changes, and the human approves it as part of the switch review.
  - Precondition (#901 item 6): no live parentless generated member. The plugin's switch review lists any such member; it must be terminated or re-approved with a recorded parent first. Otherwise the switch fails with `conflict`, reason `parentless_member`.
- **Rollback to `shadow`** (if the ADR allows it) terminates nothing. Lineage members stay recorded. The native path decides again, and the shadow baseline re-projects them as policy members (P2-15).

## 6. Test obligations

Core and server, on both stores:

1. **Spawn.** Admitted with no reasons; pending with each single reason; identical repeat → the same proposal; a different repeat → `proposal_exists`; `member_exists`; delegation beyond any chain link → `delegation_exceeds`; a non-live chain link → `not_live`; an unknown or stale parent session → `not_live`.
2. **Spawn policy from kernel state.** Count counts `admitted` + `active` only; depth from the chain; provider allow-list; rate window on a fake clock, including that manual approvals don't count; absent `spawn_policy` → every spawn pending.
3. **Approve.** A digest mismatch → `digest_differs`; closed proposals → `proposal_closed`; a parent that changed or died → `forbidden`; `member_id` taken → `superseded` + `member_exists`; hard limits → `busy`; reasons ignored; a gated `kernel_primary` call without a grant → `forbidden`/`approval_required`; `auth_method` recorded.
4. **Terminate.** Descendant cascade across policy → lineage → lineage; `stop_all` covers all lineage and no configured member; `configured_target`; `not_ancestor`; `self_target`; an unknown or terminated target → `not_found`; `remove`/`stop_all` refused for a Driver and allowed for an Operator with the token alone, recorded as `token`, with an unused grant left unconsumed; pending proposals of a terminated parent → `superseded`.
5. **Deliveries on termination.** `queued` → `expired` (`uncertain` when `outcome_unknown`), reason `member_terminated`, in both directions; `dispatching` → `uncertain`; queue counters released; audit counts.
6. **Bind.** An `admitted` member binds → `active` and the revision rises; a terminated or unknown member → `not_found`; bind and terminate interleavings in both orders; admission-deadline expiry → `never_bound`.
7. **Recipient liveness.** A send to `admitted` or `terminated` → `not_found`; to an `active` member without a current session → queued.
8. **`policy.commit`.** Removing a parent configured member cascades `parent_removed`; `parent_member_id` refused on `kernel_primary`; narrowed parent grants narrow lineage members at once.
9. **Idempotency.** Each mutation's retry returns the original result; a different-params reuse → `conflict`.
10. **Switch import.** Live generated members become lineage; a parentless member blocks the switch; the policy digest changes; the operation is gated.
11. **Durability.** Lineage, proposals and history survive a restart; the tick-driven expiries resume after a restart.
12. **Separation** (#900 item 2, #901 items 2–3). No authoritative path calls the shadow comparator or reads shadow tables or facts:
    - Terminate `remove`/`stop_all` requires an Operator, never "allow with no principal" (compare.rs `terminate`).
    - Approval checks the approver, the stored-proposal digest and current authorization, never "allow if a proposal is pending" (compare.rs `spawn_approval`).
    - Drain and expiry decide from kernel delivery state and the kernel clock, never from plugin-reported `cap`/`running`/`position`/`now_ms`.
    - An Observer principal calling any member method gets `forbidden`. Its facts never change liveness or lineage, enforced by a test that submits contrary facts and checks the authoritative decision is unchanged.
    - Shadow `incomplete` causes have no authoritative counterpart: unknown state → deny/`forbidden` (#901 item 4).
13. **Conformance vectors** for every method's success and error shapes and the `data.reason` enums, shared by the Rust and TypeScript sides.

## 7. Open points for the Lead

1. **Gating `member.approve`.** The human decides; the Lead recommends gating.
2. **Gating `member.reject`.** I propose ungated (§3.3).
3. **Callability before the switch.** Should the member methods be callable on `off`/`shadow` Swarms, for example to let the plugin dry-run, or refused with `conflict` until the Swarm is `kernel_primary`? I suggest refused, to keep a single authority per Swarm.
4. **Cap values:** 256 / 512 / 64 / 8 / 24 h / 15 min. These are the plugin's scale; adjust as needed.
5. **Delivery audit granularity on large cascades:** a per-member summary (§4.3) versus a per-delivery event.
6. **Rollback.** Whether `kernel_primary` → `shadow` exists at all; the §5.2 behaviour assumes it does.

## 8. Lead rulings on §7 (2026-12-09)

1. **Gating `member.approve`:** a human decision for the phase-3 ADR. The Lead recommends a passphrase grant for each approval.
2. **`member.reject`:** ungated, because it only removes authority. A same-UID process rejecting proposals is a denial of service under R1, and the audit trail records it.
3. **Before the switch:** member methods are refused with `conflict` on `off` and `shadow` Swarms. Each Swarm has one authority at a time.
4. **Caps:** accepted at the plugin's scale (256 / 512 / 64 / 8 / 24 h / 15 min). They are constants in this revision; making them configurable is a later, separate decision.
5. **Audit on large cascades:** one summary per terminated member, with counts per delivery state. Each settled delivery already carries `member_terminated` in its own audit event.
6. **Rollback `kernel_primary` → `shadow`:** the Lead recommends that it exist as a gated escape hatch. Whether it does, and how, is a human decision in the phase-3 ADR (ATK-036, both switch directions). §5.2 stays written on the assumption that it exists.
