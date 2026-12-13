# P3-16 D2-3 verification plan — host records (`takeOver`, `cancel` placement, definition copies)

Status: **plan only** (2026-12-12), written before seeing code, per Lead
`#2876`, `kernel/docs/phase3-swarm-adopt.md` §4, and
`kernel/docs/phase3-activation.md` §4–§5 (`1e220f9`). Covers `fence-store.ts`,
`enrolment.ts`, `transition.ts`, `definition-copies.ts`, `downgrade.ts`, and
`online-handback.ts`.

## 0. Scope & invariants

D2-3 completes the host-side durable records the mirror and recovery rely on:

1. **`takeOver` (after `swarm adopt` or an unplanned offline downgrade):**
   matches the Swarm's saved state against `swarm.mode.get` (`authority`,
   `mode_revision`, `last_transition`, `last_handback`) strictly using the
   table in `phase3-swarm-adopt.md` §4. **What the table does not explain
   stays closed.**
2. **`cancel` adopting a kernel-changed placement (`#2402`):** when a
   placement change during a hand-back or open transition prevents `begin` /
   `commit`, `cancel` adopts the kernel's `placement_revision` / Workspace only
   after confirming it on the native side, then reopens admission cleanly.
3. **Definition copies & identity list on every kernel policy commit:** saves a
   definition copy and updates the identity list on every kernel policy commit
   (cutover and Stop All in Stage 1; Apply in Stage 2).
4. **Post-adoption reconciliation:** skips `operation.lookup` where the adopted
   operator did not send the operation, accepts an offline record without a
   local plan, and finishes an open reconciliation before a new Driver attaches.

## 1. Independent test cases

### 1.1 `takeOver` table coverage (`phase3-swarm-adopt.md` §4)

Every row below runs with fake/real kernel state where the current Operator is
in-scope (adopted or post-unplanned-downgrade) and `record.transition` is
absent (`M` = `mode_revision` saved at begin, or saved stable revision):

1. **Row 1 (Cutover `M`, `native`, `M`, `last_transition` not ours):** cancels
   locally, binds fence to current operator, releases protection cleanly.
2. **Row 2 (Cutover `M`, `kernel`, `M+1`, `last_transition` ours):** reconciles
   cutover (`reconciling` → `finish`) and reaches stable `kernel_primary`.
3. **Row 3 (Cutover `M`, `native`, `M+2`, `last_transition` ours):** reads
   `last_handback`; accepts **only** if `offline === true`,
   `mode_revision.before === M+1`, `mode_revision.after === M+2`, and
   `handback_digest` verifies; reconciles hand-back and releases.
4. **Row 4 (Hand-back `M`, `kernel`, `M`, `last_transition` not ours):**
   cancels locally, binds fence to current operator, restores stable
   `kernel_primary`.
5. **Row 5 (Hand-back `M`, `native`, `M+1`, `last_transition` ours):** reads
   `last_handback` (online record), verifies digest/revisions (`before === M`,
   `after === M+1`), reconciles hand-back, and releases.
6. **Row 6 (Hand-back `M`, `native`, `M+1`, `last_transition` not ours):**
   reads `last_handback`; accepts **only** if `offline === true`,
   `mode_revision.before === M`, `mode_revision.after === M+1`, and digest
   verifies; reconciles without requiring a prior local commit request.
7. **Stable `kernel_primary` offline downgrade (table footnote, `:137`):**
   stable `kernel_primary` fence with no saved begin (`M`) and kernel at
   `native` `M+1` (`last_transition` not ours) reads `last_handback`
   (`offline: true`, `before: M`, `after: M+1`) and reconciles cleanly.

### 1.2 `takeOver` negative & adversarial cases (closed on mismatch)

8. **Open transition present:** `record.transition` is defined (`fencing_in` or
   `draining_out`) → **every** table row is refused; admission stays closed.
9. **Partial "ours" (`operation_id` matches, `transition_id` differs):** when
   the plugin saved a `transition_id` (`commitRequest.transitionId`) and
   `last_transition.operation_id` matches but `transition_id` differs → must
   count as **not ours** (Row 1/4/6 rules apply, never Row 2/3/5).
10. **Kernel record not in the table (unexplained combinations stay closed):**
    each must refuse and leave admission closed:
    - Cutover `M` + `native` `M+1`;
    - Cutover `M` + `kernel` `M+3` (or `M+2`);
    - Cutover `M` + `native` `M+2` with `last_transition` **not ours**;
    - Hand-back `M` + `kernel` `M+1`;
    - Hand-back `M` + `native` `M+2` (or `M+3`);
    - Wrong `swarm_id` / `node_id` / unexpected `authority`.
11. **Wrong `last_handback` record rejected:**
    - Row 3 or Row 6 (or stable offline downgrade) given an **online**
      hand-back (`offline: false`) → refused;
    - `mode_revision.before` / `after` does not match the row's expected step →
      refused;
    - Corrupted `handback_digest`, missing `last_handback`, or `last_handback`
      pointing to a different `handback_id` / older `mode_revision` → refused.
12. **Crash between `consume` and local `save`:**
    - Fault injected right after kernel `swarm.handback.consume` commits (or
      CLI offline consume commits) and before plugin persists `reconciling` /
      saved record (or before `finish`).
    - On retry (`takeOver` / `recover`): skips `operation.lookup` where
      post-adoption applies, tolerates our own already-consumed record (stable
      consumer ID), completes reconciliation before any new Driver attaches, and
      still rejects a record consumed by a **foreign** `consumer_operation_id`.
13. **Multiple adoptions & `worker_generation` floor:** across two consecutive
    adoptions, `worker_generation` stays monotonically `>=` the kernel's
    stored value; `foreign_operator` blocks until valid `takeOver` succeeds.

### 1.3 `cancel` adopting a kernel-changed placement (`#2402`)

14. **Placement changed during hand-back (`handback_restart_required`):**
    kernel `placement_revision` advanced (`P -> P+1`) and `placement` moved to
    the new confirmed Workspace. `cancel`:
    - verifies no open kernel transition (`record.transition` absent);
    - verifies native side (`PlacementReader` / `ControlIndex`) **confirms**
      the new Workspace matches `(projectId, teamId, definition)` and is not
      claimed by another Swarm;
    - updates fence `placement` / `placement_revision` (`P+1`) and enrolment
      row placement, releases the fence, and reopens admission cleanly so a
      subsequent `begin` succeeds.
15. **Unconfirmed placement refused (must NOT adopt):**
    - `PlacementReader` throws (`placement_unverified`), or still reports the old
      Workspace, or reports mismatched `projectId` / `teamId` / `definition`,
      or another non-retired/fenced enrolment claims that Workspace
      (`placement_claimed`) → `cancel` refuses and keeps admission closed.
    - Active kernel transition present (`record.transition` defined) or kernel
      `authority` changed → `cancel` refuses (`transition_changed`) without
      adopting any placement.
16. **Crash during `cancel`:** fault between local fence checkpoint advance
    and enrolment row `publish` → retry completes release idempotently.

### 1.4 Definition copies & identity list on policy commits

17. **Definition copy saved on cutover and Stop All:** cutover saves the
    exact accepted definition text and digest; a subsequent Stop All policy
    commit (`policy_revision + 1`, keeping the plugin `digest`) still resolves
    the approved definition copy and does not trigger false
    `definition_copy_damaged` or `definition_copy_missing`.
18. **Identity list updated on kernel commits:** generated members bound under
    the kernel are added to the identity list; `definition-mirror` /
    `native-mirror` preserves them across hand-back.
19. **Damaged / conflicting definition copy:** tampered copy file or
    conflicting digest on the same revision fails closed
    (`definition_copy_damaged`).

### 1.5 Real-kernel integration cases (`SWARM_KERNEL_BIN`, `/dev/shm` root)

20. **Placement change during a hand-back (`placement.change` -> `cancel`):**
    open hand-back fails with `handback_restart_required` when placement
    advances; confirmed native move lets `cancel` adopt and succeed;
    unconfirmed native move stays blocked.
21. **`swarm adopt` and recover end-to-end:** stop `serve` -> revoke
    operator -> `swarm adopt` with new operator -> start `serve` -> `takeOver`
    completes open reconciliation **before** new Driver attaches -> inherited
    `create`/`reset`/`rebind` intent executes under new Driver.
22. **Operator rotation during a transition:** rotate operator mid-transition
    and verify recovery / fence / credential handling cleanly.

## 2. Planned mutations

| Mutation | Intent | Detector |
| --- | --- | --- |
| `d23_accept_unknown_row` | Accept an unexplained `(saved, authority, mode_revision)` combination in `takeOver` | `takeOver` unexplained-row tests |
| `d23_skip_transition_id` | Match `last_transition` by `operation_id` alone, ignoring saved `transition_id` | `takeOver` partial-"ours" test |
| `d23_allow_online_in_row3_6` | Skip `offline === true` check on Row 3 / Row 6 | `takeOver` wrong-`last_handback` tests |
| `d23_skip_consume_retry` | Refuse already-consumed hand-back from our own `consumer_operation_id` after crash | Crash-between-consume-and-save test |
| `d23_adopt_unconfirmed_placement` | Adopt kernel `placement` in `cancel` without native `PlacementReader` confirmation | Unconfirmed-placement `cancel` test |
| `d23_skip_def_copy_or_identity` | Omit definition copy or generated member identity update on commit | Stop All / cutover definition-copy & identity tests |

## 3. Acceptance

- All 7 table states, all negative/unexplained/wrong-row cases, crash between
  consume and save, `cancel` placement adoption (confirmed vs unconfirmed),
  definition copies, identity list, and all 3 real-kernel scenarios pass.
- All listed mutations are `CAUGHT`; existing Swarms stay unchanged while
  `primaryActivationEnabled` is `false`.
