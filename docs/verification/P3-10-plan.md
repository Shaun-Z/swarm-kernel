# P3-10 verification plan — switch to kernel (10a), to native (10b), offline (10c)

Independent plan for P3-10 (Lead #1388; rulings #1387; SPEC §14.9, §12.5 and
§14.11; the switch inventory; threat-model entries ATK-019–ATK-042). 10a is
verified first; 10b and 10c follow. This is the verifier's plan, not an
implementation.

## 0. Rulings #1387 that the plan verifies

- **Shared AuthorizationLoss settlement** for `member_terminated`, `downgraded`
  and `switch_abandoned`: `queued` → `expired` (or `uncertain` with
  `outcome_unknown`), `dispatching` → `uncertain`, terminal unchanged. The
  refactor must not change behaviour, and the 9a/9b expectations stay unchanged.
- **Hand-back is an immutable blob plus a digest**; `handback.get` pages by
  slicing the blob, never by reconstructing it.
- **Switching to kernel over an old lineage**: earlier generations of imported
  members and non-imported live old-lineage members terminate with the new
  reason `switch_retired` in the commit transaction. A stale session never
  becomes live again.
- **During `draining_out`**: `member.terminate` and `stop_all` are always
  allowed; their cleanup and archive intents cannot be leased and settle as
  `switch_abandoned` in the hand-back. `session.bind` is allowed only when it
  names a manifest intent, otherwise `conflict`/`transition_in_progress`.
  `delivery.resolve` is allowed.
- The manifest kind gains `intent`.
- The drain deadline is persisted wall clock. Commit requires no manifest item
  `queued`, `pending` or `dispatching`; `uncertain` is allowed. A backwards
  clock jump never shortens the drain.
- Another operator gets `forbidden`; `begin`'s digest covers every parameter.
- An offline downgrade during `draining_out` aborts with `offline_downgrade`
  and settles as `downgraded`; `fencing_in` gets `conflict`.
- `swarm downgrade` is Unix-only; `receipt show` and `consume` work on every
  platform.

### Spec additions #1393 (P3-10a)

- `swarm.mode.begin` gains a required `drivers: [driver_id]` (at least one when
  importing members, at most 16, unique), gated and covered by the digest. Each
  entry must be a non-revoked driver under the beginning operator. Each commit
  binding carries a required `driver_id` from that set (else `invalid_params`)
  and the session records it. Verify the multi-driver case and the out-of-set
  refusal.
- Imported default-rules members may omit lineage `grants` (absent means the
  default rules, NULL in the store); spawned members keep explicit arrays.
  Authorization answers must not change, for example `can_propose_guide`.
- `switch_retired` writes lineage records only and issues no archive or cleanup
  intent, because the native agent may be live under the imported binding. Open
  deliveries settle as `member_terminated` by the authorization-loss rule;
  uncertain intents remain.
- `to: native` gets `invalid_params` in 10a until 10b.
- Import depth comes from the policy parent chain; the check order is
  `import_mismatch`, then `parentless_member`, then `depth_exceeded`, then
  `busy` (lineage caps). `drain_timeout_ms` is recorded only for `to: kernel`.

## 1. 10a — begin, settle, abort and commit to kernel

### 1.1 `swarm.mode.begin` (`to: kernel`)
- Operator and grant: another operator gets `forbidden`; the grant is
  single-use and bound to the exact params; `begin`'s digest covers every
  parameter, including the barrier, placement, import, `drivers` and expected
  revisions.
- `drivers`: required, at least one when importing members, at most 16, unique,
  gated and covered by the digest; each entry must be a non-revoked driver under
  the beginning operator. The multi-driver case and an out-of-set entry are
  both tested.
- Import: depth comes from the policy parent chain; check order is
  `import_mismatch`, `parentless_member`, `depth_exceeded`, then `busy`; imported
  default-rules members may omit `grants` (NULL, default rules); authorization
  answers such as `can_propose_guide` must not change. `drain_timeout_ms` is
  recorded only for `to: kernel`; `to: native` is `invalid_params` in 10a.
- Transition: one open transition per Swarm; `phase: fencing_in`, the frozen
  manifest, `from: native`, `to: kernel`, the persisted drain deadline,
  operation ID, `auth_method` and audit.
- Replay: the same operation/digest returns the same result; different params
  get `operation_conflict`; a crash before/after the record write leaves no
  partial transition; `swarm.mode.get` reports the open transition.
- `mode_revision`, `driver_epoch`, attachment revocation and the old lineage
  are untouched by `begin`; only commit changes them.

### 1.2 `swarm.mode.settle`
- Manifest items are settled by kind and content; duplicate same-content items
  are recorded once; different content is `operation_conflict`; more than
  16,384 items or malformed pages fail closed.
- The manifest is frozen after `begin`; `settle` never adds or removes items.
- The new `intent` kind settles only the listed intents, with the exact
  lease/report evidence; a failed or missing item keeps the transition open.
- Crash/restart: settled pages are durable; a retry settles only the missing
  items; no double settlement.

### 1.3 `swarm.mode.abort`
- Operator and grant; the transition closes without changing authority, mode
  revision, driver epoch or lineage; replay returns the same result.
- Crash before/after the abort record: either the open transition remains or it
  is closed; never a half-closed state. `offline_downgrade` during
  `draining_out` uses this abort path with the defined reason.

### 1.4 `swarm.mode.commit` (`to: kernel`) — the atomic core
- **Atomic transaction**: the authority record (`kernel`, `native_mode`,
  `mode_revision` + 1), placement/`placement_revision`, driver-epoch advance,
  attachment revocation/advance, lineage changes, the new `switch_retired`
  terminations, stale-session retirement, policy revision, transition close,
  audit and operation record commit together or not at all.
- **Crash points**: before the commit, between each durable write, after the
  record link but before the directory sync, and after the sync; a restart sees
  either the open transition or the committed record, never a partial one. The
  same `operation_id` replays the committed result.
- **Replay and digest**: the commit carries `resulting_policy_digest` and the
  begin digest; a changed param or a stale expected revision gets
  `digest_differs`/`revision_mismatch`; replay returns the same result;
  `operation.lookup` reports the committed result.
- **Operator ownership**: only the begin/commit operator; another operator gets
  `forbidden`; the grant has the exact params and no Swarm ID where the ruling
  says none.
- **`switch_retired`**: imported members' earlier generations and non-imported
  live old-lineage members are terminated with `switch_retired` in the same
  transaction; retirement writes lineage records only and issues no archive or
  cleanup intent, because the native agent may be live under the imported
  binding; open deliveries settle as `member_terminated` by the
  authorization-loss rule; uncertain intents remain; their sessions retire and
  never become live; the audit and lineage carry the reason; the 9a/9b
  termination/settlement behaviour is unchanged.
- **Driver binding**: each commit binding carries a required `driver_id` from
  the begin `drivers` set; an out-of-set or missing value is `invalid_params`;
  the imported session records that driver.
- **Settlement gate**: commit requires no manifest item `queued`, `pending` or
  `dispatching`; `uncertain` is allowed and is handed to the kernel; the
  persisted wall-clock drain deadline is honoured and a backward clock jump
  never shortens it.
- **Placement/binding**: the placement and one bind intent per imported binding
  are committed atomically; the resulting policy digest is pinned; no native
  session becomes live through the switch.

## 2. 10b — switch to native (`to: native`)
- `begin to native` sets `phase: draining_out`, closes admission, freezes the
  manifest and the persisted drain deadline; `commit` waits for the drain or the
  deadline.
- During `draining_out`: `member.terminate`/`stop_all` allowed; their
  cleanup/archive intents cannot be leased and settle as `switch_abandoned`;
  `session.bind` only for a manifest intent, otherwise
  `transition_in_progress`; `delivery.resolve` allowed.
- At the deadline: `queued` → `expired` (or `uncertain` with
  `outcome_unknown`), `dispatching` → `uncertain`, reason `switch_abandoned`;
  `uncertain` is allowed; the drain deadline is wall clock and a backward jump
  never shortens it.
- Hand-back: an immutable blob plus digest, paged by slicing; the hand-back
  contains the settled/abandoned items, the policy/lineage/intents/deliveries
  evidence and the pinned digests; `handback.get` pages are stable and
  params-bound.
- Offline downgrade during `draining_out` aborts with `offline_downgrade` and
  settles as `downgraded`; `fencing_in` gets `conflict`.

## 3. 10c — offline `swarm downgrade` and `receipt show`/`consume`
- `swarm downgrade` is Unix-only; a non-Unix host refuses with the typed
  platform error. The offline transaction is CAS-guarded by the expected
  revision; a wrong revision changes nothing. It settles the shared
  AuthorizationLoss set, closes the transition and writes the hand-back.
- `receipt show` and `consume` work on every platform; the receipt is immutable
  and digest-pinned; consume is single-use, same-consumer retry returns the same
  result, another consumer gets `already_consumed`, a wrong digest gets
  `digest_differs`.
- Crash/restart at every offline write point: the committed record or the
  previous state, never partial.

## 4. Test cases and vectors

### 4.1 10a vectors (to draft next)
- `switch-begin-digest` — begin with a changed param; another operator; replay.
- `switch-begin-drivers` — multiple drivers; fewer than one when importing;
  more than 16; duplicates; an out-of-set entry; the digest and grant.
- `switch-begin-import` — the import check order (`import_mismatch`,
  `parentless_member`, `depth_exceeded`, `busy`); default-rules members omit
  `grants` with unchanged `can_propose_guide`; `drain_timeout_ms` only for
  `to: kernel`; `to: native` `invalid_params`.
- `switch-commit-driver` — each binding carries an in-set `driver_id`; an
  out-of-set id is `invalid_params`; the session records the driver.
- `switch-retired` — `switch_retired` writes lineage only, issues no
  archive/cleanup intent, settles queued/dispatching deliveries as
  `member_terminated` by authorization-loss, and leaves uncertain intents.
- `switch-commit-retired` — imported earlier generations and non-imported live
  old-lineage members; `switch_retired`; stale session; atomic authority/mode/
  driver/placement; audit.
- `switch-commit-settled` — queued/pending/dispatching blocked; `uncertain`
  allowed; the persisted deadline; the frozen manifest; `intent` kind.
- `switch-abort-replay` — abort and replay; transition state; no authority
  change.
- `switch-settle-pages` — duplicate same/different content; the 16,384 cap;
  the `intent` kind.
- The vectors use the existing authority/operator fixtures and the new
  `switch_retired` lineage; the runner directives and the plugin schema test
  support are coordinated with integration-dev before the Lead's npm gate.

### 4.2 Crash/fault tests
- The V8 failpoints at every begin/settle/abort/commit write point, on both
  stores; a few SIGKILL runs around the commit; restart-recovery asserts no
  partial transition and the operation replay.
- The 9a/9b settlement tests stay green (shared AuthorizationLoss refactor).

### 4.3 10b/10c
- The draining-out method matrix, the deadline/backwards clock, the hand-back
  slicing, the offline CAS/settle and the receipt show/consume, on both stores,
  with the platform guards.

## 5. Evidence and verdict

Passed only when:
- 10a begin/settle/abort/commit are atomic, replayable and digest-pinned, the
  operator/grant checks hold, and `switch_retired` retires the old lineage and
  stale sessions in the commit transaction;
- 10b's drain, frozen manifest, `switch_abandoned`, hand-back blob/digest and
  paging hold, including the persisted wall-clock deadline and the
  `draining_out` method matrix;
- 10c's offline downgrade CAS/settle and receipt show/consume hold, with the
  Unix/platform guards;
- the shared AuthorizationLoss refactor leaves the 9a/9b expectations unchanged;
- the full Rust and plugin gates and the vectors pass on both stores, with the
  frozen hashes and logs; residuals and unverified platforms are recorded for
  the Lead.
