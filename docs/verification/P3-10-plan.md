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
- Canonical lineage grants are capped at `MAX_LINEAGE_GRANTS_BYTES = 8 KiB` at
  `member.spawn`, `member.approve` and the `to:kernel` import; over the cap is
  `invalid_params`, tested at the cap and cap+1 on each path.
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

### 2.1 `begin to: native`
- Operator/grant/digest/revisions as in 10a; `to:native` is accepted on a
  kernel Swarm and the transition is `phase: draining_out`, `from: kernel`,
  `to: native`, with the manifested freeze and the persisted wall-clock drain
  deadline (`drain_timeout_ms` recorded for this direction).
- The manifest is every non-terminal delivery (`queued`, `dispatching`,
  `uncertain`) as kind `message` and every non-terminal intent (`pending`,
  `dispatching`, `uncertain`) as kind `intent`; it uses the 10a
  `manifest_digest`. Store V10 adds the `switch_manifest` and `handbacks`
  tables.
- Admission closes at begin; the manifest is frozen (no new items); one open
  transition per Swarm; replay returns the same result; a crash before/after
  the record leaves the open transition or nothing, never a partial one.
- The `to:native` commit checks that `mode_revision` and `placement_revision`
  are unchanged and that the policy digest is unchanged since begin; otherwise
  it gets `conflict`/`revision_mismatch` and the transition stays open.
  `lineage_revision` and `policy_revision` may advance through drain-time
  terminate, `stop_all` and `never_bound` (they only narrow authority); the
  hand-back records all four revisions before and after. `to:kernel` keeps the
  full four-revision check.
- Another operator gets `forbidden`; the begin digest covers every param.
- Over-cap lineage grant rows in a development store: `begin to: native`
  refuses with an explicit error naming the member and generation (the cap is
  `MAX_LINEAGE_GRANTS_BYTES = 8 KiB`, #1438).

### 2.2 `draining_out` method matrix
- `driver.lease` and `driver.intents` return only manifest items; reports on
  manifest items are accepted. Other admission, lease and report methods are
  refused.
- `session.bind` is allowed only when it names a frozen manifest intent;
  otherwise `conflict`/`transition_in_progress`. `delivery.resolve` is allowed.
  `swarm.mode.settle` is `invalid_params` in `draining_out`.
- `member.terminate` and `stop_all` are never refused and never get `busy`;
  their target/descendants terminate and their new cleanup/archive intents are
  created but never leased; they settle as `failed`/`switch_abandoned` at
  commit and appear in the hand-back.
- The frozen manifest settles by kind and content; the `intent` kind settles
  the listed intents; duplicates, conflicting content and the 16,384 cap
  behave as in 10a. The hand-back `intents` `maxItems` is **1,536** (#1426,
  the computed worst case; not 1,024); the test exercises the cap.

### 2.3 `switch_abandoned` and the shared AuthorizationLoss
- A commit before the deadline gets `conflict`/`drain_pending` while any
  manifest item is `queued`, `pending` or `dispatching`; `uncertain` is fine.
- At or after the deadline the remainder settles by
  `AuthorizationLoss{switch_abandoned}`: deliveries `queued` → `expired` (or
  `uncertain` when `outcome_unknown` is set), `dispatching` → `uncertain`;
  intents `pending` → `failed`, `dispatching` → `uncertain`. The reason is in
  the audit event and counts; this is the same settlement used by
  `member_terminated` and `downgraded`, so the 9a/9b expectations stay
  unchanged.
- Uncertain intents stay; the cleanup/archive intents from
  `member.terminate`/`stop_all` settle `failed`/`switch_abandoned` and are
  included in the hand-back. The persisted wall-clock deadline is honoured; a
  backward clock jump never shortens the drain.
- Downgrade does not terminate lineage: `mode_revision` and `driver_epoch` go
  up by one and the attachment is revoked.

### 2.4 Hand-back record and consumption
- The hand-back is stored as part rows with a streamed `handback_digest`; its
  fields follow `authority.json`, including `node_id` and `kernel_version`.
  The SPEC digest definition is unchanged: the streamed digest equals the
  digest of the fully built `C(r)`. `handback.get` pages without loading the
  whole record, with stable params-bound pages.
- The contents include the settled/abandoned deliveries and intents, the frozen
  manifest, the policy/lineage evidence, the pinned digests and the mode
  transition. `state.before` is the begin snapshot for manifest items and the
  pre-settlement state for intents issued after begin; a delivery reason is set
  only when the commit settled that delivery.
- Any operator with the Swarm in scope may `handback.get`/`consume`; an
  unknown or out-of-scope Swarm gets `not_found`. Consume is single-use: a
  second consume with a different `operation_id` gets
  `conflict`/`already_consumed`, while a same-`operation_id` replay returns the
  stored result. Consume is audited; `handback.get` is not audited (#1436).
- A policy part larger than the reader's `max_frame` must be handled the same
  way `policy.get` handles it (open with kernel-dev).
- The hand-back write and the commit are atomic; a crash leaves the open
  transition or the committed record plus the hand-back, never a partial blob.

### 2.5 `commit to: native` and the offline overlap
- The commit is one transaction: authority `native`, `native_mode`, mode
  revision + 1, driver epoch + 1, attachment revocation, transition close, the
  hand-back and audit; replay returns the committed result; the operator, grant
  and digest checks hold; the crash points are as in 10a.
- `to:native` checks that `mode_revision` and `placement_revision` are unchanged
  and the policy digest is unchanged since begin (else
  `conflict`/`revision_mismatch`, transition open). `lineage_revision` and
  `policy_revision` may advance through drain-time terminate, `stop_all` and
  `never_bound`; the hand-back records all four revisions before and after.
  `to:kernel` keeps the full four-revision check.
- The downgrade does not terminate lineage; `mode_revision` and `driver_epoch`
  go up by one and the attachment is revoked.
- An offline `swarm downgrade` during `draining_out` aborts with
  `offline_downgrade` and settles as `downgraded`; a `fencing_in` transition
  gets `conflict`. `drain_timeout_ms` is recorded for `to: native` as well.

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

### 4.3 10b vectors and tests (to draft after 10a)
- `switch-begin-native` — `to:native` accepted on kernel; `draining_out`;
  manifest = every non-terminal delivery as `message` and every non-terminal
  intent as `intent`, using the 10a `manifest_digest`; the V10
  `switch_manifest`/`handbacks`; operator/digest/replay.
- `switch-draining-methods` — `driver.lease`/`driver.intents` return only
  manifest items and reports on them are accepted; `settle` is `invalid_params`;
  terminate/`stop_all` are never refused or busy, their new intents are never
  leased and settle `failed`/`switch_abandoned`; `session.bind` manifest-only
  else `transition_in_progress`; `delivery.resolve` allowed.
- `switch-abandoned` — pre-deadline commit with a queued/pending/dispatching
  item is `drain_pending`; at/after the deadline the remainder settles
  `AuthorizationLoss{switch_abandoned}` (deliveries queued→expired/uncertain,
  dispatching→uncertain; intents pending→failed, dispatching→uncertain);
  uncertain retained; audit/counts; the 9a/9b expectations unchanged.
- `switch-manifest-intent` — the `intent` kind settles; the commit gate and the
  `drain_pending` rule.
- `switch-deadline` — the persisted wall clock; a backward jump never shortens
  the drain; commit waits/finishes.
- `switch-handback` — the `authority.json` fields incl. `node_id`/
  `kernel_version`; part rows with the streamed `handback_digest` equal to the
  digest of the fully built `C(r)`; `handback.get` pages without loading the
  whole record; in-scope operator get/consume, unknown/out-of-scope `not_found`;
  single-use (different `operation_id` → `already_consumed`, same `operation_id`
  replay returns the stored result), consume audited and get not audited
  (#1436); the 1,536 worst-case `intents` cap (#1426); a policy part beyond the
  reader `max_frame` behaves like `policy.get`.
- `switch-grants-cap` — the canonical `MAX_LINEAGE_GRANTS_BYTES = 8 KiB` at
  `member.spawn`, `member.approve` and the `to:kernel` import, at the cap and
  cap+1; over-cap dev-store rows make `begin to: native` refuse with the member
  and generation named (#1438).
- The 10b runner additions: `{policy_tamper: true}` (a policy change with a new
  digest for the commit `revision_mismatch` test) and
  `{restart: true, max_frame}` (restart/reopen and the policy-part
  `max_frame` parity with `policy.get`).
- The 10a `switch-begin-import` step `n` is updated for 10b: `to:native` now
  succeeds with `phase: draining_out` and `manifest_count: 0` (the 10a
  `invalid_params` rule is retired).
- `switch-native-commit` — atomic authority/mode/driver/attachment/hand-back;
  downgrade does not terminate lineage; `mode_revision`/`driver_epoch` +1;
  replay/digest/operator; `offline_downgrade` and `fencing_in` conflicts.
- `switch-drain-revisions` — a terminate during the drain then a successful
  commit; a `stop_all` during the drain then a successful commit; a policy
  change with a new digest gets `conflict`/`revision_mismatch`; the hand-back
  records all four revisions before/after, `state.before` is the begin snapshot
  for manifest items and pre-settlement for post-begin intents, and a delivery
  reason appears only when the commit settled it.

The 10b tests use both stores; the failpoints cover begin, the draining-out
methods, the deadline settlement, the hand-back write and consume, and the
commit. The 10c cases are the Unix `swarm downgrade` CAS/settle and the
cross-platform receipt show/consume above.

## 5. Evidence and verdict

Passed only when:
- 10a begin/settle/abort/commit are atomic, replayable and digest-pinned, the
  operator/grant checks hold, and `switch_retired` retires the old lineage and
  stale sessions in the commit transaction;
- 10b's `to:native` begin and `draining_out` method matrix (manifest-only
  leases/intents, accepted reports, `settle` `invalid_params`, never-refused
  terminate/`stop_all`), the manifest of every non-terminal delivery/intent
  under the 10a digest and V10, `switch_abandoned` under the shared
  AuthorizationLoss with `drain_pending`, the persisted wall-clock deadline and
  backward-clock rule, the part-row/streamed-digest immutable hand-back with
  `authority.json` fields/pages, scoped single-use consume (audited) and
  un-audited get, the 8 KiB canonical lineage-grants cap and the over-cap
  dev-store refusal, and the atomic `to:native` commit (no
  lineage termination, mode/driver +1, attachment revoked, the
  mode/placement/policy-digest check with lineage/policy advance allowed, the
  four revisions before/after, `offline_downgrade` and `fencing_in`) hold;
- 10c's offline downgrade CAS/settle and receipt show/consume hold, with the
  Unix/platform guards;
- the shared AuthorizationLoss refactor leaves the 9a/9b expectations unchanged;
- the full Rust and plugin gates and the vectors pass on both stores, with the
  frozen hashes and logs; residuals and unverified platforms are recorded for
  the Lead.
