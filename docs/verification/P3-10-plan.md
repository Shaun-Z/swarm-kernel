# P3-10 verification plan — switch to kernel (10a), to native (10b), bounded exempt intents (10b2), bounded reads (10b3), offline (10c)

Independent plan for P3-10 (Lead #1388; rulings #1387; SPEC §14.9, §12.5 and
§14.11; the switch inventory; threat-model entries ATK-019–ATK-042). 10a is
verified first; then its bounded follow-ups 10b2 (ruling #1509) and 10b3
(#1545/#1546), then 10c. This is the verifier's plan, not an implementation.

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
- The `to:native` commit checks that `mode_revision` is unchanged and that the
  policy digest is unchanged since begin; otherwise it gets
  `conflict`/`revision_mismatch` and the transition stays open.
  `placement_revision` may advance through the `done` of a `workspace` intent
  that was approved before (H1-6 part 5, vector `switch-native-restore`).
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
  behave as in 10a. The hand-back `intents` `maxItems` is **1,536** at 10b (#1426;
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
- `to:native` checks that `mode_revision` and the policy digest are unchanged
  since begin (else `conflict`/`revision_mismatch`, transition open).
  `placement_revision` may advance through the `done` of a `workspace` intent
  (H1-6 part 5, vector `switch-native-restore`). `lineage_revision` and
  `policy_revision` may advance through drain-time terminate, `stop_all` and
  `never_bound`; the hand-back records all four revisions before and after.
  `to:kernel` keeps the full four-revision check.
- The downgrade does not terminate lineage; `mode_revision` and `driver_epoch`
  go up by one and the attachment is revoked.
- An offline `swarm downgrade` during `draining_out` aborts with
  `offline_downgrade` and settles as `downgraded`; a `fencing_in` transition
  gets `conflict`. `drain_timeout_ms` is recorded for `to: native` as well.

## 2.6 P3-10b2 — bounding the cap-exempt and conversion intents

A separate step between 10b and 10c (ruling #1509, widened to A′ in #1515;
kernel-dev #1508/#1513). It changes 10b code and schema, so it is verified
before 10c.

### 2.6.1 The accumulation

- A termination (`member.terminate` one/remove/`stop_all`, the `never_bound`
  tick) converts a dispatching `create`, `reset` or `rebind` into a `cleanup`
  and issues at most one `archive`; a bind supersession also converts one open
  dispatching intent into a `cleanup`. Both are `exempt` from
  `MAX_INTENTS_PER_MEMBER` and `MAX_INTENTS_PER_SWARM` on purpose: termination
  and binding must never be refused. The `to: kernel` import issues no exempt
  intents (its `switch_retired` retirement is lineage-only); it is a
  member-addition path, so the gate still applies to it.
- An exempt intent can leave `pending` for `uncertain` and then stay open until
  `intent.resolve` or a later switch, and nothing bounds how many accumulate.
  The 10b tests never build that state.
- Consequence, corrected per kernel-dev #1513: 10b never writes an over-cap
  record. In that state the online `to: native` commit is refused with
  `internal` (its builder reports `CorruptStore`), so the Swarm cannot complete
  the downgrade; abort, then the offline downgrade, is the way out. This is the
  known defect recorded with the 10b commit.

### 2.6.2 The ruling (A′, #1515)

- While the Swarm has 512 or more open cap-exempt intents, these answer
  `busy`: `member.spawn`, `member.approve`, `swarm.mode.begin` (`to: kernel`),
  `swarm.mode.commit` (`to: kernel`), `member.reset`, `placement.change` and
  `policy.commit` with a plan.
- Never refused by this rule: `session.bind`, `member.terminate` (one/remove/
  `stop_all`), `intent.resolve`, driver reports and the drain. A bind at the
  threshold still succeeds and converts a dispatching `create`, `reset` or
  `rebind` without growing the open total.
- The gate counts exempt intents in any non-terminal state. Every member
  addition (spawn, approve, the import) and every counted issuance requires
  X ≤ 511 before the operation; a plan is gated only when it issues at least one
  intent, and the import only when it imports at least one member.
- Exempt intents arise only as conversions (a `cleanup` replaces one open
  dispatching `create`/`reset`/`rebind`; T and L unchanged) or archives (one
  per terminated generation; T + 1, L − 1); everything else only lowers T or
  L. Hence the invariant T + L ≤ 1,024 + 511 + 256 = 1,791.
- The derivation in the constants comment gives: hand-back `intents` ≤
  (T + L) + C ≤ 2,815, where C ≤ 1,024 is the counted cap and a converted
  frozen intent appears twice (the failed original and its cleanup); the
  reachable maximum is 2,047 because a member holds at most one dispatching
  intent; `lineage` ≤ 1,791; `MAX_NATIVE_MANIFEST` = 5,887 = 4,096 + 1,791.
  The schema `maxItems` (1,791 / 2,815 / 4,096) equal the constants and a test
  fails on drift; `MAX_NATIVE_MANIFEST` has no schema field.
- The measured worst case, every field at its longest (lineage 8,717, intent
  944, delivery 461 canonical bytes), is 20,157,763 bytes (about 19.2 MiB); a
  proto test pins it.
- The record builder and the `to: native` begin refuse an over-bound state with
  `invalid_params`, giving the counts and writing nothing (`over_cap`); at the
  bound they succeed. This replaces the 10b `CorruptStore` refusal.

### 2.6.3 Cases

- Accumulation: drive terminations until the open exempt count reaches the
  threshold; `member.spawn` and `member.approve` are allowed below it and
  `busy` at it; a further termination is still accepted at and above it; the
  count is visible in the store.
- The gated set at the threshold: `member.reset`, `placement.change`, the
  `to: kernel` begin and commit, and `policy.commit` with a plan all answer
  `busy`; the same calls below the threshold proceed to their normal checks.
- Never refused: `member.terminate` succeeds at the threshold; a `session.bind`
  that completes a dispatching `create`, `reset` or `rebind` succeeds and
  converts the intent without increasing the open total; reports and the drain
  continue.
- Release: `intent.resolve` of the exempt intents lowers the count and reopens
  the gated set; the resolved ones leave the hand-back's non-terminal set.
- Bounds: with the store seeded to each derived maximum the hand-back is
  written and read at each part bound; an impossible `max+1` state is refused
  with the explicit error and writes nothing; the derivation test includes a
  converted frozen intent that appears twice; the schema `maxItems` equal the
  constants (a test reads the JSON schema and fails on drift).
- Freeze: a `to: native` begin whose manifest is at the derived bound opens
  `draining_out`; one item over is refused with the explicit error and freezes
  nothing.
- Concurrency: two gated calls racing just below the threshold admit exactly
  one and answer the other `busy`; a bind racing a gated call never leaves the
  total above the bound.
- Import: a `to: kernel` begin and commit with a non-empty import are `busy` at
  the threshold and proceed at 511; an empty import is unaffected, and the
  import issues no exempt intents.
- Config: `per_swarm` 4,096 is accepted and 4,097 is refused at load, so the
  delivery part can never exceed its cap by configuration.
- Termination at the threshold: the drain and the deadline settle their exempt
  intents as before (`failed`/`uncertain` with `downgraded`/`switch_abandoned`
  as applicable); nothing about 10b's settlement changes.
- Regression: the 10b vectors, the 9a/9b expectations and the full workspace
  gate stay unchanged.

## 2.7 P3-10b3 — bounded reads (lineage, latest, intents, proposals, sessions)

A separate step after 10b2 (rulings #1545/#1546; verifier REPORT #1539). It is
behaviour-identical except for one grants check, and it removes the unbounded
scans that make a retained generation an availability risk.

### 2.7.1 The five reads

- **lineage**: the downgrade begin/commit and `members()` must not load every
  retained generation. `members()` needs the live (non-terminated) rows plus
  the policy; generation numbering needs one keyed lookup; the downgrade needs
  the live rows plus exactly the `(member_id, generation)` pairs the frozen
  entries reference (≤ 1,791), fetched by key.
- **latest per member**: one row per member (the highest generation), not every
  generation.
- **intents**: hot paths read the open ones only (≤ 1,791); terminal ones are
  read by the list and hand-back paths, paged.
- **proposals**: hot paths read the pending ones only (bounded by the proposal
  caps); decided ones by the list path.
- **current_sessions**: the current rows only. A terminated member's occupied
  session must still count in occupancy and concurrency exactly as before.
- Storage: V11 adds partial indexes for these predicates and a store row
  counter backs the runner directive. The counter is diagnostic only: no wire
  field, no audit, no result change.

### 2.7.2 The one behaviour change

- The `to: native` begin's 8 KiB grants check now covers the live rows plus the
  terminated generations that open intents reference, not every terminated row.
  A terminated over-cap generation no longer refuses a begin unless an open
  intent references it; with a reference it refuses `invalid_params` naming the
  member and generation, and nothing is frozen. A live over-cap row still
  refuses. The live case is tested by
  `begin_to_native_refuses_an_over_cap_lineage_row`; the direct tests for the
  terminated-unreferenced and terminated-referenced cases are the first item of
  10c (Lead #1593) and are verified there.

### 2.7.3 Cases

- `bounded-hot-paths`: a store seeded with 10,000 terminated lineage rows (near
  the 8 KiB grants cap), 10,000 terminal intents, 10,000 decided proposals and
  10,000 old sessions. Each hot path — `message.send`, `driver.lease`,
  `driver.intents`, `member.spawn`/`approve`/`reset`, `placement.change`, a plan
  commit, `capability.check`, `swarm.status`, `message.get`/`list`,
  `session.bind`, `member.terminate`, `intent.resolve`, `swarm.mode.begin` both
  directions, `swarm.mode.commit` and a hand-back page — asserts
  `lifecycle_rows_read_at_most` at a small constant. Doubling the seed does not
  change the bound.
- `bounded-latest`: a member with many generations: resolving it reads one row
  for its latest, and a respawn still receives generation + 1.
- `bounded-begin-grants`: a terminated over-cap generation with no open intent
  reference no longer refuses a begin; the same row referenced by an open
  intent refuses `invalid_params` naming it; a live over-cap row still refuses.
  The live case exists; the two terminated cases are added by kernel-dev as the
  first item of 10c and verified here (Lead #1593).
- `bounded-counter-invisible`: the row counter changes no result, no wire field
  and no audit; a run with the counter on and off is identical.
- `explain-indexes` (store test): `EXPLAIN QUERY PLAN` for each hot query shows
  a partial-index search, not a full scan, on SQLite; the memory store maps the
  same predicates and returns the same rows.
- `occupancy-parity`: terminated members with occupied sessions give exactly
  the same `driver.lease`, `swarm.status` occupancy and concurrency answers as
  the pre-change fixture.
- `v11-migrates`: an existing store upgrades, the partial indexes exist, and
  the durability suite stays green.
- `no-expectation-changes`: every existing vector and test (9a/9b, 10a, 10b,
  10b2) passes unchanged; the only expected difference is
  `bounded-begin-grants`.
- `write-faults-unchanged`: the begin/commit failpoints and crash recovery are
  unchanged (the new code is reads, plus the V11 migration).

Residuals (Lead #1593): the filtered `intents_page` can scan past non-matching
retained rows while returning at most `limit + 1`; it is recorded as a latency
residual for P3-11, where a per-filter index or a scan cap with a continuation
cursor is decided. The in-memory occupancy map can grow with sessions reported
during the process lifetime; it is a known pre-existing residual, not a store
read. Neither is a memory risk.

## 3. 10c — offline `swarm downgrade` and `receipt show`/`consume`

Sources: SPEC §12.5, §14.10 and §12.3/§12.4; rulings #1387 (offline
`draining_out` abort, `fencing_in` conflict, platform split), #1424 (intent
cap), #1438 (lineage grants cap and the streamed digest). The offline path
shares the 10b code: the core `AuthorizationLoss` set, the hand-back builder and
`swarm.handback.consume`. The CLI is a thin wrapper over the store.

### 3.1 Preconditions and order

- `swarm downgrade --request <file> --receipt <abs path>` is a CLI-only command
  on a stopped kernel: `operator approve` refuses a `swarm.downgrade` request
  file, the request schema is marked "not a wire method", and no network
  listener or `discovery.json` is produced on this path (#1504 items 1, 4, 12).
- Order (#1607 / §12.5): home check → instance lock (`kernel_running` while
  `serve` runs) → store open and migrate → request parse (strict I-JSON,
  `format: 1`, `kind: "operation"`, `method: "swarm.downgrade"`, `params`
  exactly `downgrade_request`, unknown fields refused) → `--receipt` absolute
  and equal to any `receipt` in the file (else `invalid_params`) → re-run
  lookup → operator check (unknown or revoked → `forbidden`; Swarm outside the
  operator's stored scopes → `not_found`) → CAS → summary, backoff and
  passphrase.
- Refusals before the passphrase read, with no failure counted and nothing
  written: a stale `expected_{mode,policy,lineage,placement}_revision` or
  `expected_driver_epoch` → `conflict`/`revision_mismatch`; an already-`native`
  Swarm, including an open `fencing_in` → `conflict`/`already_in_mode`; an
  unregistered Swarm → `not_found`; the same `operation_id` with a different
  params digest → `conflict`/`operation_conflict`.
- Wrong passphrase: verification failed, `operator.passphrase.failed` audited
  with "command swarm downgrade", attempts counted with backoff, nothing
  committed.
- The home is owner-only. The passphrase never appears in argv, the
  environment, logs or the audit body; the receipt file carries no secret.

### 3.2 The transaction

- `Service::offline_downgrade` is the transaction in the server crate, over the
  locked store and the persisted configuration, with no transport: it re-checks
  the operator's revoked flag and epoch and the CAS, then in one transaction:
  - an open `draining_out` transition closes as aborted (reason exactly
    `offline_downgrade`, audited as `swarm.mode.abort`); `fencing_in` was
    already `conflict` before the passphrase;
  - every non-terminal item settles with reason `downgraded`: `queued` and
    `dispatching` deliveries expire (`uncertain` ones stay `uncertain`, and
    `queued` with `outcome_unknown` becomes `uncertain`), pending intents fail,
    pending proposals become `superseded`;
  - authority becomes `native`, `mode_revision` + 1, the attachment is revoked
    and `driver_epoch` + 1;
  - the hand-back is written with `offline: true`, the `operation_id` in place
    of a transition, and `before` = the state at the downgrade;
  - the audit is `swarm.mode.commit` with `offline: true`,
    `auth_method: "token+passphrase"` and no `grant_id`; the operation record is
    `token+passphrase` with no grant; the passphrase attempts reset.
- Caps hold by construction (`config.per_swarm` ≤ 4,096 by validation, refused
  at `serve` start and in the CLI naming the key); the defensive refusal is
  `invalid_params` with counts for deliveries > 4,096, intents + live lineage >
  1,791, or grants above `MAX_LINEAGE_GRANTS_BYTES`, and exactly at the limits
  succeeds, and the cap refusal happens before the passphrase. `uncertain`
  deliveries are not silently capped (kernel-dev's report is checked against the
  code). The narrowed grants rule applies (P3-10b3): a
  row the record carries (live, or a terminated generation an open intent
  names) above the cap refuses before anything is written; an unreferenced
  terminated generation is not carried and not checked.
- The digest is streamed over the item rows.
- Receipt: body `{format: 1, receipt_id, swarm_id, operation_id,
  handback_digest}`, created exclusively and owner-only (0600). A write failure
  after the commit names the receipt ID in the error; a re-run or
  `swarm receipt show` recovers.
- Re-run of the same request: no passphrase, prints the identical stored
  record; writes the receipt only if the path is free, otherwise leaves the
  file untouched with a note.
- Fault injection at any point leaves no trace.
- Output on stdout: `{"format":1,"handback":{header,policy,lineage,intents,
  deliveries},"handback_digest","consumed":null|{…}}` per `handback_record`.

### 3.3 `receipt show`

- Prints the record for online and offline hand-backs alike, with its
  consumption state; read-only, no secret, any platform, with `serve` stopped or
  running. For an online record the printed `--operation-id` is the
  `swarm.mode.begin` operation.
- The CLI recomputes the digest from the stored rows before printing; a mismatch
  fails with `corrupt_store` and changes nothing. An unknown ID is a typed
  failure.
- A missing, partial or stale receipt file does not matter: the store is the
  authority.

### 3.4 `receipt consume`

- `--operation-id` is the downgrade `operation_id` for an offline record and the
  begin operation for an online one; anything else → `conflict` /
  `operation_conflict`. A wrong Swarm → `not_found`, a wrong digest →
  `digest_differs`, a record consumed by another consumer operation →
  `already_consumed`.
- The consumer is `local:cli`, a reserved name that can never parse as a
  principal ID (non-collision test); the audit records it.
- Idempotent on `consumer_operation_id` alone, across the CLI and the wire
  `swarm.handback.consume`: a replay prints the same record and writes no
  second `swarm.handback.consumed` row.
- Runs beside a running `serve`: no lock, no migration. The digest is
  re-verified from the stored items; a tampered row is `corrupt_store` and
  consumes nothing.
- Two concurrent consumers: exactly one wins; the other gets the same result
  (same `c`) or `already_consumed` (different `c`), never a partial mark.

### 3.5 After restart

- `serve` honours the committed record: the Swarm is a managed `native` Swarm,
  every kernel-primary method is refused (0.3 `conflict` /
  `not_kernel_primary`), including a retained Driver credential's
  `message.send`, `session.bind`, `driver.*` and `member.*`.
- Nothing settled by the downgrade is replayed; leases and reports of the
  earlier `driver_epoch` are invalid.
- `delivery.resolve` and `intent.resolve` stay available for work the downgrade
  left `uncertain`.
- A later switch to `kernel` is a new gated transition; lineage is not
  re-imported automatically.

### 3.6 Platform split and secret handling

- `swarm downgrade` is Unix-only; on any other platform it fails closed before
  touching the store. That non-Unix path is **code-reviewed only** and is
  described exactly like that (#1504 platform). `receipt show` and
  `receipt consume` read no secret and work on every platform (ruling #1387).
- The request file carries the passphrase material; the receipt file carries no
  secret. Neither appears in argv, environment or logs.

### 3.7 Fault matrix

- Failpoints at: lock acquisition, request validation, passphrase/backoff,
  CAS, delivery settlement, intent settlement, proposal supersede, authority
  write, hand-back item writes, audit write and the receipt-file write.
- Fault injection at any point leaves no trace: the fully committed downgrade
  or the previous state, never a partial one. A receipt-file write failure after
  the commit returns an error naming the receipt ID, and a re-run or
  `receipt show` recovers. SIGKILL before the commit: nothing settles; a re-run
  with the same `operation_id` completes the downgrade.

### 3.8 Spec notes to land with 10c

- §12.5 carries the `#1503`/`#1504`/`#1506` wording: the request is CLI-only
  (schema marked "not a wire method") and `operator approve` refuses
  `swarm.downgrade` (#1504 item 1); `--receipt` is required and authoritative
  (a differing `receipt` member in the file is `invalid_params` before the
  passphrase); the check order with the CAS conflict before the passphrase, so
  a stale request costs no attempt (#1504 item 3); the exclusive `O_NOFOLLOW`
  0600 receipt create; the re-run rule (same `operation_id` and digest prints
  the stored record without a passphrase and writes a missing receipt; a
  different digest is `conflict` / `operation_conflict`, the §14.13 reason;
  #1503's `operation_id_reused` was a draft, withdrawn in #1609; the
  §14.13 reason is `operation_conflict`); and one output
  object, `handback_record` (#1504 item 12).
- §12.5 states the `draining_out` abort (`offline_downgrade`) and the
  `fencing_in` `conflict`, and that an already-`native` Swarm is `conflict` /
  `already_in_mode` (`#1507`, no new reason).
- §12.5 states that the offline record's caps hold by construction
  (`config.per_swarm` ≤ 4,096 by validation, refused at serve start and in the
  CLI naming the key), that the defensive refusal is tested on an impossible
  store state, and that the streamed digest is shared with the online commit;
  kernel-dev reports whether `per_swarm` bounds `uncertain` deliveries and must
  not silently cap them (#1504 item 8, #1506 item 3).
- §12.5/§14.10 state that offline consume applies to any hand-back (an online
  record's `--operation-id` is the begin operation), takes the store lock beside
  a running `serve`, uses `local:cli` as the consumer, keys idempotency on
  `consumer_operation_id` across the CLI and the wire, and writes no second
  audit row on replay.
- The CLI is not frame-bound, but its parts must match `swarm.handback.get`
  field by field. The stdout object is
  `{format, handback, handback_digest, consumed}`.
- Test support (#1607): the runner gains `offline_downgrade`, `receipt_show` and
  `receipt_consume` steps, dotted `result_fields` with numeric indexes,
  `operation_auth` for `swarm.downgrade`, and the harness stores each fixture
  operator's scopes (the offline path reads stored scopes). The offline step
  assumes the passphrase is already verified; the wrong-passphrase case is a
  CLI test, not a runner step.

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
  (#1436); the 1,536 worst-case `intents` cap as designed at 10b (#1426; raised
  to 2,815 by 10b2, #1527); a policy part beyond the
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
  replay/digest/operator (the `offline_downgrade` / `fencing_in` conflicts
  belong to the 10c CLI cases below).
- `switch-drain-revisions` — a terminate during the drain then a successful
  commit; a `stop_all` during the drain then a successful commit; a policy
  change with a new digest gets `conflict`/`revision_mismatch`; the hand-back
  records all four revisions before/after, `state.before` is the begin snapshot
  for manifest items and pre-settlement for post-begin intents, and a delivery
  reason appears only when the commit settled it.

The 10b tests use both stores; the failpoints cover begin, the draining-out
methods, the deadline settlement, the hand-back write and consume, and the
commit.

### 4.4 P3-10b2 cases (accumulation and bounds; to draft with the step)

- `exempt-intent-accumulation` — terminations until the threshold: spawn and
  approve allowed below it, `busy` at it, a further termination still accepted,
  the open exempt count visible in the store. A mixed path (`stop_all`, then
  singles) reaches the same state.
- `exempt-intent-gates` — at the threshold, `member.reset`, `placement.change`,
  the `to: kernel` begin and commit, and `policy.commit` with a plan all answer
  `busy`; below it they proceed to their normal checks (and their normal
  refusals), so the gate is the only difference.
- `exempt-intent-never-refused` — at the threshold, `member.terminate`
  (one/remove/`stop_all`), `intent.resolve`, `session.bind`, driver reports and
  the drain still work; a bind that converts a dispatching `create`, `reset` or
  `rebind` succeeds and does not grow the open total.
- `exempt-intent-import-gate` — a `to: kernel` begin and commit with a
  non-empty import are `busy` at the threshold and proceed at 511; an empty
  import is unaffected; the import issues no exempt intents (its retirement is
  lineage-only), so the count does not move.
- `exempt-intent-release` — `intent.resolve` of exempt intents lowers the count
  and reopens the gated set; the resolved ones leave the hand-back's
  non-terminal set.
- `exempt-intent-race` — two gated calls racing just below the threshold admit
  exactly one, the other `busy`; a bind racing a gated call never leaves the
  total above the bound.
- `handback-bound` — the seeded caps (intents 2,815, lineage 1,791,
  deliveries 4,096) write and read a record at the bound; an impossible
  `max+1` state (2,816 intents) is `invalid_params`, the transition stays open
  and abort works; the reachable maximum 2,047 is built through real
  operations (256 spawns, leases, binds, resets, `stop_all` during the drain),
  including a frozen intent converted and appearing twice. The new
  `handback_counts` runner expectation (`{step: {lineage?, intents?,
  deliveries?}}`) reads the stored item counts of the record that step returned.
- `handback-bound-schema` — the schema `maxItems` (1,791 / 2,815 / 4,096) equal
  the constants; a test reads `protocol/schema/authority.json` and fails on
  drift. `MAX_NATIVE_MANIFEST` has no schema field, so the manifest bound is
  checked by its own case.
- `config-per-swarm-bound` — `per_swarm` 4,096 accepted, 4,097 refused at load,
  so the delivery part cannot exceed its cap by configuration.
- `begin-native-manifest-bound` — a `to: native` begin at the derived manifest
  bound opens `draining_out`; one item over is refused with the explicit error
  and freezes nothing.
- Regression: the 10b vectors and the 9a/9b expectations unchanged; the
  termination settlement is untouched; the online commit that would have hit
  the old defect now never sees the state (a boundary test at the derivation).

### 4.5 P3-10b3 cases (row bounds, indexes and parity; to draft with the step)

- Runner: `lifecycle_rows_read_at_most: {step: n}` asserts the store's row
  counter for that step. Use a small constant per hot path; run each case twice
  with the seed doubled and keep the same bound.
- Vectors/tests: `bounded-hot-paths` (one vector per path or a matrix, on both
  stores over the seeded state), `bounded-latest` (a member with many
  generations), `bounded-begin-grants` (the one behaviour change, three cases:
  unreferenced terminated over-cap, referenced terminated over-cap, live
  over-cap), `bounded-counter-invisible` (counter on/off identical), plus the
  store tests `explain-indexes` and `v11-migrates` and the parity test
  `occupancy-parity` (terminated occupied sessions).
- The heavy seed is built by the store fixture (10,000 terminated lineage rows
  with near-cap grants, 10,000 terminal intents, 10,000 decided proposals and
  10,000 old sessions); it is a fixture state, never a wire path.
- `no-expectation-changes`: no existing vector is edited; the full suite,
  including the 16 switch vectors and the 9a/9b set, passes unchanged.

### 4.6 10c cases (CLI and store tests, not wire vectors)

The offline path is a CLI over the store, so these are integration tests on a
temporary kernel home rather than protocol vectors. Runner support (#1607):
`offline_downgrade`, `receipt_show`, `receipt_consume`, dotted `result_fields`
with numeric indexes, `operation_auth` for `swarm.downgrade`, and stored
operator scopes. The offline step assumes the passphrase is verified; the
wrong-passphrase case is a CLI test.

The **first item** is the direct test of the narrowed begin-grants rule (Lead
#1592/#1595), shared by the online begin and the offline downgrade:
- (a) a terminated over-cap generation that no open intent names: the begin
  opens `draining_out` and the record does not carry it; the offline downgrade
  proceeds;
- (b) the same row named by an open intent: `invalid_params` naming the member
  and generation, nothing frozen, no audit; the offline CLI refuses before
  writing anything;
- (c) a live over-cap row: still `invalid_params` (the existing online test,
  re-run for the offline path).
The reference set is exactly the open intents' `(member_id, generation)` pairs:
a terminal intent does not trigger (b), and a delivery reference does not
either.

- `downgrade-request` — strict I-JSON with `format: 1`, `kind: "operation"`,
  `method: "swarm.downgrade"` and `params` exactly `downgrade_request`, unknown
  fields refused; `--receipt` must be absolute and equal to any `receipt` in
  the file; `operator approve` refuses the request file; a symlinked, oversized
  or non-I-JSON file fails closed.
- `downgrade-order` — home → lock (`kernel_running`) → store open and migrate →
  parse → receipt check → re-run lookup → operator check (`forbidden` for
  unknown/revoked, `not_found` outside the stored scopes) → CAS → summary,
  backoff and passphrase. A failure at each step leaves the store unchanged.
- `downgrade-refusals` — before the passphrase, with no terminal read, no
  attempt counted and nothing written: stale revisions → `revision_mismatch`;
  already `native`, including an open `fencing_in`, → `already_in_mode`;
  unregistered → `not_found`; same `operation_id` with a different digest →
  `operation_conflict`.
- `downgrade-passphrase` — a wrong passphrase fails verification,
  `operator.passphrase.failed` is audited with "command swarm downgrade", the
  attempt is counted with backoff and nothing is committed; a success resets
  the attempts.
- `downgrade-success` — one transaction: an open `draining_out` closes as
  aborted (reason `offline_downgrade`, audited as `swarm.mode.abort`); every
  non-terminal item settles with `downgraded` (`queued`/`dispatching` expire,
  `uncertain` stays, `queued` with `outcome_unknown` → `uncertain`, pending
  intents fail, pending proposals are `superseded`); authority `native`,
  `mode_revision` + 1, `driver_epoch` + 1, attachment revoked; the hand-back is
  `offline: true`, carries the `operation_id`, has no transition, and `before`
  is the state at the downgrade; the audit is `swarm.mode.commit` with
  `offline: true`, `token+passphrase` and grant "-"; the operation record is
  `token+passphrase` with no grant; fault injection at any point leaves no
  trace.
- `downgrade-no-listener` — the path opens no socket and writes no
  `discovery.json`.
- `downgrade-caps` — > 4,096 deliveries, intents + live lineage > 1,791, or
  grants above `MAX_LINEAGE_GRANTS_BYTES` → `invalid_params` with counts;
  exactly at the limits succeeds; `per_swarm` 4,097 is refused at `serve` start
  and by the CLI naming the key; `uncertain` deliveries are not silently capped
  (checked against the code).
- `downgrade-receipt-file` — body `{format: 1, receipt_id, swarm_id,
  operation_id, handback_digest}`, exclusive and 0600; a write failure after the
  commit names the receipt ID; a re-run writes the receipt only if the path is
  free and otherwise leaves it with a note; `receipt show` recovers.
- `downgrade-replay` — the same `operation_id` and digest prints the identical
  stored record without a passphrase; a different digest is
  `conflict` / `operation_conflict`; a new operation on the now-`native` Swarm is
  `conflict` / `already_in_mode`.
- `downgrade-output` — stdout is
  `{"format":1,"handback":{header,policy,lineage,intents,deliveries},"handback_digest","consumed":null|{…}}`
  and validates against `handback_record`.
- `receipt-show` — online and offline records alike; read-only; a digest
  mismatch with the stored parts → `corrupt_store` (recomputed before printing);
  an unknown ID is a typed failure.
- `receipt-consume` — `--operation-id` is the downgrade operation for offline
  records and the begin operation for online ones, anything else →
  `conflict` / `operation_conflict`; wrong Swarm → `not_found`; wrong digest →
  `digest_differs`; another consumer operation → `already_consumed`; the
  consumer is `local:cli`; idempotent on `consumer_operation_id` alone across
  the CLI and the wire; no lock and no migration beside a running `serve`; a
  tampered row → `corrupt_store`.
- `receipt-consume-race` — two consumers at once: exactly one wins, the other
  gets the same result or `already_consumed`.
- `receipt-consume-local-cli` — `local:cli` never parses as a principal ID
  (non-collision test); a replay writes no second `swarm.handback.consumed` row.
- `handback-record-schema` — the printed object validates against the
  `handback_record` schema definition, which is marked "not a wire method".
- `downgrade-platform` — the non-Unix refusal is **code-reviewed only**; the
  receipts work on every platform.
- `downgrade-crash` — the §3.7 fault points: the committed record or the
  previous state, never partial; a re-run completes or prints; `serve` refuses
  every kernel-primary method for the managed `native` Swarm afterwards.
- `offline-bounded-reads` — a store with 50,000 retained generations still
  starts and prints one record, because the CLI uses the 10b3 reads (live plus
  referenced generations).
- `live-no-policy-guard` (10b3 follow-up carried by 10c, Lead #1597/#1609) —
  the `live()` `None` arm carries a comment and a `debug_assert!` that the
  caller resolved a policy; a check confirms no caller reaches it without one
  (send/spawn/approve/terminate/lease resolve `members()` first, `session.bind`
  returns `not_found` before `live()`, shadow never calls it), and the
  policy-less answers are unchanged.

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
- P3-10b2 (A′, #1515) bounds the cap-exempt and conversion intents: at the
  512-open threshold `member.spawn`, `member.approve`, the `to: kernel` begin and
  commit with a non-empty import, `member.reset`, `placement.change` and a
  `policy.commit` plan that issues intents answer `busy`, while `session.bind`,
  termination, `intent.resolve`, reports and the drain are never refused and a
  bind converts without growing the total; the invariant T + L ≤ 1,791 gives
  hand-back `intents` 2,815 (reachable 2,047, with a converted frozen intent
  appearing twice), `lineage` 1,791 and `MAX_NATIVE_MANIFEST` 5,887; the comment,
  the constants, the schema `maxItems` and the drift test agree; begin and commit
  refuse over-bound states with `invalid_params` and the counts, writing nothing;
  the measured worst case is 20,157,763 bytes; `per_swarm` ≤ 4,096; 10b/9a/9b
  behaviour is unchanged;
- P3-10b3 bounds the five hot reads (lineage, latest per member, intents,
  proposals, current_sessions) with the V11 partial indexes and the row counter:
  every hot path stays at a small constant row count over a heavily seeded
  store, `EXPLAIN QUERY PLAN` shows index use, terminated members' occupied
  sessions keep exact occupancy parity, the only behaviour change is the begin
  grants check (live rows plus the terminated generations open intents
  reference), and no other expectation changes;
- 10c's CLI-only strict request and the `operator approve` refusal, the #1503
  check order, the offline CAS/settlement (`Service::offline_downgrade` sharing
  `plan_loss`, the hand-back writer and the digest) and the `draining_out` abort
  (`offline_downgrade`) versus the `fencing_in` conflict hold; the offline
  hand-back matches the online record (parts, caps by construction, streamed
  digest, `offline` / `operation_id` / receipt id) and the same uncertain-state
  rules apply; the `operation_id` + digest re-run versus
  `operation_conflict`; `receipt show`/`consume` cover any hand-back,
  immutable, digest-pinned, single-use under the store lock with `local:cli`
  and cross-surface idempotency, and safe with `serve` stopped or running; the
  Unix-only downgrade and the cross-platform receipts hold; a crash at any
  write point leaves the committed record or the previous state, never a
  partial one;
- the shared AuthorizationLoss refactor leaves the 9a/9b expectations unchanged;
- the full Rust and plugin gates and the vectors pass on both stores, with the
  frozen hashes and logs; residuals and unverified platforms are recorded for
  the Lead.

### Gate-integrity note (Lead #1577/#1579)

The verifier snapshots for 10a, 10b and 10b2 were populated with `cp -p` from
the development worktree, so they were exposed to shared-`CARGO_TARGET_DIR`
artifact reuse by mtime. No anomaly was observed: the counts and behaviour
matched the frozen bytes, and the vectors and parity expectations held. The one
confirmed stale-reuse instance is the 10b `383` count, where a verifier-local
scratch test stayed in a reused test binary; it is corrected in the 10b
re-verification and changed only a count. These runs are recorded as
**mtime-exposed (`cp -p`), consistent evidence, not re-gated**; every merged
commit also passed the Lead's merge gate, which used a fresh worktree, plain
`cp` and a `touch` of the tracked files before the first cargo command. From
P3-10b3 on, verifier snapshots use a fresh `git worktree add`, plain `cp`,
`git ls-files -z kernel | xargs -0 touch` plus the candidate files, logged with
`touch` and `git status` before the first cargo command.
