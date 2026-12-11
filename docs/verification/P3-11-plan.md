# P3-11 verification plan — reads, separation and fail-closed

Independent plan for P3-11 (Lead #1649 split and #1647; SPEC §14.11, §14.12,
§14.14 item 11; ADR 261209-140000 §6.7). 11a shapes the authoritative
decisions and the event boundary; 11b adds the 0.3 read surface. This is the
verifier's plan, not an implementation. kernel-dev's 11a spec (#1650) is the
acceptance text for 11a; 11b's spec follows separately.

## 0. Rulings the plan verifies

- **11a** has no new wire methods and no schema change: the terminal-intent
  grants case (A1), separation and fail-closed (A2), lower-session event
  filtering (A3), and the V12 intent-filter indexes (A4).
- **11b** is 0.3-only read surface: `capability.check` audit and ledger growth,
  `swarm.status` bounds, `as_of` on message reads, principal-bound
  `message.list` cursors, `auth_method` on window records and evidence views,
  and the Feed proof.
- **Lower-version byte-identical shapes.** Every 0.1/0.2 method and event shape
  stays exactly as it is. Anything new is 0.3-only and must be absent in lower
  sessions, not merely ignored.
- **Observer denial everywhere.** An observer is refused every §14 method; it
  may call only `shadow.submit` and `shadow.gap`.
- **No shadow input.** Contrary observer facts, windows, stages and comparisons
  never change an authoritative decision.
- **`capability.check` ledger growth** is examined, not assumed: one audit row
  per call, the scope stored only as its SHA-256, under the existing audit
  retention. If the ledger is unbounded, that is a Lead decision, not a silent
  acceptance.
- D2 defaults (Lead #1699/#1701): 60 burst, 10/min refill. The SPEC formula is
  rows/day per (principal, Swarm) = burst + per_minute × 1,440 = 60 + 14,400 at
  the defaults, about 4.3 MB/day per pair at the ~300 B estimate; the figure is
  checked against the measured audit-row size from the HANDOFF and stated as
  scaling with the number of (principal, Swarm) pairs.
- Accepted residuals (Lead #1687): a mixed pending hint is tagged 0.1 and
  reaches lower drivers, but a lower driver's lease returns native work only, so
  nothing about kernel Swarms leaks; an unreadable authority is tagged 0.3
  (fail closed by design); `rows_read_at_most` is a runner capability only and
  no vector needs it.

## 1. 11a — decisions, separation, events, indexes

### 1.1 A1 terminal-intent reference (first item)

- A terminated generation whose grants exceed the 8 KiB canonical cap is
  referenced only by a `done`, `failed` or `cancelled` intent: the `to: native`
  begin opens `draining_out` and the row is not in the hand-back lineage set.
- Control: the same row referenced by a `pending` intent refuses the begin with
  `invalid_params`, naming the member and generation (#1595).
- The record is checked with `handback_counts` (lineage excludes the row) and
  the begin audit count; both stores.
- The reference set is `open_intents` only, so a terminal intent cannot trigger
  the check; the test proves it through the record, not through a code comment.

### 1.2 A2 separation (§14.12, §14.14 item 11)

- **No shadow input**, checked two ways (Lead #1662/#1661):
  - a **source guard** test: outside `shadow/`, the only `ShadowStore` reads are
    `authority.rs` `shadow_window`, `operator.rs` `shadow_window` and
    `switch.rs` `open_window_of` (SPEC §14.12 names the list), so no decision
    path can consult shadow state;
  - a **behavioural** test: on a `kernel` Swarm the 0.3 branch of
    `authority_gate` refuses `shadow.window.open`, `shadow.submit` and
    `shadow.gap` with `conflict`/`not_native` (submit and gap are the new
    refusals); lower sessions get `forbidden` with no data; `shadow.window.close`
    stays allowed. A test-only `seed_authority` step reaches the "window still
    open on a kernel Swarm" state. Seeding shadow data is not required.
- **Observer sweep.** An observer calling each §14 method in a 0.3 session gets
  `forbidden`. In a 0.2 session the same; in 0.1 the observer role is
  `unauthenticated` and the methods are unknown (`protocol_error`). The sweep is
  exhaustive over the §14 method list, including the reads and the switch and
  hand-back methods.
- **`shadow.window.open`** on a `kernel` Swarm → `conflict` / `not_native`
  (kept from the existing test).
- **One test per fail-closed row:**
  - `facts_missing` (§14.12 aligned to §7.1, option A): "no current session"
    means a **known, non-current** session — a parent or actor with one gets
    `forbidden`/`not_live`, and a stale sender epoch gets `conflict`; a
    never-bound session reference keeps §7.1's `not_found` (the driver attested
    it, so nothing leaks); a recipient with no session is queued and never
    delivered without a lease.
  - `lineage_unknown`: a member in neither the policy nor the lineage →
    `not_found` as recipient, target or bind; as parent or actor →
    `forbidden`/`not_live`; and a **sender** whose current session belongs to
    such a member → `forbidden`/`not_live` with a reason (`attested_session`
    fixed; it used to be a reasonless conflict). A terminated member's revoked
    epoch still gets `conflict` (`revoked_send` unchanged). Both stores.
  - `proposal_missing`: `member.approve` of an unknown proposal checks the gate
    first — without a grant `forbidden`/`approval_required`, with a valid grant
    `not_found`; authorization never reveals whether a proposal exists.
  - `baseline_missing`: no committed policy → `not_found` for every method that
    needs one.
  - `evaluator_unavailable`: an injected store fault on the decision read →
    `internal`, nothing committed.
  - `snapshot_drift`/`policy_stale` and `scope_*` are structural: they have no
    authoritative counterpart input, so they get no test and are documented.
- **Drain and expiry inputs.** No plugin-reported `cap`, `running`, `position`,
  `reserved` or time value exists as a parameter; one test shows that a request
  carrying such a field is refused by the closed schema (`invalid_params`),
  and the code review confirms the drain reads only kernel state, the queue and
  the authenticated occupancy reports.

### 1.3 A3 lower-session event filtering

- **Rule.** An event about a `kernel` Swarm never reaches a connection
  negotiated below 0.3; events about `native` Swarms, including managed native
  ones, reach lower connections exactly as today.
- **Mechanism.** The service tags each event at emission with an internal
  `min_version` (0.3 when the Swarm's authority is kernel). The transport
  compares the tag with the connection's negotiated version only; it performs
  no store or cache read. No wire event shape changes.
- **`message.state`** is tagged per its Swarm; **`delivery.available`** splits
  the pending flag into native and kernel work (native pending → all the
  driver's connections; only kernel pending → 0.3 only); **`lifecycle.available`**
  is unchanged (attached connection only, and attach is 0.3-only).
- **Tests (transport level, real socket)**, with a 0.2 operator and a 0.2
  driver beside 0.3 ones:
  - kernel `message.state` and `delivery.available` reach the 0.3 connections
    and not the 0.2 ones;
  - native events reach both;
  - a driver with mixed native and kernel work gets one event on both
    connections;
  - the `available_interval_ms` rate limit still holds.
- **Byte-identical shapes.** A 0.2 connection receives exactly the frames it
  receives today for native Swarms (compare the encoded frames of a fixture
  run with and without the tag, and the 0.2 event schema); the tag is internal
  and never appears on the wire.
- **Structure.** The transport crate has no store dependency (crate graph and
  `use` review), so it cannot read anything to decide filtering.

### 1.4 A4 V12 intent-filter indexes

- V12 adds three indexes: `intents_by_state (swarm_id, state, seq)`,
  `intents_by_member (swarm_id, member_id, seq)` and
  `intents_by_member_state (swarm_id, member_id, state, seq)` (Lead
  #1661/#1662).
- The store test `a_v11_database_migrates_to_v12_with_filtered_intent_indexes`
  checks, for the state filter, the member filter and both together, each with
  and without a `seq <` cursor:
  - `EXPLAIN QUERY PLAN` uses the expected index, with no `TEMP B-TREE` and no
    leading `SCAN`;
  - after inserting 2,000 non-matching rows, `StatementStatus` shows
    `FullscanStep == 0` and `VmStep < 200` per page;
  - the negative control `AND +state='pending'` (index disabled) returns the
    same rows with `>= 2,000` VM steps.
- `rows_read` counts returned rows, so it is not scan evidence; the VM-step
  measurement is (Lead #1661).
- The V11 → V12 migration keeps the data; the answers are identical; the
  existing intent page tests pass unchanged.

## 2. 11b — the 0.3 read surface

The baseline facts are from the code at `133ee58` plus 11a: `capability.check`
and `swarm.status` are in the schema but not implemented; `message.get`/`list`
do not emit `as_of` though the schema has it as 0.3; five paged reads tag the
cursor with the params only, and `shadow.windows`/`shadow.stages` use raw IDs as
cursors; `window_record` has no `auth_method` though the open operation row
holds it (operations rows are never deleted).

- **Stale-occupancy hint pin (item 1; 11a residual).** A vector on both stores
  drives a stale idle occupancy entry and expects no `delivery.available`, then
  a current idle one and expects `delivery.available` (`event_versions`), and a
  lease of the queued delivery either way.
- **`as_of` on `message.get` and `message.list` (0.3 only).** The six revision
  fields plus `read_at_ms`, read in the same transaction as the result, one per
  page; absent at 0.2, whose frames stay byte-identical.
- **Principal-bound cursors on all eight paged reads** (`message.list`,
  `swarm.list`, `intent.list`, `member.proposals`, `shadow.windows`,
  `shadow.stages`, `swarm.handback.get`, and the new `swarm.status`
  `member_cursor`). Tag =
  SHA-256(label ‖ principal ID ‖ params without cursor); a foreign or
  other-params cursor gets the existing `invalid_params` "cursor is not valid
  for these params" and reveals nothing else; the shadow cursors become opaque
  tagged positions. **Every protocol version** (D1, #1694/#1700): 0.1, 0.2 and
  0.3, with the wire shape unchanged and the SPEC stating it as a correction.
  Per method: same-principal success and cross-principal refusal at 0.2 and at
  0.3 (0.3 only where the method is 0.3-only), non-interchangeable pages, and
  the one-time `invalid_params` for a pre-upgrade raw shadow cursor.
- **`auth_method` on `window_record` (0.3 only, never `grant_id`).** Read from
  the open operation row in the same read; absent when that row has no auth
  (pre-V7); no migration. Evidence views: `shadow.windows`, `shadow.report` and
  `swarm.mode.get` (test only for the last). At 0.2 the frames stay
  byte-identical.
- **`capability.check` (driver, 0.3).** The actor must be current and in the
  policy or an active lineage member (else `forbidden`/`not_live`); grants are
  evaluated under the current revisions; result `{allowed, actor_epoch,
  as_of}`; exactly one audit row per call (actor, capability, purpose,
  `scope_sha256`, outcome), and the raw scope never appears in the audit, logs
  or errors. **Rate bound** (D2, #1694/#1700/#1701): a token bucket per
  (principal, Swarm), in memory only and never persisted; config
  `capability_check_burst` 1–10,000 default **60** and
  `capability_check_per_minute` 1–6,000 default **10**, out-of-range refused at
  serve start; over budget it returns `busy`, writes no audit row and allows
  nothing; one principal cannot drain another's budget. **Bucket lifetime**
  (Lead #1709): a bucket is never dropped when a connection closes — a
  close-and-reconnect loop must not refill the burst; only a bucket that has
  refilled to full is evicted (a full bucket carries no debt); a revoked
  principal's buckets may be dropped; the map is bounded by (principals that
  exist) × (Swarms in their scope); a kernel restart refills every bucket and
  stays a recorded residual. The plan checks the SPEC's worst-case figure
  against the defaults and the **measured** audit-row size (not the ~300 B
  estimate) and that the total is stated as scaling with the number of
  (principal, Swarm) pairs, and tests bucket isolation between two drivers in
  one Swarm, plus the bypass case: exhaust the bucket, close, reconnect as the
  same principal, and the next `capability.check` is `busy` at once with no
  audit row and nothing allowed.
- **`swarm.status` (operator, driver; not gated; 0.3).** Contents per §14.11
  with the provider counts as for `driver.lease`, in one transaction and within
  `max_frame`. **Member paging** (D3, #1694): `member_cursor?` and
  `members_next_cursor?`, ordered by `member_id`, at most 512 per page, the
  cursor bound to the principal and params, aggregates always whole-Swarm. The
  schema change goes to integration-dev to regenerate `wire-v03`.
- **Feed proof.** Operator `message.get`/`list` are token-only on `kernel` and
  managed `native` Swarms; a driver's `viewer` must be the current session of a
  policy member or an `active` lineage member; no member ID, native agent ID or
  plugin field stands in for a viewer.
- **Lower-version shapes.** Every touched method and event is compared between
  0.2 and 0.3: 0.2 frames are byte-identical; new fields are absent, not null.

Residual outside 11b: `shadow.stages` without a `window_id` loads up to 10,000
window IDs per call; recorded for P3-11 or later, not accepted silently.

## 3. Cases and vectors

- 11a: Rust tests only (testkit/server/store/transport); the transport event
  tests use real sockets rather than the vector runner. The new runner keys
  `event_versions`, `advance_ms` and `seed_authority` arrive with the handoff;
  integration-dev gets a TS slot for them before the Lead's gate.
- `driver.occupancy` now raises a delivery hint only for Swarms of current idle
  sessions; a stale occupancy entry raises none. This behaviour change gets a
  vector, not only a unit test.
- 11b: vectors for `capability.check`, `swarm.status`, `as_of`, the
  cross-principal cursor refusals (`message.list`, `swarm.list`, `intent.list`,
  `member.proposals`, `shadow.windows`, `shadow.stages`, `swarm.handback.get`)
  and the `auth_method` shape, plus the Feed cases; the plugin schema test runs
  them (integration-dev coordinates the runner keys).
- Every 11a/11b case runs on both stores where the store matters, and the
  versioned shapes are compared, not assumed.

## 4. Evidence and verdict

Passed only when:
- A1's terminal-intent begin succeeds and the row is absent, and the pending
  control refuses; both stores;
- every §14.12 fail-closed row has its test under the #1662 wording (known
  non-current sessions, the ghost-member sender with a reason, the gate-first
  approve), the observer sweep is exhaustive, the no-shadow-input source guard
  and the shadow-write refusals hold, and the drain/expiry inputs are
  structurally absent and schema-refused;
- the event rule holds over a real socket for kernel and native Swarms,
  `delivery.available` splits correctly, the rate limit holds, the 0.2 frames
  are byte-identical and the transport has no store read;
- V12 migrates with data kept, the filtered plans use the three indexes, and
  the scan cost is bounded by VM steps against the index-disabled control;
- 11b's read surface is 0.3-only, the 0.2 shapes are byte-identical, the
  `capability.check` ledger growth is quantified for the Lead, `swarm.status` is
  bounded, `as_of` is transactional, every paged read refuses a foreign cursor
  (the seven methods above), and the Feed proof holds;
- the full Rust and plugin gates, the cross clippy and the vectors pass on a
  frozen snapshot with the hashes and logs recorded.
