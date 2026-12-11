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

- **`capability.check`.** One audit row per call; the scope is stored only as
  its SHA-256; the audit records actor, capability, purpose and outcome. The
  ledger-growth bound is derived: row bytes × the call rate the connection
  caps allow × the retention (audit rows are not pruned today), and the Lead
  decides whether that is acceptable or needs a cap. The test also checks that
  the raw scope never appears in the audit row or an error.
- **`swarm.status`.** Member rows ≤ 512 with the schema's explicit overflow
  behaviour; the response stays within `max_frame`; per-provider counts and
  `as_of` are consistent in one transaction.
- **`as_of` on `message.get` and `message.list`.** The six revision fields plus
  `read_at_ms`, read in the same transaction; each page carries its own
  `as_of`; absent in lower sessions; a cached page keeps its own `as_of`.
- **Principal-bound cursors, every paged read** (Lead #1653; SPEC §7.1). A
  cursor is valid only for its own principal and its exact params. The
  cursor-bearing methods are `message.list`, `swarm.list`, `intent.list`,
  `member.proposals`, `shadow.windows`, `shadow.stages` and
  `swarm.handback.get`. Each gets a cross-principal refusal case with the
  existing invalid-cursor error and a same-principal success case, and the
  pages are not interchangeable. This is the kernel control behind the TS
  audit (#1651): the client forwards caller-supplied cursors without a
  provenance check, so the server must refuse a foreign one.
- **`auth_method` (not `grant_id`)** on window records and the evidence views;
  lower sessions keep the exact 0.2 shape (byte-identical).
- **Feed proof.** Operator `message.get`/`list` are token-only on `kernel` and
  managed `native` Swarms; a driver's `viewer` must be its current session of a
  policy member or an `active` lineage member; no member ID, native agent ID or
  plugin field stands in for a viewer.
- **Lower-version shapes.** Every touched method and event is compared between
  0.2 and 0.3: 0.2 frames are byte-identical; new fields are absent, not null.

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
