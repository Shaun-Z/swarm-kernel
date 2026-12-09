# P2-2 verification plan — kernel shadow comparison (protocol 0.2)

Derived from `kernel/protocol/SPEC.md` §13 through `613134f` (0.2 shadow; rulings `b528640`, `450fe14`, `becde24`, `613134f` on kernel-dev `#308`/verifier `#310`/integration-dev `#336`), the P2-1 shadow design, ADR 261208-034153 and the P2-2 TASK. Written before the P2-2 code exists. `schema/shadow.json` is updated for the rulings; H1 (handshake 0.2 observer variant), H2 (report required list) and H3 (capture summary) are ruled and being implemented; `kernel/docs/stage-flow-draft.md` is the §13.8 draft, now owned by integration-dev. The vectors wait for the final schema and the normative §13.8.

## 1. Scope and target

The kernel-side shadow comparison: observer principals (`obs_`), comparison windows, observation submission and gaps, record-time comparison, operator reports, retention, and the 0.1/0.2 version boundary. The plugin is P2-1/out of scope. The kernel remains independent of Paseo; the 0.1 methods and delivery behaviour are unchanged in a 0.2 session.

Acceptance target:
- Every MUST in §13.1–§13.8 has a test or a vector; the existing **125 vectors (103 executed, 22 client-only deferred)** stay unchanged on both stores.
- New `vectors/shadow/` (0.2 only) and version-negotiation vectors (0.1↔0.2) run on the kernel store; `applies_to` is marked; the client-only split stays explicit.
- Storage separation holds at every failpoint: a shadow submission never changes a delivery-side row and never shares a transaction with delivery state.
- The observer cannot use any live method, cannot submit outside its bound window, and never sees a classification.
- Limits and retention are enforced at their boundaries; reports are bounded and show their provenance.
- Host trust and the human evidence rule are stated wherever a report could be mistaken for tamper-proof evidence.

## 2. Version and principal matrix

- 0.2 = 0.1 + §13. A 0.2 kernel advertises `["0.1","0.2"]`; it selects the highest common version. In a 0.1 session the `observer` role stays reserved (`unauthenticated`), and `shadow.*` methods are unknown methods (§4: `protocol_error` + close).
- A client that needs shadow MUST offer only `["0.2"]` and treat any other outcome as shadow unavailable; it never infers 0.2 from discovery. A 0.2 client that does not need shadow may offer both, but then must not use shadow if 0.1 is negotiated.
- The observer principal: kind `obs_`, created only under an operator (`principal create --kind observer --operator <op_id>`), rotates/revokes/lists like a driver, is revoked with its operator, inherits the operator's scopes including `swarm.register` fan-out, and appears in `auth` as `{kind:"observer", id, operator}`. The client verifies the parent link.
- An observer may call only `shadow.submit` and `shadow.gap`; every other method is `forbidden`. It holds at most 4 authenticated connections; extras are closed after `auth` with `busy`. The observer is bound to a window at `shadow.window.open`; a submission from any other observer is `not_found`.

## 3. Method matrix (0.2)

| Method | Role | Behaviour / limits |
|---|---|---|
| `shadow.window.open` | operator | `swarm_id`, `observer` (an `obs_` under this operator, not revoked), `operation_id`, `policy_revision` (current, else `conflict`), `control_revision`, `mode_revision`, closed `trust`, optional `observed_from` (UTC ms, at most 600,000 ms before the open; observations captured since then are accepted so the baseline Apply can be paired; recorded and audited). One open window per swarm; opening another closes the previous in one transaction. Audit event (swarm, operator, window, revisions). Idempotent per `operation_id`. Derives `baseline_trusted` (policy committed by the opening operator and control revision not lower than the previous window) and `control_rollback`. |
| `shadow.window.close` | operator | `window_id`, `operation_id`, `reason`. Audit. Idempotent. Closed window answers submissions with per-item `window_closed`. |
| `shadow.window.discard` | operator | Closed window only (`conflict` if open); deletes observations/comparisons, keeps an audit event with counts. Idempotent. A discarded window stays listed as `discarded`; any evidence period containing one is incomplete and never gate evidence. |
| `shadow.windows` | operator | `swarm_id`, cursor/limit; newest first with `window_id`, state (`open`/`closed`/`discarded`), observer, revisions, trust, `baseline_trusted`, `control_rollback`, open/close/discard operation IDs and times; receipt recovery after a lost reply. |
| `shadow.submit` | observer | `window_id`, 1–256 observations; request must fit `max_frame` (client batches). Unknown window / outside scope / bound to another observer → `not_found`; closed known window → every item `refused/window_closed`. Each observation: `observation_id`, `observed_at` (within the window's `observed_from` or `opened_at` − skew .. receive + skew, default 60 s, else `observed_at_out_of_range`), `capture {run_id, ordinal}`, `kind` + `fact`/`stage` + `data`; 16 KiB encoded each. Statuses `recorded`/`duplicate`/`dropped`/`refused` with reason (`unknown_revision`, `attempt_closed`, `stage_not_allowed`, `observation_conflict`, `too_large`, `window_closed`, `observed_at_out_of_range`; drop reasons `rate_limit`, `store_full`, `queue_share`); no classification. Duplicate/conflict and `attempt_id` grouping are scoped to the window. |
| `shadow.gap` | observer | Same window checks and rate; `gap_id` idempotent per (window, gap_id), `conflict` on different content; result `{status: recorded|duplicate}`; reports show observer-declared gaps separately from kernel-counted gaps. |
| `shadow.report` | operator | Per (`operation`,`stage`) counts per classification/code, `missing`, `late`, `expired`, `dropped`, `no_evidence`; window revisions, `trust`, `baseline_trusted`, `control_rollback`, observer, discarded status and a capture summary per `run_id` (`count`, lowest/highest ordinal, the ordinal gaps the kernel saw, which cross-checks observer-declared gaps); at most 102 rows, 256 gaps, 256 codes per row, with `gaps_truncated`/`codes_truncated`; per-window aggregates, no scan. |
| `shadow.stages` | operator | Page (as `message.list`, max 200) with filters; both native/kernel decisions, references, `classification`/reason, `native_alias`, `simulated_seq`, window/observer/capture provenance. |

All 0.1 methods and their rules are unchanged in 0.2. No shadow method is defined in 0.1.

## 4. Storage-separation invariants

The shadow schema is new append-only tables in the same SQLite file (schema version after 0.1's v2), with **no delivery-side row ever changed by a shadow call and no transaction shared with delivery state**.

1. A `shadow.*` transaction touches only shadow tables and its own operation/audit records; no `messages`, `deliveries`, `idempotency`, `seqs`, `sessions`, `grants`, `policies`, `swarms` or `lanes` row is inserted, updated or deleted.
2. A shadow success/failure leaves every delivery-side table byte-identical (whole-DB comparison before/after, at every shadow failpoint and after a crash/reopen).
3. A shadow observation never allocates a real `origin_seq`, message, delivery, lease, session or idempotency key. Simulated sequences are a separate namespace per window and `(swarm, origin node)`, starting at 1 for sends the kernel decides `allow`.
4. Native aliases (`#N`) are checked per window for uniqueness and monotonicity; violations are `mismatch` with `alias_reused`/`alias_not_monotone`.
5. The comparator reads a committed policy snapshot and the window's recorded facts only; it never leases, dispatches, binds or mutates occupancy in the authoritative tables.
6. Window open/close/discard write audit events; observations do not (shadow rows write no audit). Retention prunes shadow rows in bounded passes, no audit, and never touches delivery rows.
7. The observer's credential and the delivery driver credential are distinct principals/tokens; a shadow credential cannot authenticate to a delivery method.
8. Shadow storage has its own per-window (1M) and per-kernel (5M) quotas and a 256/1,024 queue share. Operator and driver requests are always executed before queued shadow work; the shadow share is served only when none is waiting. A flood is dropped/refused and cannot change delivery state or delay an operator window close/report. A discarded window stays listed and makes its evidence period incomplete.

## 5. Classification and report rules

- Evaluator scope: sends, drain, expiry, spawn, spawn approval, terminate, guide and agent events use the core rules; `apply` compares candidate validation and the committed policy digest; `reset`/`reconnect`/`restore` check the target member and placement consistency with recorded facts; `feed`/`status` may be `incomplete/evaluator_unavailable` and their gate stays unsatisfied.
- Classification: `match`; `expected_difference` with a registered code (`member_level_lease_authorization`, `label_routing_recovery`, `round_robin_order`, `native_provider_block`); `mismatch` with a code; `incomplete` with missing inputs (`baseline_missing`, `facts_missing`, `snapshot_drift`, `evaluator_unavailable`, stage-flow missing).
- `baseline_trusted`/`control_rollback`: untrusted/rolled-back windows are reported separately and never gate evidence.
- `late` = `recorded_at − observed_at` > 60 s; `expired` = `observed_at` older than the stage horizon when it arrived (stored, not paired); `missing` = implied by the earlier stages and the §13.8 stage-flow table, absent by the native deadline + late threshold, or by the stage horizon + late threshold when no native deadline.
- Ordering (`613134f`): within one capture run the kernel orders by `capture.ordinal`, not arrival; stage flow uses that order, and a stage sees only facts with a lower ordinal in the same run or an earlier `observed_at` in other runs. A predecessor arriving after the attempt's terminal stage is recorded and `incomplete`/`out_of_order`, never re-evaluated.
- Facts only describe; `definition_drift` and `placement_retired` cover native changes outside the instrumented operations; a post-gap window starts from a provenance-labelled `snapshot` fact, and stages needing data it lacks are `incomplete`. Stage `data` carries the independent-evaluation inputs (`613134f`): endpoint binding state and occupancy/reservation for sends/drains, normalized grant lists ≤32 for spawn, 0–64 placement changes for reconnect/restore, whether Paseo was called for handoff, ≤64 cascade targets with a truncation flag for terminate; omitted fields appear in `unavailable` and make the comparison `incomplete`.
- Evaluator scope includes `feed`/`status` as `incomplete/evaluator_unavailable` in the first implementation, but both evaluators are required before any window can support a phase-3 switch.
- Zero eligible pairs in a critical class is `no_evidence`, never "zero mismatches". Per-operation rows; no cross-class aggregation. A discarded window is listed as `discarded` and makes any period containing it incomplete.
- Reports always show window revisions, trust, `baseline_trusted`/`control_rollback`, observer, and the capture summary per run (`count`, ordinal min/max, kernel-seen ordinal gaps); truncation flags. The observer never sees a classification; the operator report is the only place. The H3 capture summary is the kernel-side cross-check on observer-declared gaps.
- Discarded windows are missing/incomplete for gate purposes; the audit records the discard counts. The human evidence rule decides whether a window counts, given the host-trust boundary (observer inputs are not tamper-proof; the report says so).
- Report cost: per-window aggregates maintained at record time; `shadow.report` costs at most its returned rows/codes; `shadow.stages` paginates.

## 6. Limits and boundaries

| Limit | Default | Boundary tests |
|---|---|---|
| Observations per submit | 256 | 255/256/257 |
| Encoded observation | 16 KiB | 16,384/16,385; request fits `max_frame` |
| Stored observations per window | 1,000,000 | 999,999/1,000,000/1,000,001 (`dropped`) |
| Stored observations per kernel | 5,000,000 | boundary + per-window interaction |
| Rate per observer principal | 2,000/s all connections | 1,999/2,000/2,001; two connections; 4-connection cap |
| Observer connections | 4 | 4/5 (5th `busy` after auth) |
| Shadow queue priority | operator/driver first; 256/1,024 shadow share | full shadow share + `window.close`; close served next; `queue_share` drop reason |
| `observed_at` skew | 60,000 ms | window-open/skew/future boundaries; `observed_at_out_of_range` |
| `observed_from` | optional; ≤600,000 ms before open | 600,000/600,001; Apply-pairing case; audited |
| `shadow.windows` page | cursor/limit as `message.list` | page boundaries; open/closed/discarded states |
| Late threshold | 60,000 ms | boundary; `late` count |
| Stage horizon | 300,000 ms | `expired` boundary |
| Shadow retention | 30 days | oldest kept/pruned; no delivery rows; no audit |
| Report caps | 102 rows / 256 gaps / 256 codes | truncation flags |

The priority test in this section: fill the 256-slot shadow share with queued `shadow.submit` work, then issue `window.close`; the operator close is served next, before any further queued shadow request. This is a limits/priority test, not a capacity-only check.

## 7. Version-negotiation vectors (after the schema update)

- 0.1-only client vs 0.2 kernel: negotiates 0.1; observer `auth` → `unauthenticated`; each `shadow.*` method → `protocol_error` + close; the 0.1 reserved-role vector unchanged.
- 0.2 client offering only `["0.2"]` vs 0.1-only kernel: `unsupported_version` with `data.supported`; the client reports shadow unavailable; no fallback credential/method.
- 0.2 client vs 0.2 kernel: negotiates 0.2; the proof binds the version; an observer auth result has kind `observer` and the operator link; a 0.2 session still accepts every 0.1 method.
- 0.2 kernel's discovery offers `["0.1","0.2"]`; a 0.1 client still negotiates 0.1; no shadow methods.
- The client never infers 0.2 from discovery alone; the proof-bound version decides.
- A 0.2 client that offers both may negotiate 0.1; it must not call shadow then.

## 8. Test/evidence plan

- Vectors: existing 125 unchanged; new `vectors/shadow/` for window open/close/discard, observer binding/forbidden live methods, submit statuses/reasons (duplicate/conflict/window_closed/observed_at_out_of_range/too_large/unknown_revision/stage_not_allowed/attempt_closed), gap idempotency, reports/no_evidence/missing/late/expired/truncation, version negotiation. `applies_to` marked (kernel; client-only where the TS client only, but the shadow client is P2-1).
- Rust tests: storage-separation failpoints/whole-DB snapshots, observer role/auth/epoch/revoke/connection cap, window binding/two observers, idempotency across windows, observed_at/`observed_from`, per-window/kernel quotas, rate/queue, **priority: full shadow share + `window.close` served next**, 16 KiB, H3 capture summary, report provenance/required/caps, `shadow.windows` states/recovery, audit open/close/discard, retention, schema migration, 0.1 compatibility, version negotiation, capture-order/`out_of_order`, stage data/`unavailable`, §13.8 stage-flow refusals/missing.
- Crash/reopen: shadow writes and prune at failpoints, no delivery-side change; a crash leaves shadow append-only state consistent; simulated sequence/alias checks.
- The P2-1 plugin integration tests are separate; the kernel vectors/schema are the P2-2 gate.
- Commands: `cargo fmt --all --check`, `clippy -D warnings`, `cargo test --workspace`, vectors on both stores, CI for platform levels. The 0.2 schema + handshake observer kind must be ajv-strict clean before vectors.
- Evidence: `kernel/docs/verification/P2-2.md` with the method→test/vector table, invariant/failpoint matrix, limits boundaries, report cases, version split, defects and unverified items.

## 9. Decisions and open dependencies

Folded in and decided:
- `becde24`: operator and driver requests always run before queued shadow work; the 256-slot shadow share is served only when none is waiting. Limits test: full shadow share + `window.close`, close served next. A discarded window stays listed as `discarded` and any evidence period containing one is incomplete/never gate evidence.
- `450fe14`/`613134f`: window bound to one observer; window-scoped idempotency; per-principal rate/connections; per-window/kernel quotas and `discard`; `observed_at`/`observed_from` bounds; no classification feedback; closed `trust`; `native.cause` is the `code` pattern (`#321`); capture-order evaluation, drift facts, stage `data` needs, `shadow.windows`, and the feed/status evaluators required before a phase-3 switch.

Pending human:
- The evidence rule (host-trust; whether/how a window counts as gate evidence) and the P2-1 operator-approval UX are with the human/Lead.

Open dependencies (the vectors wait for these):
- **§13.8 stage flow** — owned by integration-dev, using the separate-attempt model (capped submit / per-pass drain / expiry linked by `delivery_ref`); `kernel/docs/stage-flow-draft.md` must become normative. It defines `missing`, `stage_not_allowed`, `attempt_closed`, and the capture-order rules.
- **Schema** — H1 is ruled: the observer `auth.result` is the 0.2 variant in `schema/handshake.json` (`x-since`), with `obs_` in `common.json`, not copied in `shadow.json`. H2 (top-level `shadow.report.result` `required`) and H3 (per-run capture summary) are agreed and with kernel-dev. **S5** (explicit method/version registry object vs. the documented runner mapping) is the only registry choice left.
- **0.2 observer/client provisioning** (CLI/tokens) and the plugin P2-1 are separate.
## 10. Out of scope

Plugin code (P2-1), kernel-primary switching, multi-device, and any change to the 0.1 delivery behaviour. The shadow kernel remains diagnostic evidence; it never enforces a native decision.
