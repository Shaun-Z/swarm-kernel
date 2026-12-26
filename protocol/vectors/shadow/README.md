# Shadow conformance vectors — runner conventions (SPEC §13, served in 0.3 sessions until H1-7)

These vectors are the kernel contract for `vectors/shadow/` (P2-3). They are written
before the Rust adapter and stay deferred until the adapter executes them; the runner
must report a vector as deferred, never as passed, when it cannot fully interpret it.
The existing `SPEC §10` top-level fields still apply (`id`, `spec_section`, `applies_to`,
`description`, `input`, `expected`). `applies_to` is `kernel`.

## Fixture

`input.fixture` is the adapter setup, not wire data:

- `swarm_id`, `now_utc_ms` — the swarm and the initial wall clock.
- `policy` — the committed `policy.json` wire policy (SPEC §7.1); all member IDs used by
  the vector must exist here.
- `policy_revision` — the committed revision the fixture policy represents.
- `policy_committer` — the `op_…` that committed it, or `null` for an unknown/pre-v3
  committer. A window opened by that operator has `baseline_trusted: true` unless the
  control revision rolls back.
- `principals` — labels to registered principals (`kind`, `id`, `operator` for observers,
  `scopes`). The adapter registers them with their scopes; it must not invent extra grants.
- `windows` — seeded window records. Each is inserted with the fixture policy as its
  snapshot at its `policy_revision`, its `open_operation_id` stored as the operation, and
  its state/revisions/trust/`baseline_trusted`/`control_rollback`/counts as written.
  Captures are seeded as written (`ordinal_duplicates` included).
- `aggregates` — optional rows to seed the report aggregates:
  `{operation, stage, counter, code, n}` (an empty `code` is a plain counter; a non-empty
  code is a `by_code` entry). `counter` is `match`, `expected_difference`, `mismatch`,
  `incomplete`, `recorded_only`, `missing`, `late`, `expired` or `dropped`.
- `gaps` — optional rows to seed the report gaps:
  `{source, reason, count, from, to}` (`source` is `observer` or `kernel`).

## Stage data

`stage.drain` data must carry `prior_state` (`queued` or `sending`, SPEC §13.5,
bbfb317); a drain without it makes the submit call `invalid_params`. A `sending` retry is
evaluated as allow after authorization, with no cap or FIFO check. A recipient whose
latest bound occupancy fact is `running` or `awaiting_permission` needs no slot; any
other recipient, `initializing` included, is checked against `running + reserved < cap`
(f5aedfd). A recipient in a run also skips the FIFO check.

`stage.expiry` data must carry `trigger` (`deadline` or `authorization`, SPEC §13.5,
d05dfa5); an expiry without it makes the submit call `invalid_params`. A `deadline`
expiry is evaluated with the deadline rule; an `authorization` expiry (a failed drain
re-check before the deadline) is `recorded_only`, because its decision is paired at the
drain stage.

## Clock

A vector may carry `input.requires` to document the feature it exercises (for example
`p2-7` for the feed/status evaluators and the new `paseo.shadow.stages` filters). Once that
feature is in the adapter executes the vector; the field is informational, not a skip.

A step may carry `at_utc_ms` (integer, UTC ms). The adapter sets the kernel wall clock to
that value before the step; steps without it keep the current clock. The initial clock is
the first step's `at_utc_ms` when present, otherwise `fixture.now_utc_ms`. Times must be
non-decreasing; a rollback fails the vector. `opened_at`, `closed_at`, `discarded_at` and
`recorded_at` come from the current clock. `observed_at` is wire data from the vector.

## Kernel-generated identities

A result may contain a kernel-generated `window_id` (`win_…`) or other opaque identity.
The expected value is a placeholder: the adapter binds each distinct expected identity to
the first actual value the kernel returns in that position (per vector), then resolves
every later reference through that mapping. Rebinding a different actual value, or an
expected identity that never appears, fails the vector. IDs in seeded windows are fixed by
the fixture and are not rebound. A bound identity is never compared literally; the binding
is the assertion.

## Comparator version and cursors

`comparator_version` is a kernel-defined identity, not a fixed literal. The adapter binds
the first expected value in a result to the kernel's reported value and requires every
other occurrence in the vector to match that binding.

`next_cursor` values are placeholders for an opaque cursor. The adapter binds them like an
identity. A later step that needs the previous page uses `use_cursor_from: "<step name>"`
(the `message.list` convention); the adapter resolves it to the bound cursor. A page's
`next_cursor` is asserted present/absent according to the expectation, not by its text.

## Cases

`input.cases` are connection-level cases for the adapter: each may carry `role`, `version`
(0.1 to 0.3), `auth_result`, `method`, `expected` (`authenticated`, `error_code`,
`close_connection`, `result_fields_only`, …). `expected.all_cases_match` means every case
must match its own expectation. `all_error_code` applies to every case without a local one.
A verified `auth_result` and the observer's `operator` link are schema-checked separately.

A case may carry `requires`: `service` (authenticated service call), `connection`
(envelope/version handling), `preauth` (hello/auth state machine) or `transport` (the
connection/queue layer). The adapter must execute every required layer; if it cannot, the
whole vector is deferred, not passed. `shadow_queue_slots_in_use` is transport-level; a
service-only adapter must defer that step/vector and point to the transport limits test.
Do not silently skip a case.

A case with `observation`/`observations` submits the listed observation(s) in one call.
Its `expected` may carry `status` (one item), `statuses` (one per item), `reason`,
`classification`/`code`/`missing`/`missing_contains` (checked in `paseo.shadow.stages`), and for a
step, `stage_classification_any`/`stage_missing_contains_any` (find the stage by the
observation id and accept any listed class; if incomplete, accept any listed missing name),
`stage_code_any` (the classification code is one of the listed values),
`stage_missing_contains` (the incomplete missing list contains every listed name),
`stage_count`/`stage_attempts`/`stage_observation_ids` (the filtered `paseo.shadow.stages`
result has exactly that many rows and only those attempts/observation ids),
`after_ms` (advance the wall clock to that UTC ms and tick the service before checking
`missing`), and `closes_attempt`. A case with `method` but no observation is a
connection-level case.

## Steps and results

`input.steps` carry `name`, `caller` (a fixture principal label), `method`, `params`, and
optionally `at_utc_ms`. `expected.step_expectations` is positional (index matches the
step): `result` (the exact result after identity/cursor/version binding) or `error_code`.
A result must satisfy `schema/ext-paseo.json`. Steps run in order; a failed step stops the
vector.

`paseo.shadow.report.rows` is the **full** §13.8 table (the 32 possible
`(operation, stage)` pairs) in the kernel's order; every pair appears, with `no_evidence`
and zero counts where nothing was classified (Lead ruling `818ccb7`). `paseo.shadow.stages` is a
**row subset**: each listed row is matched by `(window_id, observation_id)` and must match
exactly after identity binding; unlisted returned rows are left to the Rust tests. The
window record, gaps and truncation flags are exact.

`input_notes` (on `input` or `expected`) is documentation for the Rust suite and the
reviewer, never an adapter assertion. Adapter-checkable expectations live only in
`step_expectations`, `cases`/`all_cases_match` and the typed result fields. Do not mark a
vector passed because an `input_notes` claim is true.

Per-observation refusal order is the `a9781ed` order (schema → window → `too_large` →
`observed_at_out_of_range` → idempotency → §13.7 limits → `unknown_revision` → §13.8
table). A vector that expects `duplicate` must not be changed to the old table-first
order; idempotency precedes the table so a retried stage is answered `duplicate` (or
`observation_conflict`), never `stage_not_allowed`.

## `synthetic` and `schema_invalid`

- `synthetic` is an **adapter hint**, never sent on the wire and never part of `params`.
  The adapter applies it before the step, e.g. `policy_revision` (evaluate the observation
  against a different committed revision), `encoded_observation_bytes`,
  `observation_count`, `observer_rate_per_second`, `stored_observations_in_window`,
  `stored_observations_in_kernel`, `shadow_queue_slots_in_use`. A hint the adapter cannot
  apply makes the vector deferred, never passed.
- `schema_invalid: true` means the step is sent as a raw frame with these `params` (not
  through the typed helper) and the documented `error_code` (normally `invalid_params`) is
  expected. It is not skipped. `params` may be deliberately outside the schema.

## Rulings after tranche 1

`3b7aa8b` (and `a9781ed`, `818ccb7`) adds `recorded_only` stages and counts, directive
expected differences (including `manual_approval_pending`), distinct-ordinal capture gaps
with `ordinal_duplicates`, whole-call `invalid_params` for unknown data members, and the
full 32-row report table. The vectors now carry `recorded_only` counts, `ordinal_duplicates`
and the full table; the unknown-member and `manual_approval_pending` cases are included.
The schema is the current `ext-paseo.json`; if a field is missing, the vector is invalid, not
a pass.
