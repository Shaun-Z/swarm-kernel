# Stage-flow table — SPEC §13.8 (normative)

Drafted by kernel-dev and integration-dev (capture answers in #324), reviewed by the verifier, adopted by the Lead on 2026-12-09. This file is normative for protocol 0.2 and is part of SPEC §13.8.

## Model

- One **attempt** per native decision unit. A capped send closes at its tool return. Every later drain pass of a queued item and every terminal expiry transition is a **separate** attempt, linked to the send by `delivery_ref` for reporting lineage only (never a pairing input). A queued item with no further pass is therefore never "missing"; its later drains or expiry, if any, are their own attempts.
- No stage repeats within one attempt.
- Each attempt starts with its **first** stage. The kernel records stages that arrive out of order; ordering within an attempt is by `capture.ordinal`.

## How the kernel uses the table

- `stage_not_allowed`: a stage outside the operation's "Stages" column.
- `attempt_closed`: a stage whose `capture.ordinal` is later than a recorded stage whose row says `closed`. An earlier valid predecessor that arrives late (lower ordinal) is still recorded: a terminal row closes logically later stages only.
- `missing` (interior-hole rule, Lead #356, integration-dev #341): every stage the table implies for an attempt is tracked on its own, not only the one after the last recorded row. This includes a stage implied between two recorded ordinals and one implied before the first recorded ordinal (for example `direct_send` `submit allow` and `outcome` recorded, `handoff` never arrived). Each implied stage stays pending until a compatible observation with the right ordinal fills it. It is `missing` once its own **deadline** plus the late threshold (§13.7, 60,000 ms) passes; a later or terminal row never suppresses it. The deadline of an implied stage is:
  - for `capped_send` after `enqueue`: `enqueue.data.deadline_ms`;
  - for `drain` and `expiry` stages: the native deadline in `data` when present;
  - otherwise: the `observed_at` of the nearest recorded predecessor plus the stage horizon (§13.7, 300,000 ms); for a stage implied before the first recorded row, that row's `observed_at`.
- An attempt whose only recorded stages lack their prerequisite (for example only `outcome`) is classified `incomplete` (missing the predecessor's name), never a paired result.
- A predecessor that arrives after its attempt's terminal row is recorded, fills the hole and is classified `incomplete` / `out_of_order`; it is evaluated only against facts with a lower ordinal in its run (§13.5), never against later facts.
- `native.outcome` values not listed for a (operation, stage) row are recorded and close the attempt (the native path stopped in a way the table does not expect); the comparison reports them as observed outcomes.

## Table

| Operation | Stages | First | After stage | `native.outcome` | Next |
|-----------|--------|-------|-------------|------------------|------|
| `direct_send` | submit, handoff, outcome | submit | submit | `allow` | handoff |
| | | | submit | `deny`, `error` | closed |
| | | | handoff | `handed_off`, `uncertain`, `error` | outcome |
| | | | outcome | any | closed |
| `capped_send` | submit, enqueue, outcome | submit | submit | `allow` | enqueue |
| | | | submit | `deny`, `error` | closed |
| | | | enqueue | `queued` | outcome |
| | | | enqueue | `error` | closed |
| | | | outcome | any (`handed_off`, `queued`, `expired`, `uncertain`) | closed |
| `drain` | drain, handoff, outcome | drain | drain | `allow` (durable claim) | handoff |
| | | | drain | `queued` (blocked or waiting), `deny`, `error` | closed |
| | | | handoff | any | outcome |
| | | | outcome | any | closed |
| `expiry` | expiry, outcome | expiry | expiry | `expired`, `uncertain` | outcome |
| | | | expiry | `error` | closed |
| | | | outcome | any | closed |
| `agent_open`, `agent_turn`, `agent_archive`, `feed`, `status` | outcome | outcome | outcome | any | closed |
| `spawn` | submit, outcome | submit | submit | `allow` | outcome |
| | | | submit | `queued` (manual pending, durably written), `deny`, `error` | closed |
| | | | outcome | any | closed |
| `spawn_approval`, `terminate`, `model_guide`, `apply`, `reset`, `reconnect`, `restore` | submit, outcome | submit | submit | `allow` | outcome |
| | | | submit | `deny`, `error` | closed |
| | | | outcome | any | closed |

## Data the table relies on (in `schema/ext-paseo.json`)

- `direct_send` and `drain` `handoff` (`stage.send.handoff`): `paseo_attempted` (required); `paseo_accepted` only when Paseo was called. When the pending ledger write fails, the plugin sends `handoff` with outcome `error` and `paseo_attempted: false`, then `outcome` `error`.
- `drain` `outcome` (`stage.drain.outcome`): `delivery_ref`, the resulting outbox state and the persistence result.
- `expiry` `outcome` (`stage.expiry.outcome`): `delivery_ref`, the actual terminal state and the persistence result.
- `terminate` `outcome`: bounded per-target results (at most 64 of `{member_id, result}`), `total` and `truncated`.
- `reconnect` / `restore`: `scope` (member or workspace), 0 to 64 placement changes, `total` and `truncated`.
- `spawn_approval` is a fresh attempt keyed by `proposal_ref`.
- A send failure before routing, when the capped branch is unknowable, is an attribution gap (`paseo.shadow.gap`, reason `other`), never a guessed stage.
- Fields the plugin could not determine are omitted and named in `unavailable`; early failures validate with partial fields.
