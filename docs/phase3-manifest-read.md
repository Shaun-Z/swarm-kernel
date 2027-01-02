# P3-17: reading the frozen manifest of an open transition (design note)

> **Method names since H1-6.** This document uses the names of its time. The methods of the migration extension now have the prefix `paseo.` on the wire and in request files (`swarm.mode.begin` is `paseo.swarm.mode.begin`), and they need the `ext.paseo` capability: `protocol/SPEC.md` §15.12. Since H1-7 the tables of the extension have the prefix `paseo_`.

Status: proposal for the Lead's ruling (TASK #1778). No code. References are to
`protocol/SPEC.md` at 01c8899 and to the store schema (`crates/store/src/schema.rs`
V9/V10). Statements about the code are from reading it, not from a run.

## 1. Problem

While a switch is open, a host that restarts cannot learn exactly which items the
transition froze (integration-dev #1773, kernel-dev #1770 item 3).

- `swarm.mode.get` returns the open transition (`transition_id`, `operation_id`,
  `phase`, `started_at_ms`, `drain_deadline_ms`) but not the manifest.
- `operation.lookup{swarm.mode.begin}` (or a same-`operation_id` retry) returns
  begin's result: `manifest_digest`, `manifest_count`, `drain_deadline_ms`. The
  digest proves a list but does not give it.
- `intent.list{state}` shows the open intents now. During a `draining_out` drain
  admission is closed, so these are the manifest intents still open plus the
  archive/cleanup intents issued by terminations during the drain. Manifest items
  that settled since begin cannot be told apart from items that were already
  terminal before begin.
- Deliveries have no state-filtered read. `message.list` carries
  `delivery.state` but walks the whole message history.
- The hand-back record (§14.10) lists every frozen item with its state before and
  after, but only after commit.

So a host that restarts mid-drain cannot show "N of M settled, these K are
`uncertain`". It also cannot decide from kernel state alone whether to wait,
resolve or abort. For `to: kernel` it cannot tell which of its own old-path
items it has already recorded through `swarm.mode.settle`, except item by item
from its own journal.

## 2. What the kernel already stores

| Direction | Stored at begin | Stored during the transition |
|---|---|---|
| `to: native` | `switch_manifest(transition_id, item_ref, kind, state, outcome_unknown)`, PK `(transition_id, item_ref)`: every non-terminal delivery (`kind: message`) and intent (`kind: intent`) with its state then | Item states change in `deliveries` and `intents` |
| `to: kernel` | Only `manifest_digest` and `manifest_count` in begin's stored params and result; the host's list stays on the host | `switch_settlements(transition_id, item_ref, kind, disposition, recorded_at)`, PK `(transition_id, item_ref)` |

Bounds (by construction, §14.7, §14.10):
- `to: native` manifest: at most 4,096 deliveries (per-Swarm queue limit) plus
  1,791 intents (open intents plus live lineage at begin), 5,887 rows.
- `to: kernel` settlements: at most 16,384 rows (§14.9).

## 3. Proposal: `swarm.mode.manifest` (0.3)

**Callers.** Operator, any operator with the Swarm in its scopes (as
`swarm.handback.get`; not only the one that began, so a second plugin instance
or the human's tooling can see the drain). Not gated: it is a read with no
message content, digests only.

Drivers are not callers. During `draining_out`, `driver.lease` and
`driver.intents` already lease only manifest items, and a Driver recovers its own
leases through `driver.reconcile`. Adding the driver role later is compatible.

**Params.** `swarm_id`, `transition_id`, `cursor?`, `limit?` (default 256, at
most 256).

**Result.**

```json
{
  "transition_id": "trn_…",
  "to": "native",
  "phase": "draining_out",
  "manifest_digest": "sha256:…",
  "manifest_count": 1234,
  "items": [ … ],
  "next_cursor": "…",
  "as_of": { … }
}
```

- `manifest_digest` and `manifest_count` are begin's values, from the stored
  begin result, never recomputed per page.
- `to: native` items: `{item_ref, kind, state_at_begin, outcome_unknown_at_begin,
  state, outcome_unknown, reason?}`. `state` and `outcome_unknown` are the
  item's current values from `deliveries` or `intents`; `reason` is present only
  when it is terminal. `kind` is `message` or `intent`.
- `to: kernel` items: the recorded settlements `{item_ref, kind, disposition,
  recorded_at_ms}`. The kernel never saw the host's list, so it cannot list
  unrecorded items. Instead the result adds `recorded` (the number of settlement
  rows so far). The host compares that with `manifest_count` and with its own
  journal.
- Order: `item_ref` ascending, bytewise. SQLite's default BINARY collation on
  the `TEXT` primary key is bytewise; every `item_ref` the kernel freezes is an
  ASCII ID.
- `next_cursor` is present only when more items remain, as for `message.list`.
  Fewer than `limit` items are returned when the encoded page would exceed
  `max_frame`, at least one.
- `as_of` (§14.11) per page, read in the page's transaction. Pages are separate
  transactions; a client that needs one consistent view of current states
  re-reads after the last page, as for every paged read.

**Digest consistency (completeness proof).** For `to: native` the pages, in
order, are exactly the frozen set sorted by `item_ref`, the order begin hashed.
A client that concatenates `{item_ref, kind}` over all pages and computes
`"sha256:" + hex(SHA-256(C(list)))` (§14.9) gets `manifest_digest`. That proves
it saw the complete, unaltered manifest, with nothing missing or added across
pages. The frozen rows never change while the transition exists, so paging
cannot skip or repeat an item even though states move. A conformance case pins
this.

**Cursor.** Bound to (`swarm_id`, `transition_id`, principal) like every paged
read (§7.1, D1). The position is the last `item_ref`. Any other cursor gets
`invalid_params`.

**Errors.**
- A Swarm outside the caller's scopes, or an unknown transition or one of
  another Swarm: `not_found`.
- A transition that is no longer open: `conflict` / `transition_closed`, with no
  items. After commit the hand-back is the record (`to: native`); after abort
  the items are ordinary kernel state again.
- 0.1/0.2 sessions: the method is unknown there (§14.1).
- Not kernel-only: a `to: kernel` transition is open while the Swarm is still
  `native`.

**Work bound per call.**
- One point read of the transition and one of its stored begin result (for
  `manifest_digest` and `manifest_count`).
- One indexed range read of at most 256 rows:
  `WHERE transition_id = ?1 AND item_ref > ?2 ORDER BY item_ref LIMIT ?3` on
  the existing primary key.
- For `to: native`, one point read per item of the delivery or intent by ID.
- So at most 514 row reads per page, with no new index or schema version. The
  store traits gain `manifest_page` and `settlements_page`. The existing
  whole-manifest `manifest()` used by leases and commit stays as it is.
- A full read of the largest manifest is 23 pages (5,887 / 256) for `to: native`
  or 64 pages (16,384 / 256) for `to: kernel`.

## 4. What the plugin can do with it that it cannot do today

1. **Restart mid-drain (`to: native`).** Rebuild the exact drain view from kernel
   state alone: which frozen items are still `queued`/`pending`/`dispatching`
   (the commit waits on them, `drain_pending`), which are `uncertain` (need
   `delivery.resolve` / `intent.resolve` or stay uncertain through the
   hand-back), and which already settled. It can then choose, with the human,
   between waiting for the deadline, resolving or aborting. Today it can only
   guess from `intent.list` and a full `message.list` scan.
2. **Verify the frozen set.** Prove by digest that the list matches what the
   human approved at begin (the grant covered `manifest_digest`), before
   committing a downgrade on it.
3. **Restart mid-fence (`to: kernel`).** List the settlements already recorded,
   so the host resumes `swarm.mode.settle` from its journal without
   re-sending items blind (duplicates are idempotent, but differing content gets
   `operation_conflict`) and can show "recorded N of M" before `commit`
   (`settlement_incomplete` otherwise).
4. **Show the drain** in the UI (counts per kind and state) from the same read,
   without loading message history.

## 5. Alternative: begin metadata plus the hand-back only

No new method. The plugin persists the begin result in its control record, uses
`operation.lookup` after a lost reply, and reads the full list only from the
hand-back after commit.

Blocked or degraded workflows under the alternative:
- A restart mid-drain cannot show or verify which frozen items remain or are
  `uncertain`. The only kernel-side signal before the deadline is `commit`
  answering `drain_pending`.
- Deliveries in a drain can be inspected only by a full `message.list` scan,
  unbounded in history length and not limited to the manifest.
- Resolving `uncertain` manifest deliveries before commit needs their IDs,
  which the host has only if its own pre-restart record survived.
- `to: kernel`: the host must trust its own journal for what it already
  recorded. A lost journal means re-settling every item (safe only where the
  content is identical) or aborting.
- No digest check of the frozen set is possible before commit.

## 6. Recommendation

Add `swarm.mode.manifest` as above. It reads existing rows only (no schema
change), is bounded per page, adds no authority, and closes the one recovery gap
the hand-back cannot cover because it exists only after commit. It fits the
multi-device future: the read names items by opaque `item_ref`s and digests, not
by paths or native handles.

Size: one proto params/result pair and schema entry in `authority.json`, two
store reads (memory and SQLite), one server method, and tests. Similar to
`swarm.handback.get` paging.

## 7. Conformance cases (for the verifier)

1. `to: native`, both stores: a drain with deliveries and intents in every
   frozen state.
   - Pages of at most 256 by `item_ref`.
   - The concatenated `{item_ref, kind}` hash to begin's `manifest_digest`; the
     count equals `manifest_count`.
   - Current `state` follows a settlement made between pages while
     `state_at_begin` stays fixed.
2. Archive or cleanup intents issued by a termination during the drain never
   appear (they are outside the manifest, §14.9).
3. `to: kernel`: before any settle `items: []`, `recorded: 0`. After two settles
   both appear with their dispositions. A duplicate settle does not add a row.
4. The cursor is bound to the principal and the transition: another operator
   with the same scope, another `transition_id` and a raw cursor all get
   `invalid_params`. Covered at 0.3, the only version with the method.
5. Errors:
   - unknown transition, another Swarm's transition, a Swarm outside scope:
     `not_found`;
   - committed or aborted transition: `conflict` / `transition_closed`;
   - a 0.2 session: unknown method (`protocol_error`, closed);
   - a driver caller: `forbidden`;
   - `limit` 0 or 257: `invalid_params`.
6. `max_frame` at its minimum: every page fits, at least one item, a cursor when
   more remain.
7. Work bound: rows read per page at most 2 + 2 × page size (the `rows_read`
   counter, P3-10b3), independent of the Swarm's message history and of
   terminal intents.
8. Lower-version shapes: no 0.2 frame changes (new method only).
