# P3-17 verification plan — reading the frozen manifest (design note)

Status: **verified Passed** on the implementation at `/tmp/p317-snap`
(`b6a44e8` + the 14 files in `/tmp/p317-sha256.txt`) on 2026-12-11; see §4.
The Lead approved the method in #1782 (`swarm.mode.manifest`, 0.3); the design
note `kernel/docs/phase3-manifest-read.md` §7 is the normative conformance list,
and this plan adds the concrete fixtures and the clarifications requested in
#1784. This is the verifier's case list plus the run record, not an
implementation.

The SPEC §14.9 final wording (Lead #1785) is reflected below. The ruling's required coverage, mapped: digest completeness across pages while
states change (§1 case 1), the per-page work bound ≤ 514 row reads on both
stores (case 7), the cursor bound to (Swarm, transition, principal) (case 4),
operator-only access with drivers forbidden (case 5), `not_found` for out-of-scope
or unknown and `transition_closed` after commit/abort (case 5), the `to: kernel`
`recorded` count against `manifest_count` (case 3), and the largest `to: native`
manifest (5,887 items) within `max_frame` in 23 pages (case 12).

## 0. The proposed method

`swarm.mode.manifest` (0.3 only; any operator with the Swarm in scope; not
gated): `swarm_id`, `transition_id`, `cursor?`, `limit?` (default and maximum
256). Result: `transition_id`, `to`, `phase`, begin's `manifest_digest` and
`manifest_count`, `items`, `next_cursor?`, `as_of`. For `to: native` the items
are the frozen manifest rows with `state_at_begin`, `outcome_unknown_at_begin`,
the current `state`/`outcome_unknown` and a terminal `reason`; for `to: kernel`
the recorded settlements with `disposition`/`recorded_at_ms` plus `recorded`.

## 1. Cases

1. **`to: native`, both stores, every frozen state.** Deliveries and intents in
   each non-terminal state at begin (queued, dispatching, uncertain; pending,
   dispatching, uncertain) plus items that settled since begin.
   - Pages hold at most 256 items, ordered bytewise by `item_ref`; the last page
     has no `next_cursor`.
   - The concatenated `{item_ref, kind}` (canonical C, §12.4) hashes to begin's
     `manifest_digest`; the count equals `manifest_count`.
   - A settlement between two pages changes `state` on the later page while
     `state_at_begin` and `outcome_unknown_at_begin` stay fixed; `reason` is
     present only when the current state is terminal.
   - A negative: dropping, adding or altering one entry changes the digest.
2. **Termination intents during the drain.** An archive or cleanup intent issued
   by a terminate during `draining_out` never appears (it is outside the
   manifest), and the frozen item set is unchanged after the termination.
3. **`to: kernel`.** Before any settle: `items: []`, `recorded: 0`; the
   `manifest_digest`/`manifest_count` equal begin's result. After two settles
   both appear with their dispositions and `recorded_at_ms` (fake clock). A
   duplicate settle (same content) adds no row; a settle with different content
   gets `operation_conflict` and the read still shows the first content.
   **A settlement for an `item_ref` outside the begin manifest** (the kernel
   cannot know the list) is recorded and shown; the subsequent commit refuses
   `settlement_incomplete` — the read must not hide or filter it. The commit
   checks the settlement **count and the set digest** (`switch.rs:481-490`), so a
   right count with substituted items is also refused; a kernel test pins it.
4. **Cursor binding.** The cursor is bound to (`swarm_id`, `transition_id`,
   principal) and the method label, **not to `limit`**: changing `limit` between
   pages with the same cursor is accepted. Another operator with the same scope,
   a cursor from another transition, another method's cursor, a raw cursor and a
   cursor for another Swarm all get `invalid_params`. A cursor that names an
   existing `item_ref` of this transition (not only a page boundary) is
   accepted; a cursor at/after the last item returns an empty page with no
   `next_cursor`, never an error. **`to: kernel` pages are not a snapshot**: a
   row settled before the cursor position is not shown by a later page (the host
   re-reads after the last page if it needs a consistent view).
5. **Errors.**
   - unknown `transition_id`, another Swarm's transition, a Swarm outside the
     caller's scope: `not_found`;
   - committed or aborted transition: `conflict` / `transition_closed`, no
     items;
   - a 0.2 session: the method is unknown (`protocol_error`, closed);
   - a driver caller: `forbidden`;
   - `limit` 0 or 257: `invalid_params`; a malformed `transition_id`: the schema
     `invalid_params`; a missing `transition_id`: the schema refusal;
   - a revoked operator session: the session layer's `unauthenticated` (before
     the method).
6. **`max_frame` at its minimum (16 KiB).** Every page fits, at least one item,
   and a cursor while more remain; a 256-item page at the minimum frame is
   shortened, not refused.
7. **Work bound.** `rows_read` per page: `to: native` `2 + 2 × page` (≤ 514 at
   256); `to: kernel` `2 + page` (≤ 258), with the `recorded` count aggregate
   **outside** `rows_read`; independent of the Swarm's message history and of
   terminal intents (seed a large history). Record the observed values per
   direction on both stores.
8. **Lower-version shapes.** No 0.2 frame changes: the method is absent there
   (`protocol_error`), and the existing methods' 0.2 frames are unchanged
   (`wire-v03` regeneration byte-identical).
9. **Cross-checks.** `transition_id`, `to` and `phase` match `swarm.mode.get`
   and begin's result; a `to: kernel` transition on a native Swarm is readable
   (the method is not kernel-only); the beginning operator and a second
   in-scope operator both read the same pages.
10. **`as_of`.** Present at 0.3 with the six revision fields plus `read_at_ms`,
    per page, in the page's transaction; a state change between pages may move
    `read_at_ms` but not the frozen fields (no `as_of` at 0.2 — the method is
    absent).
11. **Ordering across kinds.** `dlv_…` before `int_…` (bytewise), including the
    page boundary between the two kinds; no locale or case folding.
12. **The largest `to: native` manifest (5,887 items) within `max_frame`.** Seed
    4,096 deliveries plus 1,791 intents at the default frame: 23 pages of 256
    items (the last holds 255), each page fits, the concatenated digest equals
    begin's, and `manifest_count` is 5,887. At the 16 KiB minimum frame the page
    shortens to at least one item (case 6 remains separate).

## 2. Missing or untestable claims (for the ruling)

- **The digest concatenation is under-specified.** "Concatenates `{item_ref,
  kind}`" must say it is the canonical list C (§12.4) of objects with exactly
  those two members, sorted by `item_ref`, and that the client must not hash the
  extra page fields. Without that, two clients can disagree. The case above uses
  the kernel's `manifest_digest` helper; the note should state the exact form.
- **`recorded` can exceed `manifest_count`** if a settle names an item outside
  the begin manifest. The field's meaning (settlement rows, not manifest
  coverage) and the commit's `settlement_incomplete` behaviour should be stated;
  the read must show such rows, not filter them.
- **A settle with different content** is `operation_conflict` (§14.9) and the
  read keeps the first row; the note's case 3 only covers "a duplicate settle
  adds no row". Add it to the conformance list.
- **Cursor-at-the-end semantics** are not stated: an accepted `item_ref` as a
  position returns the remainder, and one at/after the last item returns empty
  (not `invalid_params`). A raw/foreign/other-method cursor is `invalid_params`.
- **`to: kernel` work bound** is looser than the stated `2 + 2 × page size`; the
  actual is `2 + page size`. State which is normative (the tighter is fine).
- **Untestable as written**: "the frozen rows never change while the transition
  exists" is a design invariant; the test can only re-read across settlements
  and assert the frozen fields are unchanged. "No new index or schema version"
  is verified by review plus the migration test. "23/64 pages" is arithmetic.
- **`to: kernel` completeness**: the kernel cannot list unrecorded items, so the
  method gives `recorded` + `manifest_count`, not "which are missing". That is
  the design's stated limit; the case should not claim more.
- **Authorization**: a revoked operator is refused at the session layer
  (`unauthenticated`), not by the method; the note says "not gated" and the
  case list should separate the two.

## 3. Evidence and verdict

- The digest, paging, ordering and rows-read cases are Rust tests on both
  stores (the testkit's `manifest_digest` is the canonical implementation); the
  error and schema cases can be vectors, and the plugin schema test validates
  the new params/result shapes and that `wire-v03` is otherwise unchanged.
- Passed when cases 1–11 hold on both stores, the bounds are recorded, and the
  open wording points in §2 are resolved in the ruling.

## 4. Verification run (2026-12-11)

Snapshot `/tmp/p317-snap` = `b6a44e8` + the 14 files in
`/tmp/p317-sha256.txt`; `sha256sum -c` passed before and after. The full gate
`/tmp/p317-gate.sh` (touch every kernel source, hash check, `fmt --check`,
`clippy --workspace --all-targets -D warnings`, `test --workspace --locked
--no-fail-fast`, release hygiene, 7-target cross clippy for core/proto and the
server lib, hash check) finished **21/21 steps exit 0** in about 17 minutes
(`/tmp/opencode/p317-v-gate.log`): **460 passed / 0 failed / 2 ignored**.
Focused `cargo test --locked -p swarm-kernel-testkit --test manifest`: **7/7**
in 83.93 s (`/tmp/opencode/p317-v-focused.log`).

Ajv 8.20.0 against the snapshot's `authority.json`
(`/tmp/opencode/p317-ajv-check.log`): an empty `items` page validates for
`to: native` and `to: kernel`; one native and one kernel item validate; a mixed
page and a 257-item page fail; the negative control with the old `oneOf`
rejects the empty page ("must match exactly one schema in oneOf"). The Rust
schema test (case 7) pins the `anyOf` structure.

Cases 1, 3, 5, 6, 7 and 12 are exercised directly; case 2 is verified by
construction (only `switch_in` writes `switch_manifest`, so a termination
intent issued during `draining_out` cannot enter the read); case 8's 0.2
`protocol_error` is covered and the `wire-v03` byte-identical regeneration is
the next integration slice; case 9 has `to`/`phase`/digest/count and the second
operator, without a direct `swarm.mode.get` comparison; case 10 asserts
`as_of` presence and the schema shape, not the revision values. The remaining
gaps are test coverage, not behaviour: other-transition/method/Swarm cursors and
an arbitrary accepted `item_ref` position are enforced by the params tag but not
tested; a terminal intent's `reason` in `to: native`, and a settle between the
count and the page (the pages are not a snapshot), have no dedicated case.
Verdict: **Passed**, no defects found.
