# P3-23 verification plan — fitting hand-back pages into max_frame

Status: **plan only** (2026-12-12). Source: Lead #2376, the defect found by
integration-dev on the real kernel, SPEC §7.1 and §14.10. Kernel-only fix; no
wire, SPEC, schema or store change. Run nothing until kernel-dev's
`HANDOFF_TO_TEST` hands over the slot.

## 0. Defect and root cause

`swarm.handback.get` answers `internal` for `lineage`, `intents` or
`deliveries` when a page ends within the wrapper size of `max_frame`.
Measured with 80 intents: `max_frame` 16,384, 16,584 and 16,684 fail; 16,484
passes. SPEC §7.1 and §14.10 require a page to fit, returning fewer items
when needed.

`page()` starts its budget at `RESPONSE_OVERHEAD` and adds each item's encoded
size plus one. It does not reserve `handback_digest`, the part key or
`next_cursor`. After the page is built, `swarm_handback_get` encodes the whole
result and adds `RESPONSE_OVERHEAD` again; the final check counts the wrapper
the budget omitted, so a nearly full page is refused with `internal`. The fix
must reserve the wrapper (or build and trim the result) and keep the "at least
one item when any remain" rule for items that can fit.

The old code must fail the sweep; the fix must pass it.

## 1. Cases

### 1.1 Byte-by-byte sweep (required, both stores)

For each of `lineage`, `intents` and `deliveries`, on both the SQLite and the
in-memory store, sweep `max_frame` byte by byte from 16,384 across at least
one whole item plus the wrapper. Every read succeeds, every encoded response
(including `RESPONSE_OVERHEAD`) is at most `max_frame`, and the pages join to
the stored items with none lost or repeated. Include the measured 80-intent
boundary (16,384/16,584/16,684) and a mix of small and near-cap items.

Run the same test on the pre-fix commit and record the failing frames; the fix
must make the same sweep pass. At least one failing frame is required, so the
regression test cannot be vacuous.

### 1.2 Joined pages and digest

Walk all pages of each part with cursors; the concatenation equals the stored
items in order, with no duplicate or missing item. The page's
`handback_digest` equals the stored digest, and the joined parts match the
record used by the offline path.

### 1.3 Largest item and the default frame

The largest stored item of each part (lineage at the grants cap; the largest
intent and delivery the caps allow) fits at 16,384 with its wrapper, so a page
always makes progress. One case pages at the default 1 MiB frame and joins to
the same items.

### 1.4 Backward compatibility and unchanged interfaces

A record stored before the fix is readable after it. Its digest and joined
parts stay the same, but page boundaries and cursors may change because the
fixed budget can put one item fewer on a page. A cursor issued by the old
binary for a page it could serve still continues correctly on the new one,
with nothing lost or repeated. No store, schema or SPEC change; `wire-v03` and
the authority schema are byte-identical. A store written by the fixed build
still opens on the same schema.

### 1.5 Independent check of other paged reads

Record every paged read and its page budget, wrapper and final check, and
confirm no other has the same "budget omits the wrapper, final check counts it"
mismatch:

| Read | Finding |
|---|---|
| `swarm.handback.get` | The defect above; fixed by this slice. |
| `swarm.list`, `lineage.get`, `member.proposals`, `intent.list`, `shadow.windows` (`shadow.report` capped) | **P3-24 (#2380)**: no frame limit at all; known, not part of P3-23. |
| `message.list` | Budget = `RESPONSE_OVERHEAD` + `AS_OF_RESERVE` 320; no final result check. The 320 is intended to cover `as_of` and the cursor; test the cursor boundary at 16,384 to prove it. |
| `swarm.mode.manifest` | Budget = serialized result (wrapper included) + `RESPONSE_OVERHEAD` + `CURSOR_RESERVE` 200; final check; safe. |
| `driver.lease` | Budget = `RESPONSE_OVERHEAD`; no cursor; final/transport check; verify the item boundary. |
| `swarm.status` member cursor | Result base + `RESPONSE_OVERHEAD` + `CURSOR_RESERVE` 128; verify. |
| `shadow.stages` | If frame-bounded, check its budget/wrapper at 16,384; otherwise record it with the P3-24 row. |

Any candidate gets a boundary test, not a silent pass.

### 1.6 Why the P3-10 paging cases passed

`kernel/crates/testkit/tests/downgrade.rs`,
`handback_lineage_pages_within_the_minimum_frame`, uses `max_frame` 16,384 and
three lineage items with 77 grants that page one at a time. Each item is near
the grants cap, so one item plus the wrapper is well below 16,384 and the next
item is far above it; the omitted wrapper never reaches the boundary. The
test asserts page contents and cursors, not the encoded size; it does not
sweep the frame, does not use many small intents or deliveries, and does not
test a page whose last item ends within the wrapper of the frame. P3-23 adds
that sweep and those parts.

## 2. Commands and evidence

Run from `kernel/` on aarch64 Linux with the pinned toolchain:
`cargo fmt --all --check`,
`cargo clippy --workspace --all-targets --locked -- -D warnings`,
`cargo test --workspace --locked`, plus focused runs for the hand-back,
server and testkit tests and the vector runner. Record the before-fix failing
frames, the after-fix sweep, the store/schema/wire diffs (empty), and the
platform. No Paseo daemon.

The Lead replaces `kernel/target/release/swarm-kernel` when merging P3-23,
from a build of the merged tree; this is not an operator or human step. The
re-pin has its own check: integration-dev reruns the real-kernel files against
it. The wire is unchanged, so the plugin contract stays. The verifier runs the
Rust suites.

## 3. Verdict

Passed only when the sweep passes on both stores and all three parts at every
frame, the old code fails at least one frame of the same sweep, every response
fits and joined pages match the stored items and digest, the largest items fit
at 16,384, a pre-fix record reads after the fix, interfaces are unchanged, and
the independent paged-read table is complete.
