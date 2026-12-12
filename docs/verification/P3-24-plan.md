# P3-24 verification plan — every read and committed change fits max_frame

Status: **verified Passed** (2026-12-12, results in §4), from Lead
#2380/#2411. P3-23 is merged; P3-24 is separate, does not block D1d, and is
required before activation. The Lead-approved SPEC §7.1 paragraph
(kernel-dev's handoff carries the exact wording) is the normative statement. No
schema or version change.

## 0. Defect

`swarm.list`, `lineage.get`, `member.proposals`, `intent.list` and
`shadow.windows` never compare their result with `max_frame` (`shadow.report`
neither, but its contents are capped), and `transport/src/unix.rs send()`
closes the connection for an oversized response. SPEC §7.1 says a response
never exceeds `max_frame`.

`member.terminate` and a `policy.commit` with a plan can commit a result over
the frame when `max_frame` is below about 66 KB (kernel-dev's calculation, not
run). The change must commit and the reply must be `internal`, never a refusal
before the commit, so Stop All always works.

The old code must show the close/failure; the fixed build must pass.

## 1. Cases

### 1.1 The four paged reads

`swarm.list`, `member.proposals`, `intent.list` and `shadow.windows` return
fewer items, at least one, with `next_cursor`; every encoded response
(including the envelope) fits `max_frame`. Joined pages equal the full result,
none lost or repeated. Both stores, at 16,384 and at 1 MiB, with enough rows
to page. The base (pre-fix) closes the connection or fails; the fixed build
passes.

### 1.2 lineage.get

No paging. A result over the frame at 16,384 answers `internal` with an
operational note; the connection stays open and the next request on the same
connection is answered. At 1 MiB the same accumulated lineage fits. Both
stores.

### 1.3 Any other oversized response

An empty `shadow.report` window fits 16,384 (9,417 bytes unserved; 8,048
served), so it answers normally; a report with 256 observer gaps is 33,647
bytes and answers `internal` with the note, while the connection stays open
and a following request on the same connection succeeds. The largest capped
report (751,927 bytes) answers `internal` at 16,384 and fits only at a larger
frame. Any other read not paged above follows the same rule. Both stores and
frames.

### 1.4 Committed changes

At `max_frame` 16,384 (below about 66 KB), `member.terminate` and a
`policy.commit` with a plan commit the change: members terminated, events
sent, the policy revision advanced; the reply is `internal` with the note.
It is never refused before the commit. The next request on the same
connection is answered. A retry with the same `operation_id` commits nothing
new; `operation.lookup` answers `internal`, never `absent`. After a restart
with `max_frame` 1 MiB, the retry and lookup return the original result. Both
stores; Stop All still works.

### 1.5 Attack: internal read as "nothing changed"

A client that reads `internal` as "nothing changed" resends the committed
operation under a **new** `operation_id`. The kernel treats it as a new
operation and commits again (or reaches that operation's own conflict rules);
the audit shows both. The kernel cannot dedupe a new ID, so the protocol
guidance is part of the fix: `internal` means the operation may have
committed; retry with the same `operation_id` and use `operation.lookup`;
never resend under a new one. Case: simulate the client; record the second
operation and its effects; confirm `operation.lookup` for the original never
answers `absent`.

### 1.6 Interfaces, old code and the attack catalogue

No schema, version or SPEC change beyond the approved §7.1 paragraph; the
wire method shapes are unchanged (the four reads already carry
`next_cursor`). The base reproduces the connection close/failure; the fixed
build passes. Attack catalogue: ATK-043 (ordinary data volume makes a
response exceed `max_frame`; a client can lose its connection, and a
committed change read as `internal` can be resent under a new ID).

## 2. Commands and evidence

Run from `kernel/` on aarch64 Linux: `cargo fmt --all --check`,
`cargo clippy --workspace --all-targets --locked -- -D warnings`,
`cargo test --workspace --locked`, plus the focused service tests for both
stores and the connection cases. Record the old-code close/failure and the
fixed results, the platform, the exact response sizes and the frames. No
Paseo daemon. The Lead re-pins the plugin's `swarm-kernel` at merge;
integration-dev reruns its real-kernel files sequentially on this host
(`--maxWorkers=1 --fileParallelism=false`): three files in parallel hit the
10 s startup deadline under load (§4).

## 3. Verdict

Passed only when the four paged reads page within the frame on both stores
and both frames, `lineage.get` and any other oversized read answer `internal`
with the connection open, the committed changes commit and report `internal`
with the lookup semantics above, the attack behaviour and guidance are
recorded, no schema or version changes, and the old code fails the same
cases.

## 4. Verification results

Independent snapshot: worktree `/tmp/p324-verify` at `0216643` plus
`/tmp/p324.patch` (`7bb2c856…c6768`, 12 files); the 12 file hashes are
unchanged before and after every run below. The pinned binary stays
`639a0530…`; the P3-24 release binary is `be588db4…`.

- **Gate** (2026-12-12 07:04:42–07:36:00 MDT, aarch64 Linux): 25 steps, all
  exit 0 — `fmt`, `clippy` (warnings as errors), `cargo test --workspace`
  **504 passed / 0 failed / 2 ignored** (the timing measurement and the
  SIGKILL child), release hygiene, 14 cross-target clippy steps (core+proto
  and the server lib; Linux gnu/musl, macOS and Windows; aarch64 and x86_64),
  `frame_limits` **18/18** (127.6 s), `transport limits` **6/6**, the `page`
  size tests and the P3-23 handback pages.
- **Old-code control** at `0216643` with only the new tests: all **18**
  `frame_limits` tests fail (one per read and store, 58 s) and
  `a_response_above_max_frame_keeps_the_connection_open` fails because the old
  server returns the oversized result instead of `internal`.
- **ATK-043** (temporary, removed): a client that reads `internal` as "nothing
  changed" and resends under a **new** `operation_id` commits a second
  operation on both stores; the resend succeeds, the new ID's
  `operation.lookup` answers `committed`, and the original lookup still answers
  `internal`, never `absent`. The plugin's kernel client retries a lost reply
  with the same fingerprint and idempotency key
  (`server/kernel-client/index.ts:217`), matching the guidance.
- **Mutations** (each restored): removing the post-commit `fit_frame` fails the
  lineage cases (2/2); dropping the 512-byte page reserve fails the
  `swarm.list` sweep (2/2); dropping the "first item always" rule fails the
  page unit test. `ENVELOPE = 0` is **not** caught by the shipped tests (the
  transport case is far above the frame); a temporary byte-exact probe catches
  it: a 24,730-byte response is served at `max_frame = 24730` and answered
  `internal` at 24,729, connection open, both stores.
- **Plugin real-kernel files** (`reset-wire`, `handback-wire`,
  `kernel-client/e2e`) on `be588db4…`: run **sequentially**
  (`--maxWorkers=1 --fileParallelism=false`) they pass **10/10** on two runs
  (39.5 s and 49.9 s); run in parallel (vitest default) they give 8/10 with two
  startup/CLI timeouts (`STARTUP_TIMEOUT_MS = 10 s` on a 4-core host at load
  ≈4), and each failing file passes 2/2 alone. Not a kernel defect: the
  composition must run sequentially on this host.

## 5. Gaps and follow-ups

- A byte-exact test for the general `fit_frame` path is missing: the shipped
  tests only use results far above the frame, and `ENVELOPE` is pinned only by
  `the_envelope_is_the_longest` against itself. Adopt the boundary probe above.
- The ATK-043 resend-under-a-new-ID case has no permanent kernel test (it is
  the attack `ATK-043` describes); adopt it, with the new grant seeded for the
  second `operation_id`.
- Not covered by design: events are not frame-checked (responses only, the
  stated scope); a proposal stored before the 8 KiB grants cap answers
  `internal` rather than being skipped (documented; unreleased stores only,
  not reproduced here).
- The cargo target directory is shared and the new layout writes relative
  dep-info paths: a different worktree's artifacts can be reused as Fresh when
  source mtimes look older. Touch the kernel sources after switching worktrees
  (`git ls-files -z kernel | xargs -0 touch`) before trusting a run.
