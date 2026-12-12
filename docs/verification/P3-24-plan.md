# P3-24 verification plan — every read and committed change fits max_frame

Status: **plan only** (2026-12-12), from Lead #2380/#2411. P3-23 is merged;
P3-24 is separate, does not block D1d, and is required before activation. The
Lead-approved SPEC §7.1 paragraph (kernel-dev's handoff carries the exact
wording) is the normative statement. No schema or version change.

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

`shadow.report` (contents capped) and any other read not paged above:
oversized answers `internal` with the note, the connection stays open, and a
following request on the same connection succeeds. Both stores and frames.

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
integration-dev reruns its real-kernel files.

## 3. Verdict

Passed only when the four paged reads page within the frame on both stores
and both frames, `lineage.get` and any other oversized read answer `internal`
with the connection open, the committed changes commit and report `internal`
with the lookup semantics above, the attack behaviour and guidance are
recorded, no schema or version changes, and the old code fails the same
cases.
