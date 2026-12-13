# P3-33 verification plan — the transport reader keeps pre-auth state after `auth`

Status: **plan only** (2026-12-12), written before seeing code, per Lead
`#2884` (`1e220f9`). Joins this round's full gate (`/tmp/p333.patch` on top
of P3-32 v3, P3-30 v3, and P3-29; plugin P3-31, `p331b`, `p332b`,
and `p329t`).

## 0. Root cause & scope

In `crates/transport/src/unix.rs`, `reader()` loads `shared.max_frame` and
`shared.authenticated` before parking in `tokio::select!`. After `Engine`
processes `auth`, stores `shared.max_frame` + `shared.authenticated = true`,
and writes the `auth` reply frame, the parked `reader` task has no wakeup:

1. An authenticated connection that sends nothing keeps `authenticated == false`
   in `reader`, so the 5 s `handshake` deadline fires and closes it (~2/3 of
   runs).
2. The first post-`auth` request larger than `PRE_AUTH_MAX_FRAME` (`16_384`
   bytes) is read/decoded under the stale `16_384` limit and closed without a
   reply (~3/4 of runs).

## 1. Independent test cases

Because the defect is a scheduling race between `Engine` and `reader`, cases
1 and 2 run **at least 10 independent connections per case/role** (`(1/3)^10`
and `(1/4)^10` false-pass odds).

### 1.1 Criterion 1 — Idle authenticated connections stay open past `handshake_deadline`

1. **All authenticated roles (`operator`, `driver`, `observer`; >= 10
   connections each):** connect, complete `hello` + `auth`, send **nothing**
   until strictly past `handshake_deadline` (fast deterministic unit/harness
   with short `handshake_deadline_ms`, e.g. `300 ms` waited `>= 600 ms`, **and**
   e2e past the deadline / default `5_000 ms` on real sockets), then send a
   valid request on every connection and assert all `>= 30` connections answer
   `Ok` (none closed).
2. **Reserved `session` role unchanged (`SPEC §5`):** `auth` with `role:
   "session"` still answers `unauthenticated` and closes as before.

### 1.2 Criterion 2 — First post-`auth` frame up to negotiated `max_frame`

3. **Immediate maximal first request (>= 10 connections):** connect, complete
   `hello` + `auth`, and immediately upon reading the `auth` reply (with no
   smaller intermediate request), send a valid request whose payload is
   **exactly `max_frame`** bytes (`> 16_384`, negotiated limit). Assert every
   connection receives its JSON response (never closed without an answer).
4. **One byte above negotiated `max_frame` closes without reply:** immediately
   after `auth`, send a frame of **`max_frame + 1`** bytes (and test a valid
   `max_frame` frame followed by `max_frame + 1`) → closes without a response
   (`SPEC §3`).

### 1.3 Criterion 3 — Unauthenticated rules unchanged

5. **Handshake deadline before `auth`:**
   - Connect and send nothing → closed at `handshake_deadline`.
   - Complete `hello`, then send nothing (between `hello` and `auth`) → closed
     at `handshake_deadline`.
6. **Pre-auth frame limit (`16_384` vs `16_385` bytes):**
   - Before `hello`, and **between `hello` and `auth`**, a `16_385`-byte frame
     closes the connection without a response; a `16_384`-byte pre-auth frame
     is decoded normally.
7. **Unauthenticated connection cap of 16 holds:** 16 simultaneous
   unauthenticated connections stay open until deadline; a 17th is refused /
   closed immediately; once an unauthenticated connection completes `auth`,
   its unauthenticated slot is released so a new unauthenticated connection
   can connect.

### 1.4 Criterion 4 — Control against old reader (`1c8cb843`)

8. **Old-pin failure control:** run Criteria 1 (`>= 10` idle authenticated
   connections past deadline) and 2 (`>= 10` immediate post-`auth` frames
   `> 16_384` bytes) against the pinned binary `1c8cb843` → both must fail.

## 2. Consequences checked in P3-30 and `p331b`

- **P3-30 (`e2e.rs:198` `10 s` `read_timeout` finding):**
  - `unix.rs::ended_credentials` uses `Engine` directly (no `reader` task, no
    `5 s` timer) — unaffected.
  - `e2e.rs::Client::raw` sets `set_read_timeout(Some(Duration::from_secs(10)))`,
    and `rotation_and_revocation_end_live_connections` calls `s.drv.end()`,
    `drv.end()`, and `s.op.end()` without an upper time bound `< 5 s`. On a
    pre-P3-33 tree, the `5 s` handshake deadline can therefore close an idle
    connection inside `10 s`, letting `30_no_close` or `s.op.end()` pass for
    the wrong reason.
  - **Gate rule:** in `bundle-gate.py`, run `30_no_close` and `30_epoch` (the
    `e2e` detectors) on the **post-P3-33** tree (and/or bound `end()` waits
    below `2 s`) so no P3-30 test or mutation can pass via the `5 s` deadline.
- **`p331b-rotation-test.patch` (final hash at handoff):**
  shortens the rotation wait to `2_000 ms` (`< 5 s`), so `1c8cb843` fails at
  `2 s` (because the P3-33 `5.2 s` drop comes too late) and P3-30 + P3-33
  passes.

## 3. Planned mutations (to pin in `bundle-gate.py` on P3-33 handoff)

| Mutation | Intent | Detector |
| --- | --- | --- |
| `33_no_deadline_recheck` | Close at the handshake deadline without looking at `authenticated` again | P3-33 idle test (`>= 10` conns) |
| `33_stale_limit_decode` | Do not load `max_frame` again after `read` returns | P3-33 immediate large first-request test |
| `33_drop_deadline_for_all` | Disable `handshake` deadline even when `!authenticated` | P3-33 unauthenticated deadline (before `hello` & between `hello`/`auth`) |
| `33_raise_preauth_limit` | Allow `> 16_384` bytes before `auth` | P3-33 `16_385`-byte pre-auth close test |

## 4. Acceptance

- All 10+ connection races for Criteria 1–3 pass in `transport` and `e2e`;
  `1c8cb843` fails the Criteria 1–2 controls; `p331b` fails `1c8cb843` at
  `2 s` and passes the new binary; P3-30 `e2e` mutations (`30_no_close`,
  `30_epoch`) are caught on the post-P3-33 tree; all P3-33 mutations are
  `CAUGHT`.
