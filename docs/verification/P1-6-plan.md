# P1-6 verification plan — service layer (no I/O)

Derived from `kernel/protocol/SPEC.md` (through `11a5f6d`, i.e. rulings `f43bd34`, `db5c607` and `11a5f6d`; ADR 034152/034153 amendments marked pending human confirmation), ADR 261208-034149 / 034151 / 034152 and the TASK in Lead `#88`, not from kernel-dev's implementation. Written before the P1-6 handoff.

## 1. Scope and target

- One authenticated peer `{role, principal, scopes}` + one decoded request → responses and per-connection events; synchronous, generic over `LedgerStore` + `OutboxStore` + `Clock` + `RandomSource` + `FaultInjector`; no tokio, sockets, SQLite or files.
- Every SPEC §7 method: `swarm.register`, `policy.commit`/`policy.get`, `session.bind`, `message.send`, `message.get`/`message.list`, `driver.lease`/`driver.report`/`driver.reconcile`/`driver.occupancy`, `delivery.resolve`.
- Timers only through an explicit `tick()` driven by the injected clock; nothing sleeps.
- Runner target per Lead `#95` (correcting the earlier 42 figure): **100 executed** (59 existing + 41 service-layer, after the 6 db5c607 vectors in P1-3e and 4 lease-selection vectors in P1-3f), **0 failed**, **22 client-only deferred** (11 discovery, including the two P1-3d vectors; 5 handshake client-abort; 6 errors client-only), **0 `KNOWN_DIVERGENT`** without a Lead QUESTION.
- A vector believed to contradict SPEC goes to the Lead before any `KNOWN_DIVERGENT` entry; a vector is never edited to match code.

## 2. Vector execution (black-box, from SPEC)

The 41 service-layer vectors are: policy (11), message (9), driver (17) and errors (4: `corrupt-store-and-internal-no-leak`, `duplicate-inflight-request-id`, `forbidden-no-existence-leak`, `not-found-indistinguishable`). The runner must consume every `expected` key or fail; no vector may pass vacuously.

Grouped checks I will require:

- **policy/**: `swarm.register` natural key (created true/false, opaque locator, no interpretation), policy revision CAS, `expected_revision=0`, validation list, unknown scope members kept, grants omitted vs `[]`, parent-chain narrowing, JCS `policy_digest` (I will re-check the golden hash independently), revision+1, `not_found` for no snapshot / out-of-scope swarm.
- **message/**: order of the six `message.send` checks; self-send `invalid_params`; invisible or unknown `reply_to` → `not_found`; idempotent retry (`duplicate:true`, survives `from.epoch` change) vs fingerprint `conflict`; admission is one transaction (seq + message + delivery + audit); `expires_at = admitted_at + expiry_minutes`; `admitted → queued` in the same commit; byte/control limits; queue caps and `busy`.
- **read ACL**: operator reads all and MUST NOT send `viewer`; driver MUST send `viewer`; viewer sees exactly sent-or-received; a `reply_to` ID inside a visible message is shown even if the referenced message is not; every other `message.get` is `not_found`; `message.list` order `(origin_node, origin_seq)`, optional thread filter, `limit` default 50 / 1..200, `next_cursor` only when more, cursor bound to the same params.
- **driver/**: lease eligibility (queued + FIFO head + current recipient session bound through this driver + recipient provider cap + not expired + sender may still message the recipient), `max` default 16 / 1..64, `dispatching` + epoch+1 committed before the response, `lease_ttl_ms` default 120000; **round-robin across senders within one recipient** (one sender cannot starve another); **concurrency parity with `server/provider-queue.ts`**: a provider absent from `per_provider` is uncapped, occupancy = current sessions reported running/awaiting_permission/initializing or holding a dispatching delivery, a delivery to an already-occupied session needs no extra slot, an idle recipient needs occupied < cap; **authorization loss at lease time** → `expired`, or `uncertain` when `outcome_unknown`; report order `not_found → stale_lease → terminal`, terminal repeat by kind+retryable only, audit on a terminal conflict; **reconcile ignores entries for a closed lease, like an older epoch**, plus the evidence table and `stale_sessions`; occupancy ignores stale/unknown sessions and returns `{}`; resolve only from `uncertain`, `abandon → failed`, `requeue → queued` keeping `outcome_unknown`, `accept_duplicate` required without `idempotent_deliver`, audit names the operator.
- **errors/**: role-disallowed defined method → `forbidden` and the connection stays open; unknown method → `protocol_error` + close (already checked at the envelope); out-of-scope swarm and invisible resources → `not_found` with no existence leak; `busy` always carries `retry_after_ms`; `conflict` for stale revision/epoch and fingerprint reuse; `corrupt_store`/`internal` leak no detail.
- **events**: `message.state` only after a committed change, to the scoped operator and the sender-attesting driver; `delivery.available` per driver when leasable work appears; no event when the underlying write failed or the call returned an error.
- **retention** (`7a6a191`, later tranche, P1-7 store): not required for P1-6; vectors for prune-only-terminal, idempotency/non-terminal/seq retention and `not_found` indistinguishability are planned after the store lands.
- **timers**: `tick()` advances deadlines (queued `expired`, or `uncertain` when `outcome_unknown`), lease-TTL lapse (idempotent → queued/flag, otherwise uncertain), restart grace (60 s) and never dispatches before it; backwards wall-clock jumps cannot extend a deadline (EffectiveWall).

## 3. Atomicity at failpoints (P1-6 acceptance criterion 6)

For every store write the service performs, arm a fault at the failpoint and call the method. After the failed call the store must show **all** of:

1. Delivery `state` and `outcome_unknown` are exactly what they were before the call.
2. `lease_epoch` is unchanged and no new `lease_open` value was persisted.
3. `last_seq` is unchanged and no `origin_seq` was consumed; a later successful admit of the same request gets the same next seq it would have had.
4. No audit event exists without the state change it describes (audit delta is 0, or audit and state are both committed).
5. No `message.state` / `delivery.available` event was emitted.
6. A retry of the same request succeeds (and is idempotent where an `idempotency_key`/`operation_id` applies); the failed call leaves nothing that makes a legitimate retry fail.

Conversely, after a **successful** call: state + audit + (where applicable) seq/delivery are all present, and the response is only returned after they are committed (observable via the store snapshot taken before the response is assembled).

Specific injections I will expect:

- `message.send`: before the admit transaction; between idempotency lookup and seq allocation; after seq allocation; before the delivery row; before commit; before the response.
- `policy.commit`: before the revision CAS; after it but before the snapshot write; before the audit.
- `session.bind`: before the epoch bump; after the bump but before revocation of the previous epoch.
- `driver.lease`: before the lease CAS; after the CAS but before the response is built; before the audit.
- `driver.report` / `driver.reconcile` / `delivery.resolve`: before the CAS; at the terminal-conflict audit write.
- `driver.occupancy`/`swarm.register`: at their writes.

If the service needs a multi-row transaction for a method, the store must expose one; "two CAS calls that usually succeed" is not an atomicity claim I can verify.

## 4. Authorization and existence leaks

- Role table: `policy.*`/`swarm.register`/`delivery.resolve` operator-only; `session.bind`/`message.send`/`driver.*` driver-only; `message.get`/`message.list` operator and driver. A defined method the role may not call → `forbidden`, connection stays open; an unknown method → `protocol_error` + close.
- Scope: every method except `swarm.register` is limited to the principal's scopes; out-of-scope swarm → `not_found`. `swarm.register` is exempt from the check, but a natural-key hit outside the caller's scopes still gives `not_found`; a newly created swarm is added to the registering operator's scopes in the same transaction and the change applies to the caller's current connection. Scopes belong to the principal (persisted) and are re-evaluated per request; the `auth` result is only a snapshot at authentication time.
- Driver attestation: `from`/`viewer`/`session` must be bound through the same driver principal; otherwise `not_found` (never `forbidden`, never a different shape). Unknown session → `not_found`; stale epoch → `conflict`.
- Read ACL: invisible `message.get` → `not_found`; invisible `reply_to` → `not_found`; list only visible; a thread filter must not reveal threads with no visible messages; `next_cursor` must not encode visibility the caller cannot see.
- I will compare error **code, message shape and data presence**, and check that no error text contains IDs, paths or content; timing side-channels are out of scope for v1 (R1), but logic may not branch on hidden existence in a way that changes the observable error.

## 5. Queue caps and backpressure

From SPEC §7.1: limits count non-terminal deliveries (`queued`, `dispatching`, `uncertain`). Defaults per kernel (configurable): **256 per sender member, 256 per recipient member, 4,096 per swarm, 16,384 per kernel**; `busy` with `retry_after_ms` **1,000**.

Tests: each cap independently; the cap boundary (255/256/257, 4095/4096/4097); only non-terminal rows count (a message reaching `handed_off`/`failed`/`expired` frees a slot); `busy` carries `retry_after_ms` and does not consume seq/delivery/audit; the request fails closed; a retry after capacity frees succeeds. **Sender bounds (SPEC `11a5f6d`)**: the per-sender queue cap applies, and heads of different sender FIFOs are leased round-robin within one recipient — add a deterministic test that a sender with a full lane does not starve another sender, and that no admission rate limit exists (matching the plugin). No proposal/spawn-intent rows exist in 0.1; if a later intent table is introduced it must bring its own caps in the same SPEC change.

## 6. Implementation constraints I will check

- No new crates; no I/O or async; no sleeps; no wall-clock reads outside the `Clock` trait; no `unwrap`/`expect`/`panic`/indexing/arithmetic outside tests (clippy denies them).
- Every state change goes through `core::delivery::transition` + store CAS + audit in the same store call.
- `outcome_unknown` semantics and the `expired` prohibition are preserved from P1-5.
- Results are sent only after durable commit; events only after commit.
- Deterministic tests: injected `Clock`, `FixedRandom`/`SeededRandom`, `Failpoints`; no timing-based synchronization.

## 7. Evidence I will produce

`kernel/docs/verification/P1-6.md`: exact commands/platform (host `aarch64`), fmt/clippy/test/vectors/8-target check results, the 101/9/0 vector split by id, per-invariant failpoint matrix with the actual injected point names, ACL/existence cases, cap boundaries, defects with a minimal reproduction and a regression test, and any waived items. A defect goes to kernel-dev as `BUG_REPORT` first.

## 8. Out of scope for P1-6 (stays on the board)

SQLite store (P1-7), transport and read-loop bound, binary/CLI, discovery file + kernel-home startup check (P1-8), fsync/power-loss behaviour (P1-7 checklist), Windows/macOS runtime.
