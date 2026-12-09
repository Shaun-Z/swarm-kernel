# P1-7 crash property checklist — SQLite ledger (from ADR 034153 Phase 1)

Derived from ADR 261208-034153 Phase 1, ADR 261208-034151 §5, SPEC §8 and SPEC §7.1. This is the checklist the P1-7 handoff is verified against; it is written before the SQLite store exists.

## Scope

SQLite ledger + transactional outbox in the kernel home, `rusqlite` (bundled), WAL, `synchronous=FULL` (`fullfsync` on macOS), schema `user_version` forward-only. No transport/binary in this task unless the crash harness needs a small subprocess binary.

## Properties (the Phase 1 acceptance text, restated)

- **P-A. State never regresses.** No committed transition is lost or undone by a crash; no terminal state (`handed_off`, `failed`, `expired`) returns to a non-terminal one; `lease_epoch` never decreases; `outcome_unknown` never silently clears except by the ruled path.
- **P-B. One delivery key.** A message is never dispatched under two different `delivery_id`s. Re-dispatch after a crash only for a driver that declared `idempotent_deliver`, under the same `delivery_id`; otherwise the delivery stops at `uncertain`.
- **P-C. Nothing admitted is lost; no seq reuse.** Every committed admission survives; every `origin_seq` is unique per `(swarm, origin_node)` and never reused; an admission that did not commit consumes nothing.
- **P-D. Fault injection around every durable write and every driver call**, deterministic in-process, plus a small number of real `SIGKILL` runs of a subprocess kernel.
- **P-E. Power-loss durability** relies on SQLite `synchronous=FULL`; it is documented, not tested. (Tested only by explicit crash injection, not by pulling power.)

## Invariants to assert after every crash/recovery

1. `state` history in the audit/events is a prefix-consistent path of the allowed transitions; no terminal → non-terminal; no `dispatching → expired`; `handed_off` and `expired` never change.
2. `lease_epoch` is monotonic per delivery; a lease is issued only by `queued → dispatching` with `epoch+1` and `lease_open=true`; entering `queued` sets `lease_open=false`; a direct `dispatching → uncertain` lapse keeps it open.
3. `delivery_id` ↔ `message_id` is 1:1 and stable; a `delivery_id` appears under at most one message row.
4. Recovery never re-leases a `dispatching` delivery before the restart grace (60,000 ms monotonic from kernel start); at expiry, apply the lapse rule: `idempotent_deliver` → `queued` with `outcome_unknown=true` and the same `delivery_id`, otherwise `uncertain`; never re-dispatch automatically otherwise.
5. `last_seq(swarm,node)` is ≥ every committed `origin_seq`; committed seqs have no gaps created by a failed write; no committed seq is reused after restart.
6. Idempotency rows persist with `(swarm, sender, key)` + fingerprint + result; after restart, same-fingerprint retry → `duplicate:true` with the original IDs, different fingerprint → `conflict`, within the 7-day window.
7. Audit: every state change has its audit event in the same transaction; no audit event exists for a state change that was rolled back; the audit is append-only (no update/delete of past events).
8. `outcome_unknown` is set when leaving `dispatching` without `handed_off`/definite refusal; a `queued` delivery with the flag that passes its deadline or loses authorization becomes `uncertain`, never `expired`; only a definite `refused{retryable}` from an `idempotent_deliver` driver clears it.
9. No partial file/socket state: the kernel home is a real owner-only 0700 directory (not a symlink), `discovery.json` is written atomically after listening (0600, format 1), a stale socket/discovery file is removed only after the lock is confirmed released, and a non-conforming home refuses to start (SPEC §11; binary task, but the store must not initialize outside it).
10. Corruption is explicit: a failed integrity check returns `corrupt_store`; a newer `user_version` refuses to open (no downgrade); the process never "repairs" by discarding committed rows silently.
11. No secret or message content in logs/errors from the store; paths/IDs/lengths only.
12. **Retention (SPEC §8, `b7513bd`, `20fa43a`; supersedes `7a6a191`).** Default is unlimited (no pruning, matching `feed.jsonl`). When an N-day period is configured:
    - A message is pruned, together with its delivery row and its idempotency row, only when **both** hold: its delivery has been terminal for more than N days, and it was admitted longer ago than the idempotency window. The effective retention is therefore never shorter than the idempotency window, and a duplicate retry never returns the IDs of a pruned message. A message with a non-terminal delivery is never pruned.
    - Sequence counters and local admission order are never pruned: a pruned `origin_seq` is never reused.
    - A pruned message gets `not_found` from `message.get` and from a `reply_to` naming it, indistinguishable from a message that never existed.
    - The audit log is append-only: retention never deletes or rewrites audit events, including those about pruned messages. Audit events hold identifiers, states, principals and times, never message content. A pruning pass that removes at least one message adds exactly one audit event with the count and the `origin_seq` range per (swarm, origin node); a pass that removes nothing writes no audit event.
    - A pruning pass is bounded (default at most 1,000 messages per pass), so it cannot stall timers; the remainder is pruned by later passes.
13. **Audit provenance (B1, `#193`/`#195`).** Every audit row carries `at`, the kernel Clock's UTC ms at the write; an event about a swarm also carries its `swarm_id`. Ordering is by row id, so a wall-clock rollback cannot reorder committed rows. Test-only seeders, `snapshot` and `audit_rows` live behind a cargo feature enabled only by dev-dependencies and testkit; a normal store build exposes no seeder (B2).

## Crash points to exercise

Deterministic in-process (failpoints around durable writes and driver calls):

- **Admission**: before BEGIN / after seq allocation / after message insert / after delivery insert / after audit / before COMMIT / after COMMIT before the response is sent.
- **Lease**: before the lease CAS / after CAS before response / after the `delivery.available` decision.
- **Report / reconcile / resolve**: before CAS / after CAS before the audit / at the terminal-conflict audit.
- **Policy commit**: before revision CAS / after CAS before snapshot / before audit.
- **Session bind**: before epoch bump / after bump before revocation.
- **Store maintenance**: WAL checkpoint, `user_version` migration, corruption detection.

Real `SIGKILL` (subprocess kernel or harness):
- kill while the client waits for a response after COMMIT;
- kill after a response, before the `message.state` event is delivered;
- kill between the lease CAS and the driver handoff call;
- kill during a WAL commit; kill during checkpoint;
- kill while an admission transaction is open;
- kill during policy commit / session bind.

Each run: restart the same kernel home, assert invariants 1–11, then perform a retry of the interrupted operation where the protocol defines one and assert `duplicate`/`conflict`/`stale_lease` exactly as SPEC says.

## Method

- Deterministic mode: injected `Clock` (`ManualClock`), `SeededRandom`, `Failpoints`; assert after each armed point that the transaction left either all or none of its effects (use the in-memory `MemoryStore` as the model where it matches the SQLite semantics, and a real SQLite file for durability). No sleeps for synchronization: drive the service with explicit `tick()`/calls.
- SIGKILL mode: a tiny harness process (or the future binary) with a pipe-based ready/kill handshake, N repetitions per point; each repetition uses a fresh kernel home; assert the invariants from a fresh reader connection. Document N, the platform and the failpoint names.
- Crash tests must not weaken existing tests; the 124 vectors (102 executed, 22 client-only deferred) must still pass on both stores.

## Evidence to produce

`kernel/docs/verification/P1-7.md`: SQLite version/features, pragma settings observed (`journal_mode`, `synchronous`, `fullfsync` if macOS), schema `user_version`, the failpoint matrix with pass counts, the SIGKILL matrix (point × repetitions), the invariant assertions, retention tests (prune only outside the idempotency window, audit and non-terminal kept, seq/admission order never pruned, bounded pass, not_found indistinguishability, one audit per non-empty pass per swarm/origin and none for an empty pass), corruption/migration tests, and any platform caveat (only `aarch64-unknown-linux-gnu` is Tested here; macOS/Windows remain Unverified unless CI runs them).

## Known limits to record, not test

- Power loss: depends on SQLite `FULL`; documented, not simulated.
- Same-UID attackers can read/modify the store (R1); the store protects integrity in the "process crash" sense, not against a hostile root/same-user process.
- WAL files and SQLite temp files live in the kernel home and must be owner-only; the binary task owns directory creation, the store must refuse a non-conforming home.
