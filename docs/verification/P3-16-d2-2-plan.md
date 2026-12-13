# P3-16 D2-2 verification plan — Driver loop and unclear-send marker release

Status: **plan only** (2026-12-12, updated `#2950` / `#2952`), written before seeing code,
against Lead's Rules A–E (`#2880`, `#2917`, `#2950` Rule A1–A3, `#2952` Rule A3
closed-lease guard), `kernel/docs/phase3-activation.md` §4 row D2-2, and
`SPEC.md` §7, §8, and §14.2 (`14fee3f`). D2-2 covers `managed.ts`,
`message-executor.ts`, `intent-executor.ts`, `effect-gate.ts`, and
`driver-loop.ts`; wiring in `runtime.ts` and `index.server.ts` moves to D2-2b.

## 0. Scope & invariants

1. **Driver loop (`driver-loop.ts`):**
   - At most **one** loop per switched (`kernel_primary`) Swarm.
   - **Off** when `primaryActivationEnabled` is `false`, even if a protected
     `kernel_primary` enrolment row exists.
   - A lost or unreachable kernel connection (`kernel_unavailable`,
     `protocol_error`, `credential_rejected`, `attachment_revoked`) pauses /
     backs off and **never** falls back to the Paseo native outbox.
   - Plugin reload with the old worker still alive yields **exactly one**
     worker that may act (`driver_epoch` / `workerGeneration` fencing).
   - Plugin cleanup / teardown has a bounded time limit.
   - Idle loop reads Paseo (occupancy / queue) **at most once every 5 s**.
2. **Unclear-send marker release (Rules A–E, message sends only):**
   - **A (Kernel read first, Operator `message.get`; `#2950` / `#2952`):**
     - **A1 — Lease from the current attachment (`marker.driverEpoch === currentDriverEpoch`, same Driver principal):**
       report `uncertain` (`driver.report({ kind: "uncertain" })`, only after
       the native call in this worker is over when `dispatching`). `stale_lease`
       or `conflict`: read `message.get` again (if `uncertain` with closed
       lease, release after B without a lookup; if final, save and release;
       if `queued`/`admitted`, release).
     - **A2 — Lease from an older attachment, or of another Driver principal:**
       no `driver.report` (an older-attachment `driver.report` fails with
       `epoch_advanced` per `SPEC §14.2`). Read as Operator (`message.get`).
       `dispatching` waits; every other state goes on to Rule B. For another
       Driver principal (`marker.principalId` present and `!==
       attachment.principalId`, e.g. after `swarm adopt` or credential swap):
       no `driver.reconcile`; every state except `dispatching` releases after B,
       also when `accepted`/`refused` was saved (`workerGeneration` same-process
       vs superseded guards still enforced in B).
     - **Final states / pruned / `queued` / `admitted` (under A1 or A2):**
       - Final states (`handed_off`, `failed`, `expired`) or pruned (`not_found`
         from Operator `message.get` *with Swarm scope confirmed*, e.g.
         `swarm.mode.get` succeeds): save the result (when final) and release
         after B, without a Paseo lookup. Every other error (including
         out-of-scope `not_found` or `internal`) keeps the block.
       - `queued` or `admitted` (requeued by human or given back by kernel):
         release after B.
     - **A3 — `uncertain`, same Driver principal, after B (`#2952` final text):**
       look in Paseo (`marker.nativeHandle`, matching queue ID & structured
       message ID only, Rule C):
       - *Lookup failed:* the block stays.
       - *Not found:* save the attempt durably (`effect-<hash>.json`, Rule D) and
         release `pending-effect.json`. The kernel keeps `uncertain`.
       - *Found in Paseo:* save `accepted` durably in `effect-<hash>.json`,
         then call `driver.reconcile` with the marker's `leaseEpoch`:
         - `handed_off` in reply: release `pending-effect.json`.
         - Otherwise read as Operator (`message.get`) again:
           - `dispatching`: the block stays;
           - any state except `uncertain`: save result (when final) and release;
           - still `uncertain`: call `swarm.mode.get` on the **Driver
             connection**. If its `driver_epoch` equals this attachment's
             `driver_epoch`, the kernel ignored the evidence because the lease is
             closed or overtaken (`!lease_open` or newer `lease_epoch`): keep
             `accepted` in `effect-<hash>.json` and release. If it does not (or
             the call fails), the connection has lost the Swarm: the block stays.
             (Order matters: `driver_epoch` only rises, so a current epoch after
             `driver.reconcile` proves the attachment was current during it.)
   - **B (Native call over, no wall clock):** returned or threw in this
     worker; or, for another worker, `workerGeneration` is superseded and the
     kernel itself no longer shows `dispatching`. Wall clock is never used.
   - **C / D (Paseo lookup & durable save):** covered inside A3 above; lookup
     scopes strictly to `marker.nativeHandle` + queue/message ID, and durable
     write (`accepted` when found, attempt record when not found) completes
     before releasing `pending-effect.json`.
   - **E (No automatic resend; requeue path):** nothing is sent again by itself.
     A leased delivery with `outcome_unknown` in the normal loop (from human
     `delivery.resolve(requeue, accept_duplicate: true)`) runs a fresh Paseo
     lookup first: found → `handed_off` without sending; failed lookup →
     return unsent (`refused, retryable: true`); not found → one send under the
     same `delivery_id`. In a drain it is never sent.
   - **Residual:** a superseded worker still hanging inside the call can
     deliver that one message late (see §3).
3. **Intents keep blocking:** `archive`, `cleanup`, and later intent kinds with
   `outcome === "unknown"` are **never** released by Rules A–E.

## 1. Independent test cases

### 1.1 Driver loop lifecycle, isolation & rate limits (unit, fake timers)

1. **Activation gate off (`primaryActivationEnabled === false`):** even with
   a `kernel_primary` enrolment row and ready settings, `driver-loop.ts` /
   `index.server.ts` starts zero loops and makes zero kernel or Paseo calls.
2. **Singleton per switched Swarm:** starting the loop twice for one Swarm
   keeps one active loop; stopping / handing back stops it cleanly; two
   switched Swarms run independent loops.
3. **Kernel unreachable / connection lost never falls back to Paseo:**
   `kernel_unavailable`, mid-call `protocol_error`, `credential_rejected`, or
   `attachment_revoked` leaves the delivery state unknown/paused and makes
   **zero** calls to `team-messenger.ts` / native outbox; if Operator
   `message.get` is unavailable during recovery, marker stays blocked.
4. **Idle Paseo read cap (`<= 1 / 5 s`):** with fake timers over 30 s of idle
   loop (no `delivery.available` / `lifecycle.available` and no queued work),
   Paseo occupancy/status reads occur **at most once per 5,000 ms** (never on
   a 1 s poll). Event wakeups still dispatch prompt work without busy-looping.
5. **Cleanup time limit:** plugin shutdown / teardown while a Paseo read or
   kernel call hangs returns within the bounded cleanup deadline rather than
   hanging indefinitely.

### 1.2 Unclear-send marker release & break attempts (Rules A–E)

6. **Rule A1 vs A2 (`dispatching` and current vs older attachment):**
   - *Current attachment (`marker.driverEpoch === currentDriverEpoch`), same
     worker:* after `adapter.send` throws without proof, this worker calls
     `driver.report({ kind: "uncertain" })` for its own `leaseEpoch` before
     proceeding. If that report fails, kernel stays `dispatching` and marker
     stays blocked.
   - *Older attachment / superseded worker (`workerGeneration` 1 → 2 or
     reconnect with higher `driver_epoch`) while kernel still shows
     `dispatching`:* no `driver.report({ kind: "uncertain" })` is called, and
     the marker stays blocked until Operator `message.get` moves off
     `dispatching`.
   - *Reconnect on older attachment (`#2950`):* connection drops after an
     unclear send and the **same worker attaches again** (`driver_epoch` rises)
     -> marker is released via A2 + A3 **without any `driver.report`** (never
     hits `epoch_advanced` / reconnect loop), and the next message is delivered.
     The same holds for **plugin reload with two processes** (`Worker 1` ->
     `Worker 2`).
7. **Rule A1 vs A3 (`uncertain`) — current confirmation, closed-lease reconnect guard:**
   - *Current attachment (`A1`):*
     - Kernel shows `uncertain` via Operator `message.get` (even when Driver has
       no current `viewer` session, e.g. recipient terminated) →
       `driver.report({ kind: "uncertain", lease_epoch: marker.leaseEpoch })`
       returns `"uncertain"` → proceeds to B / A3.
     - `driver.report` returns `stale_lease`:
       - if a concurrent `requeue` + lease moved the delivery to `dispatching`,
         the mandatory fresh `message.get` sees `dispatching` and **stays
         blocked** (never releases on `stale_lease` without re-reading);
       - if the message was requeued and expired before any new lease
         (`uncertain` again with `lease_open = false`), the fresh `message.get`
         still shows `uncertain` → releases after B, without a lookup.
     - `driver.report` returns `conflict` (settled to `failed` / `handed_off`
       between `message.get` and `driver.report`) → re-reads Operator
       `message.get` and handles as Final state.
   - *Older attachment (`A2 + A3`) — closed-lease `uncertain` with copy in
     Paseo (`#2952`):*
     - Requeue -> deadline expiry -> reconnect (`driver_epoch` advances), with
       the first copy visible in Paseo (with the fake kernel only: a
       message needs at least one minute to run out of time; the vector
       `driver/reconcile-ignores-closed-lease.json` checks the kernel's
       side): after one pass, `pending-effect.json` is gone,
       `effect-<hash>.json` still records `accepted` (for D2-6 UI), and the
       next message is delivered (no infinite `reconcile -> read` loop).
     - Same with **member termination** (`member.terminate` on `queued` with
       `outcome_unknown: true` -> `uncertain`, `lease_open = false`) instead of
       the deadline.
     - **Attachment lost between `driver.reconcile` and the second `message.get` /
       `swarm.mode.get`:** `swarm.mode.get` shows a changed/lost `driver_epoch`
       (or fails) → `pending-effect.json` **stays blocked**!
7a. **Rule A (`#2917` additions — changed Driver principal & pruned message, plus early-release guards):**
   - *Another Driver principal:* `marker.principalId` is `drv_A` (`!== drv_B`),
     Operator `message.get` shows `dispatching` → **waits** for lapse (even
     without calling `driver.report`). Once Operator `message.get` shows
     `uncertain` (or final / `queued`), releases after B **even when
     `effect-<hash>.json` already saved `accepted`**, making zero
     `driver.report` / `driver.reconcile` calls.
   - *Early-release guard — a foreign principal does not replace Rule B:* Rule
     B applies unchanged. A marker of an older `workerGeneration` is released
     only once the kernel's record names this worker. A marker of the **same**
     `workerGeneration` belongs to this plugin process (the counter rises at
     every worker start), which attached again with another credential: it is
     released only after the native call has returned or thrown here, and then
     it must be released, or the Swarm stays blocked. A marker of a **newer**
     generation is never released. `marker.principalId === undefined` is not a
     foreign principal.
   - *Pruned message (`not_found` with Swarm scope verified):* Operator
     `message.get` returns `not_found` AND `swarm.mode.get({ swarm_id })`
     confirms the Swarm is in the Operator's scopes → releases after B.
   - *Early-release guard — out-of-scope `not_found` & other errors:* if
     Operator `message.get` returns `not_found` because the Operator lost the
     Swarm from its scopes (`swarm.mode.get` also returns `not_found`), OR
     returns `internal` / `unavailable` / malformed-ID error → **must keep the
     block**!
8. **Rule A (Final states & `queued` / `admitted`):**
   - Operator `delivery.resolve(abandon)` (`failed`), `handed_off`, or
     `expired` → saves result and releases after Rule B, with **zero** Paseo
     lookups.
   - Human `delivery.resolve(requeue)` (`queued`) or kernel `admitted` →
     releases after Rule B (zero Paseo lookup in A; Rule E runs the lookup
     before sending if leased again).
9. **Rule B — no wall clock, same-worker in-flight vs superseded worker:**
   - *Forward clock jump (`+300 s`):* `now() >= marker.expiresAt` becomes true
     while kernel still shows `dispatching` → MUST **not** release.
   - *Backward clock jump (`-1 h`):* kernel shows `uncertain` at
     `marker.leaseEpoch` while `now() < marker.expiresAt` → still releases
     under Rules A–D (no wall-clock deadlock).
   - *Same worker still in-flight:* if `adapter.send` has neither returned nor
     thrown in this worker → Rule B **refuses** release.
10. **Rule C — Paseo lookup scope, failure & `driver.reconcile` confirmation:**
    - Lookup inspects **only** `marker.nativeHandle` (`recipient.binding.agent_id`)
      and matches **only** queue item `id` / structured message ID. A match
      in **another session** (`agent-other`) or inside message body text is
      **ignored** (does not report `handed_off`).
    - Lookup throws (Paseo unreachable) → marker stays **blocked**.
    - Lookup finds `delivery_id` → saves `accepted` durably in
      `effect-<hash>.json`, calls `driver.reconcile(handed_off)`, and keeps
      `pending-effect.json` until the kernel confirms `handed_off` (if
      `driver.reconcile` fails or omits `delivery_id`, `recoverCompletion`
      completes it on retry before releasing).
11. **Rule D — durable attempt before release (`pending-effect.json` without `effect-<hash>.json`):**
    - Simulate Worker 1 crashing inside `adapter.send` *before* writing
      `effect-<hash>.json`. After Worker 2 sees `uncertain` at
      `marker.leaseEpoch` and Rule C finds nothing, inject a crash right before
      `unlink(pending-effect.json)`: `effect-<hash>.json` MUST already exist on
      disk before `pending-effect.json` is unlinked!
    - Two markers / `journalId` mismatch: `finishEffectRelease` refuses to
      unlink a newer `pending-effect.json`.
12. **Rule E — `outcome_unknown` on normal lease vs drain:**
    - After human `delivery.resolve(requeue, accept_duplicate: true)`, normal
      loop leases `delivery_id` with `outcome_unknown: true`:
      - Lookup finds `delivery_id` → reports `handed_off` without calling
        `adapter.send`;
      - Lookup fails → returns lease unsent (`refused, retryable: true`);
      - Lookup finds nothing → calls `adapter.send` once under the same
        `delivery_id`.
    - Without `delivery.resolve`, repeated loop ticks **never** re-send the
      `uncertain` delivery.
    - During a hand-back drain, `outcome_unknown: true` is **never** sent.
13. **Intents keep blocking:** `archive` or `cleanup` (or any non-delivery
    marker) with `outcome === "unknown"` in `pending-effect.json` is
    **never** released by Rules A–E and stays blocking `EffectGate`.

### 1.3 Real-kernel integration cases (`SWARM_KERNEL_BIN`, `/dev/shm` root)

14. **Kill / block / slow kernel:** kill kernel mid-loop, block socket, delay
    kernel replies past client timeout (`> 5 s`), then restore kernel → loop
    recovers via `driver.reconcile` / `MessageExecutor.recover`, never falls
    back to Paseo, and never double-delivers.
15. **Lease expiry & human requeue end-to-end:** force an `uncertain` delivery
    via lapsed lease → Rules A–D release marker while `uncertain` message
    stays held and next message delivers → Operator `delivery.resolve(requeue,
    accept_duplicate: true)` → Rule E checks Paseo and delivers or reconciles.
16. **Plugin reload with old worker alive (two plugin processes):** start
    Worker 1 (`workerGeneration = 1`), attach Worker 2 (`workerGeneration = 2`)
    while Worker 1 is still running → kernel revokes Worker 1 (`epoch_advanced`
    / `attachment_revoked`), Worker 1 cannot lease/report/release any effect,
    and only Worker 2 acts.

## 2. Planned mutations

| Mutation | Intent | Detector |
| --- | --- | --- |
| `d22_release_while_dispatching` | Allow superseded worker to report `uncertain` or release while kernel shows `dispatching` | Superseded-worker-while-`dispatching` test |
| `d22_skip_epoch_confirm` | Skip `driver.report({ kind: "uncertain" })` under Rule A1 (current attachment) | Rule A1 `stale_lease` / wrong-epoch test |
| `d22_report_on_older_attachment` | Call `driver.report` under the new attachment even though `marker.driverEpoch` is older | Same-worker reconnect & two-process reload tests (must hit endless reconnect `epoch_advanced` loop) |
| `d22_skip_stale_reread` | Release on `stale_lease` / `conflict` without re-reading `message.get` | Concurrent requeue+lease `dispatching` test |
| `d22_release_without_mode_get_check` | Release in A3 when `reconcile` omits `handed_off` and re-read is `uncertain` without checking `swarm.mode.get` `driver_epoch` | Attachment-lost-between-reconcile-and-read test |
| `d22_never_release_closed_uncertain` | Never release in A3 while second `message.get` stays `uncertain` | Closed-lease requeue+expiry/termination reconnect tests |
| `d22_not_found_without_scope` | Release on any `message.get` `not_found` without confirming Swarm is in Operator scope | Out-of-scope Operator `not_found` test |
| `d22_foreign_principal_skips_b` | Bypass Rule B whenever `marker.principalId !== attachment.principalId` | Foreign principal with a call in flight, and with a newer or not yet superseded generation |
| `d22_use_wall_clock` | Gate Rule B release on `now() >= marker.expiresAt` | Backward/forward clock-jump tests |
| `d22_skip_paseo_lookup` | Skip Rule C lookup before releasing `uncertain` | Lookup-finds-`handed_off` test |
| `d22_lookup_any_session` | Match `delivery_id` in another session during Rule C lookup | Wrong-session lookup test |
| `d22_release_on_lookup_error` | Release marker when Rule C or Rule E lookup throws | Lookup-throws test |
| `d22_release_before_reconcile` | Unlink `pending-effect.json` before `driver.reconcile` confirms `handed_off` | Reconcile-fails test |
| `d22_skip_rule_d_save` | Release `pending-effect.json` without writing `effect-<hash>.json` first | Crash-before-release test |
| `d22_resend_without_lookup` | Send `outcome_unknown` delivery in Rule E without Paseo lookup first | Rule E found-on-lookup test |
| `d22_release_intents` | Apply Rules A–E release to `archive` / `cleanup` intent markers | Intent-keeps-blocking test |
| `d22_fallback_to_native` | Call Paseo native outbox when kernel is unreachable | Kernel-unreachable test |
| `d22_fast_idle_poll` | Poll Paseo on every 1 s tick when idle instead of `>= 5 s` | Idle rate-cap test |
| `d22_start_when_disabled` | Start Driver loop while `primaryActivationEnabled` is `false` | Activation-off test |

## 3. Open question & security notes (`#2950` / `#2952`)

- **Rule E late superseded worker:** under Rules A–E, a superseded worker hanging
  inside `send` after human `delivery.resolve(requeue, accept_duplicate: true)`
  causes **at most that one duplicate** (and nothing worse): `operationId` differs
  (`${deliveryId}:1` vs `:2`), `Worker 1`'s `effect-<hash>.json` is already
  present (so `O_EXCL` fails) or blocked, `Worker 1`'s `driverEpoch` is revoked
  and `lease_epoch = 1` is `stale_lease`, and `finishEffectRelease` checks
  `journalId`. One minor nuance: if the recipient member was **reset/rebound**
  to a new session between lease 1 and lease 2, `Worker 1`'s late `send`
  targets the old archived session (and Paseo reopens it because plugin `send`
  lacks `unarchive: false` — an existing residual in `phase3-activation.md` §3,
  not an infinite resend or gate wedge).
- **Second Driver-token holder or copied state directory:** a second holder of
  the same Driver credential or a copied/restored local state directory without
  `pending-effect.json` is outside what single-device R1 protects against (same
  OS user); even there, A3's `swarm.mode.get` closed/overtaken-lease guard
  terminates without an infinite loop.
- **Preserved `accepted` record:** after a later human requeue, Rule E finds
  the message in Paseo itself; keeping `accepted` in `effect-<hash>.json` is
  for the human UI (D2-6 shows it next to the requeue button).

## 4. Acceptance

- All 17 numbered cases (`1`–`16` plus `7a`, including `#2950` / `#2952`
  reconnect and closed-lease scenarios) pass (`npx vitest run` + real-kernel
  two-process reload, outage, and lease-expiry / requeue tests).
- The shared fake kernel of the unit tests agrees with SPEC §7.1, §14.2 and §14.7;
  a wrong rule there hides defects in every test that uses it.
- All 19 listed mutations are `CAUGHT`; existing Swarms behave identically while
  `primaryActivationEnabled` is `false`.
