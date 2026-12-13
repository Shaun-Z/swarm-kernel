# P3-34 verification plan — `driver.reconcile` settles `uncertain` intents after reconnect

Status: **plan only** (2026-12-12), written before seeing `/tmp/p334.patch`,
per Lead `#2925` and `#2932`. Joins this round's full gate (`/tmp/p334.patch` on top of
P3-32 v3, P3-30 v3, P3-29, and P3-33).

## 0. Root cause & audit of existing vectors and tests

In `crates/server/src/methods/intents.rs`, `reconcile_intents` requires:

- `i.state == IntentState::Dispatching`
- `i.lease_epoch == e.lease_epoch.get()`
- `i.lease.map(|l| l.driver_epoch) == Some(epoch)`

When a Driver connection closes or restarts, `revoke_intent_leases` moves
`dispatching` intents to `uncertain` (or `pending` if `idempotent_lifecycle`),
and a later `driver.attach` increments `driver_epoch`. After reconnect (or
Driver adoption), every `uncertain` intent fails both checks and can never be
settled by `driver.reconcile` (violating `SPEC §14.2` "Old epochs" and `§14.7`).

Note also an implementation hazard in `reconcile_intents`: for `Dispatching`,
`NotAttempted` transitions to `Pending` and `Unknown` calls `lapsed(&i)`.
Accepting `IntentState::Uncertain` without excluding `NotAttempted` and
`Unknown` for `Uncertain` would falsely revert `uncertain` back to `pending` or
emit spurious transition writes/audits.

### Existing vectors & Rust tests checked (commit `51fd57a`)

Searched all of `kernel/protocol/vectors/`, `kernel/crates/testkit/tests/`,
and `kernel/crates/server/tests/` for `driver.reconcile`, `intent.lapsed`,
`intent.reconcile`, `epoch_advanced`, and `uncertain`:

- `kernel/protocol/vectors/intent/intent-resolve.json`: calls
  `driver.reconcile` for `I3` (`publish`) while `I3` is `dispatching` at
  `driver_epoch = 1` (before `ttl` lapses `I1`/`I2`), so it does **not** assert
  the old `driver_epoch` restriction on `uncertain`. No edit needed.
- `kernel/protocol/vectors/intent/{intent-lapse.json,intent-report.json}`: do
  not call `driver.reconcile`.
- `kernel/crates/testkit/tests/lifecycle.rs` (`lease_ttl_reconcile_resolve_and_list`,
  line 1232): calls `driver.reconcile` only before `ttl`.
- `kernel/crates/testkit/tests/downgrade.rs` (`an_uncertain_intent_stays_uncertain_at_commit`,
  line 939): freezes an `uncertain` intent without calling `driver.reconcile`.
- `kernel/crates/testkit/tests/authority.rs` (`line 412`): reconciles
  deliveries, not intents.
- `kernel/crates/server/tests/service.rs` (`line 1078`): reconciles
  deliveries on a fault-injection path.

Conclusion: no existing vector or Rust test expects the old rule (`reconcile`
ignoring `uncertain` intents). A **new** conformance vector
`kernel/protocol/vectors/intent/intent-reconcile-uncertain.json` (plus
`crates/testkit/tests/` cases) will be added to lock in `SPEC §14.7` across
reconnect and adoption.

## 1. Independent test cases (from `#2925` AC 1–7 and `SPEC §14.2` / `§14.7`)

### 1.1 AC 1 — Settle `uncertain` across older `driver_epoch`s

1. **`uncertain` after lease TTL lapse, same Driver reconnects (`driver_epoch` advances):**
   - Lease `archive`, `cleanup`, and `publish` at `driver_epoch = 1`, `lease_epoch = 1`;
     advance clock past TTL (moves to `uncertain`); reconnect (`driver.attach`,
     `driver_epoch = 2`); call `driver.reconcile` with `lease_epoch = 1`:
     - `done` -> `done` for `archive`, `cleanup`, `publish` (`outcome_unknown`
       preserved as `true`, `settled_at` populated, `intent.reconcile` audited).
     - `refused` -> `failed` across all kinds (`archive`, `cleanup`, `publish`,
       plus `create`, `reset`, `rebind`, `workspace`).
2. **`uncertain` after attachment revocation (`attachment_revoked`) and after kernel restart:**
   - Lease intents on `w1` (`driver_epoch = 1`); attach `w2` (`driver_epoch = 2`,
     `w1` revoked -> intents lapse to `uncertain`), **and** in a separate case restart
     the kernel (`restart` -> `tick` -> `driver.attach` at `driver_epoch = 2`).
     Reconcile from the new attached connection (`lease_epoch = 1`) -> settles
     `done` / `failed` as above.

### 1.2 AC 2 — Non-settling evidence and bind/workspace kinds on `uncertain`

3. **`not_attempted` and `unknown` leave `uncertain` unchanged:**
   - Send `not_attempted` and `unknown` in `driver.reconcile` for `uncertain`
     intents (both non-idempotent and fixtures): state stays `uncertain`,
     `outcome_unknown` stays `true`, `settled_at` stays unset, no `intent.reconcile`
     state-change write occurs, and `intent.list` / `swarm.status` still count
     them as `uncertain`.
4. **`done` for `create`, `reset`, `rebind`, `workspace` on `uncertain`:**
   - Send `evidence: "done"` with matching `lease_epoch` while `uncertain` for
     each of `create`, `reset`, `rebind`, and `workspace`:
     - Every one remains `uncertain` (`settled_at` absent).
     - Emits an `intent.reconcile.ignored` audit entry for each.
   - Verify `refused` on `uncertain` `create`/`reset`/`rebind`/`workspace` still
     moves them to `failed` (with `cleanup` rules checked if applicable; `SPEC §14.7`).

### 1.3 AC 3 — Ignored entries and unattached callers

5. **Entries that remain ignored without mutating:**
   - `pending` without `outcome_unknown` (never leased) and `pending` with
     `outcome_unknown: true` (after `idempotent_lifecycle` lapse or after
     operator `intent.resolve(retry)`!). Specifically: lease `archive` (`lease_epoch = 1`),
     let lapse to `uncertain`, call `intent.resolve(action: "retry", accept_duplicate: true)`
     (`state = pending`, `lease_epoch = 1`, `outcome_unknown = true`), then send
     `driver.reconcile` (`lease_epoch = 1`, `done` / `refused`) -> **must be
     ignored**, intent stays `pending`.
   - Terminal states (`done`, `failed`, `cancelled`) with matching `lease_epoch` ->
     ignored, unchanged.
   - Mismatched `lease_epoch` (`lease_epoch = 0`, `lease_epoch = 2` when current is
     `1`) -> ignored, unchanged.
   - Connection **not attached** (`NotAttached`, e.g. fresh driver connection
     before `driver.attach`, or old `attachment_revoked` connection `w1` after
     `w2` attached) -> entries ignored, `uncertain` intent stays `uncertain`.

### 1.4 AC 4 — Adopted Driver principal vs out-of-scope Driver

6. **Another Driver principal of the same Swarm (after `swarm.adopt`):**
   - `driver_a` leases `archive` (`driver_epoch = 1`, `lease_epoch = 1`), loses
     attachment / lapses to `uncertain`.
   - Operator runs `swarm.adopt` (new Driver principal `driver_b`), `driver_b`
     calls `driver.attach` (`driver_epoch = 2`) and `driver.reconcile` with
     `lease_epoch = 1`, `done` -> settles to `done`; `refused` -> settles to
     `failed`.
7. **Out-of-scope Driver principal:**
   - `driver_other` (does not have `SWARM` in its `scope`, even if attached to
     another Swarm) sends `driver.reconcile` naming the `uncertain` intent ->
     ignored, state remains `uncertain`.
   - The Drivers above declare `lifecycle`. One that is attached and has the Swarm
     in its scopes, but did **not** declare `lifecycle`, settles nothing: its
     evidence for an `uncertain` intent is ignored (`#2932`).

### 1.5 AC 5 — `draining_out` and hand-back manifest

8. **`uncertain` settled during `draining_out`:**
   - Swarm has an `uncertain` `archive` (or `cleanup`/`publish`) leased at
     `driver_epoch = 1`, `lease_epoch = 1` and a `queued` delivery keeping drain
     open. Driver `w1` detaches/reconnects (`driver_epoch = 2`); Operator runs
     `swarm.mode.begin` (enters `draining_out`, freezing `uncertain` in the
     manifest).
   - Attached Driver sends `driver.reconcile` with `lease_epoch = 1` (`done`
     for one `uncertain` intent, `refused` for another):
     - Both settle (`done` / `failed`), `swarm.status` / non-terminal `open`
       intent count decreases accordingly, and `uncertain` count drops to `0`.
   - Drain finishes and `swarm.mode.commit` runs -> commits cleanly and the
     hand-back manifest (`reported` / settled items) records `before: "uncertain"`
     with `after: "done"` and `after: "failed"` accurately (no stale `uncertain`).

### 1.6 AC 6 & AC 7 — `driver.intent_report` and `dispatching` regression

9. **AC 6 — `driver.intent_report` with an old `driver_epoch`:**
   - Lease intent on `w1` (`driver_epoch = 1`, `lease_epoch = 1`); attach `w2`
     (`driver_epoch = 2`). Calling `driver.intent_report` on `w2` with
     `lease_epoch = 1` (`done` / `refused` / `uncertain`) still returns
     `stale_lease` (and leaves the intent `uncertain`), whereas
     `driver.reconcile` on `w2` succeeds. The revocation lapses the lease first,
     so the state check answers before the epoch check; SPEC §14.2 gets a
     sentence that says so (`#2932`). `epoch_advanced` stays for deliveries.
10. **AC 7 — `dispatching` at current `driver_epoch` unchanged:**
    - `done` (`archive`/`cleanup`/`publish` -> `done`; `create`/`reset`/`rebind`/`workspace`
      -> ignored + `intent.reconcile.ignored`), `refused` -> `failed`,
      `not_attempted` -> `pending`, `unknown` -> `uncertain` (or `pending` if
      `idempotent_lifecycle`). Also a fixture `dispatching` intent with stale
      `driver_epoch != current` stays ignored if tested.

## 2. Adversarial / misuse cases

11. **Evidence overtaken by a newer lease:**
    - `archive` leased (`lease_epoch = 1`) -> lapses to `uncertain` ->
      `intent.resolve(retry)` -> re-leased (`lease_epoch = 2`, either still
      `dispatching` or lapsed again to `uncertain` at `lease_epoch = 2`).
    - Stale `driver.reconcile` citing `lease_epoch = 1` (`done` or `refused`) is
      ignored; only `lease_epoch = 2` applies.
12. **Two entries for one intent in a single `driver.reconcile` call:**
    - `[done, refused]` and `[refused, done]` on `uncertain` `archive` -> first
      entry decides (`done`, `failed` respectively).
    - `[stale lease_epoch=0 refused, valid lease_epoch=1 done]` -> invalid entry
      is skipped, second valid entry decides (`done`).
    - `[create done, create refused]` on `uncertain` `create` -> first eligible
      entry (`done`) emits `intent.reconcile.ignored` and the second `refused`
      does not bypass first-entry precedence (`create` stays `uncertain`), **and**
      `[not_attempted, done]` on `uncertain` `archive` leaves it `uncertain`: the
      first entry with the matching lease decides, also when it changes nothing.
      Evidence that contradicts itself settles nothing.
13. **Operator `intent.resolve(abandon)` vs `driver.reconcile(done)`:**
    - `uncertain` `archive` -> Operator `intent.resolve(abandon)` -> `failed`;
      subsequent `driver.reconcile(done)` is ignored (`Ok`, state stays `failed`,
      no `conflict` error, no revert to `done`).
    - Reverse order: `driver.reconcile(done)` settles to `done` -> subsequent
      `intent.resolve(abandon | retry)` fails with `conflict` / `intent_closed`.
14. **Member rebound since (`session.bind` moved member `alice` from `sess_1` to `sess_2`):**
    - `archive` intent pinned to old `sess_1` remains `uncertain` across
      `session.bind` (`supersede_pinned`); after reconnect, `driver.reconcile(done)`
      for that `archive` settles it to `done` without altering `alice`'s current
      session `sess_2` or epoch.
    - `reset` or `rebind` intent pinned to `sess_1` that became `failed` /
      `superseded` with a `cleanup` intent under `replay_key` upon `session.bind`:
      late `driver.reconcile(done | refused)` naming the old `reset`/`rebind` is
      ignored (already terminal), while `driver.reconcile(done)` naming the
      subsequent `uncertain` `cleanup` settles the `cleanup` to `done` without
      touching `sess_2`.
15. **Non-`kernel` Swarm (`native` / `managed native`)**:
    - Ignored cleanly, never transitions.

## 3. Planned mutations (to pin in `bundle-gate.py` on P3-34 handoff)

| Mutation | Intent | Detector |
| --- | --- | --- |
| `34_dispatching_only` | Keep `i.state == IntentState::Dispatching` (reject `uncertain`) | AC 1 reconnect `uncertain` reconcile + conformance vector |
| `34_require_current_driver_epoch` | Require `i.lease.driver_epoch == epoch` even for `uncertain` | AC 1 reconnect + AC 4 adopted-driver `uncertain` tests |
| `34_not_attempted_requeues_uncertain` | Let `NotAttempted` transition `uncertain -> pending` | AC 2 `not_attempted` leaves `uncertain` unchanged |
| `34_unknown_changes_uncertain` | Let `Unknown` update/audit an `uncertain` intent | AC 2 `unknown` leaves `uncertain` unchanged & unaudited |
| `34_done_binds_intent` | Let `Done` settle `uncertain` `create`/`reset`/`rebind`/`workspace` to `done` | AC 2 ignored+audited test |
| `34_skip_attach_for_uncertain` | Skip `check_attached` / scope check when `i.state == Uncertain` | AC 3 unattached + AC 4 out-of-scope Driver tests |
| `34_dispatching_ignores_driver_epoch` | Drop `driver_epoch == epoch` check on `dispatching` (too broad) | AC 7 fixture `dispatching` stale `driver_epoch` check |
| `34_loosen_intent_report` | Allow `driver.intent_report` with an older `driver_epoch` on `uncertain` | AC 6 `stale_lease` test |
| `34_without_lifecycle` | Accept evidence for an `uncertain` intent from a Driver that did not declare `lifecycle` | AC 4 test of the Driver without `lifecycle` |

## 4. Gate integration note

- Once `/tmp/p329.patch`, `/tmp/p333.patch`, and `/tmp/p334.patch` are handed
  off, update `$PASEO_TEAM_STATE_DIR/tools/bundle-gate.py` `CONFIG` to:
  1. Pin P3-29, P3-33, and P3-34 in `layers` in stack order (`P3-32 -> P3-30 -> P3-29 -> P3-33 -> P3-34`);
  2. Move `30_no_close` and `30_epoch` onto the post-P3-33 layer (with P3-33
     present so the `5 s` handshake timer cannot mask `read_timeout`);
  3. Run verifier extra tests for P3-33 (`operator`/`observer`/`driver`, exact
     `max_frame` and `max_frame + 1`, `hello` -> `auth` gap) and P3-34
     (`intent-reconcile-uncertain.json` + unit/testkit cases) plus `cargo fmt` /
     `clippy -D warnings`, all `workspace` + disk `e2e`/`durability` suites,
     every pinned mutation, and the plugin suite with P3-31 / `p331b` / `p332b` /
     `p329t`.
