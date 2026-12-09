# P2-8 verification plan — plugin capture for the P2-7 evaluators

Derived from the Lead’s P2-8 acceptance criteria (#535), SPEC §13 at `4561ff6`/`f5a7215`,
the drain/recipient rulings `f5aedfd` and #539/#542, `kernel/protocol/stage-flow.md`, the
P2-7 plan and the P2-6 live report. Written before the P2-8 handoff. The kernel P2-7
package (evaluators, filters, `prior_state`, `has_slot`, comparator fixes) commits first;
the live P2-8 check uses the new kernel binary.

## 1. Scope and target

The plugin-side capture that feeds the P2-7 evaluators: drain counts and recipient
occupancy facts, window scope, status provider counts, spawn-approval ordering, the
read-only stage drill-down (filters, pagination, 15-minute Diagnostics view, 4 locales),
parser hardening, and off-mode inertness. The native decision path must be unchanged.

Acceptance: every item in §2 has a focused fake-kernel test and, where native capture is
involved, a native-equivalence test; the live P2-8 run repeats the drain/status/window/
drill-down evidence on the dev daemon with the new kernel; no message body, summary,
thread title, token or secret is captured; off mode opens no guard, queue or connection.

## 2. Acceptance matrix

| # | MUST | Tests |
|---|---|---|
| 1 | `stage.drain` carries `running` and `reserved` as separate counts with `running + reserved` equal to the occupied count `provider-queue.ts` uses for the cap; required `prior_state` (`queued`/`sending`); a `sending` retry is an allow after authorization with no cap or FIFO check (native `provider-queue.ts:152`); before the drain stage an `occupancy` fact in capture order exists for the recipient and every member the cap depends on; undetermined fields go in `unavailable`, never guessed. | Fake-kernel stage capture + native-equivalence with a capped provider; assert the exact counts/`prior_state`/fact ordering; comparator drain() with a sending retry; no extra native I/O (call-count recorder); `unavailable` for unknown occupancy. |
| 2 | A paired-drain regression (rulings `f5aedfd`, #543) covers: idle recipient allowed, idle recipient cap-blocked, running/awaiting_permission recipient allowed at the cap, initializing recipient cap-blocked, and a `sending` retry allowed at the cap, each paired with no `unavailable`/`facts_missing`; the comparator has no `recipient_busy` outcome; only a recipient whose latest driver occupancy is `running`/`awaiting_permission` bypasses the cap, while initializing/dispatching/handed_off/idle recipients need occupied `< cap` and count themselves. | Five drain fixtures (idle allow, idle cap, running at cap, initializing at cap, sending retry at cap); comparator unit/integration assertions; boundary at `occupied == cap`; a `running` vs `initializing`/`idle` recipient; native-equivalence for the same inputs. |
| 3 | `shadow.window.open` carries `scope {project_ref, workspace_ref}` from the same derivation as the feed/status stages (Paseo `project.id` and `workspace.id`); opaque refs only, never paths; a Workspace change through Reconnect/Restore produces `scope_changed`; rebaselining is a manual new window. | Window-open capture test; assert the scope equals the stage refs and contains no path; reconnect/restore suite with scope change → `scope_changed`; a fresh window after the change pairs again; native scope unchanged. |
| 4 | The status stage sends `provider_counts`: at most 32, one entry per provider, `cap` only when configured; `running` counts only members whose latest bound occupancy is `running`/`awaiting_permission` (native `session.running`); `queued` is observed. | Status capture test with two providers, one configured cap; duplicate provider refused; missing cap omitted; running with idle/initializing/running facts; comparator status() match; no `facts_missing` from supplied facts. |
| 5 | A spawn’s capture precedes its `spawn_approval` in the same run (lower ordinal); the approval does not see a later/lower-ordinal spawn. | Fake-kernel order test: spawn then approval (match), approval before spawn (incomplete `proposal_missing`), lower-ordinal later submission (incomplete). |
| 6 | The read-only `shadow.stages` drill-down has operation/stage/classification/`attempt_id`/`code` filters and cursor pagination under the existing Diagnostics receipt (≤15 min); stage `data` is never shown; UI strings in en/ko/ja/zh. | Operator RPC tests for each filter/cursor/page; the view expiry; assert the returned records have no `data`; messages coverage; a panel state test. |
| 7 | `captures[].run_id` uses the wire idempotency-key pattern; `by_code` uses the wire code pattern with a 256-key cap; both fail closed. | Parser unit tests: printable idempotency keys accepted, control characters rejected; lowercase ≤64 code accepted, uppercase/overlong rejected; a 257th key fails; the plugin RPC rejects malformed responses. |
| 8 | Off mode: no capture, no guard, no connection. | Guard spy with no marker; fake kernel connection counter; native send/feed/outbox equivalence; no observation queue/checkpoint files. |
| 9 | Lost window-open reply (committed): the kernel commits `shadow.window.open` but the reply is lost; the plugin retains `pendingWindow` and recovers by `open_operation_id` on reconnect/reload; the recovered window is the same id, pending is cleared, and no duplicate window is created. | Deterministic fake kernel: commit the open, withhold the reply, reconnect/reload, assert the pending receipt and same window/operation id; no sleep. |
| 10 | Lost window-open intent (not committed): the open never reaches the kernel; pending is cleared and no window is silently opened; `shadow.state.window` is false and the operator must open a fresh window. | Fake kernel: fail/refuse the open before commit; assert pending cleared, no window, no silent open, and a fresh approved open works. |
| 11 | Close-path variant if the close shares the pending/reconcile code: a lost close reply retains `pendingWindow` and recovers by the close operation id; an uncommitted close clears pending and leaves the window open. | Same fake-kernel harness for `shadow.window.close`; add only if the implementation shares the code path (#548). |

## 3. Test and evidence plan

- Focused fake-kernel tests for capture projections, drain ordering, scope and provider
  counts, spawn order, filters/pagination/view and parsers.
- Native-equivalence fixtures for direct/capped/drain/expiry with the same labelled
  sessions/saved Swarm and fault transports; exact Paseo calls, feed/outbox bytes,
  notifications and lifecycle.
- Deterministic clocks/IDs; no sleeps; observer transport immediate/pending/refused/absent/
  version-mismatch.
- Live P2-8 (P2-9 repeats the live check with the P2-7 kernel) on `~/.paseo-dev` after the P2-7 kernel commit and binary: cap-blocked drains and
  drains to a running recipient at the cap, provider counts/running, window scope, stage drill-down with a
  short-lived view, parser rejection, off mode. No production daemon.
- Lost-reply recovery is covered deterministically in fake-kernel tests (rows 9–10, plus
  the close-path variant 11 when it shares the code): the open commits with the reply lost
  → pending retained and recovered by `open_operation_id`; the open never commits → pending
  cleared and no window silently opened. No live timing fault is required.
- Evidence in `kernel/docs/verification/P2-8.md`: MUST→test table, commands, platform,
  live hashes, residual gaps.

## 3a. Delta probes from review (#602/#603)

Added while the focused delta passes arrive; both also go into the P2-9 live check.

- **Fact dedupe.** Drain occupancy facts are published once per drain pass per distinct
  `(state, reserved)` per member, not N×M across queue items. Probe: a pass with several
  waiting items and more than one provider must contain no duplicate occupancy fact for
  the same member and state in the same run; a state or reservation change publishes a new
  fact.
- **Running recipient after a blocked item.** A recipient whose latest bound occupancy is
  `running`/`awaiting_permission` is allowed even when an earlier item blocked the provider
  and the drain stage carries `position > 0`; the native queue bypasses both the cap and
  FIFO for a running recipient. Probe: queued first item at position 0 with `block: "cap"`,
  then a running recipient at position 1 with `native: allow`, kernel `match`.
- **Policy cap with native cap absent.** A capped provider whose status count omits `cap`
  is `cap_differs` (P2-7 B1). Probe: `status_cap_missing`; include the same malformed count
  in P2-9 if the native panel can omit a configured cap.

## 4. Open dependencies

- The P2-7 kernel commit (evaluators, `prior_state`, `has_slot`, drain comparator,
  comparison causes) and its schema; the current `shadow.json` `bb433597` predates
  `prior_state`/the drain rulings.
- The P2-8 plugin slices and the new kernel binary for the live run; P2-9 repeats the
  live check with the P2-7 kernel.
- P2-6 is closed (`7a2c1d7`); its natural lost receipt is no longer a live item and is
  covered by the deterministic fake-kernel rows 9–10 (plus the close-path variant when it
  shares the code).
