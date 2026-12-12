# D1d-4c verification plan — terminate, Stop All and recovery during a hand-back

Status: **plan only** (2026-12-12), from Lead #2541/#2543 (the rulings answer
integration-dev's #2540). Base: the D1d-4 gate tree (`f358d517…` then
`06210e8e…`), confirmed with the handoff. TypeScript only; no schema and no
kernel re-pin. Out of scope: terminate scope `one`, which is refused during a
hand-back and goes to D2 with the agent tool.

## 0. Scope

One new `server/primary/terminate.ts` with two Operator calls, `remove` and
`stop_all`. They change kernel state only (no native effect), and return the
members ended and the sessions that may still be running, by member and agent
ID. They take neither the Swarm gate nor the pending-effect check: a stuck send
is exactly when the user needs them, and the kernel serialises its own
transactions. `D1d-4c` also fixes the superseded/refused create-or-reset
recovery block, the receipt retention, and the incomplete drain report.

## 1. Cases

### 1.1 Stop while something is stuck

- `remove` and `stop_all` succeed with a send in flight, with a pending local
  effect marker, and after the Workspace moved (the same path `abort` uses).
  No native call is made; the result names the ended members and the sessions
  that may still run.
- The same calls fail closed (a clear refusal, no partial state) when the
  kernel is not the authority.

### 1.2 A terminated create or reset no longer blocks

- A member terminated while its create/reset is in flight is ended by the
  kernel (`failed` / `superseded`), and our `session.bind` is refused.
- The local marker is removed only when **all** hold: our completion receipt
  exists; `operation.lookup` for the bind answers `absent`; and `intent.list`
  shows the same `intent_id`, `replay_key` and `lease_epoch`, state `failed`,
  reason `superseded`. A retried intent keeps `outcome_unknown: true`, so that
  flag is not part of the proof; the state is final. Any read error or a
  different value keeps the marker (and the Swarm closed).
- The same proof covers a **refused** create/reset (the intent is `failed` with
  a reason, not `pending`); no session is listed then.
- Normal kernel-primary: the same block keeps the pending marker that prevents
  the `cleanup` from archiving the session, so the fix and its test apply
  outside a hand-back too.
- In the drain, recovery is attempted once when a step leaves a marker, before
  returning `blocked`.
- Mutations: drop each proof conjunct in turn (receipt, `absent`, intent match)
  and each keeps the marker or refuses.

### 1.3 Receipt retention

- The completion receipt with the agent ID survives journal compaction until
  the `cleanup` with the same `replay_key` is `done` (D1d-4d adds its own
  release rule). Compaction before that must keep the file; after it, may
  remove it.

### 1.4 No native call after a stop

- A stop that lands between the lease and the call means the call never starts,
  for an intent and for a message (the effect gate's claim/lease check). Test
  with both executors.

### 1.5 The list of running sessions

- Read from `intent.list` on every call: all `archive` and `cleanup` intents
  that are pending, dispatching, uncertain or failed; a missing agent ID is
  reported as unknown unless a receipt has it.
- Drop an entry when another `archive` or `cleanup` of the same native session
  (same session and epoch, or the same `replay_key`) is `done`, so old failures
  do not stay listed.
- The list is still complete after a lost reply (same `operation_id`) and after
  a restart (a new `operation_id` returns `terminated` empty but the same
  sessions).

### 1.6 The drain report

- `DrainResult` gains separate lists for `expired` messages and `cancelled`
  intents. No cause is stated: the manifest does not say whether a termination
  or normal expiry caused it. Nothing depends on the lists yet.

### 1.7 Real kernel

- Stop All during a drain, then commit and finish. The saved hand-back has
  `auto_approve: false`, and the advanced policy and lineage revisions do not
  make verification fail.

### 1.8 Clear refusals

- While switching to the kernel before the commit, and after a commit toward
  native until `finish`, both calls return a clear refusal (no native effect,
  no partial change). Added to the Stop All activation blocker and the human's
  question.

### 1.9 Recovery around a stop

- A lost reply to a stop: the same `operation_id` returns the stored result,
  with no new approval.
- A newer worker after a stop; a stop between the end of the drain and the
  commit.

## 2. Evidence

Fake-kernel tests for 1.1–1.6 and 1.8–1.9, and the real-kernel case for 1.7.
Typecheck; focused; the three real-kernel files **sequentially**
(`--maxWorkers=1 --fileParallelism=false`); full `npm test` in the default
configuration. Mutations for the proof conjuncts, the done-filter, and the
no-call-after-stop checks. The old code (before 4c) must fail the new cases
where the behaviour is new; the kernel is unchanged.

## 3. Verdict

Passed when the calls work in the three stuck states and refuse clearly in the
two blocked periods; a superseded or refused create/reset recovers only with
the full receipt/`absent`/intent proof and the receipt survives compaction; no
native call starts after a stop; the running-session list is complete and
filtered; the drain names expired messages and cancelled intents separately;
the real-kernel Stop All commit/finish passes with `auto_approve: false`; and
scope `one` stays refused.

## 4. Verification results

Snapshot: `/tmp/p316d1d4c-verify.pjNyZTxm/tree` at `877780b` + `d1d4c1.patch`
(`fdd2f0cf…`) + `d1d4c2.patch` (`9ea87acb…`); **10/10** file hashes unchanged
before and after every run; `git write-tree` = **`e2222705…`**, the tree named
in the handoff; pinned `be588db4…`.

- **Gate** (10:16:30–10:26:43 MDT, aarch64): typecheck 0; focused **249/249**;
  real-kernel **13/13** sequentially — `reset-wire` 2, `handback-wire` 5
  (including "stops every generated member during the drain, names their
  sessions and still finishes the hand-back"), `kernel-client/e2e` 6; full
  `npm test` **2470 passed / 37 skipped / 0 failed**; tree state unchanged.
- **Mutations, 9/9 caught** (each restored, 10/10 hashes): a wrong
  `reason` (2 tests), a wrong lease epoch (1), no `absent` proof (12), no
  refused proof (8), the cleanup-aware retention (3), the drain recovery (1),
  the archived filter (1), the transition refusal (1), the `dropped` list (1).
- **Notes.** A create that may have run but ends `cancelled` — a
  pending-with-unknown intent on `be588db4` — still keeps the marker: 4c1
  accepts only `failed` / `superseded`, and P3-26 makes that state reachable.
  After a commit toward native the kernel refuses `intent.list`, so `running`
  is absent and 4d names the sessions. A stop on a Swarm without a local fence
  is not covered; the caller must use it only for a fenced Swarm (D2). No
  production adapter or RPC calls `stop`, and activation stays disabled.
  `task-046-stress` is not triggered (no outbox, spawn, migration or generated
  change).

The Lead's full gate on the same files also passed: typecheck 0, focused
905/15/0, real kernel 13/6/0, `npm test` 2470/37/0.

Verdict: **Passed, no defects in the declared scope.**
