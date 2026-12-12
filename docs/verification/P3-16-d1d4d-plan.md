# D1d-4d verification plan — the native mirror

Status: **plan only** (2026-12-12), from Lead #2578 and
`kernel/docs/phase3-transition-control.md` "4d, native mirror" with its table
and the #2576 rulings. TypeScript only; online and offline use the same code.
4c stays first; the base commit and patches are named at the handoff.

## 0. Scope

- **4d1:** save the exact definition text the kernel accepted under its digest;
  compare the saved copy, the record and the current file; write only the
  covered fields; YAML.
- **4d2:** session decisions (which sessions to archive) and the read-only check
  before begin.
- **4d3:** execution after consume and before the native path reopens, `finish`,
  the offline path, and retention.

The covered fields are the Orchestrator, Role grants, member Role and provider,
concurrency and each spawn setting. A refusal writes nothing.

## 1. Definition comparison (4d1)

- The four-row table is applied per covered field: record unchanged → keep the
  file; record changed and the user did not → write the record's value; both
  changed to the same value → nothing; both changed differently → refuse and
  name the field. Run it read-only **before begin** (online) and again after
  commit; the offline path uses the same code after its record.
- Refuse if the definition is missing or unparseable; a generated member has no
  matching receipt; a bound session's labels do not match; without the saved
  copy, the record and the file differ. Name **all** conflicts in one refusal:
  a user who has to fix them one by one would retry the hand-back several
  times.
- Compare with the last definition that was **really published**: the cutover
  copy, or one whose `publish` is `done`. An uncertain `publish` counts as not
  published, and the pre-begin check refuses while a `publish` is open.
- A provider change is written with the member's whole approved launch; a user
  edit to that launch is a named conflict.
- A record without `spawn_policy` means automatic spawning is off: write
  `autoApprove: false` and report it. After a Stop All, `auto_approve: false`
  reaches the file **once**; a later user change is never overwritten.
- YAML: aliases may be written out so a change to one Role never reaches another
  through a shared anchor; comments survive; otherwise refuse. No unrelated
  field changes.
- A terminated generated member is recognised by the exact member ID,
  generation and agent ID saved at cutover or when it was bound — never by its
  absence alone. Archive its session, remove its runtime entry and mark its
  native receipt removed. A configured member can leave only through a policy
  commit that removes it (then archive and remove its runtime entry); Stop All
  leaves configured members alone.

## 2. Session decisions (4d2)

- Archive only exact agent IDs, after checking their labels: those in the
  record, the list saved at cutover or when a member was bound, a completion
  receipt, or a native lookup by `replay_key`. The record does not name every
  session. An already-archived or gone session counts as done.
- An `archive` or `cleanup` that ended `switch_abandoned` is archived natively
  or listed as "may still be running", never dropped. A `cleanup` names no
  session: take the agent ID from the completion receipt, else from a native
  lookup by `replay_key`. If neither can tell, reopen with a visible entry.
  Candidates found only by labels are listed, never archived.
- Never archive a session that a remaining member uses; if it is also to be
  archived, refuse and name both.
- A known agent ID that cannot be archived keeps the Swarm closed. An unknown
  one does not (it stays listed).
- The pre-begin check can only use what it can read: labels, receipts, an open
  `publish`, the definition comparison and a session that is in use. It cannot
  know that an archive will fail later; such a failure after begin or commit
  keeps the Swarm closed.

## 3. Execution, finish and retention (4d3)

- Save the decision before the first write. After a crash, a repeat continues
  from it and archives nothing twice. Once the definition is written, the
  mirror never writes it again.
- A refusal writes nothing: no file, no runtime entry, no archive.
- Archive after the definition decision, with exact agent IDs and label checks;
  `finish` only after a complete mirror; the native path reopens only then.
  Offline uses the same code, after its record.
- Retention: the saved copy and receipts are removed only by their rule (4c1's
  receipt rule for a pending cleanup); after the mirror, the copy follows the
  retention policy.
- Real kernel: a committed and consumed hand-back is mirrored; the Swarm
  reopens only after the mirror completes.
- Crash/repeat at each step gives the same result and archives nothing twice.

## 4. Evidence

Fake Paseo/file adapters for the definition, runtime and archive effects, with
label and archive failure injection; YAML serialization tests; the real-kernel
hand-back mirror; typecheck, focused, the three real-kernel files sequentially,
and the full `npm test` in the default configuration. Mutations for each table
row, the label check, the open-`publish` refusal, the alias write-out, the
`auto_approve` one-write, and the decision-before-write. No Rust change; test
against the kernel binary pinned at the handoff (P3-26 may be merged before
4d3).

Two activation gaps stay outside 4d but gate a complete record: the cutover
policy must include `spawn_policy`, and a kernel Reset must write the new agent
ID to the runtime file. Verify they are tracked before activation.

## 5. Verdict

Passed when the comparison follows the table for every covered field, before
begin and after commit, names every conflict in one refusal and writes nothing;
only a really published definition is used; provider changes carry the whole
launch; YAML aliases are written out and comments survive; `auto_approve: false`
is written once; terminated generated members are recognised by identity and
archived from exact agent IDs (record, saved list, receipt or native lookup),
with label checks; a used session is refused and named, and a known
unarchivable session keeps the Swarm closed; every `switch_abandoned`
archive/cleanup is archived or listed; a crash and repeat are idempotent; and
online and offline share the code.

## 6. Verification results

Snapshot: `/tmp/p316d1d4d-verify.0JFoSR4d/tree` at `c29ef9c` + `d1d4d1.patch`
(`ad6450ee…`) + `d1d4d2.patch` (`98ab5ae2…`) + `d1d4d3.patch` (`181ad944…`);
**31/31** file hashes unchanged before and after; `git write-tree` =
**`8e3479b9…`**; pinned `8d7290cc…` (the P3-26 kernel).

- **Gate** (13:46:51–13:57:11 MDT): typecheck 0; focused **636 passed / 9
  skipped**; real-kernel **13/13** on `8d7290cc`; `PASEO_STRESS=1` task-046
  **14/14** on the final tree; `SWARM_P316D1_MEMORY=1` downgrade **32/32**
  (20,971,520 B; before 248,352 → peak 288,384 KiB, **increase 40,032**); full
  `npm test` **2579 passed / 37 skipped / 0 failed**; tree state unchanged.
- **Mutations, 3 of 5 caught** with the right tests: the file-digest guard
  (`definition-mirror.test.ts`; my first run used the in-memory-writer test and
  missed it), the `admitted` exception past begin (`session-mirror.test.ts`),
  and the per-archive label check (`mirror-apply.test.ts`).
- **Two survivors, both test gaps, not production defects.**
  1. *The decision saved before the first archive.* Skipping the initial `save`
     in `NativeMirror.apply` passes the whole `mirror-apply` suite: it crashes
     on a stable native side and re-decides to the same result. One-test
     closure: after a crash at the first step, `readMirrorRecord` must be
     defined with `done: false` and the planned archive list; or change the
     native side between the crash and the repeat and assert the saved decision
     wins.
  2. *receipts → runtime order.* Swapping the two blocks in
     `paseoMirrorWriter.removeMembers` passes `task-037-spawn` (final state only)
     and `mirror-apply` (which uses its own fixture writer). One-test closure:
     fail the runtime write after the receipt retirement and assert
     `reader.members(...).receipts` no longer names the member, so it cannot come
     back.
- **Known limitations** from the handoff: the Paseo side is in memory for the
  stop/offline/`handback-wire` cases (the production reader/writer are covered
  against the server fixture in `native-mirror.test.ts` and `task-037-spawn`);
  the accepted crash window; layout changes and aliases written out with comments
  kept; the result lists are not shown in the UI (D2); activation stays disabled;
  no daemon.

Verdict: **Passed with two test-coverage gaps**; no production defect found.
