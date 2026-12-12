# P3-22 verification plan — the Steward's file boundary and the five unlinks

Status: **verified Passed** at the HANDOFF #2198 scope on 2026-12-11; see §5.
The defect was present at `429e17c`; the candidate adds the Project-boundary
checks for the five unlinks. This is the verifier's case list, not an
implementation. P3-22 is separate from the P3-19 merge: the merge's
control-directory guard stays as it is, and this task adds the Project
boundary for the Steward's own file operations.

## 0. Defect and expected behaviour

`server/steward.ts` unlinks four paths, and `server/research-team.ts:801`
unlinks a fifth when Apply adopts the drafting session (Lead #2157 brings it
into scope):

1. the draft record (`removeStewardDraft`, `drafts/<agentId>.json`);
2. the change record on Discard (`changes/<teamId>.json`);
3. a prompt created by an approval when its rollback removes it
   (`unlink(join(root, entry.location))` when `entry.before === null`);
4. the change record after a successful approval (`changes/<teamId>.json`);
5. the draft record in `research-team.ts` after Apply adopts the Steward.

`server/guarded-files.ts` protects only the kernel control directories. A
symlinked `changes`, `drafts` or prompt parent outside the Project is followed,
or the guarded open fails and the error is swallowed by `.catch(() => {})`.
Discard reports success while the record remains (the reported defect, Lead
#2132).

Expected after the fix:
- Before each unlink, resolve the target's parent and the target under the
  Project boundary. A symlink or a parent outside the Project is refused with
  a typed error, and nothing outside the Project is deleted.
- `discardStewardChange` reports that refusal to the caller; a missing target
  file stays a success (`ENOENT` is not a boundary refusal).
- Draft cleanup reports the refusal by adding it to the `warnings` that draft
  cancel already returns (not a thrown error). A missing draft stays a
  success.
- An approval rollback returns the original Apply error; no extra cleanup
  report is required, and the outside file survives.
- A successful approval whose change-record cleanup is refused returns
  success carrying the Apply warning `steward-change-cleanup-failed`,
  translated in en, ko, ja and zh.
- The fifth unlink in `research-team.ts` refuses silently: the draft is
  already the saved definition and is not read again. Apply still succeeds and
  the outside file survives.
- The kernel control-directory guard keeps holding (the P3-19 item-6 tests
  keep passing).
- A swap between the path check and the unlink is an accepted limit, as in the
  existing Project file helpers.
- No new package, no wire or schema change. The boundary helper may live in
  `server/guarded-files.ts` or a new module under `server/`.

## 1. Cases

### 1.1 Discard (change record)

1. A real `changes` directory with an existing `<teamId>.json`: Discard removes
   it and returns success.
2. The `changes` parent is a symlink to a directory outside the Project that
   holds `<teamId>.json`: Discard returns a typed refusal (not success), the
   outside file remains byte-identical, and no other file outside the Project
   is touched.
3. The symlink points to `..`, an absolute outside path, or the target itself
   is a symlink outside the Project: same refusal.
4. A missing `<teamId>.json` with a real parent: Discard returns success, as
   today.
5. The refusal keeps the change record readable: a later Discard with the
   symlink removed still works on the same record.

### 1.2 Draft cleanup and draft cancel

1. A real `drafts` directory with an existing `<agentId>.json`: removed.
2. A symlinked `drafts` parent outside the Project: the outside file survives;
   the refusal is added to the `warnings` that draft cancel already returns,
   and cancel still returns a result (no thrown boundary error).
3. A missing draft with a real parent: success.
4. A real `drafts` directory and a cancel: success with no warning.

### 1.3 Approval rollback (created prompt)

1. Force Apply to fail after the first prompt is written; with a real prompt
   parent, the rollback deletes the created prompt (`before === null`) and the
   approval returns the original error.
2. The prompt parent is a symlink to an outside directory holding the prompt
   text: the rollback does not delete the outside file; the caller gets the
   original Apply error; no extra cleanup report is required.
3. The rollback does not delete a prompt whose `before` was non-null; it
   restores the old text, as today.

### 1.4 Approval success cleanup (change record)

1. A real `changes` directory: a successful approval removes the record and
   returns success.
2. A symlinked `changes` parent outside the Project: the approval's own Apply
   may succeed, but the final cleanup refuses; the outside file remains and
   the result is a success carrying the Apply warning
   `steward-change-cleanup-failed`. The warning is translated in en, ko, ja and
   zh and surfaced by the client; check the four resource keys and the call
   site.
3. A missing record with a real parent: success with no warning.

### 1.5 Fifth unlink (Apply adoption, `research-team.ts:801`)

1. A real `drafts` directory: Apply adopting the drafting session removes the
   draft record and succeeds.
2. A symlinked `drafts` parent outside the Project: the outside file survives;
   the refusal is silent (no warning or error), because the draft is already
   the saved definition and is not read again; Apply still succeeds.
3. A missing draft: Apply still succeeds.

### 1.6 Path shapes and accepted limit

- A symlinked `changes` directory outside the Project is the reported defect;
  repeat the parent-symlink case for `drafts` and the prompt parent.
- A real parent with a symlinked target file outside the Project: refused; the
  target is not removed through the link.
- A symlinked parent inside the Project pointing to another inside location:
  refused.
- Path traversal (`..`) and an absolute outside target in the record path:
  refused.
- A swap between the path check and the unlink is an accepted limit, as in the
  existing Project file helpers; do not claim atomicity against a concurrent
  swapper.

## 2. Regression and gate

- Add the tests to `tests/steward.test.ts` (or a focused sibling) using the
  existing fixture; symlink cases are Linux-only (`it.skipIf`).
- The Lead approved one changed existing assertion: Discard on a symlinked
  `changes` directory now expects the typed refusal instead of success. The
  kernel control-directory guard must still be exercised directly by another
  test: the second half of "keeps Steward file operations out of the protected
  Shadow control directory" (project root set to the control path rejects with
  `reserved for kernel control`) remains, or another named test covers it.
- **The regression test must fail on `429e17c` first.** Run the new test
  against the pre-fix tree (the current commit, or a worktree of it) and
  record the failure: the outside sentinel is deleted or the refusal is
  swallowed. After the fix the same test passes. Include both logs in the
  handoff with the commit/tree IDs.
- Re-run the P3-19 item-6 tests (control-directory guard, Destroy retirement,
  Steward exclusion) and the full `tests/steward.test.ts`; no test is
  weakened or removed beyond the approved Discard assertion.
- Run `npm run typecheck`, the focused Steward suite and the full serial npm
  on the frozen tree; record the commands, counts, platform and timestamps.
  No Paseo daemon; temp Projects only.

## 3. Scope and non-goals

- The five unlinks above and the boundary they use. No other Steward file
  operation is in scope unless the Lead extends it.
- The kernel control directories keep their existing guard; the Project
  boundary is the new part. No activation or `primaryFence` guard here.
- Do not edit README.md or OVERVIEW.md; `docs` is restructuring them.

## 4. Verdict

Passed only when each of the five unlinks refuses an outside symlink without
deleting outside, Discard reports the refusal, draft cancel adds its warning,
a successful approval carries `steward-change-cleanup-failed` in all four
languages, the rollback returns the original error, the fifth unlink stays
silent while Apply succeeds, a missing file stays a success, the regression is
shown failing on `429e17c` and passing after the fix, the direct
control-directory guard test remains, and the full gate passes.

## 5. Verification run (2026-12-11)

Candidate `/tmp/p322.sTO5FAyi/tree` at `429e17c` plus the seven files in
`/tmp/p322.sTO5FAyi/sha256.log`; independent snapshot
`/tmp/p322-verify.W8dFRBm8/tree`, 7/7 SHA-256 before and after. Gate (Linux
aarch64, Node v26.15.0, npm 11.21.3, 23:43:09–23:48:39 -07:00): typecheck exit
0; focused 7 files **60 passed**; full serial npm **2155 passed / 29 skipped /
0 failed** (173 files); hashes before and after. Logs
`/tmp/opencode/p322-v-gate.log` (SHA-256 `a8502140…12f18`),
`p322-v-focused.log`, `p322-v-full.log`.

**Before the fix.** The new test on a clean `429e17c` with only
`tests/steward-cleanup.test.ts` added: **4 failed / 4 passed** — Discard, the
approval cleanup warning, the draft-cancel warning and the Apply adoption. The
rollback test passes before and after, as the read before its unlink already
refused symlinks (`/tmp/opencode/p322-v-before.log`).

**Fix shape.** Four unlinks preflight `projectFileInfo`: the draft record, the
Discard change record, the approval-success change record and the Apply-
adoption draft. The approval success appends `steward-change-cleanup-failed`
(en, ko, ja, zh; `ApplyWarningSchema`). Draft cancel catches the refusal into
`warnings`. Adoption refuses silently. The rollback keeps its comment and
relies on the preceding `projectImportText` refusal.

**Verifier edge cases** (temporary tests in the snapshot, removed after the
run): a change record that is itself a symlink outside the Project is refused;
a `changes` directory symlinked to another location inside the Project is
refused, and Discard succeeds after the symlink is removed; a failed approval
restores an existing prompt and removes the newly written one. 3/3 passed
(`/tmp/opencode/p322-v-edge.log`). Of the six cases the handoff left untested:
four are covered here (target symlink, inside-Project symlink, second Discard,
rollback restore), one is unreachable by construction (a `..`/absolute record
path needs a team ID outside `ResearchIdSchema`, and `projectFileInfo` rejects
it), and one is the client display, which renders the warning through
`t("applyWarnings.…")` with all four resources present and the messages test
passing.

**Control-directory guard.** The second half of "keeps Steward file operations
out of the protected Shadow control directory" still sets the Project root to
the control path and expects `reserved for kernel control`. The
`tests/shadow/control.test.ts` read/write/rename cases pass; it has no direct
`guarded.unlink` with the guard active, which stays a coverage gap.

**Gaps.** The guard-active `unlink` has no direct test; the client warning has
no UI test; the check/unlink swap is the accepted limit; the opt-in e2e suites
were not run; only aarch64 Linux is Tested; the main-variant patch is supporting
evidence, not part of this gate. Verdict: **Passed at the HANDOFF #2198
scope**, no defects.
