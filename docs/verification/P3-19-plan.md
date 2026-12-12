# P3-19 verification plan — merge origin/main 468a904 into com-kernel

Status: **verified Passed** at the HANDOFF #2141 scope on 2026-12-11; see §9.
Source: integration-dev's step 1 analysis (#2067) and the Lead's rulings
(#2068, #2132). The gated tree is `/tmp/p319-merge.CNclBe6f/tree` (tree
`770bf8fb`), based on `f12ab43`; commit the merge on the current com-kernel
HEAD (then `6342729`) so the P3-20b kernel changes and the docs survive. This
is the verifier's case list, not an implementation. `origin/main` is
`468a904`.

## 0. Ground rules

- Off and Shadow take main's native behaviour. The native path stays the
  default; activation stays hard-false and the 0.3 approval contract is
  unchanged by this merge.
- Do not add guards for the activation gaps in this merge. They go into the D1d
  note or `kernel/docs/phase3-switch-inventory.md` as activation blockers. For
  first activation the rule is unchanged: refuse before any effect while
  `primaryFence` is set.
- README and OVERVIEW changes are factual conflict resolutions only; section
  moves belong to docs. No docs layout change in this merge.
- The merge is made in a detached worktree with `git merge --no-commit`; the
  integrator does not commit. The Lead makes the merge commit after the gate.
- No Paseo daemon is used for this merge.

## 1. Merge mechanics and evidence

- Base: the then-current `com-kernel` HEAD (post-D1c); merge target:
  `origin/main` `468a904` (recompute if it moved). Record the merge base, the
  staged merged tree and every file with a conflict.
- No conflict markers, no unresolved path, `git diff --check` clean. The staged
  result is a single merge with the six resolutions below.
- The handoff lists the base commit, the merged tree/commit ID, the six resolved
  files, every auto-merged file changed by hand, and SHA-256 hashes of the
  changed files. A clean worktree after staging, and no commit by the
  integrator.
- Review the auto-merged paths too, not only the six conflicts: the Steward's
  new filesystem calls, Destroy's Steward cleanup, old runtime records together
  with the new applied/pending fields, the result contracts and sync retries
  across the Steward client, normal Apply and the dashboard.

## 2. The six conflict resolutions

Each final file is checked against #2067 items 1–6 and #2068 item 1:

1. **README.md.** Keep main's Apply compatibility note for sessions with no
   saved launch and the kernel branch's Shadow caveats and separate 0.2 setup.
   Steward and the no-approval spawn workflow stay described as native
   execution, including in Shadow; native effects remain authoritative in
   Shadow. No section moves.
2. **index.server.ts.** Combine `research.live-sync`, the Steward RPCs and the
   turn-after reload hook with the kernel branch's `PrimaryRuntime` Reset
   injection, Shadow registration/cleanup and shutdown work. Both turn-after
   behaviours compose so a failed reload cannot suppress the existing
   queue/observation path. Main's native spawn-approval RPC and shared export
   are gone; the historical Shadow wire operation may remain.
3. **server/research-team.ts.** Combine option sets and results. The approved
   scope and digests are validated under the Project lock before any prompt,
   definition or session write, including Workspace adoption. Preserve the
   workspace-scoped create key for ordinary create/retry and main's fresh key
   for native Reset and explicit provider hand-off. Emit placement facts only
   from actual results. A queued reload or unconfirmed composer edit is not a
   completed launch update. Reset preflight stays outside `projectOf` and the
   Project lock, ahead of Apply, archive and create. The native path keeps
   main's `{agentId}` result; a protected refusal takes no native branch.
4. **server/swarm-spawn.ts.** Main's typed refusal and feed event (or immediate
   admission) replace native pending/approve; keep receipt-backed retry, native
   launch verification and the historical proposal hash for old receipts. Add
   the kernel branch's guarded FS, truthful spawn/termination observations,
   ancestry and verified `session_bound` facts. A policy refusal is recorded as
   deny with its cause. An internal receipt is not an approval observation. Do
   not manufacture a new pending row; retain history.
5. **server/team-environment.ts.** Branch the Steward before member injection
   and observation, preserving the interactive/Workspace checks. For a member,
   compose `appliedPrompt` with the existing env, Role tools, Codex wrapper,
   open outcome and `session_bound` capture. Pending generated startup may
   install its launch wrapper but does not prove a committed binding.
6. **tests/task-037-spawn.test.ts.** Keep main's native refusal, rate/cap,
   retry, legacy receipt and cleanup cases plus the kernel branch's
   receipt-backed projection and bound ancestry/cascade assertions. Replace
   only the approved obsolete native pending-to-approve setup in the Shadow
   fixture with actual automatic spawn and structured refusal. Protocol-level
   `spawn_approval` cases stay intact.

## 3. Removed native-approval assertions and their replacements

Judge the hand edits and main's own removals in separate lists (Lead #2132).

**Main's own removals.** `origin/main 468a904` removed the native approval
tests and deleted `tests/client-spawn-smoke.test.tsx` and
`tests/task-055-spawn-render.test.tsx` with the approval card. Those removals
are accepted where the feature is gone; they are not merge regressions and do
not fail the rules below. Check the assertion map's claims against main.

**The two hand edits** are the only test changes this merge makes (#2068):

- `tests/task-037-spawn.test.ts` — the obsolete native pending-to-approve
  Shadow fixture becomes actual automatic spawn plus a structured refusal.
- `tests/swarm-daemon.e2e.test.ts:522` — the third rate-limited spawn now
  expects `refused`, not `pending`; no pending row is created. The existing
  research-live peer approval prompt is a test-message authorization prompt and
  is unaffected.

Handoff requirement: the table in `/tmp/p319-merge.CNclBe6f/assertion-map.md`
(or the same table inline), one row per removed or changed native-approval
assertion, with the test name, the old assertion, the replacement assertion (or
replacement test), the reason, and whether it is main's removal or a hand edit.
The verifier diffs the two hand-edited files against `origin/main 468a904`, not
a blanket base..merged diff, and fails if:

- a hand-edited assertion has no row;
- the hand replacement is weaker (drops the refusal code, state, reason, count,
  cleanup or ancestry/binding check);
- a protocol-level `spawn_approval` case, or a non-approval test, changed by the
  hand edit;
- the merge deletes, skips or loses fixture coverage for a test that main still
  has. Main's own removals are judged in their own list instead.

The Shadow fixture must exercise the real automatic-spawn path and the
structured refusal, not a manufactured pending row. The rate/cap/retry/legacy
receipt and cleanup cases still run. The changed `swarm-daemon.e2e` assertion is
opt-in and needs a daemon, so it does not run in this gate; the handoff must say
so, and it is recorded as not run, not passed.

## 4. Native policy refusal recorded as deny

- A native policy refusal (provider, count, depth, rate or other policy limit)
  is recorded as a deny with its reason. No proposal or pending row is created.
- `manual_approval_pending` never covers a policy refusal. A native deny versus
  a Shadow allow stays a visible Shadow mismatch; no new expected-difference
  code is added.
- The handoff names the test and the recorded shape (feed event and/or Shadow
  report): kind `deny`, the reason, the member/swarm and no approval.
- Negative: a policy refusal must not be projected as a pending approval, an
  internal receipt, or an allow.

## 5. The six item-6 checks (#2068 item 6)

Each belongs in the merge, with a named test:

1. The Steward's direct `realpath` calls use the guarded-file boundary for this
   merge, which means the kernel control directories only: a symlink or an
   escape inside that boundary is refused with no read outside it. Refusing an
   arbitrary symlink or any Project escape is not part of this merge, because
   main's Steward does not do it either (Lead #2132); it is P3-22.
2. The Steward's direct `unlink` calls use the same control-directory boundary:
   nothing there is deleted through a symlink or an escape, and the refusal is
   typed with no partial effect. Discard following a symlinked `changes`
   directory and swallowing a refused `unlink` (`server/steward.ts:433`), and
   the broader Project-escape rule, are P3-22. Its vectors are a symlinked
   directory outside the Project, a refusal reported to the caller, and all four
   Steward unlinks.
3. Destroy keeps the Shadow placement retirement when it cleans up the Steward;
   no placement record or Shadow side effect is left behind.
4. The Steward is excluded from the policy projection: it is never a policy
   member and cannot change the policy digest or member set.
5. The Steward is excluded from member counts: status, dashboard and policy
   counts do not include it; no member row is created for it.
6. Each of 1–5 has a test named in the handoff (file and test name), and the
   tests fail if the boundary, retirement or exclusion is removed. For 1 and 2
   the test covers the control-directory boundary; P3-22 covers the rest.

Use temp directories and a throwaway Project where needed; no daemon.

## 6. Activation gaps and no new guards

- The five unguarded entry points from #2067 are listed as activation blockers
  in the D1d note or `kernel/docs/phase3-switch-inventory.md`:
  `approveStewardChange` through `applyResearchUnlocked`, in-place `setOptions`,
  provider and Orchestrator hand-off, queued prompt reloads, and client
  `LiveSettingsSync` before `confirmLiveSync`.
- The merge does not guard them; the first-activation rule stays "refuse before
  any effect while `primaryFence` is set". Check that the note names all five
  and that the merge adds no partial guard or behaviour change.
- The 0.3 out-of-policy spawn choice (refuse like main or propose with a
  passphrase grant) is P3-21, not this merge. No new spawn-policy projection;
  an absent kernel `spawn_policy` is never sent.

## 7. Off, Shadow and regressions

- Off and Shadow match main's native behaviour; native effects remain
  authoritative in Shadow; Shadow mismatches caused by the native policy
  refusal stay visible. No new expected-difference code.
- Activation stays hard-false; the 0.3 approval contract is unchanged.
- Existing Shadow, witness and file-scope regressions pass, including the same
  Team ID on a replacement Workspace. The Steward's new filesystem calls do not
  bypass the existing guards.
- Run `npm run typecheck`, the focused plugin suites and the full serial npm
  suite on the frozen merged tree; record the commands, counts and platform.
  The verifier checks the handoff; the Lead runs the full gate before the merge
  commit.

## 8. Handoff and verdict

The handoff contains the base/merged commits, the six resolved files, every
auto-merged file changed by hand, the assertion-replacement table, the native
deny test, the six item-6 test names, the activation-note location and the
hashes. Passed only when every check above is verified, no hand-edited test is
weakened and no test that main still has is removed by the merge (main's own
removals are judged in their own list), Off/Shadow keep main's native
behaviour, activation stays hard-false and no daemon is used.

## 9. Verification run (2026-12-11)

Independent snapshot `/tmp/p319-verify.1ni36QPM/tree` = the staged tree; tree
object `770bf8fb`; 68/68 files in `sha256.log` before and after. The developer
tree is still `git diff --check` clean with 68 staged files, two deletions and
the `node_modules` symlink. Base `f12ab43`, merged `468a904`, merge base
`1d23894`. The gated tree's `kernel/` equals `f12ab43`; since `f12ab43..6342729`
touches only `kernel/` and the merge touches nothing there, commit on
`6342729` to keep the P3-20b kernel changes and the docs.

Gate (Linux aarch64, Node v26.15.0, npm 11.21.3, 22:34:52–22:44:21 -07:00):
`npm run typecheck` exit 0; focused `tests/primary tests/kernel-client
tests/shadow` plus the 32 touched test files **916 passed / 27 skipped / 0
failed** (54 files); real-kernel `reset-wire.e2e` **2/2** with the pinned
`66537b27…6424`; full serial npm **2147 passed / 29 skipped / 0 failed** (172
files); hashes before and after. Logs `/tmp/opencode/p319-v-gate.log`
(SHA-256 `68cef25d…5cf97`), `p319-v-focused.log`, `p319-v-real-kernel.log`,
`p319-v-full.log` (`7c5fc2c5…a59c`).

Checks: no conflict markers; no test file deleted relative to `468a904`; the
two deletions relative to `f12ab43` are main's own approval-card tests;
task-037 titles 52 (base) / 40 (merged) / 38 (main), the merged-only two being
the kept com-kernel tests, and no main test body changed; H1 count refusal is
`deny` with cause `count`, no `session_bound` and no `spawn_approval` row; H2
changed to `refused` (opt-in, not run); item-6 tests cover the control-directory
guard, Destroy retirement and Steward exclusion; activation constant false; the
blocker note's four rows cover the five paths; the merge adds no package entry;
`spawn_approval` remains only as a historical wire name; README and OVERVIEW
keep main's Apply compatibility note and the native/Shadow wording.

Negative controls (verifier, on the verified snapshot only, restored after
each): disabling the control-directory refusal made "keeps Steward file
operations out of the protected Shadow control directory" fail; disabling
`updateObservedPlacement` made "retires Shadow placement when Destroy removes a
swarm with a Steward" fail. After restore, 68/68 hashes matched and
`tests/steward.test.ts` passed 7/7. Logs `p319-v-refute-guard.log`,
`p319-v-refute-retire.log`, `p319-v-steward-restored.log`.

Gaps: H2 and the rest of the daemon suite are opt-in and were not run; the gated
tree predates `6342729` (the kernel side is covered by P3-20b); the Steward
exclusion test asserts the member list and policy projection rather than a
separate dashboard count; only aarch64 Linux is Tested (no cross-platform TS
runs). Verdict: **Passed at the HANDOFF #2141 scope**, no defects.
