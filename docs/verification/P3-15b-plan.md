# P3-15b verification plan — bounded tombstone lookup and release-receipt recovery

Independent plan for integration-dev's P3-15b (TASK #1258, amended by Lead
#1262 and #1285 ruling (b); contracts §1 and §3; P3-15 plan §3 residuals
R-P3-15-1 and R-P3-15-2).
P3-15 itself is committed as `7e87c11` with both residuals recorded. P3-15b is
library-only and must not be wired into Apply, the daemon or any user path.

**Scope of the change:** `server/primary/effect-gate.ts`,
`server/primary/journal-retention.ts` and whatever protected-index / release
claim / operator-recovery modules the HANDOFF names, plus
`tests/primary/*`. The exact file list and SHA-256 values come from the formal
HANDOFF; no production path may change.

## 1. Obligations from TASK #1258 item 1 (bounded tombstones)

| Area | Obligation |
|---|---|
| Bound | One `reserve` lookup reads at most one bounded segment, whatever the journal size; no `readdir`-and-read of every `settled-effects-*` segment. Show the bound with a large synthetic journal (for example 100k keys), not only with small fixtures. |
| Exactness | Exact operation key membership only; no prefix false positives, no collision acceptance, no stale-cache "absent" answer. |
| Coherence | A worker cannot miss a tombstone published by another worker; if coherence cannot be proven, the lookup fails closed rather than allowing replay. |
| Compaction | Tombstone publication is durable before the detailed record is unlinked; append-only evidence is preserved; a crash before the tombstone leaves the detailed record; a crash after the tombstone leaves replay blocked. |
| Corruption | A corrupt, truncated, foreign or same-user-planted index fails closed and names the path; it never silently treats the operation as uncompacted. |
| Retention | The bounded tail and pending-effect exclusion are unchanged; pending effects are never compacted; `retain` edge cases still behave. |

## 2. Obligations from TASK #1258 item 2 as replaced by Lead #1262

The original #1258 item 2 ("finish the release when the receipt matches the
journalId") is **not** the acceptance test; #1262 replaces it because a
check-then-unlink-by-name still lets a stale worker remove a newer marker.

| Area | Obligation |
|---|---|
| Invariant | No path ever removes or overwrites a marker other than the exact one it verified. The check and the unlink must be bound to the same marker identity, not just the same journalId string in a separate step. |
| Finalizer identity | A release claim records an identifiable finalizer: worker generation, process identity and journalId. |
| Takeover | A create-only takeover is allowed only with host proof that the finalizer is conclusively stopped. Proof is host quiescence evidence for its worker generation, as in contracts §1. A kernel attachment revocation alone is not proof, because the old process can still perform file I/O. |
| No proof | `repair()` returns a defined `blocked` state naming the finalizer and the path; it never propagates `release_pending` and never silently clears. |
| No-owner receipt | Lead #1285 ruling (b): a receipt with no matching finalizer claim has no finalizer identity, so `repair()` returns `blocked` naming the receipt path (`release_owner_unknown`) and never silently clears. Only the single-use audited Operator, host-exclusive path may proceed, with trusted host proof that all possible earlier finalizers stopped. No legacy exception. |
| Operator recovery | The explicit audited operator, host-exclusive recovery path has its API in this task (UI later): proof required, decision audited, single-use, no silent clear. |
| Foreign receipt | A receipt for a different journalId never clears a marker. |
| Idempotence | A valid takeover/finish is idempotent; a second recovery worker observes the finished state and does not remove or overwrite anything else. |
| Same-slot race | Two workers claiming the same missing finalizer slot: exactly one wins the exclusive create; the loser returns a defined blocked/finished state and removes nothing. |
| Race | A newer marker reserved between check and unlink is never removed by the older finalizer or recovery worker; the newer marker stays intact and the old state is defined. |

## 3. Test cases to require at HANDOFF

Add focused tests; keep them deterministic with injected clocks, process
identity and hooks. The following map to the obligations:

**Bounded lookup**
1. 100k synthetic compacted keys; one `reserve` for a tombstoned key blocks and
   reads at most one bounded segment; a non-tombstoned key proceeds. Instrument
   the index reader (spy/counter) so the bound is measured, not inferred.
2. Exact membership across partitioning: key in the expected prefix; absent
   key; adjacent-prefix key; same prefix segment with many keys.
3. Corrupt segment (bad hash, bad JSON, oversized, symlink/foreign owner) fails
   closed with the path or segment named.
4. Compaction crash points: before tombstone; after tombstone before unlink;
   after unlink before directory sync. Replay is blocked in the latter two and
   the detailed record is present in the first.
5. Cross-worker: worker A compacts, worker B reserves the same operation and is
   blocked; a stale cache is not treated as proof of absence.
6. Pending effect bypasses compaction; `retain` tail and `retain=0` remain
   correct; existing exact-replay and tail assertions still pass.

**Release receipt**
7. The verifier reproduction from P3-15 plan §3 (receipt present, marker not
   unlinked) becomes a test; after the fix the marker is finished or `repair()`
   returns the defined `blocked` state, never `release_pending`. A receipt with
   no owner claim returns `blocked` (`release_owner_unknown`, receipt path) and
   only the audited host-exclusive path proceeds with proof; no silent clear.
8. Crash after the release receipt, before marker unlink; repeat at each step
   (claim published, finalizer recorded, marker verified, unlink, sync).
9. Two recovery workers race on the same receipt and on the same missing
   finalizer slot. Exactly one wins the exclusive create and performs the
   verified removal; the loser returns a defined finished/blocked state and
   removes nothing.
10. Live finalizer: quiescence proof is false; no unlink; `repair()` returns
    `blocked` naming the finalizer and path; the operator path refuses without
    proof. Kernel attachment revocation alone does not satisfy the proof.
11. A newer marker is reserved between the check and the unlink. The older
    finalizer/recovery worker must not remove it; the newer marker and its
    journal remain intact.
12. A receipt for a different journalId never clears the current marker.
13. Operator recovery: audit record, single-use approval, wrong actor/scope/
    revision/continuation rejected, no silent clear.
14. `repair()` states are defined for clear, decision-needed, resumed, blocked
    and finished; no receipt case throws.

**Regression**
15. Existing `tests/primary/settlement.test.ts` 17 cases and the primary suite
    stay green. Any existing test that asserted the old stuck `release_pending`
    behaviour is listed explicitly in the HANDOFF.
16. No production wiring; `PASEO_TEAM_STATE_DIR`, Apply, daemon and UI paths are
    untouched.

## 4. Abuse cases to exercise

- Forged or replayed release claim; stale receipt; a receipt with no owner claim;
  receipt for another marker or another Swarm; same-user-planted tombstone or
  index; corrupt/truncated index; symlink and foreign-owner files; path traversal
  in names; oversized segments or receipts.
- Two recovery workers, a live finalizer, and the check-to-unlink race.
- Crash/restart at every durability boundary; a kernel revocation without host
  quiescence must not authorize takeover.
- Every failure path must fail closed: no marker is removed unless it is the
  exact marker that was verified, and no release is cleared without proof.

## 5. Evidence required at HANDOFF

- Frozen file list with SHA-256 values; no edits outside the declared list.
- The design choice explained: finalizer-bound receipt, per-journalId marker
  names with a separate exclusive reservation slot, or another equivalent that
  satisfies the invariant. State why it prevents the stale-unlink race.
- `npm run typecheck`, `git diff --check`, the focused suite and the full serial
  `npm test` gate in a detached snapshot during a Lead-granted slot. Logs kept
  in `/tmp` and cited.
- A test-name-to-obligation map; any changed existing test called out.
- Explicit statement of what remains unverified (platforms, I/O budget,
  synthetic journal size).

## 6. Verdict criteria

Passed only when the invariant and finalizer/takeover rules hold in the code and
in tests, the 100k-key lookup bound is measured and green, the crash, two-worker,
same-slot, live-finalizer and newer-marker-race regressions pass, no-owner
receipts return `blocked` (`release_owner_unknown`) and only the audited
host-exclusive path proceeds with proof, `repair()` returns defined states and never propagates
`release_pending`, the operator recovery path is audited and proof-gated,
existing primary tests stay green (or are explicitly changed with Lead approval),
and the full gate is green on the frozen hashes.
Residuals and unverified platforms are recorded for the Lead, not passed
silently.

### Gate-integrity note (Lead #1577/#1579)

The verifier snapshots for P3-15b were populated with `cp -p` from the
development worktree, so they were exposed to shared-`CARGO_TARGET_DIR` artifact
reuse by mtime. No anomaly was observed: the counts and behaviour matched the
frozen bytes, and the vectors and parity expectations held. These runs are
recorded as **mtime-exposed (`cp -p`), consistent evidence, not re-gated**; every
merged commit also passed the Lead's merge gate, which used a fresh worktree,
plain `cp` and a `touch` of the tracked files before the first cargo command.
From P3-10b3 on, verifier snapshots use a fresh `git worktree add`, plain `cp`,
`git ls-files -z kernel | xargs -0 touch` plus the candidate files, logged with
`touch` and `git status` before the first cargo command.
