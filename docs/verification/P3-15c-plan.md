# P3-15c verification plan — compaction crash points and cross-worker coherence

Independent plan for integration-dev's P3-15c (Lead #1322; P3-15b plan §3 tests
4 and 5; the coverage gap recorded in the P3-15b REPORT #1312/#1313). P3-15b is
committed as `415a13a`; it remains library-only and unwired. P3-15c is a **hard
prerequisite before any Apply, daemon or user-path wiring of the effect gate**,
together with the P3-15b known limits.

**Scope of the change:** the plugin's compacted-effect index and retention path,
primarily `server/primary/journal-retention.ts` and the release-claim / receipt
helpers it uses (`server/primary/effect-release.ts`), plus `tests/primary/*`.
The exact frozen file list and SHA-256 values come from the formal HANDOFF; no
production wiring, kernel, UI, daemon or Apply change.

## 1. Obligations from the Lead's acceptance list (#1322)

| Area | Obligation |
|---|---|
| Crash before the tombstone | A failure before the key record is durable leaves the detailed outcome record intact and no partial key or temp file. Replay stays blocked by the detailed record; a restarted compaction publishes the key and removes the detail exactly once. |
| Crash after the tombstone before the unlink | The key record is durable and the detailed outcome is still present. Replay stays blocked; a restarted compaction removes the detail and retains the key; no double unlink and no partial evidence. |
| Crash after the unlink before the closing sync | The key record is durable and the detailed outcome is unlinked (or reappears after a simulated crash). Replay stays blocked; a restarted compaction completes the sync and converges without losing the key. |
| Crash during receipt and owner removal | The owner files and release receipt are removed only after the key is durable. A crash between owner and receipt removal leaves a defined state; a restarted compaction completes the cleanup, never removes a pending marker's receipt or owner, and preserves replay evidence. |
| Two-process cross-worker compaction | One process compacts while a second reserves or reads the same operation. The second never observes both the key and the detailed outcome absent: it sees the outcome before the unlink or the key after it. A stale negative lookup is never treated as proof of absence. The key is durable before the detail is removed. |
| Replay evidence | At every crash point the operation remains replay-blocked by either the key or the detailed outcome. No crash may produce a state that admits a second native effect. |
| Pending exclusion | A pending marker and its receipt and owner files are never compacted, including during a crash/restart in the cleanup phase. The retained tail and `retain=0` behavior are unchanged. |
| No behavior change | Existing P3-15/P3-15b settlement and retention tests stay green; no production or wiring change. |
| Host-local proof and non-Linux docs | `effect-release.ts`'s header states the fence directory must be host-local and never on storage shared between hosts, because `stopped()` accepts a boot_id change as proof that the finalizer stopped. Non-Linux behaviour is documented as failing closed (every release blocks) and recorded as a wiring prerequisite. Verify the wording against the code: release proof must stay host-local. |

The P3-15b known limits stay recorded, not silently fixed by P3-15c: Linux
procfs is required for release recovery; owner-chain reads scale with attempts
on one marker; orphan claim cleanup is deferred; the 100k test measures
protected read I/O against synthetic keys, not real filesystem inode/directory
scale; the host-exclusive adapter is an unwired trusted API boundary; legacy
P3-15 fences require retention migration before effect admission; recovery needs
the actual startup `WorkerGeneration`.

## 2. Test cases to require at HANDOFF

The tests must be deterministic, use injected failure points and explicit
barriers or child processes, and never use sleeps to synchronize.

**Crash points (single process, restart by a new instance)**
1. Before the tombstone: fail the key publication (temp write, fsync, exclusive
   link or index-directory sync). Assert the outcome record is present, the key
   is absent, no partial key or temp file remains, and replay is blocked by the
   outcome. A new `JournalRetention` instance retries, publishes the key and
   removes the outcome.
2. After the tombstone before the unlink: fail the outcome unlink. Assert both
   the key and the outcome are present, replay is blocked, and a restart removes
   the outcome exactly once while the key remains.
3. After the unlink before the closing sync: fail the final fence-directory
   sync. Assert the key is present, the outcome is unlinked (or the unlink is
   not durable and the outcome reappears), replay is blocked in both states, and
   a restart syncs and converges.
4. During owner removal: fail after some owner slots are removed and before the
   rest. Assert the key and receipt remain, the operation stays replay-blocked,
   and a restart removes the remaining owners and the receipt.
5. During receipt removal: fail after the owners are removed and before the
   receipt. Assert the key remains and the receipt is not treated as an
   unresolved marker; a restart removes the receipt. The pending marker is never
   selected.
6. During cleanup of a pending marker: inject failures in both owner and receipt
   removal while that journal is still pending. Assert neither the receipt nor
   any owner is removed and the pending marker stays blocked/resumable exactly
   as in P3-15b.
7. Newer record protection: after a crash/restart, a newer outcome, receipt or
   marker is never removed by the older cleanup; the exact journal ID and
   operation ID are checked.

**Two-process cross-worker**
8. Process A compacts an operation while process B reserves or replays the same
   operation. B must see the detailed outcome before A's unlink or the durable
   key after it, never both absent. B's `run` is refused with
   `operation_already_recorded` at every interleaving. Use a real second process
   (Node child with an explicit ready/continue channel) or a documented
   filesystem-shared model; state which is used.
9. A stale in-memory or cached "absent" answer is not accepted as proof: B must
   read the key (or the outcome) from the shared directory, and the index lookup
   must not enumerate the directory to discover it.
10. Cross-worker cleanup: A's crash/restart during receipt/owner removal does not
    touch B's pending receipt or owner for a different journal.

**Regression**
11. Existing P3-15/P3-15b `settlement.test.ts` cases, the retention tail and
    pending-exclusion assertions, and the `journal-retention.test.ts` 100k,
    corruption and interrupted-migration tests stay green. Any changed existing
    test is listed explicitly in the HANDOFF.
12. No production wiring; only the declared files change.

**Documentation and host locality (acceptance c, Lead #1328)**
13. Read the `effect-release.ts` header and the wiring notes. They must state
    that the fence directory is host-local and never on storage shared between
    hosts, because a boot_id change is accepted as stop proof, and that non-Linux
    release fails closed (every release blocks) as a wiring prerequisite.
    Cross-check `stopped()`'s boot_id branch and `processIdentity()`'s `/proc`
    dependency: no code path may accept a cross-host boot_id or fall back to a
    weaker stop proof.

## 3. Abuse cases to exercise

- A same-user planted key, version witness, receipt or owner file; corrupt,
  truncated, oversized, symlinked or foreign-owner records; path traversal in
  names; a key for another operation.
- Crash at each durability boundary (write, fsync, link, directory sync,
  unlink, receipt, owner, closing sync), including a restart from the partial
  state.
- Two processes compacting/reserving/releasing concurrently; a stale negative
  lookup; a newer marker reserved around the unlink; a foreign receipt.
- A pending marker during cleanup; a receipt/owner for a pending journal; a
  crash that leaves the receipt without owners.
- Every failure path must fail closed: no second native effect, no lost key, no
  removal of a pending or newer record.

## 4. Evidence required at HANDOFF

- The frozen file list with SHA-256 values; no edits outside the declared list.
- The exact injection points and how each test reaches them; the two-process
  mechanism and why it is deterministic.
- `npm run typecheck`, `git diff --check`, the focused primary/kernel-client/
  shadow suite and the full serial `npm test` in a detached snapshot during a
  Lead-granted slot. Logs in `/tmp` and cited.
- A test-name-to-obligation map; any changed existing test called out.
- The `effect-release.ts` header/wiring wording, with the `stopped()` boot_id
  branch and `processIdentity()` `/proc` code shown to match the host-local and
  fail-closed claims.
- Explicit statement of what remains unverified (real filesystem scale,
  platforms, owner-chain attempts, orphan cleanup, wiring).

## 5. Verdict criteria

Passed only when every listed crash point is replay-blocked, no partial or lost
evidence remains, a restarted compaction converges, no pending or newer record
is removed, the two-process cross-worker test passes with a durable key before
the detail unlink and no stale negative, the receipt/owner cleanup is safe, the
host-local/non-Linux header check passes against the code, the existing
retention and settlement tests stay green, the full gate is green on the frozen
hashes, and no production or wiring change is present. The P3-15b known limits
remain recorded for the Lead, not passed silently.

### Gate-integrity note (Lead #1577/#1579)

The verifier snapshots for P3-15c were populated with `cp -p` from the
development worktree, so they were exposed to shared-`CARGO_TARGET_DIR` artifact
reuse by mtime. No anomaly was observed: the counts and behaviour matched the
frozen bytes, and the vectors and parity expectations held. These runs are
recorded as **mtime-exposed (`cp -p`), consistent evidence, not re-gated**; every
merged commit also passed the Lead's merge gate, which used a fresh worktree,
plain `cp` and a `touch` of the tracked files before the first cargo command.
From P3-10b3 on, verifier snapshots use a fresh `git worktree add`, plain `cp`,
`git ls-files -z kernel | xargs -0 touch` plus the candidate files, logged with
`touch` and `git status` before the first cargo command.
