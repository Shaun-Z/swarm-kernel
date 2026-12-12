# P3-16 verification plan — the first wiring (slices A–D)

Independent plan for P3-16, the first wiring of the plugin to the kernel after
the phase-3 kernel side is complete (Lead #1764/#1772; inventory
`kernel/docs/phase3-switch-inventory.md` "First effect-gate and retention wiring
acceptance draft"; ATK-026–042 closing evidence; the proposed operations ADR
`.forge/adr/261211-040000-kernel-wiring-operations.md`). This is the verifier's
plan, not an implementation. It is aligned to the approved split (integration-dev
#1769): **A** routing, **B** one managed Reset, **C** transition/hand-back,
**D** activation and reads.

Status: slice A was verified Passed (#1841) and merged as `b6a44e8` with this
plan. Slice B was verified Passed (#1908) on the #1899 candidate and merged as
`1255b68` after the Lead's gate. Slice C was verified Passed at handoff scope
(#1967) and merged as `61aec4f`; the Lead accepted that scope (#1970) and made
the uncovered items slice D1 activation prerequisites. The slice C/D vectors
add the Lead's #1915 rulings: a strict fresh worker generation, named
auth/malformed authority cases, and the superseded-worker fail-closed
documentation. This revision adds the D1 vectors from #1970/#1975; the manual
human terminal check and the live dev-daemon checks remain outside D1.

## 0. Ground rules and the operational decisions

- **Test against the ADR's recommended options**: Q1 **A** (the operator provides
  the binary; the plugin pins its SHA-256), Q2 **A** (an explicit absolute kernel
  home per Paseo daemon; refuse when unconfigured), Q3 **A** (the human starts
  `swarm-kernel serve`; the plugin only connects and shows status). **Q3 covers
  only the kernel-primary path**: Shadow's existing explicit prepare button keeps
  its `startKernel` child process, unchanged since phase 2 (Lead #1852; ADR
  `261211-040000` at `4e263a1`). A different human choice changes the setup
  steps, not the slice semantics.
- The ADR's decided points are verified too: kernel-primary requires a 0.3
  handshake; tokens are read only from explicit paths (no symlink, owner-only,
  0600, non-writable directory, outside any Project/Workspace) and the plugin
  never collects passphrases; `config.json` is human-managed and never written;
  `requirements.paseo` is not raised.
- **Levels**: **U** (unit/integration in the Rust or plugin suites), **T** (a real
  kernel in a temp home, no Paseo daemon), **D** (opt-in dev daemon,
  `~/.paseo-dev`, loopback 6768, a throwaway Project). The production daemon is
  never used. Any kernel-primary activation needs a separate human approval.
- Off and Shadow keep their rules and results; the native path stays the default.

## 1. Slice A — authority and platform routing (unit only)

`resetResearchMember` in `server/primary/runtime.ts` decides the mode before any
adapter or Project lock.

- Off and Shadow give **identical native results and the same return contract**
  (a regression test comparing both, including the error shape).
- Every typed unavailable state is decided **before** any adapter or Project
  lock: unsupported platform, missing or untrusted fence, kernel outage, and a
  revision/node/installation/generation mismatch; a restart mid-fence also
  resolves to a typed state, never a native fallback.
- In unprovisioned Off/Shadow there is **no kernel discovery and no message
  send**: a test asserts zero kernel calls (the adapter is not reached and no
  kernel home is read).
- An **explicit kernel home is required**; no implicit default. With Q2 A, an
  unconfigured home refuses with the "kernel data directory not configured"
  state before any effect.
- The **kernel-primary path never spawns `serve`** (Q3 A): slice A's new path
  has no `node:child_process` import or `spawn` call, and slice B adds a
  child-process spy that asserts the primary Reset and a status read create no
  child process (see §2). Shadow's explicit `prepare` remains the one allowed
  `startKernel` caller (Lead #1852; ADR `4e263a1`), so the spy is scoped to the
  primary path.
- **Kernel-primary requires 0.3**: a lower negotiated version is a typed refusal,
  not a fallback.
- Level: **U** only.

## 2. Slice B — one managed Reset end to end

The first real operation: `member.reset` → `driver.intents` →
`IntentExecutor`/`EffectGate` → `session.bind` / `intent_report`.

- The Reset completes once, with the effect gate honouring the placement floor;
  recovery after a crash resumes without replaying the native effect.
- Placement floor: a claim older than the durable fence revision is refused
  before the native effect; a claim newer proceeds only when the kernel confirms
  that exact revision.
- Pending release evidence survives compaction: inject owner-removal and
  receipt-removal failures separately; no unlink for the pending marker, its
  receipt or its owner; after a restart replay stays blocked and the evidence is
  byte-identical; the supported release converges.
- Spawn policy and Stop All: the projection reads `spawn_policy`; a Stop All
  revision with the same plugin digest disables automatic admission; a cached
  pre-Stop All policy cannot admit.
- **Worker generation after authority (Lead #1849).** Allocate the
  `WorkerGeneration` slot and witness only after a successful connect **and**
  the `swarm.mode.get` authority check, never before the credentials or the
  connection. A refusal before that check (outage, wrong node, version, auth,
  unreadable authority) leaves the generation namespace byte-identical: no
  `N+1` slot and no witness. A successful attempt allocates exactly one slot
  and witness; a later reconnect in the same worker reuses that generation.
  Test by snapshotting names and bytes under `worker-generations/` and
  `worker-generation-witness/` across a failed attempt, then letting a healthy
  attempt allocate `N+1`; the failed attempt must not have consumed `N+1`. A
  generation or revision mismatch discovered **after** the allocation may
  consume the slot; that is after the authority check and is recorded, not
  counted as a pre-check refusal.
- **A rejected worker promise is not cached (Lead #1849).** The current
  `#worker ??= WorkerGeneration.start(...).catch(() => undefined)` caches a
  failed allocation for the life of the process and later reports
  `generation_mismatch` forever. The fix clears the cached promise when the
  allocation rejects. Test: force the first allocation to fail (for example an
  unsafe generation namespace), repair it, retry in the **same**
  `PrimaryRuntime`; the second attempt must retry the allocation and reach the
  authority check instead of returning a cached `generation_mismatch`.
- **Token-parent locality (Lead #1849).** `statfs` the parent directory of both
  the operator and driver token paths with the same local-filesystem allowlist
  as the control and kernel storage (ext-family, XFS, Btrfs, F2FS; tmpfs is
  excluded). A non-local or unsupported type is a typed refusal **before any
  connection**, with no native fallback; the HANDOFF must state the exact code
  (`unsupported_platform` if the storage check is reused, otherwise
  `kernel_configuration_invalid`) and the test pins it; an untyped error or a
  native fallback fails this vector. The driver-token case may be exercised
  through the same helper even before the Driver is wired.
- **No child process on the primary path (Lead #1852).** Spy on
  `node:child_process.spawn` (or `startKernel`) and assert that a healthy
  primary Reset, every typed refusal and a status read create no child process.
  The spy is scoped to the primary path; Shadow's explicit `prepare` still
  starts its `startKernel` child under Q3 (ADR `4e263a1`).
- **The disposable real-kernel fixture** (Lead #1828) must switch a brand-new
  temp-home Swarm from native to kernel before the gated create plan. `begin` is
  always gated (ATK-036), and `policy.commit` on a kernel Swarm is gated too
  (#1826; #1823 is corrected). It uses the real grant path: `operator passphrase
  set` then `operator approve`, run as CLI processes under a util-linux `script`
  pty with a synthetic passphrase; opt-in via `SWARM_KERNEL_BIN`, Linux-only, and
  skipped when `script` is absent. Check that **nothing bypasses the gate** (a
  no-grant `begin`/`commit` is `approval_required`, never a fallback) and that
  the passphrase **never leaves** the temp home or the process (not in argv,
  environment, logs or the test report; the pty carries it). The fallback when
  the real path is unavailable is the expected `approval_required` refusal, with
  the full path moved to slice C's live run. This also counts as **partial
  evidence for the TTY residual** below.
- Level: **U**, then **T** (a real kernel in a temp home), then opt-in **D**.

## 3. Slice C — controlled transition and hand-back

- The fence/barrier: a concurrent native admission after the fence is rejected;
  the audit fields are present; a rollback is a new fenced transition with no
  replay (ATK-026/028).
- The offline downgrade at the CLI boundary: the plugin stops and quiesces its
  own Driver path, refuses if quiescence cannot be established, and validates
  the request (`downgrade_request`), the receipt (`downgrade_receipt`) and the
  printed record (`handback_record`) before accepting it as hand-back evidence.
- Outage and stale-worker cases (ATK-027/032/033): kill/block/slow/version
  against a real kernel; no native effect and no ledger change; a forced
  fallback attempt is rejected.
- **Strict fresh worker generation (Lead #1915).** `decide_attach` treats an
  equal `worker_generation` as a reattach, so a **fresh** allocation must be
  strictly greater than the kernel's current generation: a fresh
  `PrimaryRuntime` whose namespace's next slot equals the kernel's
  `worker_generation` must refuse (`generation_mismatch`) and write no slot or
  witness; the next slot (`worker_generation + 1`) proceeds. Equality is allowed
  only for the worker this process already caches (a reconnect reuses it). Test
  both fresh cases and the cached reconnect; snapshot names and bytes under
  `worker-generations/` and `worker-generation-witness/` around the refusal.
- **Named auth and malformed-authority refusals (Lead #1915).** Add distinct
  cases for an authentication-refused `openV03` and an unreadable or malformed
  `swarm.mode.get` authority response; each is a typed refusal with no native
  fallback and leaves the generation namespace byte-identical (no slot and no
  witness).
- Import/switch with real sessions (ATK-041) and the operator passphrase gate
  (ATK-036) on a real terminal.
- Level: **U** + opt-in **D** on a disposable fixture only.

## 4. Slice D — activation prerequisites, reads and UI

- **D1 first.** The vectors in §4a are the activation prerequisites accepted
  from slice C (#1970); they must be green or explicitly waived before the rest
  of slice D.
- Stale-cursor restart: on `invalid_params` with a non-empty cursor, retry once
  without the cursor with the same scope and filters, replace the page with the
  restarted listing, and show the notice in English, Korean, Japanese and
  Simplified Chinese; a cursorless failure remains visible.
- `capability.check`: `busy` is a refusal; the live call rate is measured before
  revisiting `capability_check_burst`/`_per_minute`.
- `as_of` and `swarm.status` are shown where the UI needs them; the member
  paging cursor is handled like any other principal-bound cursor.
- The **0.2/0.3 separation** and **Off/Shadow parity** hold before any
  activation; the README/OVERVIEW describe the wiring, its defaults and the
  limitations.
- **Fail-closed documentation (Lead #1849).** Provisioned settings plus an
  unavailable control snapshot block every Reset on the host (no native
  fallback), and the storage allowlist excludes tmpfs. Document both where the
  activation prerequisites are described, and test them: a provisioned host
  with an unavailable control snapshot refuses every Reset, and a tmpfs path
  for the control, kernel home or token parent is a typed refusal.
- **Superseded worker (Lead #1915).** A kernel `worker_generation` above this
  process's cached worker means another worker superseded it; the process stays
  refused with `generation_mismatch` and keeps the cached generation until a
  restart (the cache is not cleared). Document this with the activation
  prerequisites and test the refusal.
- The full plugin gate (tsc, the kernel-client suites, the full npm run and the
  wire check) is green on the frozen bytes.
- Level: **U** + opt-in **D**; no activation without the human's approval.

## 4a. Slice D1 — activation prerequisites (TASK P3-16 D1)

The Lead accepted slice C at its handoff scope and moved every item outside it
to slice D1 (#1970, #1975). These are the vectors for that task; they are plan
only here. D1 is green only when every vector below passes at its stated level.
The **manual human terminal check** and the **live dev-daemon checks** remain
outside D1 (see the boundaries at the end of this section); no Swarm is switched
until each is verified or explicitly waived by the human.

### D1.1 `readPendingNativeTransition` negative branches (U)

Pin every binding check with a table-driven fake connection and a real
`FenceStore` in a temp directory. Each case asserts the exact typed refusal, no
partial items, no native create, and no fence write (the race cases inject their
own revision change):

- **Fence:** revision mismatch; phase other than `settling`/`awaiting_receipt`
  (`stable`, `requested`, `blocking`, `reconciling`, `cancel_preflight`); mode
  not `kernel_primary`; plan target `kernel_primary` -> `fence_changed`.
- **Live transition:** `swarm.mode.get` authority `native` (the wire has no
  `shadow` authority); expected mode revision mismatch; transition absent; phase
  `fencing_in`, `committed` or `aborted`; operation id mismatch ->
  `transition_changed`.
- **Operation lookup:** status `absent`; a committed result that fails the
  `swarm.mode.begin` result schema; transition id mismatch; drain deadline
  mismatch; begin `manifest_digest` different from the fence settlement digest
  -> `manifest_mismatch`. Assert the request used `swarm.mode.begin` and the
  fence's operation id.
- **Manifest:** begin phase not `draining_out`; `manifest_count` > 5,887
  (`maximumNativeManifest`); page transition/direction/phase/digest/count/
  `recorded` mismatch; duplicate or out-of-order `item_ref`; an empty page with
  `next_cursor`; a repeated cursor -> `manifest_mismatch`, as in the slice C
  manifest tests. A cursorless `invalid_params` and a second stale cursor
  surface the client error unchanged.
- **Race:** a fence revision change after any page -> `manifest_mismatch`; after
  the last page -> `fence_changed`; never return a partial set. A connection
  abort during a page surfaces the client error. An abort after the final
  page's response is not observed (no further request); the complete set still
  needs the final fence re-check.

The fake connection must pass `pinnedOperator` (0.3 operator, same node and
kernel home) so the tests exercise the intended branch, not the pin.

### D1.2 Production offline adapter and the 20 MB record (U + opt-in D)

The slice C boundary is verified; the production `OfflineDowngradeCli` is not.

- **Worst-case record.** Build the documented 20,157,763-byte canonical record
  bound (SPEC §14.10) and pass it through the production adapter for `downgrade`
  and `consume`. The adapter must read the whole stdout (no `exec`
  `maxBuffer: FRAME_MAX`; an explicit limit of at least 32 MiB or a stream),
  validate with `downgradeCliV03`, and return the full bytes. Assert the exact
  length and digest, not a prefix.
- **Paths and permissions.** Exclusive request/receipt/output creation,
  owner-only modes, no symlink following, and no reuse of an existing or
  foreign path; a pre-existing path is a typed refusal. Cleanup leaves no
  temporary file.
- **Oversize.** A record over 32 MiB or a receipt over 4 KiB ->
  `invalid_handback` before `consume`; a malformed or oversized CLI output is a
  typed refusal; no consume call and no fence change.
- **Peak.** Measure the adapter's and `consumeOfflineDowngrade`'s peak RSS for
  the worst case; record the value and platform; the Lead accepts it. Streaming
  remains a follow-up if too high; the 32 MiB bound stays fail-closed.
- **Evidence.** The slice C e2e adapter with `maxBuffer: FRAME_MAX` and a small
  record is not evidence for this bound. A synthetic worst-case file is
  acceptable if real-kernel generation is too slow; name it as synthetic.

### D1.3 Production switch and effect-gate orchestration (U + opt-in D)

The slice C e2e advanced the `FenceStore` manually; D1 exercises the production
planner and effect gate:

- The production path, not test calls to `fence.advance`, drives `requested` ->
  `blocking` -> `settling` -> `awaiting_receipt`; the barrier closes native
  admission; the effect gate refuses new effects; the transition read runs
  before hand-back; the fence stays closed until the native mirror reconciles.
- A concurrent native admission after the fence is rejected; the audit fields
  are present; a rollback is a new fenced transition with no replay
  (ATK-026/028).
- Failure injection: fence revision change, kernel outage, CLI failure, lost
  consume reply. Each is a typed refusal with no native effect and no ledger
  divergence; recovery uses the same consumer id and fence evidence.
- No direct store mutation and no test-only `FenceStore` bridge in the opt-in
  path; the real kernel and CLI are used. The public transition stays behind the
  activation gate; Off and Shadow behavior is unchanged.

### D1.4 ATK-041 import/switch with real sessions (U + opt-in D)

- A kernel-primary switch with real sessions: generated members are imported
  only through the gated path; a parentless generated member blocks the switch;
  an unapproved import is refused; the import is audited; no duplicate or
  orphan session; no native effect on refusal.
- Exercise the real session binding and driver path in a temp kernel home. The
  dev-daemon live variant remains outside D1 (manual/live).
- The test names the temp home and the pinned binary; no production daemon.

### D1.5 Outage kill/block/slow/version (U/T + opt-in D)

- **Kill:** kill the kernel during a primary operation. Typed
  `kernel_unavailable`; no slot before authority (a post-authority slot is
  recorded, not hidden); no native create; no ledger change; a restart resolves
  the fence; no replay.
- **Block:** accept the socket and never reply. The client times out; no native
  fallback; no slot; a retry is safe. A `read_timeout` under load is test-side;
  an unexpected EOF or malformed frame is a defect.
- **Slow:** the request may have committed; `operation.lookup` recovers the
  result; no duplicate effect; no native fallback.
- **Version:** 0.2 or lower is a typed refusal; no fallback; the generation
  namespace is unchanged.
- **Forced fallback:** a forced fallback attempt is rejected with no native
  effect. Use deterministic faults (kill, fake peer, injected clock), not
  sleeps.

### D1.6 Delivery lease TTL (U + opt-in D)

- A delivery lease lapses at 120 s (`DEFAULT_LEASE_TTL_MS`) with an injected
  clock; a reconnect never revives it; the delivery/outcome state and audit
  follow the expiry rules; no native effect.
- Record the observed TTL and clock source. The intent lease TTL stays slice B;
  check the plugin's outbox and queue parity.
- The real-kernel variant uses an injected or shortened fixture; do not wait
  120 s in CI.

TASK D1c (#2021), after the D1b merge, adds the vectors below: the two D1b
residuals the Lead kept (a non-empty offline hand-back record and the legacy
`awaiting_receipt` fence without `commitRequest`), the abort-before-first-page
case, and the real-kernel restart variants. They are activation prerequisites;
the activation constant stays false, ATK-041 stays unrun, and no Paseo daemon is
used.

### D1c.1 Non-empty offline hand-back (U + opt-in T)

The D1 and D1b hand-back records were produced from an empty manifest; a record
with items is not yet evidence.

- **Seed (T).** In the disposable temp home, before `swarm.mode.begin` toward
  `native`, leave one non-terminal message delivery (queued, never leased) and
  one open intent (pending, never dispatching) through the public 0.3 calls; do
  not write the store or a manifest file. Begin returns `manifest_count >= 2`
  and a digest over exactly those `{item_ref, kind}` entries.
- **Manifest and planner.** `prepareHandback` and the production `readManifest`
  reproduce begin's count and digest; the page rows carry the seeded delivery
  and intent with their frozen `state_at_begin`. No disposition is fabricated
  for either item.
- **Record.** After `serve` stops, the pinned CLI's `swarm downgrade` record has
  `header.offline: true`, no `header.transition_id`, the request's revisions,
  and both seeded rows in `deliveries` and `intents`: delivery_id, message_id,
  from/to and intent_id, kind, replay_key match, and `state.before` equals the
  frozen state. `digestHandback` equals the record and receipt digest.
- **Tamper.** A record row edited in any field (state, ID, replay_key) or a
  mismatched digest fails `handback_mismatch` before consume, with no consume
  call and no fence change.
- **Consumption and cross-check (T).** The fixture runs `swarm receipt
  consume` with the production `offlineConsumerOperationId`; the record's
  `consumed` matches. A restarted `serve` answers `swarm.handback.get` for
  `header`, `policy`, `lineage`, `intents` and `deliveries` (paged,
  cursor-bound) with exactly the record's parts; the production `offline`
  verifies the same evidence; the fence stays `awaiting_receipt`.

### D1c.2 Legacy `awaiting_receipt` without `commitRequest` (U)

A fence advanced to `awaiting_receipt` before the checkpoint field existed is
schema-valid, and D1/D1b only code-reviewed its recovery. Pin exactly one of two
accepted resolutions, stated in the test name and a comment on the recovery
branch (a changed public recovery contract also needs the Lead):

- **Pinned legacy acceptance:** `operation.lookup` returns `committed` with
  `params_digest` equal to `plan.paramsDigest` and a valid
  `swarm.mode.commit` result that satisfies `matchesReceipt`; `recover`
  advances the fence to `reconciling` with the receipt and revision +1, and
  `finish` still refuses until the mirror verifies. The acceptance is limited
  to the legacy branch; new records always carry `commitRequest`. The test
  states that a legacy record cannot pin the transition ID: the plan digest
  and operation ID bind the commit, not a recorded transition ID.
- **Fail closed:** the record is removed or tombstoned so it can never resume;
  `recover` returns `blocked` with a named reason, and no later read resumes
  the operation; any rebuild is an explicit recovery, not a silent resume. The
  reason is surfaced and documented.

In either branch: a lookup whose `params_digest` differs from
`plan.paramsDigest`, a result that fails the commit-result schema or
`matchesReceipt` (authority, revisions, transition direction, target), and an
absent lookup that does not match every expected revision -> `blocked`
(`conflict`), the fence bytes unchanged, no write, no native effect; an
unreadable `current.json` and history -> `lost_local_records`. The record never
reaches `stable` without a verified receipt and mirror. Create the record
through `FenceStore.advance` (`settling` -> `awaiting_receipt`, no
`commitRequest`), not by editing files.

### D1c.3 Abort before the first manifest page (U)

Pin both variants and the exact client error, not a wrapped one:

- **Before the request:** the connection aborts after `swarm.mode.get` (or the
  fence check) and before the first `swarm.mode.manifest` request is issued;
  zero manifest calls reach the fake kernel, and the abort's error propagates
  unchanged.
- **Request outstanding:** a clean EOF with the first page request outstanding
  surfaces the D1b client contract, `protocol_error`, unchanged; another
  transport failure surfaces its own exact typed code (`kernel_unavailable` or
  the client's error), pinned by the test. The code must not convert either
  into `EffectsBlocked` or a fabricated `manifest_mismatch`; only a cursor
  `invalid_params` restarts the read.
- The fence bytes, revision, phase and settlement are unchanged
  (`fence.read()` deep-equal before and after); no native effect; no partial
  item list is returned. A retry on a fresh connection reads the whole manifest
  and reproduces begin's digest.

### D1c.4 Real-kernel restart mid-transition and mid-Reset (opt-in T)

The D1.5 outage variants used a fake peer; a real `serve` restart on the same
disposable home is required. Use the pinned binary and a temp home, start and
stop `serve` from the fixture, and synchronize on observed kernel state or a
fixture hook, never a sleep.

- **Mid-transition (SIGKILL).** Kill `serve` after `begin` toward `native` and
  before `commit`, then restart on the same home. The transition and its drain
  deadline survive with the same ID, count and digest, and a new Operator
  connection's manifest pages still reproduce begin's digest. The production
  planner's `recover` for `blocking`/`settling` returns `settlement_required`
  (not `stable`); `awaiting_receipt` without a committed lookup returns
  `resume` or `approval_required`; a committed lookup returns `reconciling`
  only with a matching receipt. `finish` opens the fence only after the mirror
  verifies. No native apply runs twice.
- **Mid-Reset (SIGKILL).** Kill `serve` after the Reset intent is leased
  (`dispatching`) and the real `session.bind` commits, before the plugin
  records its completion. Restart: the old attachment and lease are gone; the
  intent is not leased again under the old attachment or epoch;
  `operation.lookup` decides the outcome; recovery performs no second native
  reset (the adapter call count is exactly what the commit evidence permits:
  one when the bind committed, none otherwise), and the effect gate or outbox
  releases or expires the intent by the documented rule.
- **Lease across restart.** A delivery or intent leased before the kill is
  never replayed to the native adapter after restart: the lease does not
  revive, the item becomes the documented `uncertain` or expired state (or
  stays leased only under a new valid epoch), and only `driver.reconcile` or
  `operation.lookup` resolves it. Record the observed epoch and states.
- **Audit and fence.** No second `swarm.mode.commit` audit row and no second
  settle row; the fence checkpoint chain stays valid after recovery. A graceful
  SIGTERM variant may cover shutdown; the crash variant is mandatory.

### D1c.5 One fence across cutover, Reset, reattach, restart and hand-back (U + opt-in T)

The first D1c candidate hid a stale-revision deadlock by initializing a separate
rollback fence: after a driver reattach, `FenceStore.advance("requested")`
required the plan's revisions to equal the stable record while
`PrimaryTransition.plan` required the live kernel record, so the original fence
could never plan the hand-back. Pin the rule with one fence, no
reinitialization, and the Lead's #2032/#2034/#2039 revision floors:

- **One fence (T).** One `FenceStore` runs cutover, Reset, driver reattach,
  restart and hand-back. The fixture keeps the same fence directory, scope and
  revision chain throughout; it must not create a second fence for the
  rollback.
- **Live equality (U).** A plan built from the live `swarm.mode.get` record is
  accepted even when driver, worker, policy and lineage are above the stable
  fence (after a reattach or rebind), and the stored plan equals the live
  values. `PrimaryTransition.plan` and `FenceStore.advance` agree: no split
  where the planner accepts and the store refuses.
- **Control (U).** A host-wide control bump by another Swarm before the
  hand-back leaves control above the stable fence. The hand-back plan uses the
  new live control and is accepted; a plan with the stale stable control, a
  control above the live value, or a control below stable is refused before any
  write. The last sentence of the D1c vector — a bump after an accepted plan
  refuses the next fenced step — is superseded by D1d-1: after an accepted plan
  a control bump by another Swarm proceeds, while a change to this Swarm's own
  row refuses. D1d-1 updates the fixture; D1c keeps the one-fence evidence.
- **Exact fields (U).** Mode and placement equal the live record exactly; a
  plan off by one in either direction is refused. Driver, worker, policy and
  lineage may be above the stable record but never below, and must equal the
  live record; test each field individually (above stable accepted, below
  stable refused, unequal live refused).
- **Refusals (U).** Every refusal leaves the fence checkpoints byte-identical,
  with no partial update and no native effect; a stale plan built before the
  reattach or the control bump is refused, and a fresh live plan is accepted.
- **Evidence (T).** Record the stable and live revisions, the control bump and
  the fence directory/revision at each step; assert one fence ID and a valid
  checkpoint chain after the restart and hand-back.

D1c verification follow-ups (Lead #2099; non-blocking): (1) read the record back
through `swarm.handback.get` after the restart and compare every part with the
CLI record; D1c checked the record against the begin manifest and
`verifyOfflineRecord` instead. (2) Mutate one delivery row and one intent row
(not only the header) and assert `handback_mismatch` before consume, with no
fence change. D1d-1 owns the post-accepted-plan control rule.

### D1d-1 Enrolment binding, separate counters and ordered publication (U + opt-in T)

Source: `kernel/docs/phase3-transition-control.md` ("Compare revisions in
their own domains", "Bind the row and publish the transition", "Recover a
drain or a changed row") and slice 1. Production changes stay in
`server/primary` only; no wire change and no counter migration. Untested
older in-flight records stay closed.

**Separate domains (U).**
- A never-switched Swarm with local `modeRevision` and `placementRevision`
  nonzero (an Off/Shadow toggle and a Workspace move before its first cutover)
  bootstraps the fence's kernel mode/placement from verified kernel authority,
  not from the local counters. The reviewed local selection comes from the
  enrolment; the first cutover pins the reviewed placement in begin and
  requires native kernel authority. Reset still requires stable kernel
  authority.
- Fence mode and placement are compared only with the same counters in
  `swarm.mode.get`; kernel placement references are checked against the
  original Project and Workspace. A local counter above the kernel value is
  not a mismatch by itself.
- Capture local mode and placement separately from the witnessed enrolment;
  `modeRevision` advances when the workflow sets or clears `primaryFence` or
  changes local mode; `placementRevision` advances on a move or retirement.
  No new index fields.

**Binding (U).**
- Persist the row key and a versioned canonical SHA-256 digest of the
  installation, Swarm, node, kernel Project, Project, Workspace, Team,
  definition locator, local mode and placement counters and values,
  `primaryFence` and `retired`, plus the pinned kernel home and beginning
  Operator principal. Window and baseline bookkeeping stay outside. Identity
  fields are immutable; a replacement row has a different key; a change then
  revert is caught by the advanced counters.
- Verify the enrolment, set `primaryFence`, witness the row and only then take
  the review digest. Compare the saved definition identity and runtime
  Workspace binding with the row after the flag and again immediately before
  begin. A pre-barrier move that took effect cancels local preflight only after
  proving begin did not commit and reconciling the actual placement; admission
  stays closed until reconciliation completes.
- Every phase and effect boundary re-witnesses the row. A different row key or
  a revision below the saved or previously witnessed floor is
  `fence_changed`; a read that cannot produce a binding stays closed.

**Ordered publication and row writes (U + opt-in T).**
- Persist the reviewed binding and host revision in the fence checkpoint and
  bind native settlement to it. The checkpoint records how many row writes it
  expects. `server/primary` writes the row through a small interface that takes
  the exact predecessor digest and checks it again inside the write; D1d-1
  tests it over `ControlStore.update` and wires no caller yet. Two
  `ControlStore` instances can claim the same revision today, so two-process
  races stay in D1d-3.
- **Cutover.** Setting `primaryFence` is one write. A successful cutover writes
  no enrolment row: the flag stays set, the row keeps the user's last
  Off/Shadow choice, and successor equals predecessor counts as published. The
  crash matrix has no control-write step for a cutover.
- **Hand-back.** Write the target mode only if it differs from the row, with
  the flag still set, then clear the flag after the stable fence. Each write is
  `modeRevision + 1`. Cover the one-write case (mode already matches: clear
  only) and the two-write case (mode write, then clear). The clear write also
  drops the row's `window` and `pendingWindow`: the kernel closed that window
  with `switched` at the cutover commit, and a hand-back to Shadow must not
  reopen or reuse it. A new window needs an explicit Operator action.
- **Cancelled cutover.** Only clear the flag, plus the placement correction
  below; no mode write.
- **Pre-barrier move correction.** If only the Workspace ID changed and no
  other enrolment or live binding claims the new Workspace, the cancel path
  publishes that Workspace with `placementRevision + 1` as its predeclared
  successor. A claimed Workspace, any other difference or a failed read keeps
  the fence closed.
- Crash at each step: before review (the original row and fence stay
  protected), after review (retry the same reviewed binding), around the
  hand-back mode write, the placement correction and the stable publication,
  and before/after the clear (admission stays closed until the final write is
  verified and retried). Successor equality and the expected write count
  distinguish published from unpublished. Any other row stays closed.
- An unrelated Swarm's control edit may advance the witnessed host revision at
  any phase: it proceeds because the row binding and floor still match. A
  change to this Swarm's own row refuses with `fence_changed` and keeps the
  fence, manifest, journal and receipts. **This is the intentional D1d change
  to D1c.5:** after an accepted plan a control bump by another Swarm proceeds;
  a change to this Swarm's own row refuses.
- Older in-flight records without a binding remain closed for explicit
  recovery. Going back to code that cannot read the new strict fence
  checkpoint requires a verified hand-back first.

**Recovery and drain (U + opt-in T).**
- `to: native`: mode, placement, transition identity and the begin-time policy
  digest stay exact through the drain. The reviewed driver epoch, worker
  generation, policy and lineage are floors: a reconnect or a higher worker
  may advance them, and terminate, Stop All or `never_bound` may narrow state.
  An absent commit receipt permits resume only for the same open transition
  with the original begin confirmed and the saved commit request pinned; a
  committed receipt matches the operation, params digest, transition and the
  exact returned revisions against authority; the driver epoch must advance at
  commit; verify the hand-back digest and revision evidence.
- `to: kernel`: retain the exact pre-commit mode, placement, driver, worker,
  policy and lineage, and verify the committed mode and placement increments
  and the actual result revisions. An offline CLI request still compares every
  expected revision exactly at execution.
- After restart the pinned Operator reads the same manifest and verifies the
  saved `draining_out` transition and fence. D1d-1 settles the drain without
  attaching a Driver: Driver attachment, delivery of queued work, leases,
  reattach and ambiguous-lease cases belong to D1d-4. Keep the stable Reset
  entry closed and the "Driver proven quiesced before the final commit" check:
  stop and prove it before the final online commit or offline evidence step.
- On a protected row change, refuse with the affected enrolment and keep
  everything. The original Operator may inspect the transition; cancel local
  preflight only after proving begin did not commit and no sender is in
  flight; if begin is open, verify `swarm.mode.abort` from the still-valid
  beginning Operator and reconcile the unchanged authority and mirror before
  reopening. Credential rotation preserves that principal. If commit or
  offline downgrade already succeeded, reconcile the original receipt under
  audited repair with the original operation and consumer IDs. An ambiguous
  result or an unavailable beginning Operator keeps admission closed.
- Online and offline hand-back work by pinned row/fence identity when the
  Workspace is missing: read and settle the original kernel manifest; use the
  reviewed exact request and a stopped, quiesced Driver for the offline path,
  and validate the CLI receipt, record and stable consumer against the same
  row. No session is created or rebound; the archived binding stays
  unavailable; a later Restore is explicit. A direct kernel
  `placement.change` keeps the plugin closed at the placement mismatch pending
  audited recovery.

**Recovery rules settled during D1d-1 (U + opt-in T).**
- *Unanswered begin.* Record which kernel process may receive a begin before
  sending it, and drop the record only after a definite refusal. If the lookup
  reports no begin while that process still runs, cancel refuses with
  `begin_unresolved`; retry the same begin and abort it while the barrier and
  approval are valid. Only a kernel restart proves that the old process can no
  longer commit it. Cover: a killed process with no begin visible (refuse until
  it restarts), a begin visible (abort it and resolve), a definite refusal
  (drop the record and allow a fresh begin), and a stale record after a
  restart (not reused).
- *Interrupted snapshot.* The append-only checkpoints are the evidence. If
  `current.json` is exactly one checkpoint behind, or missing while the first
  checkpoint is the only one, recovery rolls it forward. Only those two states
  can follow a crash, because later snapshots replace the file atomically. A
  snapshot that is missing on a later record, older or corrupt stays closed.
  Cover each: exactly one behind (roll forward, same row and fence), missing
  while the first is the only one (roll forward), missing on a later record
  (closed), older or corrupt (closed, no write).
- *Missing fence.* If the kernel's `mode_revision` is above 0 and the local
  fence is gone, cutover refuses; it never creates a new baseline for a Swarm
  that has been switched before. Cover `mode_revision > 0` with no fence
  (refused, no new baseline) and a virgin Swarm (`mode_revision` 0, no fence)
  (the first cutover is allowed as designed).
- *Hand-back policy digest.* A hand-back plan pins the policy's plugin
  definition digest (`policy.get` `digest`), which the kernel holds exact from
  begin to commit. `policy_digest` may change during a drain, for example after
  Stop All. Cover: a Stop All during the drain changes `policy_digest` but the
  pinned plugin definition digest still matches and the hand-back is accepted;
  a plan carrying the old `policy_digest` as if it were the definition digest is
  refused; a wrong pinned digest is refused before any write.

**Most important fixtures.** (1) a Swarm that toggled Off/Shadow and moved
before its first cutover; (2) a crash at each publication step above; (3) a
native drain with higher driver, worker, policy and lineage values, including
the narrowing cases; (4) an older in-flight record without the binding, which
must stay closed. Add the cutover successor-equality, the one-write and
two-write hand-back, the dropped `window`/`pendingWindow`, the pre-barrier move
correction, the four recovery rules above, the unrelated-row-edit and
own-row-change pair at each phase, and the missing-Workspace online and offline
hand-backs.

D1d-2 owns the native entry refusals (Reconnect, Restore, Destroy and the Apply
and Steward paths) and, while `primaryFence` is set, the Shadow Operator's
Off/Shadow and baseline Apply actions and a second enrolment of the same
Project, definition or Workspace, refused at both prepare and consume,
including an approval prepared before the flag and consumed after it; the
Shadow observer stops for that row (the kernel refuses its evidence with
`not_native`). D1d-3 owns the index CAS; D1d-4 owns the manifest-only drain and
Driver attachment/delivery. D1d-1 stays in `server/primary` and does not guard
the native paths.

**Known D1d-1 gaps (Lead #2222; accepted while activation is off).**
- The online hand-back check reads only the `header` part and compares the
  commit receipt's mode, placement, driver, policy and lineage values plus the
  transition and hand-back identity. It does not read the `policy`, `lineage`,
  `intents` or `deliveries` parts, does not recompute `handback_digest`, does
  not check the `before` values of policy, lineage and driver epoch, and does
  not consume the record. D1d-4 must.
- The design wording on the interrupted snapshot was ambiguous. The Lead ruled
  that the code is right and clarified the note: recovery rolls forward when
  `current.json` is exactly one checkpoint behind, or missing while the first
  checkpoint is the only one. A snapshot missing on a later record stays
  blocked (verified with a temporary test on 2026-12-12).

**D1d-4 Online hand-back (Lead #2222/#2330; four handoffs).**

4a verifies and consumes an online hand-back while the native path stays
closed throughout. 4b delivers eligible queued work during the drain, then
stops the Driver before commit. 4c covers terminate, Stop All and recovery
during the drain (kernel calls only, no UI). 4d writes the native definition
and runtime files, archives terminated members' sessions, and writes the
mirror after consume and before the native path reopens. Each has its own
handoff and cases.

**4a cases.**
- **Read:** all five `swarm.handback.get` parts (`header`, `policy`, `lineage`,
  `intents`, `deliveries`) over several pages. A repeated cursor, a wrong part,
  a page with another `handback_digest`, or a record above the §14.10 caps is
  refused.
- **Digest:** recompute `handback_digest` with the offline path's check and
  refuse a mismatch; share the digest and part assembly with the offline path
  but keep the online and offline rule sets separate.
- **Online rules:** every `before` revision equals the reviewed plan (the
  kernel freezes them at begin); every `after` value equals the commit
  receipt; the record's `transition_id` matches; `offline` is false; a record
  that names an `operation_id` is refused.
- **Consume:** save the verified record first, then call
  `swarm.handback.consume` with a stable consumer operation. The mirror is
  written in 4d after consume and before the native path reopens. A lost reply
  or restart retries with the same consumer ID; a record consumed by someone
  else keeps the Swarm closed; the online and offline consumer IDs must
  differ.
- **Saved copy.** If the saved copy of the record is damaged, read it again
  from the kernel, verify it in the same way and replace it. Refuse as
  `saved_handback_invalid` only when the kernel cannot be reached, its record
  does not verify, or the new copy cannot be written. A truncated saved copy,
  one changed field, and a symlink at the saved path (replaced, not followed)
  are repaired; an unreachable kernel or a kernel record that does not verify
  refuses.
- **Real kernel:** commit with an empty manifest, and commit after the
  deadline with work left over. No Rust change; the pinned binary stays the
  same.
- **Refusals:** a page or part that does not verify, a wrong digest, a wrong
  `before`/`after`, a foreign consumer, an interrupted page set, a damaged
  saved copy that cannot be repaired or refetched, or a consume failure leaves
  the native path closed, and no native effect happens before consumption
  succeeds.
- **Lock order:** a test that depends on a lock being held waits for an
  observed acquisition (a gate or a counter), not a fixed flush, and states
  the required order explicitly.

### Opt-in gate list (Lead #2431; every later handoff names which ran)

| File / case | Trigger | When |
|---|---|---|
| `tests/kernel-client/e2e.test.ts` | `SWARM_KERNEL_BIN=<pinned>` | Every real-kernel gate. P3-25 is merged and all six tests pass; any failure counts. |
| `tests/primary/downgrade.test.ts`, 20 MiB RSS case | `SWARM_P316D1_MEMORY=1` | D1d-4a verification, and again whenever the record assembly/digest code changes; report the peak. If 4a holds the whole online record in memory, say whether a similar measurement is needed. |
| `tests/task-046-stress.test.ts` | `PASEO_STRESS=1` | Once with D1d-4a, after the real-kernel tests; report the duration and any failure on `457340c` without the patch, so an old defect is not blamed on 4a. Again whenever the outbox, spawn, migration or generated layers change. |
| All three | — | Once more before activation, as activation criteria. |
| `tests/research-live.e2e.test.ts`, `tests/swarm-daemon.e2e.test.ts` | `PASEO_RESEARCH_E2E=1`, `PASEO_E2E=1` | Human go-ahead only; neither is a gate. |

The real-kernel gate itself is `reset-wire.e2e`, the D1d-4a online hand-back
e2e, and `kernel-client/e2e.test.ts` (now fully passing; P3-25 merged), against
the pinned `639a0530…` binary, run **sequentially** (`--maxWorkers=1
--fileParallelism=false`): three files in parallel hit the 10 s startup
deadline on this host under load (P3-24 §4; each file passes alone and the
sequential composition passes 10/10).

### D1d-2a Shared guard for native writers (Lead #2249/#2251)

- One shared guard covers Reconnect, Restore, Destroy, Apply and Steward
  approval (the Steward's start, stop, edit and discard stay allowed for a
  protected Swarm), plus spawn, terminate, Stop All, generated removal,
  promotion and migration, spawn policy and concurrency, Load, Git import and
  every other native writer of the definition or sessions. `team_send_message`
  and the outbox are D1d-2b.
- It finds the protected row by Project plus definition, Team ID or Workspace
  ID, and refuses on conflicting matches. It reads the control index without
  writing, after the Project lock and before the first native effect; delayed
  work checks again directly before it acts.
- Restore and a Project-level Apply also resolve their Workspace by title. When
  that title belongs to a protected Swarm, both refuse before any draft prompt
  is written or any Workspace is renamed, and no member starts in a protected
  Workspace.
- Destroy with `archiveWorkspace` set refuses when a Workspace it would archive
  belongs to a protected Swarm, even if the definition being destroyed is not
  protected.
- An unreadable index refuses when the index text still shows the protected
  flag, a local fence file exists, or the control directory cannot be listed.
  Primary settings alone no longer cause a refusal: the flag comes before the
  fence, and the fence before begin. A host without the kernel has no change
  and no extra cost.
- No refusal writes prompts, changes options, archives, creates or reloads
  anything. A reload or settings update queued before the fence and presented
  for dispatch after it is refused. A delayed reload clears the marker and runs
  under one Project lock; if a turn started while it waited for the lock, or
  the Swarm is protected, the marker stays and nothing reloads.
- The client never pushes an update that exists only in a cached read,
  including after a failed refetch that still holds the old data. A fresh,
  successful read still pushes in Off mode. `research.read` lists no live
  update for a protected Swarm.
- A test requires every registered RPC and agent tool to be marked as guarded
  or read-only.
- Cases: a protected definition under another Workspace ID; a permitted title
  rename; a move completed between guard and flag; an in-flight older-worker
  move across reload; conflicting definition/Team/Workspace matches; a
  protected flag in an unreadable index, a local fence file, an unlistable
  control directory, and primary settings without either (no refusal); a
  Destroy that would archive a protected Swarm's Workspace while destroying an
  unprotected definition; Steward start, stop, edit and discard allowed while
  approval is refused; a Restore or Project-level Apply whose title resolves to
  a protected Workspace, refused before any prompt write or rename; a queued
  reload or settings update; the cached-read client case.
- Stop All and terminate refusing natively are an activation blocker until
  both have a kernel route, including during a transition. Test the refusal
  without leaving a user without a stop.

### D1d-2b Messaging, Shadow Operator and checks before begin (Lead #2249/#2251)

- `team_send_message` is refused while protected. A switch takes the Project,
  outbox and feed locks in that order, so a send in progress finishes before
  the flag is set. The provider outbox neither sends nor expires queued items
  while protected and looks again after 60 seconds or at its next wake, so
  queued messages resume up to a minute after a hand-back; settlement owns them
  during the transition. A refused `team_send_message` tells the member it was
  not sent, to retry later and not to use `send_agent_prompt`; the plugin
  cannot block that tool.
- The Shadow Operator's Off/Shadow and baseline Apply actions and a second
  enrolment of the same Project, definition or Workspace are refused at both
  prepare and consume; the Shadow observer stops for that row at its next
  control refresh, within about 15 seconds (the kernel refuses its evidence
  with `not_native`).
- The first pending check and the flag happen under one Project lock, so no
  marker can appear between them. If the second check still finds one, cancel
  the local preflight and say why.
- **Quiet period.** After the flag is witnessed and `research.read` has stopped
  listing updates, wait 30 seconds as one constant, on a monotonic timer,
  without holding the Project lock. A restart starts the full wait again. Then
  take the lock, repeat the pending and drift checks, and begin.
- **Drift.** Every member of the effective team must have a live session in the
  saved Workspace that runs the saved provider, model, mode and thinking.
  Refuse a member without a runtime entry, a session that does not report a
  saved setting, and a thinking choice the saved launch does not name. This is
  stricter than the dashboard.
- **Retrying a begin.** If the kernel may still hold an earlier begin, or
  already has its receipt, the retry skips the wait and the checks; the begin
  is already decided, so a later change must not block reading its result.
  This also holds after both the kernel and the plugin restarted.
- Begin is refused on a pending live update (`pendingFingerprint`/
  `pendingSettings`), a pending reload (`reloadPending`) or drifted settings.
  Pending markers are checked before the flag, after it is witnessed and again
  after the wait. Drift is checked only after the flag and after the wait,
  because before the flag it can still change. Either one found after the wait
  stops begin, and the local preflight can be cancelled.
- `confirmLiveSync` stays allowed. The composer's old-push residual is
  documented for activation in `docs/limitations.md`.
- P3-22b covers the guard-active unlink and the permanent P3-22 cases.
- Off and Shadow behaviour stays the same while no row is protected.
- Cases: a pending live update, a pending reload and each drift kind (no runtime
  entry, unreported saved setting, unnamed thinking choice) stop begin; the
  30-second quiet period, restart and lock-free wait; a retry with an earlier
  begin or receipt skips the wait and checks, including after both restarts;
  the outbox protection and resume (60 seconds or next wake); the in-progress
  send finishing before the flag; the Shadow Operator prepare/consume; the
  second enrolment; the observer stop (about 15 seconds); the refused
  `team_send_message` text; `confirmLiveSync` and the protected
  `research.read`.

### D1d-3 ControlIndex CAS (Lead #2300/#2304; after D1d-2)

Source: the design note "ControlIndex CAS and worker quiescence" and slice 3.
Tests use temp directories with an injected clock and identity, never sleeps.
No wire or index-format change; the fence checkpoint keeps the phase CAS.
Worker quiescence, the rest of that design section, stays a separate
activation prerequisite.

- **Slot publication.** From the witnessed revision N, write the full
  validated next index to a protected create-only slot for N+1, bound to the
  installation and N's digest; sync the slot and its directory before
  publishing the witness. A successor may be reserved only after its
  predecessor is witnessed. A read-only preflight may refuse while a
  publication is incomplete.
- **Two real processes.** Two real OS processes (a child process or two
  CLIs), not two in-process stores, race on the same revision: exactly one
  wins. The loser reads again before it decides. An unrelated edit retries on
  the new revision and keeps both changes; an edit of the same row refuses.
  It never overwrites or blends the winner's row.
- **Crash after slot reservation before the witness.** A recovery-capable
  loader finishes publishing the winning bytes and witnesses from them; a
  read-only preflight refuses until then. Recovery neither loses nor repeats
  a revision. A crash before the slot leaves the predecessor authoritative.
- **Delayed publisher.** A paused publisher that resumes after a newer
  witness changes nothing: it must not replace fixed-name index/witness
  copies with an older pair. Readers resolve the latest contiguous
  authoritative slot and witness and enforce the durable floor; fixed-name
  copies, if kept, are derived views only.
- **Bootstrap.** Build the slot history from the current verified
  index/watermark with legacy writers stopped; an older plugin cannot write
  the index after conversion.
- **Conversion.** The first write after the upgrade converts the old
  `index.json` and `high-water.json` into slots; a read never converts.
  `index.json` then becomes a short marker that older builds reject. A crash
  at every step leaves either the old pair or a complete slot. Two new-build
  processes converting at once end with one history. An old pair that does not
  verify is not converted and stays unavailable.
- **Native guard after conversion.** The unreadable-index check looks at the
  newest slots, including one not yet witnessed. A protected row with a
  corrupt head and no fence file still refuses native changes. Accepted limit
  (#2315): when the newest slot is unreadable, no longer contains the flag
  text and no fence file exists, native changes go through; begin has not run
  and needs a readable index itself, so the native path still owns the Swarm.
- **Retry.** Only the D1d-1 row writer retries after a lost race. Every other
  caller fails with "revision changed", because its approval names a revision.
- **Commit point.** Creating the slot is the commit. If the witness write
  fails, the update reports an error and the next load finishes it.
- **Pruning.** Once a newer full checkpoint is durably witnessed, atomically
  replace older full slot payloads with small installation/revision/digest
  records at the same paths and keep the names occupied, so a delayed
  exclusive create cannot recreate a pruned revision. Retain the newest full
  slot and any unpublished successor. After an old full payload is pruned, a
  stale create still loses, and a reader resumes at the current checkpoint; a
  missing or corrupt head stays closed.
- **No caller before the CAS.** The D1d-1 row writer and any other index
  writer are wired only after this slice; until then the existing in-process
  serialization and watermark stay, and two `ControlStore` instances must not
  claim the same revision.
- **Compatibility and cost.** Control files written by the current version
  still open without a manual migration step. Off and Shadow results stay the
  same, and a host without the kernel pays nothing: no new index request,
  directory scan or file write. One small file per revision stays for good;
  the 10,000-revision read is measured and recorded (integration-dev).
- **One process.** A normal Paseo reload waits for the old process to exit and
  kills it after about 4 seconds (0.21.0 code, read not run). An invalid IPC
  message or a daemon crash is the exception. Quiescence stays a separate
  activation prerequisite in every case: a reload can kill a change partway,
  and Paseo may still carry out a call that it had already accepted.
- **Cases.** Two real OS processes from the same N (one wins, one `EEXIST`);
  the loser retries an unrelated edit and keeps both changes; the same row
  edited by both refuses; a crash between slot and witness (no lost or
  repeated revision); a delayed publisher after a newer witness changes
  nothing; bootstrap with a legacy writer present; first-write conversion with
  a crash at each step (old pair or complete slot), two converting processes
  ending with one history, and an invalid old pair that is not converted and
  stays unavailable; after conversion a corrupt head that still shows the flag
  text (or a fence file) refuses native changes, while the accepted limit lets
  native through when the text is gone and no fence exists; only the row writer
  retries after a lost race while other callers fail "revision changed"; a failed witness
  write reports and the next load finishes it; prune an old full slot, then a
  delayed exclusive create at that path loses and a reader restarts at the
  newer checkpoint; current-version control files open without a manual step;
  Off and Shadow results are unchanged and a host without the kernel makes no
  new request, scan or write; the 10,000-revision read is measured; a missing
  slot, a corrupt head and a rolled-back witness (closed, no write); a
  read-only preflight during publication (refuse, no write).

### D1 boundaries

Outside D1 and still activation prerequisites: the manual human terminal check
(real `kernel_running`, wrong-passphrase/backoff, receipt retry on a real
terminal), the live dev-daemon Off/Shadow parity and activation, and the human
approval. These need a human-granted dev-daemon slot or an explicit waiver.
D1 does not activate the public transition; every Swarm stays native/default.

## 5. Residual mapping (where each becomes observable)

| Residual | Slice | Level | Acceptance |
|---|---|---|---|
| Real-TTY passphrase prompt | **B** (partial: the slice B grant path under a pty) / **C** (full) | D | The slice B fixture proves `operator passphrase set` + `approve` through a pty with no secret leakage and no gate bypass; C proves the real prompt, the wrong-passphrase audit/backoff and nothing committed |
| ~20 MB hand-back commit memory (20,157,763-byte record bound) | **C** | U (bound) + D (peak RSS) | The measured peak is recorded and accepted by the Lead; streaming stays a follow-up if too high |
| Lease TTL (120 s, `DEFAULT_LEASE_TTL_MS`, delivery and intent) | **B** (intent) / **C** (delivery drain) | U (fake clock) + D | An intent lease lapses in B and a delivery lease in C; a reconnect never revives one; the report records the observed time |
| `capability.check` live call rate | **D** | D | The rate is recorded; the Lead decides whether 60/10 needs revisiting |
| Plugin stops its Driver before an offline downgrade | **C** | D | Quiescence is established and shown before the CLI call; an unquiesced attempt is refused |
| 10b2 e2e load sensitivity | **D** (full-suite gate; test/CI) | U | The diagnostic classifies the next occurrence (`read_timeout` vs `malformed`/EOF); no daemon item |

## 6. Evidence and verdict

- Per slice: **A** is passed on unit tests alone; **B** needs U, the temp-home
  kernel run and, if the Lead asks, opt-in D; **C** needs U and opt-in D on a
  disposable fixture; **D** needs U, the full plugin gate and opt-in D.
- Every **D** item names the daemon home, the throwaway Project, the commands,
  the observed output and the timestamps. The temp-home kernel runs with the
  explicit home and the pinned binary (Q1 A, Q2 A) and is started by the human
  (Q3 A), never by the plugin.
- Off and Shadow are re-checked on the dev daemon and must behave exactly as
  before; kernel-primary remains off unless the human activates it.
- P3-16 is Passed only when A–D meet their level, the residual table is filled
  with observed values, the Lead accepts the memory/rate figures, and the
  activation step has the human's explicit approval.
