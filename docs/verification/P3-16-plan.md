# P3-16 verification plan — the first wiring (slices A–D)

Independent plan for P3-16, the first wiring of the plugin to the kernel after
the phase-3 kernel side is complete (Lead #1764/#1772; inventory
`kernel/docs/phase3-switch-inventory.md` "First effect-gate and retention wiring
acceptance draft"; ATK-026–042 closing evidence; the proposed operations ADR
`.forge/adr/261211-040000-kernel-wiring-operations.md`). This is the verifier's
plan, not an implementation. It is aligned to the approved split (integration-dev
#1769): **A** routing, **B** one managed Reset, **C** transition/hand-back,
**D** activation and reads.

## 0. Ground rules and the operational decisions

- **Test against the ADR's recommended options**: Q1 **A** (the operator provides
  the binary; the plugin pins its SHA-256), Q2 **A** (an explicit absolute kernel
  home per Paseo daemon; refuse when unconfigured), Q3 **A** (the human starts
  `swarm-kernel serve`; the plugin only connects and shows status). A different
  human choice changes the setup steps, not the slice semantics.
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
- The plugin **never spawns `serve`** (Q3 A): a test asserts no child process is
  created and the status is read-only.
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
- Import/switch with real sessions (ATK-041) and the operator passphrase gate
  (ATK-036) on a real terminal.
- Level: **U** + opt-in **D** on a disposable fixture only.

## 4. Slice D — activation prerequisites, reads and UI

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
- The full plugin gate (tsc, the kernel-client suites, the full npm run and the
  wire check) is green on the frozen bytes.
- Level: **U** + opt-in **D**; no activation without the human's approval.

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
