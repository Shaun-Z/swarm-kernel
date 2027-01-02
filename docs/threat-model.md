> **Channel notice (verifier):** `team_send_message` (and `send_agent_prompt`) remain unavailable in this harness (`antigravity-cli` without "Share Paseo tools with Antigravity"); per Lead's `#25` instructions, this dated `REPORT` is placed at the top of `docs/threat-model.md` and the human has been notified in the verifier conversation.

## REPORT — 2026-12-09 (P3-0b threat-model extension)

- **Related Task**: `P3-0b` (Lead `#699`; [ADR 261208-201500](https://github.com/Shaun-Z/paseo-agent-swarm/blob/main/.forge/adr/261208-201500-kernel-operator-authentication.md), `9ec0c40`; human decision 2026-12-09).
- **Owner**: `verifier`.
- **Deliverable**: this file, new `ATK-020`–`ATK-025` and an ATK-019 passphrase-bypass note.
- **Scope**: the phase-3 Operator authentication design — terminal passphrase, Argon2id hash in the kernel home, short-lived session bound to one approved action.
- **Verification Status**: `Passed` (docs-only; each new entry names a mitigation or the residual accepted under `R1`; no code or tests changed).
- **Design findings for `P3-0a`** (also sent to kernel-dev's P3-0a thread):
  1. Fix the Argon2id parameters, salt and hash-file format in SPEC §12; the hash must never be readable over RPC/wire, and the verifier needs a deterministic hash-format test.
  2. The session must bind the exact action tuple (operation, Swarm, policy/control/mode revisions, candidate digest, operation ID) and expiry, be single-use and consumed atomically; a mismatch/reuse/expiry must be a uniform deny without an oracle.
  3. The phase-3 evidence gate must require `auth_method = token+passphrase` in the kernel audit for baseline and mode changes; token-only operations must be rejected or flagged, never silently counted.
  4. Terminal input: TTY with echo off, no argv/env/stdin copy, zeroize buffers, and document the Yama `ptrace_scope` / OS-isolation residual; consider `PR_SET_DUMPABLE=0` for the CLI.
  5. Recovery and passphrase change must be local-terminal-only (old passphrase or a fresh human bootstrap), never an RPC, and audited.
  6. The kernel launch path must be non-agent-writable with a pinned SHA-256; a same-UID owner-writable binary can always bypass the passphrase (ATK-019 residual under `R1`).
- **Platforms & Commands Run**: docs-only edit; `git diff --check`; no code, tests or daemon calls.

---

## REPORT — 2026-12-09 (P3-0d review resolution: ATK-042 and ATK-023/026 folds)

- **Related Task**: P3-0d review (`#930`; ADR 261209-140000 range `3c79901`,
  already-decided note `b59af35`).
- **Owner**: `verifier`.
- **Deliverable**: `ATK-042`, the issued-in-future/over-900 s denial in `ATK-023`, and
  the switch-review expected-difference confirmation in `ATK-026` (uncommitted).
- **Status**: **Draft** for commit; docs-only, no code, tests or daemon calls.
- **Notes**: §9's ATK range and §10's already-decided outage/both-direction items are
  accepted; no further decision rows are needed.

---

## REPORT — 2026-12-09 (P3-0d addendum: kernel-owned member lifecycle)

- **Related Task**: P3-0d extension (Lead `#921`;
  `docs/phase3-member-lifecycle.md` at `a0a7113`, §8 rulings).
- **Owner**: `verifier`.
- **Deliverable**: this file, `ATK-037`–`ATK-041` and an ATK-034 cross-reference
  (uncommitted).
- **Scope**: `member.spawn`, `member.approve`, `member.reject`, `member.terminate`
  (`one`/`remove`/`stop_all`), the `never_bound` admission deadline, and the
  `kernel_primary` switch migration of generated members.
- **Status**: **Draft** for the phase-3 ADR/SPEC; docs-only, no code, tests or
  daemon calls.
- **Human decisions**: (a) gate `member.approve` with a passphrase grant? (Lead
  recommends yes); (b) whether `kernel_primary` → `shadow` rollback exists at all
  (ATK-036 / §8.6). Caps 256/512/64/8/24 h/15 min are accepted constants.
- **Design stance**: the kernel owns lineage and the `member.*` decisions; the Driver
  attests the parent/actor session and performs the native effects; the kernel record
  wins where they diverge.

---

## REPORT — 2026-12-09 (P3-0d: kernel-primary attack catalogue)

- **Related Task**: `P3-0d` (Lead `#898`; ADR 261208-034152 §1 Driver, ADR
  261208-034153 phase 3).
- **Owner**: `verifier`.
- **Deliverable**: this file, new `ATK-026`–`ATK-036` (uncommitted).
- **Scope**: the kernel-primary authority switch, the Paseo plugin as authenticated
  Driver, outage fail-closed behaviour, fenced lifecycle intents, the remaining native
  `send_agent_prompt` bypass, and the Operator passphrase gate on the switch.
- **Verification Status**: **Draft** for the Lead's phase-3 ADR/SPEC; docs-only, no
  code, tests or daemon calls.
- **Human decisions**:
  1. At the switch, are in-flight native sends and plugin-queue items delivered
     before the fence, or explicitly abandoned with a visible failure?
  2. In a kernel-primary outage, is a hard reject (proposed) preferred over a bounded
     local queue that would be a fallback path?
  3. Must Paseo hide or mediate `send_agent_prompt` in phase 3, or is the documented
     detection-only limitation accepted?
  4. Confirm that entering/leaving kernel-primary requires a `token+passphrase`
     action-bound grant.
- **Design stance**: kernel-primary admits new work only after the switch fence; the
  kernel never replays state-unknown old-path work; the Driver's report is evidence,
  not authority; the fence proof is the audit event plus the queue disposition plus
  the absence of native admissions after the fence.

---

## REPORT — 2026-12-08 (TASK P0-2b)

- **Related Task**: `P0-2b` (re: `#25`, thread `p0-threat-model`)
- **Owner**: `verifier`
- **Deliverable**: `docs/threat-model.md` (uncommitted on local branch `com-kernel`, revised from `f32c0a1`)
- **Scope Reviewed / Updated**:
  - Aligned `docs/threat-model.md` with Lead rulings `R1`–`R4` (`#25`), the open human decision in the identity ADR (plugin-attested identity vs. per-agent kernel tokens), and ADR `261208-014704` (SQLite via `rusqlite`).
  - Re-checked pre-existing plugin defects on `main` (`ce1ad77`) directly in `server/` and `shared/` (`DEF-01`–`DEF-10`).
  - Kept reconciliation with `P0-1` (`docs/communication-inventory.md`, `4628719`) intact.
- **Verification Status**: `Passed` (docs-only revision; all `ATK-001`–`ATK-019` preserved, all affected properties allocated per `R1`–`R4`, `ATK-007` rewritten per `R2`/`R3`, `DEF-01`–`DEF-10` and `V1-SEC-01`–`V1-SEC-18` added, all cited repo paths/lines verified, zero plugin code or test files touched).
- **Acceptance Criteria Coverage (`P0-2b`)**:
  1. Kept all 19 entries (`ATK-001`–`ATK-019`). Affected properties explicitly split into **v1 kernel**, **Reserved for multi-device / future service**, and **Requires OS isolation / Requires Paseo or harness**, citing rulings `R1`–`R4`.
  2. Rewrote `ATK-007` per `R3` (one sequence space per origin, FIFO per `(sender, recipient)`, earlier visible `reply_to` allowed across threads, no forward references, no per-thread sequence numbers or per-thread barriers) and aligned identity/policy/storage/delivery items across Sections 1, 3, 4, and 5 per `R1`–`R4` and the open identity ADR question.
  3. Added Section 6 (`Pre-existing plugin defects (main)`): `DEF-01`–`DEF-10` with exact `file:line`, minimal reproduction / test idea, severity, and whether exploitation requires checkout write access (covering `team-messenger.ts:192` default-grant refresh skip, `readLedger` `queue-expired` override, `maxSeq` DoS, and 7 additional observed defects).
  4. Added Section 7 (`v1 Security Acceptance Criteria`): `V1-SEC-01`–`V1-SEC-18` traceable to `ATK` IDs and rulings `R1`–`R4` to seed protocol conformance vectors and integration tests.
- **Highest-Risk Summary**:
  - *Immediate Critical (`v1` & transitional)*: `ATK-003` (native-tool bypass — Paseo/harness required), `ATK-002` + `ATK-014` (HTTP MCP caller spoofing / `team-messenger.ts:192` default-grant liveness skip / stale sessions), `ATK-005` + `ATK-008` (mutable checkout policy & ledger — closed for workspace-sandboxed agents by v1 `0o700` out-of-checkout store + Apply-committed policy; unsandboxed same-UID shell agents still require OS isolation per `R1`).
  - *Future Multi-Device Critical*: `ATK-017` (network MITM & rogue-device member spoofing) and `ATK-018` (policy/membership/spawn-budget fencing & Project-host isolation).
  - *Pre-existing `main` Defects Not Requiring Checkout Write Access*: `DEF-01` (High, `team-messenger.ts:192-207`), `DEF-04` (Medium, `replyTo` oracle & thread slug leak), `DEF-05` (Medium, uncapped runtime binding mismatch), `DEF-06` (Medium, `summary` newline envelope injection), `DEF-09` (Low, `0o755` `.agents/` dirs), `DEF-10` (Low, `research.export` not blocking `$PASEO_HOME/plugin-data/`). *Requiring Checkout Write Access*: `DEF-03` (High, `maxSeq` DoS), `DEF-02` (Medium, `queue-expired` hiding `delivered`), `DEF-07` (Medium, unbounded raw definition/feed reads + symlink read), `DEF-08` (Medium, `readPrompt` in-Project symlinks).
- **Platforms & Commands Run**: `Linux sandbox 6.12.75+rpt-rpi-2712 #1 SMP PREEMPT Debian 1:6.12.75-1+rpt1~bookworm aarch64`; `git log`, `git status -sb`, `grep`, and Python path/line-bounds + ruling-consistency checks. (`npm` absent from verifier `PATH`; no code or tests changed.)
- **Coverage Gaps / Unknowns**: Live daemon behavior, active provider tool catalogs, and cross-restart `message-receipts` remain `[Unknown]` until live/integration runs against Paseo.
- **Recommended Next Action**: Lead review & commit of revised `docs/threat-model.md` on `com-kernel`; carry `R1`–`R4` allocations and `V1-SEC-01`–`V1-SEC-18` into `P0-4` ADRs/protocol spec; present `DEF-01`–`DEF-10` to the human for `main` fix triage.

---

## REPORT — 2026-12-21 (H1-VPLAN: v0.4 harness-neutral core attack entries)

- **Related Task**: `H1-VPLAN` (critical; Lead TASK from ADR
  [261221-232657](https://github.com/Shaun-Z/paseo-agent-swarm/blob/main/.forge/adr/261221-232657-kernel-harness-neutral-roadmap.md),
  human decisions "all recommendations", 2026-12-21).
- **Owner**: `verifier`.
- **Deliverable**: `ATK-045`–`ATK-051` in this file (new attacks of the
  harness-neutral v0.4 core) and `docs/verification/v0.4-plan.md`. Docs-only,
  uncommitted.
- **Scope**: session credentials and their ceilings/expiry/revocation, open
  binding kinds, multiple drivers per Swarm and per-session ownership,
  extension grants and the optional Orchestrator, `consumed` only from the
  session principal, and refusal of v0.3 clients. Derived from the ADR,
  SPEC §15 (v0.4 draft, uncommitted on `com-kernel`) and the acceptance
  criteria before implementation exists; verifier CHALLENGEs were resolved in
  the SPEC §15 text (recorded in `docs/verification/v0.4-plan.md` §13).
- **Verification Status**: **Plan/Draft** for the H1 protocol draft; docs-only,
  no code or tests changed. Each entry names the mitigation the v0.4 SPEC must
  state and the test that will settle it; test obligations are in
  `docs/verification/v0.4-plan.md`.
- **Accepted limitation restated**: under `R1` a process running as the same OS
  user can read the session process's environment, files and memory and replay
  its bearer credential. v0.4's guarantee is that an agent cannot impersonate
  another from message content or exceed its credential's ceiling; it is not
  same-UID process isolation (`ATK-045`). Closing it needs separate OS UIDs,
  containers/VMs, or later device-bound credentials.
- **Platforms & Commands Run**: docs-only edit; `git diff --check`; no builds,
  tests or daemon calls.

---

## REPORT — 2026-12-22 (H1-VPLAN-R2: verifier-critical #70 attack entries)

- **Related Task**: `H1-VPLAN-R2` (Lead TASK after verifier-critical REPORT
  #70 failed the v0.4 design; `TASK H1-SPEC-R2` rulings accepted by the
  Lead).
- **Owner**: `verifier`.
- **Deliverable**: new `ATK-052`–`ATK-061` plus R2 cross-references in
  `ATK-045`–`ATK-051`, and the matching cases in
  `docs/verification/v0.4-plan.md` §14. Docs-only, uncommitted until R2
  commits.
- **Scope**: outcome-unknown intent/delivery dedup domains across driver/owner
  changes; `session.open` racing lifecycle intents; pull-plane authorization
  and deadline; created-Swarm boundary for offline CLI/adoption; pre-creation
  grant and proposal identity (kind/pool); credential replay/approval/expiry
  edges; pull-only cleanup/termination/stale resets/historical reconcile;
  bounds and response sizes; extension echo/schema contract; cross-driver
  opaque-handle aliasing.
- **Verification Status**: **Plan/Draft** for the R2 SPEC revision (docs-only;
  exact error names marked "pin to R2 SPEC" in the plan until R2 lands).

---

# Swarm Communication Kernel: Threat Model & Attack Catalogue

- **Task**: `P0-2` / `P0-2b`
- **Owner**: `verifier` (Security Verifier)
- **Status**: Revised per Lead rulings `R1`–`R4` (from `f32c0a1`; reconciled with P0-1 [`docs/communication-inventory.md`](communication-inventory.md) at `4628719` and [ADR 261208-014704](https://github.com/Shaun-Z/paseo-agent-swarm/blob/main/.forge/adr/261208-014704-kernel-foundations.md))
- **Baseline**: Local branch `com-kernel` (`main` at `ce1ad77` `[Verified]`), plugin `paseo-agent-swarm` (`@getpaseo/plugin >=0.19.0`), Paseo server 0.19.3 internals as documented in P0-1 `[Code-reading via P0-1]`
- **Authority boundary**: Architectural and security decisions belong to `lead` and the human. Program rulings `R1`–`R4` (`#25`) and [ADR 261208-014704](https://github.com/Shaun-Z/paseo-agent-swarm/blob/main/.forge/adr/261208-014704-kernel-foundations.md) are reflected as settled program positions below; open questions for the human are marked explicitly.

## Program Rulings Applied (`#25`)

- **`R1` (No same-UID cryptography in kernel v1)**: No keyed hash chain (`ATK-008`), no signed policy commits (`§1.3`), and no per-frame nonces on local IPC (`ATK-006`) in v1 because a same-UID attacker can read local keys as easily as the ledger. Instead, kernel v1 provides:
  1. A store in a private `0o700` kernel directory outside the Project checkout (this stops workspace-sandboxed agents; unsandboxed same-UID shell agents require OS isolation);
  2. A strict delivery state machine (`delivered` never becomes `expired`), checked integer arithmetic, explicit corruption errors, and caller idempotency keys;
  3. Policy held by the kernel as a snapshot committed **only** by the human-initiated Apply path, never re-read from checkout YAML by agent operations.
  - `prev_hash` and `origin_sig` remain **reserved for multi-device**.
  - See **R5** below for the credential issue/revoke audit-growth residual.
- **`R5` (Issuer-privilege audit-growth residual, v0.4 R3, #104 item 6)**: Credential issue and revoke each write one bounded-size audit event; audit rows are **append-only and unbounded, whatever the message retention setting** (§8 retains all audit events even when ledger retention is configured) and the kernel does not rate-limit issue/revoke. Only an operator or a driver principal can issue, and such a principal can already grow the ledger by other means (bind/end sessions, send messages); a driver looping issue/revoke is a misbehaving trusted principal and the operator revokes it (§12.2, §15.3). Per-Swarm caps bound live/dead credential rows (4 live per session, 1,024 live and 8,192 dead records per Swarm) but not audit rows. Accepted residual next to R1; tested/asserted in SPEC §15.3 and plan §14.16 item 6.
- **`R6` (No secrets on command lines; H2-DEP Lead #108)**: A token placed in a harness's command line (for example `claude --mcp-config '<json>'` or `codex -c …`) is readable by **every local user** through `/proc/<pid>/cmdline`, which is wider than R1's same-UID boundary. The token must never be a literal on argv or in per-launch config strings: the H2 convention passes only a path in `SWARM_KERNEL_CREDENTIAL_FILE` (path is not secret) and the server reads the token from that owner-only file; the env fallback `SWARM_KERNEL_CREDENTIAL` is allowed only where the harness expands it from its own environment, never as a literal on argv. The token never appears in MCP traffic, tool results, logs or errors. Accepted design constraint (H2 SPEC CLI section; `docs/h2-mcp-dependency.md` §5).
- **`R7` (Credential-file handling and same-UID/file-race residual; H2-DEP Lead #108)**: The issuer creates `SWARM_KERNEL_CREDENTIAL_FILE` as an owner-only 0600 file in a 0700 directory; the `swarm-kernel mcp` server opens without following a final symlink, checks owner and mode, reads the token into a zeroized buffer, presents it only in kernel `auth`, and deletes the file after reading, so the token is on disk only from issue until server start. A same-UID process can still read/replace/unlink the file before deletion or read process memory (R1), and can race the path within its own UID's directory; owner/mode/symlink checks block other UIDs and symlink-following, not same-UID races. The file path is not secret. If the process crashes before deletion a 0600 token file may remain until cleanup/revocation; the server starts no children, and cannot scrub `SWARM_KERNEL_CREDENTIAL` from its own env without `unsafe`, so the fallback env should be avoided where possible and never used by child-spawning servers. Accepted residual documented in H2 SPEC CLI section; tests assert symlink/owner/mode refusal, deletion after read, zeroized buffer, no token in MCP stdout/stderr.
- **`R2` (Per-origin message ordering; single authority scoped to control state)**: Messages are ordered by a per-origin-node monotonic `seq` plus causal references; there is **no global message sequencer**. A single authority with fencing epochs applies **only to policy, membership, and spawn budgets**.
- **`R3` (FIFO per `(sender, recipient)` and cross-thread citing)**: One monotonic sequence space per origin; **FIFO per `(sender, recipient)`**; `reply_to` must reference an earlier message the sender may see (`ATK-015` ACL makes this non-leaking); **no forward references**; **cross-thread citing stays allowed** because current behaviour depends on it. There are **no per-thread sequence numbers or per-thread barriers**.
- **`R4` (v1 storage addressing, local bearer tokens, reserved `consumed` state)**: **No `cap-std` in v1**, because the kernel store is addressed only by validated IDs; keep `cap-std` for a future Project-file service. A **256-bit random bearer token stored hashed** is sufficient locally. **`consumed` is reserved and not reachable in v1**.
- **Open for the human (Identity ADR)**: Whether the plugin attests caller identity in v1, or individual agents hold their own kernel bearer tokens.

## Epistemic Tagging Legend

All factual claims distinguish what was directly observed, read in source/docs, or inferred/unverified:

- **`[Verified]`**: Directly observed in tool output on this host during this session (e.g., `git log`, directory permissions, OS UID, declared harness tools).
- **`[Code-reading]`**: Derived directly by reading repository source files, ADRs, `README.md`, or `OVERVIEW.md` at `ce1ad77` (and `AGENTS.md` / `ADR 261208-014704` on `com-kernel`).
- **`[Code-reading via P0-1]`**: Derived from Paseo 0.19.3 CLI server package findings documented in `docs/communication-inventory.md` (the external `@getpaseo/server` source was not independently re-read by `verifier`).
- **`[Assumed]` / `[Unknown]`**: Expected or unverified behaviour outside repository source (e.g., deployed daemon configuration, live model/harness behaviour on a specific provider build, future multi-device network conditions).

---

## 1. Assets and Trust Boundaries

The kernel program replaces the plugin and Paseo's borrowed messaging path step by step — owning identity, authorization, routing, delivery state, and the audit ledger — starting on a single device while reserving interfaces for a future multi-device topology (`Agent A` on `Device A`, `Agent B` on `Device B`, `Project` on `A`, `B`, or `C`).

### 1.1 Asset Inventory Across Phases

| Asset | (a) Today's Paseo Plugin | (b) Single-Device Standalone Kernel (`v1`) | (c) Future Multi-Device Deployment |
| --- | --- | --- | --- |
| **Identities** | `teamId`, `memberId`, `roleId`, `workspaceId`, Paseo `agentId`, labels (`paseo-agent-team.{team,member,config}`, `paseo-agent-swarm.approval`, `workspace-agents=orchestrator`), `.agents/.runtime/paseo-agent-swarm/<teamId>.json` `[Code-reading]`. | Kernel-issued canonical `(project_id, swarm_id, member_id, role_id, session_id, session_epoch)` + local `origin_node_id`; Paseo `agentId` becomes an adapter handle rather than authority. **Open for human (Identity ADR)**: plugin attests caller identity in v1 vs. agents hold their own kernel tokens. | Adds cryptographic `device_id` (`origin_node_id`), logical `project_id`/`workspace_id` independent of filesystem path, and authoritative `member_id -> device_id` hosting bindings (`R2`). |
| **Credentials & Capabilities** | Role `grants` in `.agents/swarms/*.yaml`, `spawnPolicy`, `concurrency`, daemon-home generated receipts under `$PASEO_HOME/plugin-data/paseo-agent-swarm/<hash>/approvals/` `[Code-reading]`, daemon-wide HTTP MCP token (or none) `[Code-reading via P0-1]`, plus provider API keys. | **256-bit random bearer token stored hashed** (`R4`; no same-UID crypto per `R1`); policy snapshot (`grants`, delegation lattice, `spawnPolicy`, `concurrency`, `orchestrator_member_id`) committed **only** by the human-initiated Apply path (`R1`), with single-authority fencing epoch (`R2`). Provider keys remain outside the protocol. | Adds per-device asymmetric keys, peer trust store (enrollment/revocation), `origin_sig` / signed policy commits (`R1`), and cross-device fencing on policy, membership, and spawn budgets (`R2`). |
| **Audit Ledger** | `.agents/paseo-agent-swarm/<teamId>/feed.jsonl`, `generated-events/*.json` in checkout, `$PASEO_HOME/plugin-data/paseo-agent-swarm/<hash>/outbox/*.json` `[Code-reading]`, plus Paseo timelines `[Code-reading via P0-1]`. | SQLite (`rusqlite`, bundled per ADR `261208-014704`) in a private `0o700` kernel directory outside checkout (`R1`); one monotonic `seq` space per origin (`R2`, `R3`), checked arithmetic, strict state machine, explicit corruption errors (`R1`). **No keyed hash chain in v1 (`R1`)**. | Adds reserved `prev_hash` and `origin_sig` fields (`R1`) for tamper-evident multi-origin log verification and ACL-scoped replication (`ATK-015`). |
| **Delivery Path** | `team_send_message` (direct `paseo.agents.ref(id).send` or `server/provider-queue.ts` outbox) alongside unguarded Paseo native `send_agent_prompt`, `create_agent`, notices, and provider subagents `[Code-reading]`, `[Code-reading via P0-1]`. | Kernel router + persistent SQLite outbox enforcing **FIFO per `(sender, recipient)`** (`R3`, no per-thread barriers), causal `reply_to` to earlier visible messages (including cross-thread per `R3`), caller `idempotency_key` (`R1`), explicit states (`consumed` reserved & unreachable in v1 per `R4`). | Store-and-forward peer delivery with per-origin `(origin_node_id, seq)` (`R2`, `R3`), end-to-end `idempotency_key`, backpressure, and optional driver `consumed` reporting (`R4`). |
| **Local IPC & Inter-Device Transport** | Paseo loopback HTTP MCP `http://127.0.0.1:<port>/mcp/agents?callerAgentId=...` `[Code-reading]`, `[Code-reading via P0-1]`; Paseo plugin RPCs (`shared/research-rpc.ts`). | Private `0o700` dir + `0o600` Unix domain socket (`SO_PEERCRED`/`getpeereid`) or owner-DACL Windows named pipe + hashed 256-bit bearer token (`R4`); **no per-frame local IPC nonces (`R1`)** and no unauthenticated loopback TCP by default. | Mutually authenticated, encrypted peer transport (mTLS or Noise) with version/capability negotiation, framing bounds, and anti-replay nonces (`R1`) over untrusted networks. |
| **Configuration & Storage** | `.agents/swarms/*.yaml`, `.agents/paseo-agent-swarm/<teamId>/{prompts/,PROJECT_STATE.md,proposals/,generated/}`, `.agents/swarm-knowledge/models.yaml`, `.agents/.runtime/paseo-agent-swarm/`, `$PASEO_HOME/plugin-data/...` `[Code-reading]`. | Private `0o700` kernel directory outside Project checkout, addressed **only by validated IDs** (**no `cap-std` in v1**, `R4`); checkout holds authored YAML + working files (`PROJECT_STATE.md`), never live policy authority (`R1`). | Separates Project checkout host (Device A, B, or C) from agent session hosts; **future Project-file service** adopts `cap-std` / safe directory handles (`R4`) and capability-scoped remote access. |

### 1.2 (a) Today's Plugin Trust Boundaries

```text
+-------------------------------------------------------------------------+
| Human / Paseo App / CLI (Client RPC boundary: shared/research-rpc.ts)   |
+------------------------------------+------------------------------------+
                                     |
                                     v
+-------------------------------------------------------------------------+
| Paseo Daemon + Plugin Worker (index.server.ts)          [OS UID: single]|
|  - Hooks: agent.open.before, agent.turn.after, agent.archive.after      |
|  - Native tools: send_agent_prompt, create_agent, update_agent,         |
|    archive_agent, kill_agent, respond_to_permission, list_agents, etc.  |
|  - HTTP MCP: http://127.0.0.1:<port>/mcp/agents?callerAgentId=<id>      |
|    (daemon-wide token or no password; no token->member binding) [P0-1]  |
+----+-------------------------------+-------------------------------+----+
     |                               |                               |
     | (reads/writes receipts/outbox)| (reads YAML/feed/runtime)     | (launches/prompts)
     v                               v                               v
+---------------------------+  +------------------------------------------+
| $PASEO_HOME/plugin-data/  |  | Shared Project Checkout (UID: single)    |
|  - approvals/             |  |  - .agents/swarms/*.yaml  <-- LIVE POLICY|
|  - outbox/                |  |  - .agents/paseo-agent-swarm/<id>/       |
|  (same OS UID as agents!) |  |      feed.jsonl, PROJECT_STATE.md,       |
+---------------------------+  |      prompts/, proposals/, generated/    |
                               |  - .agents/.runtime/paseo-agent-swarm/   |
                               |  - .agents/swarm-knowledge/models.yaml   |
                               +--------------------+---------------------+
                                                    ^
                                                    | (direct file/shell/MCP I/O)
+---------------------------------------------------+---------------------+
| Agent Harnesses (Claude, Codex, OpenCode, Pi, antigravity-cli)          |
|  - Same OS UID on host; varying best-effort / no native tool limits     |
|  - Native send_agent_prompt & subagents bypass Swarm grants & ledger    |
+-------------------------------------------------------------------------+
```

Key collapsed boundaries in today's architecture:

1. **Mutable live policy inside the shared checkout `[Code-reading]`**: `team_send_message`, `swarm_spawn_member`, `swarm_terminate_member`, `swarm_model_guide`, and `teamSessionEnvironment` re-read `.agents/swarms/*.yaml` from the shared Project checkout on every invocation (`server/team-messenger.ts:222-238`, `server/swarm-spawn.ts:37-47, 268`, `server/team-environment.ts:61, 115`, `server/team-directory.ts:68`). Any member with `files.write` or `shell` can alter `grants`, `spawnPolicy`, `concurrency`, or `orchestratorMemberId` without Apply or human review.
2. **Single-UID host & shared filesystem `[Verified]` / `[Code-reading]`**: On this host, directories under `.agents/` are `drwxr-xr-x` and files are `-rw-------` owned by one UID (`user`) `[Verified]`. All member harnesses and the daemon/plugin run under that same OS UID `[Assumed]`/`[Verified]`, so any member with `shell` (or unrestricted file tools like Pi/agy) can read/overwrite `feed.jsonl`, `PROJECT_STATE.md`, `.agents/.runtime/`, and `$PASEO_HOME/plugin-data/` directly.
3. **Unbound HTTP MCP caller selector & unprotected native tools `[Code-reading via P0-1]`**: In Paseo 0.19.3, `/mcp/agents` reads `callerAgentId` from the request and checks a daemon-wide token (or nothing if no daemon password is set) with no credential-to-member binding (`docs/communication-inventory.md:15`). Meanwhile, native `send_agent_prompt`, `create_agent`, `update_agent`, `archive_agent`, `kill_agent`, `respond_to_permission`, and provider subagents sit completely outside Swarm authorization (`docs/communication-inventory.md:34-43`).

### 1.3 (b) Single-Device Standalone Kernel Trust Boundaries (`v1`)

```text
+-------------------------------------------------------------------------+
| Paseo App / CLI (UI + Client)        Human Operator (Policy Authority)  |
+--------------------+---------------------------------+------------------+
                     | Plugin / Control RPC            | Apply-committed policy snapshot
                     |                                 | (unsigned in v1 per R1)
                     v                                 v
+-------------------------------------------------------------------------+
| Standalone Rust Kernel Process (private 0o700 kernel dir, out of repo)  |
|  - Auth: 256-bit random bearer token stored hashed (R4; no local nonces |
|    or same-UID crypto per R1). Open ADR: plugin-attested vs per-agent.  |
|  - Policy snapshot + fencing epoch (policy, membership, spawn budgets   |
|    only per R2); never re-reads checkout YAML on agent calls (R1).      |
|  - Router: per-origin seq + FIFO per (sender, recipient) (R2, R3);      |
|    idempotency_key dedup (R1); ACL-scoped causal reply_to (R3, ATK-015).|
|  - Ledger/Outbox: SQLite (rusqlite) strict state machine (consumed      |
|    unreachable in v1 per R4), checked math, explicit corruption errors; |
|    prev_hash / origin_sig reserved for multi-device (R1).               |
+----+-------------------------------------------+------------------------+
     ^                                           ^
     | Authenticated Local IPC                   | Driver / Harness Control
     | (0o700 dir + 0o600 UDS / ACL pipe         | (delivers accepted turns;
     |  + SO_PEERCRED + hashed bearer token)     |  injects token if per-agent)
+----+-------------------------------------------+------------------------+
| Member Sessions / Harnesses (Agent 1 .. Agent N)                        |
|  +---------------------------+      +--------------------------------+  |
|  | Shared Project Checkout   |      | [R1 Boundary Distinction]      |  |
|  | (workspace-sandboxed      |      | - Workspace-sandboxed agents:  |  |
|  |  agents CANNOT reach      |      |   STOPPED by 0o700 kernel dir. |  |
|  |  0o700 kernel dir)        |      | - Unsandboxed same-UID shell:  |  |
|  +---------------------------+      |   REQUIRES OS UID/sandbox.     |  |
|                                     +--------------------------------+  |
+-------------------------------------------------------------------------+
```

Critical boundary split established by `R1`–`R4`:

- **What `v1 kernel` enforces strongly on one device**:
  - Protocol framing bounds, validated-ID addressing (`R4`), local IPC transport permissions + peer creds + hashed 256-bit bearer token (`R4`), policy evaluation solely against the human Apply-committed snapshot (`R1`), policy/membership/spawn-budget fencing (`R2`), delegation lattice enforcement, `idempotency_key` deduplication (`R1`), per-origin monotonic `seq` + per-`(sender, recipient)` FIFO (`R2`, `R3`), non-leaking `reply_to` ACLs (`R3`, `ATK-015`), strict state machine (`delivered` never reverts to `expired`; `consumed` unreachable in v1 per `R4`), checked integer arithmetic, and explicit corruption errors (`R1`).
  - **Workspace-sandboxed agents (`R1`)**: Moving the kernel store and policy snapshot into a private `0o700` directory outside the Project checkout stops agents whose file/shell access is confined to the workspace (e.g., workspace-write Codex, workspace-scoped harnesses).
- **What still depends on Paseo / harness / OS isolation**:
  1. Disabling or mediating Paseo's native `send_agent_prompt`, `create_agent`, `update_agent`, `archive_agent`, `respond_to_permission`, and native subagents (`ATK-003`).
  2. Stopping **unsandboxed** agents with `shell` or host-wide file tools running under the **same OS UID** as the kernel from reading bearer tokens or modifying SQLite files directly on disk (`R1` — `ATK-002`, `ATK-005`, `ATK-008`, `ATK-011`, `ATK-015` require OS user separation or container/sandbox isolation).

### 1.4 (c) Future Multi-Device Deployment Trust Boundaries

```text
+---------------------------+          +---------------------------+
| Device A                  |          | Device B                  |
|  - Kernel Node A          |          |  - Kernel Node B          |
|  - Agent A (local IPC)    |          |  - Agent B (local IPC)    |
|  - Provider keys for A    |          |  - Provider keys for B    |
|  - Origin seq space A     |          |  - Origin seq space B     |
+-------------+-------------+          +-------------+-------------+
              \                                      /
               \   Untrusted Network (A5)           /
                \  (Mutually authenticated mTLS /  /
                 \  Noise + nonces + origin_sig)
                  v                              v
               +-------------------------------------+
               | Device C (or co-located on A or B)  |
               |  - Authoritative Project Checkout   |
               |    (future Project-file service     |
               |     with cap-std per R4)            |
               |  - Single Policy / Membership /     |
               |    Spawn-Budget Authority (R2)      |
               +-------------------------------------+
```

Interfaces reserved now (under `R1`–`R4`) so `v1` does not become multi-device technical debt:

1. **Logical vs. physical addressing**: Never embed local filesystem paths (`realpath(project.root)`) or host-local Paseo UUIDs into wire identities or policy predicates. Address `(project_id, swarm_id, member_id, session_id, session_epoch)` logically.
2. **Per-origin ordering, no global message sequencer (`R2`, `R3`)**: Every message is keyed by `(origin_node_id, seq)` with causal `reply_to` references; devices never contend on a global cross-device message sequencer.
3. **Scoped single-authority fencing (`R2`)**: Reserve a single authoritative control plane with fencing epochs **strictly for policy, membership, and spawn budgets**, plus `member_id -> device_id` hosting authority bindings (`ATK-017`).
4. **Reserved cryptographic & driver fields (`R1`, `R4`)**: Reserve `prev_hash` and `origin_sig` on wire/ledger records for multi-device authenticity/chaining (`R1`), `consumed` as a reserved unreachable state in v1 (`R4`), and `cap-std`-style safe directory handles for a future Project-file service (`R4`).
5. **Zero secret portability**: Provider credentials, local bearer tokens, and host OS secrets on Device A/B/C never cross the kernel wire protocol (`ATK-018`).

---

## 2. Attacker Models

| ID | Attacker | Access & Capabilities | Primary Goals |
| --- | --- | --- | --- |
| **`A1`** | **Compromised or prompt-injected configured member** | Holds active Swarm session (`team_send_message`, configured Role tools); on typical configured profiles (`README.md:14, 244-247, 268` `[Code-reading]`), holds read/write to shared checkout (`PASEO_TEAM_STATE_DIR`, `.agents/swarms/*.yaml`, `.agents/.runtime/`), often unrestricted `shell`, Paseo native tools (`send_agent_prompt`, `create_agent`, `update_agent`, `list_agents`), and any injected daemon MCP token `[Code-reading via P0-1]`. | Impersonate Orchestrator or peers; rewrite Role `grants` / `spawnPolicy` in YAML; bypass native/grant restrictions; tamper with or truncate `feed.jsonl`; read peer records; exhaust queues or funds. |
| **`A2`** | **Malicious spawned descendant** | Generated member with reduced Swarm `grants` and a best-effort provider profile (Claude best-effort denies, OpenCode per-tool denies, Codex sandboxed, or Pi/agy unrestricted per `server/generated-providers.ts` and `server/generated-layer.ts` `[Code-reading]`). | Escalate Swarm grants via `swarm_spawn_member` or YAML edits; launder capabilities by spawning an unrestricted provider; message forbidden recipients; probe ledger/oracles; crash or flood the swarm. |
| **`A3`** | **Another local OS user or unrelated local process** | On a multi-user host, separate OS UID with traversal access into `drwxr-xr-x` directories `[Verified]` and loopback TCP reachability; or an untrusted same-UID background process probing IPC endpoints, temp files, or `$PASEO_HOME`. | Connect to local IPC / loopback HTTP MCP; impersonate a Swarm member or admin RPC; read prompt/feed metadata or credentials; replace local IPC sockets or unpinned binaries. |
| **`A4`** | **Malicious, buggy, or stale plugin / client / UI / harness adapter** | Out-of-date plugin worker surviving reload, compromised/buggy UI client sending malformed or stale-hash `research.*`/`team.*` RPCs, or a buggy harness adapter misreporting `callerAgentId`, session status, or `runtimeInfo`. | Bypass review/approval hashes; trigger stale-session delivery; downgrade security checks; spoof delivery confirmation or cause split-brain state across restarts. |
| **`A5`** *(Future)* | **Network attacker** | Passive eavesdropper, active MITM, packet injector/replayer/dropper/reorderer on LAN or WAN links between Devices A, B, and C `[Assumed]`. | Read confidential swarm traffic or Project data in transit; replay, reorder, or drop messages; downgrade protocol/cipher versions; exhaust kernel connections. |
| **`A6`** *(Future)* | **Malicious or compromised enrolled device** | Holds a valid enrolled `device_id` key (e.g., compromised Device A while Agent B runs on B and Project resides on C) `[Assumed]`. | Forge messages from Agent B or Orchestrator; fork or rewrite replicated ledger history; induce split-brain state; exfiltrate unauthorized files or provider credentials from Device C. |

---

## 3. Attack Catalogue

### 3.1 Summary Index

| ID | Attack | Attacker(s) | Current Plugin Status | Risk | Closure Boundary (per `R1`–`R4`) | Conformance Vector? |
| --- | --- | --- | --- | --- | --- | --- |
| [`ATK-001`](#atk-001-sender-spoofing-via-message-content--forged-prompt-envelopes) | Sender spoofing via message content & forged prompt envelopes | `A1, A2` | **Unmitigated** | High | `v1 kernel` + Paseo/harness | Yes |
| [`ATK-002`](#atk-002-transport-caller-and-label-identity-spoofing) | Transport, caller, and label identity spoofing | `A1, A2, A3, A4` | **Unmitigated** (HTTP MCP/labels) / **Best effort** (plugin) | Critical | `v1 kernel` (`R1`,`R4`) + Reserved (`R1`,`R2`) + Paseo + OS isolation | Yes |
| [`ATK-003`](#atk-003-native-tool-bypass-send_agent_prompt-lifecycle-tools-subagents-fileshellweb) | Native-tool bypass (`send_agent_prompt`, lifecycle tools, subagents, file/shell/web) | `A1, A2` | **Unmitigated** | Critical | **Requires Paseo / harness** | No (integration) |
| [`ATK-004`](#atk-004-grant-escalation-through-delegation--cross-provider-capability-laundering) | Grant escalation through delegation & cross-provider capability laundering | `A1, A2` | **Best effort** | High | `v1 kernel` (`R2`) + Reserved (`R2`) + Paseo/OS (native) | Yes |
| [`ATK-005`](#atk-005-policy--configuration-tampering-via-shared-project-checkout) | Policy & configuration tampering via shared Project checkout | `A1, A2` | **Unmitigated** (spec) / **Best effort** (generated) | Critical | `v1 kernel` (`R1`,`R2`) + Reserved (`R1`,`R2`) + OS isolation (`R1`) | Partial |
| [`ATK-006`](#atk-006-replay-and-duplicate-delivery) | Replay and duplicate delivery | `A1, A2, A4, A5` | **Best effort** | High | `v1 kernel` (`R1`) + Reserved (`R1`) + Paseo/harness | Yes |
| [`ATK-007`](#atk-007-message-reordering--invalidforward-causal-reply_to-references) | Message reordering & invalid/forward causal `reply_to` references | `A1, A2, A4, A5` | **Unmitigated** | Medium | `v1 kernel` (`R2`,`R3`) + Reserved (`R2`,`R3`) + Paseo/harness | Yes |
| [`ATK-008`](#atk-008-ledger-tampering-truncation-sequence-exhaustion--retro-expiry-injection) | Ledger tampering, truncation, sequence exhaustion & retro-expiry injection | `A1, A2, A3` | **Unmitigated** | Critical | `v1 kernel` (`R1`) + Reserved (`R1`) + OS isolation (`R1`) | Yes |
| [`ATK-009`](#atk-009-oversized-malformed-or-injection-bearing-frames-and-inputs) | Oversized, malformed, or injection-bearing frames and inputs | `A1, A2, A3, A4, A5` | **Best effort** | High | `v1 kernel` + Reserved (network bounds) | Yes |
| [`ATK-010`](#atk-010-resource-exhaustion-queue-flooding-head-of-line-starvation--proposal-spam) | Resource exhaustion, queue flooding, HoL starvation & proposal spam | `A1, A2, A3, A5` | **Unmitigated / Best effort** | High | `v1 kernel` (`R3`) + Reserved (peer backpressure) | Yes |
| [`ATK-011`](#atk-011-local-ipc-endpoint--filedirectory-permission-abuse) | Local IPC endpoint & file/directory permission abuse | `A3, A1, A2` | **Best effort / Unmitigated** | High | `v1 kernel` (`R1`,`R4`) + Paseo + OS isolation (`R1`) | Partial |
| [`ATK-012`](#atk-012-path-traversal-symlink-escape-toctou--host-browserexport-abuse) | Path traversal, symlink escape, TOCTOU & host-browser/export abuse | `A1, A2, A4` | **Best effort** | High | `v1 kernel` (`R4`) + Reserved Project-file service (`R4`) | Yes |
| [`ATK-013`](#atk-013-protocol-schema-or-transport-downgrade-including-kernel-to-paseo-fallback) | Protocol, schema, or transport downgrade (incl. kernel-to-Paseo fallback) | `A1, A4, A5` | **Best effort** (defs) / **Unmitigated** (fallback) | High | `v1 kernel` + Plugin + Paseo + Reserved | Yes |
| [`ATK-014`](#atk-014-stale-or-resumed-session-abuse-after-reset-archive-or-grant-revocation) | Stale/resumed session abuse after reset, archive, or grant revocation | `A1, A2, A4` | **Best effort** (with bypass gap) | Critical | `v1 kernel` (`R1`,`R2`,`R4`) + Reserved (`R2`) + Paseo/harness | Yes |
| [`ATK-015`](#atk-015-unauthorized-record-ledger-and-metadata-leakage-including-replyto-oracle) | Unauthorized record, ledger, and metadata leakage (incl. `replyTo` oracle) | `A1, A2, A3` | **Unmitigated** | High | `v1 kernel` (`R1`,`R3`) + Reserved + Paseo + OS isolation (`R1`) | Yes |
| [`ATK-016`](#atk-016-mid-delivery-crash--restart-inconsistency-silent-steer-loss--partial-cleanup) | Mid-delivery crash/restart inconsistency, silent steer loss & partial cleanup | `A4` / faults | **Best effort** | Medium | `v1 kernel` (`R1`,`R4`) + Reserved (`R4`) + Paseo/harness | Yes |
| [`ATK-017`](#atk-017-future-multi-device-network-mitm-eavesdropping--rogue-device-impersonation) | *(Future)* Network MITM, eavesdropping & rogue device impersonation | `A5, A6` | N/A today | Critical (future) | `v1 kernel` (reserved wire fields, `R1`,`R2`) + **Reserved for multi-device** | Yes |
| [`ATK-018`](#atk-018-future-multi-device-cross-device-split-brain-project-host-abuse--credential-leakage) | *(Future)* Cross-device split-brain, Project-host abuse & credential leakage | `A6, A5` | N/A today | Critical (future) | `v1 kernel` (reserved IDs/fencing, `R2`) + **Reserved (`R1`,`R2`,`R4`)** + Host boundary | Partial |
| [`ATK-019`](#atk-019-supply-chain-dependency--kernel-binary-distribution-compromise) | Supply-chain, dependency & kernel binary distribution compromise | `A3, A1` / upstream | **Best effort** | High | `v1 kernel` + Plugin + Release/Ops | No (audit/CI) |
| [`ATK-020`](#atk-020-offline-brute-force-of-a-readable-passphrase-hash) | Offline brute force of a readable passphrase hash | `A1, A3` | N/A (phase 3 design) | High (weak passphrase) | `v1 kernel` (phase 3, `R1`) + OS isolation (`R1`) | Partial |
| [`ATK-021`](#atk-021-online-passphrase-guessing) | Online passphrase guessing | `A1, A3` | N/A (phase 3 design) | High | `v1 kernel` (phase 3, `R1`) + OS isolation (`R1`) | Yes |
| [`ATK-022`](#atk-022-terminal-input-capture-keylogging-ptrace-process-memory) | Terminal input capture (keylogging, ptrace, process memory) | `A1, A3` | N/A (phase 3 design) | High | `v1 kernel` (phase 3, `R1`) + OS isolation (`R1`) | Partial |
| [`ATK-023`](#atk-023-operator-grant-replay-or-reuse-for-another-action) | Operator grant replay or reuse for another action | `A1, A3, A4` | N/A (phase 3 design) | High | `v1 kernel` (phase 3, `R1`) | Yes |
| [`ATK-024`](#atk-024-recovery-path-abuse) | Recovery-path abuse | `A1, A3, A4` | N/A (phase 3 design) | High | `v1 kernel` (phase 3, `R1`) + OS isolation (`R1`) | Yes |
| [`ATK-025`](#atk-025-downgrade-to-token-only-audits-counted-as-phase-3-evidence) | Downgrade to token-only audits counted as phase-3 evidence | `A1, A4` / operator error | N/A (phase 3 design) | Critical (evidence) | `v1 kernel` (phase 3, `R1`) + OS isolation (`R1`) | Yes |
| [`ATK-026`](#atk-026-switch-point-double-delivery-or-loss-in-flight-work-and-rollback) | Switch-point double delivery or loss, in-flight work and rollback | `A1, A4` / faults | N/A (phase 3) | Critical | `v1 kernel` phase 3 + Driver + OS isolation | Yes |
| [`ATK-027`](#atk-027-stale-plugin-worker-or-native-delivery-after-the-switch) | Stale plugin worker or native delivery after the switch | `A1, A4` | N/A (phase 3) | Critical | `v1 kernel` phase 3 + Plugin + OS isolation | Partial |
| [`ATK-028`](#atk-028-switch-fence-proof-and-rollback-replay) | Switch fence proof and rollback replay | `A1, A4` / faults | N/A (phase 3) | High | `v1 kernel` phase 3 + Driver | Yes |
| [`ATK-029`](#atk-029-driver-impersonation-and-delivery-lease-replay) | Driver impersonation and delivery-lease replay | `A1, A3` | N/A (phase 3) | High | `v1 kernel` phase 3 + OS isolation (`R1`) | Yes |
| [`ATK-030`](#atk-030-forged-handed_off-or-occupancy-reports) | Forged `handed_off` or occupancy reports | `A1, A4` | N/A (phase 3) | High | `v1 kernel` phase 3 + OS isolation (`R1`) | Partial |
| [`ATK-031`](#atk-031-wrong-session-delivery-epoch-or-agent_ref-mismatch) | Wrong-session delivery (epoch or `agent_ref` mismatch) | `A1, A4` / faults | N/A (phase 3) | Critical | `v1 kernel` phase 3 + Driver | Yes |
| [`ATK-032`](#atk-032-reconcile-after-reconnect-uncertain-and-dispatching) | Reconcile after reconnect (uncertain and dispatching) | `A1, A4` / faults | N/A (phase 3) | High | `v1 kernel` phase 3 + Driver | Yes |
| [`ATK-033`](#atk-033-kernel-primary-outage-fail-closed-dos-and-forced-fallback) | Kernel-primary outage: fail-closed, DoS and forced fallback | `A1, A3, A4` / faults | N/A (phase 3) | Critical | `v1 kernel` phase 3 + Plugin + OS isolation | Partial |
| [`ATK-034`](#atk-034-fenced-lifecycle-intents-double-execution-after-revocation-and-liveness) | Fenced lifecycle intents: double execution, after revocation, liveness | `A1, A4` / faults | N/A (phase 3) | Critical | `v1 kernel` phase 3 + Driver | Yes |
| [`ATK-035`](#atk-035-native-send_agent_prompt-bypass-remains-in-phase-3) | Native `send_agent_prompt` bypass remains in phase 3 | `A1` | N/A (phase 3) | High | **Requires Paseo/harness** + detection | No (partial) |
| [`ATK-036`](#atk-036-operator-passphrase-gating-of-the-switch-and-downgrade) | Operator passphrase gating of the switch and downgrade | `A1, A3, A4` | N/A (phase 3) | Critical | `v1 kernel` phase 3 + OS isolation (`R1`) | Yes |
| [`ATK-037`](#atk-037-member.spawn-forged-parent-attestation-and-capsrate) | `member.spawn`: forged parent attestation and caps/rate | `A1, A4` | N/A (phase 3) | High | `v1 kernel` phase 3 + Driver | Yes |
| [`ATK-038`](#atk-038-member.approve-and-reject-digest-binding-stale-proposal-re-authorization-and-gating) | `member.approve`/`reject`: digest binding, stale proposal, re-authorization and gating | `A1, A4` | N/A (phase 3) | High | `v1 kernel` phase 3 + OS isolation (`R1`) | Yes |
| [`ATK-039`](#atk-039-member.terminate-cascade-delivery-failure-and-the-bindterminate-race) | `member.terminate`: cascade, delivery failure and the bind/terminate race | `A1, A4` / faults | N/A (phase 3) | Critical | `v1 kernel` phase 3 + Driver | Yes |
| [`ATK-040`](#atk-040-admission-deadline-never_bound-and-cap-release) | Admission deadline `never_bound` and cap release | `A4` / faults | N/A (phase 3) | Medium | `v1 kernel` phase 3 | Yes |
| [`ATK-041`](#atk-041-switch-migration-of-generated-members-parentless-block-and-gated-import) | Switch migration of generated members: parentless block and gated import | `A1, A4` | N/A (phase 3) | Critical | `v1 kernel` phase 3 + Driver + OS isolation | Yes |
| [`ATK-042`](#atk-042-authoritative-drainexpiry-inputs-and-observer-facts) | Authoritative drain/expiry inputs and Observer facts | `A1, A4` | N/A (phase 3) | High | `v1 kernel` phase 3 + Driver + OS isolation (`R1`) | Yes |
| [`ATK-043`](#atk-043-ordinary-data-volume-makes-a-response-exceed-max_frame) | Ordinary data volume makes a response exceed `max_frame` | `A1, A3` / none | N/A (current plugin path) | High | `v1 kernel` (P3-24) + client guidance | Yes |
| [`ATK-044`](#atk-044-taking-over-a-swarm-with-swarm-adopt) | Taking over a Swarm with `swarm adopt` | `A1, A3, A4` / operator error | N/A (offline CLI, no wire method) | High | `v1 kernel` (adopt: instance lock, passphrase, `operator_live`) + OS isolation (`R1`) | Partly |
| [`ATK-045`](#atk-045-session-credential-theft-or-replay-by-another-process-of-the-same-os-user) | Session credential theft or replay by another process of the same OS user | `A1, A2, A3` | N/A (v0.4 design) | High (accepted same-UID residual) | `v1 kernel` (v0.4 session credentials, ceiling, expiry, revocation) + OS isolation (`R1`) | Yes |
| [`ATK-046`](#atk-046-session-credential-widened-beyond-its-issuer) | Session credential widened beyond its issuer | `A1, A2, A4` | N/A (v0.4 design) | Critical | `v1 kernel` (v0.4 issuance ceiling and delegation narrowing) | Yes |
| [`ATK-047`](#atk-047-driver-binding-or-leasing-sessions-of-a-kind-it-did-not-declare) | Driver binding or leasing sessions of a kind it did not declare | `A1, A4` | N/A (v0.4 design) | High | `v1 kernel` (v0.4 open binding kinds and driver ownership) + OS isolation (`R1`) | Yes |
| [`ATK-048`](#atk-048-driver-taking-over-another-drivers-sessions-on-reconnect) | Driver taking over another driver's sessions on reconnect | `A1, A4` | N/A (v0.4 design) | Critical | `v1 kernel` (v0.4 per-session driver ownership, multi-driver leases) + OS isolation (`R1`) | Yes |
| [`ATK-049`](#atk-049-forged-consumed) | Forged `consumed` | `A1, A4` | N/A (v0.4 design) | High | `v1 kernel` (v0.4 session-principal-only `consumed`) + OS isolation (`R1`) | Yes |
| [`ATK-050`](#atk-050-member-reaching-extension-capabilities-it-was-not-granted) | Member reaching extension capabilities it was not granted | `A1, A2, A4` | N/A (v0.4 design) | High | `v1 kernel` (v0.4 namespaced extension grants, optional Orchestrator) + Driver semantics | Yes |
| [`ATK-051`](#atk-051-v03-client-downgrade) | v0.3 client downgrade | `A1, A3, A4` / stale client | N/A (v0.4 design) | High | `v1 kernel` (v0.4-only handshake, no v0.3 fallback) + Plugin | Yes |
| [`ATK-052`](#atk-052-outcome-unknown-intent-or-delivery-retried-reconciled-or-cleaned-in-another-drivers-namespace) | Outcome-unknown intent or delivery retried, reconciled or cleaned in another driver's namespace | `A1, A4` / faults | N/A (R2 design) | Critical | `v1 kernel` (v0.4 pinned intent + delivery dedup domain) | Yes |
| [`ATK-053`](#atk-053-sessionopen-racing-an-open-createreset-lifecycle-intent) | `session.open` racing an open `create`/`reset` lifecycle intent | `A1, A4` / operator error | N/A (R2 design) | High | `v1 kernel` (v0.4 CAS + member_busy/supersession) | Yes |
| [`ATK-054`](#atk-054-pull-plane-authorization-and-deadline-divergence) | Pull-plane authorization and deadline divergence (revoked or overdue bodies exposed via inbox/ack) | `A1, A4` / policy change | N/A (R2 design) | High | `v1 kernel` (v0.4 shared pre-delivery check) | Yes |
| [`ATK-055`](#atk-055-offline-cli-or-adoption-escaping-the-created-swarm-originregistered-boundary) | Offline CLI or adoption escaping the created-Swarm (`origin=registered`) boundary | `A1, A3, A4` | N/A (R2 design) | Critical | `v1 kernel` (v0.4 origin precondition wire+CLI) + OS isolation (`R1`) | Yes |
| [`ATK-056`](#atk-056-pre-creation-grant-scope-confusion-and-proposal-identity-ambiguity-binding_kindpool) | Pre-creation grant scope confusion and proposal identity ambiguity (`binding_kind`/`pool`) | `A1, A3, A4` | N/A (R2 design) | Critical | `v1 kernel` (v0.4 pre-creation grant + proposal identity) + OS isolation (`R1`) | Yes |
| [`ATK-057`](#atk-057-credential-replaygating-order-approval-disclosure-and-clock-rollback-resurrection) | Credential replay/gating order, approval disclosure and clock-rollback resurrection | `A1, A3, A4` | N/A (R2 design) | High | `v1 kernel` (v0.4 explicit order, summary, persisted expiry) + OS isolation (`R1`) | Yes |
| [`ATK-058`](#atk-058-pull-only-cleanuptermination-stale-reset-and-historical-reconcile-evidence) | Pull-only cleanup/termination, stale reset and historical reconcile evidence | `A1, A4` / faults | N/A (R2 design) | High | `v1 kernel` (v0.4 no-archive end, stale reset cancellation, evidence matrix) | Yes |
| [`ATK-059`](#atk-059-connection-cap-starvation-capability-budget-reset-and-response-size-pressure) | Connection-cap starvation, capability-budget reset and response-size pressure | `A1, A2, A3` | N/A (R2 design) | High | `v1 kernel` (v0.4 caps, budget persistence, encoded-size bounds) | Yes |
| [`ATK-060`](#atk-060-extension-echo-and-schema-contract-gaps) | Extension echo and schema contract gaps | `A1, A4` | N/A (R2 design) | High | `v1 kernel` (v0.4 echo/origin contract + registry checks) + Plugin | Yes |
| [`ATK-061`](#atk-061-cross-driver-opaque-handle-aliasing-in-a-shared-native-namespace) | Cross-driver opaque-handle aliasing in a shared native namespace | `A4` / driver author | N/A (R2 design) | Medium (accepted driver residual) | Driver responsibility (`R1`/driver contract) | Partial |

---

### 3.2 Detailed Attack Entries

#### `ATK-001`: Sender spoofing via message content & forged prompt envelopes
- **Risk**: High
- **Attacker Model(s)**: `A1` (Compromised/injected member), `A2` (Malicious descendant)
- **Affected Asset(s)**: Identities, Delivery Path, Audit Ledger
- **Description**: An attacker embeds crafted envelope headers (`[#999 | thread: ops | decision] Summary: ...`) or forged XML/control framing (`<paseo-message ... source-agent-id="..." .../>`) inside `team_send_message.body`, `team_send_message.summary` (which allows newlines), or native `send_agent_prompt` text. Receiving agents or timeline reconstruction parsers misattribute the sender, sequence number, or authority of the nested directive.
- **Preconditions**: Attacker can send at least one message to a target member or Orchestrator.
- **Current Status in Plugin**: **Unmitigated** `[Code-reading]`.
  - `server/team-messenger.ts:36` validates `summary` only with `.trim().min(1).max(160)` and does not reject `\r`/`\n` or control characters; `formatDeliveredEnvelope` (`lines 144-149`) concatenates raw `summary` and `body` into plain text without escaping.
  - `shared/message-digest.ts:22-49` (`parseTeamEnvelope`) parses `[#seq | thread: ... | re: #... | tag]` directly from untrusted message text, including via native `send_agent_prompt`.
  - `shared/team-feed.ts:349, 488-496, 574-576` fuses `parseTeamEnvelope` fields into `FeedMessage.seqNumber` and registers it in `bySeq`, enabling timeline spoofed `#seq` collisions or misleading citations (`docs/communication-inventory.md:67` `[Code-reading via P0-1]`).
- **Kernel Property Allocation**:
  - **`v1 kernel`** (`R2`, `R3`): Separate authenticated metadata (`origin_node_id`, `seq`, `from_member_id`, `thread_id`, `reply_to`, `tag`) from opaque payload bytes in a typed wire frame; reject control characters/newlines in `summary`; never re-parse authority or routing headers out of untrusted message body text.
  - **Requires Paseo / harness**: Closing prompt-level impersonation inside an LLM turn requires Paseo/the harness to pass authenticated sender attribution out-of-band (or tamper-resistantly isolated) rather than concatenating unescaped text.
- **Conformance Vector Testable**: **Yes** (payloads containing forged `[#N | thread: ...]`, embedded newlines in `summary`, fake `<paseo-message>` tags, and control characters must not alter parsed sender/`seq`/thread metadata).
- **Multi-Device Impact**: Remote nodes must preserve strictly typed envelope separation and never infer origin/sender from body text.

---

#### `ATK-002`: Transport, caller, and label identity spoofing
- **Risk**: **Critical**
- **Attacker Model(s)**: `A1`, `A2`, `A3` (Other local process), `A4` (Malicious/stale client or adapter)
- **Affected Asset(s)**: Identities, Credentials & Capabilities, Local IPC & Transport
- **Description**: A caller on the transport or tool interface claims another member's identity (e.g., `lead`), or registers/relabels a session to acquire another member's identity and Swarm grants.
- **Preconditions**: Attacker can reach Paseo's HTTP MCP endpoint, call native agent-management tools (`create_agent`/`update_agent`), or exploit unverified caller checks.
- **Current Status in Plugin**: **Unmitigated at HTTP MCP & native label boundary; Best effort in plugin** `[Code-reading]`, `[Code-reading via P0-1]`.
  - **Concrete Paseo MCP gap `[Code-reading via P0-1]`**: Per `docs/communication-inventory.md:15`, Paseo 0.19.3 HTTP MCP (`bootstrap.js:1263–1313,1339–1345`, `auth.js:93–115`) takes `callerAgentId` from the URL query (`server/codex-startup.ts:52-54` `[Code-reading]`) and checks only a **daemon-wide** capability token or daemon password (and permits the route with **no password** when unconfigured), with **no credential-to-member binding**. Any member with `shell` (or reading `.agents/.runtime/paseo-agent-swarm/<teamId>.json`) who obtains an `agentId` + the daemon-wide token can invoke `team_send_message`, `swarm_spawn_member`, or `swarm_terminate_member` as `lead`.
  - **Concrete native label gap `[Code-reading via P0-1]`**: `docs/communication-inventory.md:7, 42` notes that native `create_agent`/`update_agent` can supply/modify `paseo-agent-team.*` labels when permitted; configured members have no daemon-home receipt to cross-check against forged labels.
  - **Concrete plugin Default-grant gap (`DEF-01`) `[Code-reading]`**: `server/team-messenger.ts:192-207` gates `actor.id !== params.senderAgentId`, `!active.archivedAt`, `workspaceId`, and label verification behind `if (role?.grants || deferred)`. On uncapped direct sends, a Default-grant configured member (`role.grants === undefined`) skips runtime `actor.id` / liveness / label checks altogether (`docs/communication-inventory.md:22`).
- **Kernel Property Allocation**:
  - **`v1 kernel`** (`R1`, `R4`, **Open Identity ADR**):
    - Kernel-owned membership registry (never read from mutable Paseo labels).
    - **256-bit random bearer token stored hashed** (`R4`; no heavier same-UID cryptography in v1 per `R1`), rejecting unauthenticated or mismatched callers (fail closed).
    - **Open for the human (Identity ADR)**: either (a) the plugin attests caller identity to the kernel over a plugin-authenticated channel in v1 (where Paseo remains trusted to separate sessions), or (b) each agent session holds its own hashed 256-bit kernel bearer token bound in the kernel to `(swarm_id, member_id, role_id, session_id, session_epoch)`.
  - **Reserved for multi-device** (`R1`, `R2`): Per-device asymmetric identity keys, `origin_sig`, and `member_id -> device_id` hosting authority checks (`ATK-017`).
  - **Requires Paseo / harness & OS isolation** (`R1`): Closing Paseo HTTP MCP's daemon-wide token (under option a) or injecting unshared per-agent tokens (under option b), plus OS UID/sandbox isolation so an unsandboxed same-UID shell process cannot read another session's token (`R1`).
- **Conformance Vector Testable**: **Yes** (spoofed `from_member_id`, mismatched token vs. member ID, missing/empty bearer tokens, and cross-session credential reuse must all be rejected).
- **Multi-Device Impact**: Option (b) directly prefigures per-session/per-device cryptographic binding; option (a) keeps plugin attestation strictly inside the single-device boundary and must not cross `Device A`/`B` unauthenticated.

---

#### `ATK-003`: Native-tool bypass (`send_agent_prompt`, lifecycle tools, subagents, file/shell/web)
- **Risk**: **Critical**
- **Attacker Model(s)**: `A1`, `A2`
- **Affected Asset(s)**: Credentials & Capabilities, Delivery Path, Audit Ledger, Identities
- **Description**: A member bypasses kernel/Swarm enforcement by invoking Paseo-native or provider-native tools instead of Swarm tools:
  1. `send_agent_prompt` bypasses `team.message` grants, recipient scoping, `provider-queue.ts` concurrency limits, and authoritative `feed.jsonl` recording; also supports cross-host addressing without Swarm membership at the target (`docs/communication-inventory.md:38` `[Code-reading via P0-1]`).
  2. Native `create_agent` and `notifyOnFinish` finish/error/permission callbacks (`docs/communication-inventory.md:40`) bypass `swarm_spawn_member`, `spawnPolicy` limits, and outbound grants, and inject notices containing the child's last assistant reply without a child tool call.
  3. Native `update_agent`, `set_agent_mode`, `cancel_agent`, `archive_agent`, `kill_agent`, and `respond_to_permission` (`docs/communication-inventory.md:42`) mutate labels/permissions/sessions outside Swarm termination or approval rules.
  4. Native `list_agents`, `get_agent_status`, `get_agent_activity` (`docs/communication-inventory.md:41`) bypass `paseo.read` scopes and leak session activity.
  5. Provider-native subagents (e.g., Claude `Agent`/`Task`), shell, external MCP, cloud connectors, and host files/extensions bypass Swarm capability boundaries (`README.md:71, 242-247, 264`, `OVERVIEW.md:142-161`).
- **Preconditions**: Member's harness exposes any of the above native tools (`[Unknown]` exact active catalog per deployed session without live inspection, per P0-1 line 74).
- **Current Status in Plugin**: **Unmitigated** `[Code-reading]`, `[Code-reading via P0-1]`.
  - Plugins cannot remove Paseo's native tools (`README.md:264`, ADR `261203-053435` Background).
  - Even for generated members, native restrictions are best-effort on Claude (`server/generated-layer.ts:391-425`), partial on OpenCode (`server/generated-providers.ts:31-43`) and Codex (`server/codex-startup.ts:58-79`), and completely absent on Pi and `antigravity`/`antigravity-cli` (`server/generated-members.ts:126-128`, `README.md:242-247`).
- **Kernel Property Allocation**:
  - **Requires Paseo / harness change** (cannot be closed by the Rust kernel alone). As P0-1 concludes (`docs/communication-inventory.md:81`), closing native MCP/SDK/UI and lifecycle bypasses requires Paseo to disable/remove native orchestration tools for kernel-managed swarms, authorize all deliveries to managed recipients, or hand over session driving to the kernel; closing shell/file/connector bypasses requires host/harness sandboxing.
  - **`v1 kernel`**: Kernel-managed sessions route all Swarm messaging, spawn/termination, and discovery exclusively through authenticated kernel RPCs/IPC.
- **Conformance Vector Testable**: **No** (not testable as a pure protocol vector; requires Paseo/harness integration & negative capability verification tests).
- **Multi-Device Impact**: Cross-host `send_agent_prompt` (`docs/communication-inventory.md:38`) must be disabled/fenced once multi-device kernel routing is active, or it bypasses cross-device authorization.

---

#### `ATK-004`: Grant escalation through delegation & cross-provider capability laundering
- **Risk**: High
- **Attacker Model(s)**: `A1`, `A2`
- **Affected Asset(s)**: Credentials & Capabilities
- **Description**: A member with `swarm.spawn` or restricted grants attempts to acquire or exercise capabilities it does not hold via three paths:
  1. **Topology exception escalation**: A spawned child uses the direct-parent/Orchestrator messaging exception to reach an Orchestrator or parent when an intermediate ancestor's `team.message` scope excluded that target.
  2. **Cross-provider capability laundering**: Under ADR `261203-053435` T4 rev 4 (`spawnPolicy.allowedProviders`), a restricted member on Claude (e.g., no shell, read-only) spawns a child on Pi, `agy`, or `workspace-write` Codex and instructs it to execute shell commands or read/modify forbidden files.
  3. **Glob scope widening**: `files.read`/`files.write` scope checking matches literal strings rather than semantic glob containment.
- **Preconditions**: Attacker holds `swarm.spawn` (and `autoApprove: true` or human approval trick) or is a spawned descendant.
- **Current Status in Plugin**: **Best effort** `[Code-reading]`.
  - Swarm tool subsetting is checked on `swarm_spawn_member` (`server/swarm-spawn.ts:57-101, 124-133`, `shared/swarm-grants.ts:88-102`).
  - However: (a) `mayMessageSpawnedMember` (`server/swarm-spawn.ts:104-113`) allows messaging direct parent or `orchestratorMemberId` whenever `chain[0]` has any `team.message` grant, without checking intermediate ancestors' `team.message` scopes; (b) `allowsDelegation` (`server/swarm-spawn.ts:57-69`) uses literal string membership in `source.scope` (`files.read`, `files.write`, `web.fetch`), failing semantic containment; (c) native capability laundering across providers is explicitly unmitigated under T3/T4 rev 4 (`README.md:242-247`, `server/generated-providers.ts:11-58`).
- **Kernel Property Allocation**:
  - **`v1 kernel`** (`R2`): Strict monotonic capability attenuation across every delegation edge evaluated against the kernel's policy snapshot and **single-authority policy/membership/spawn-budget fencing epoch (`R2`)** on every call along the active ancestor chain (disallowing silent bypass of revoked ancestors).
  - **Reserved for multi-device** (`R2`): Cross-device delegation and spawn-budget validation evaluated against that single authority's fencing epoch.
  - **Requires Paseo / harness / OS sandbox**: Enforcing native capabilities (`files.*`, `shell`, `web.*`) across providers.
- **Conformance Vector Testable**: **Yes** (multi-hop delegation chains, scope narrowing/widening attempts, ancestor revocation propagation, stale policy-epoch delegation rejection).
- **Multi-Device Impact**: Capability attenuation and single-authority spawn-budget fencing must hold even when parent and child reside on different devices.

---

#### `ATK-005`: Policy & configuration tampering via shared Project checkout
- **Risk**: **Critical**
- **Attacker Model(s)**: `A1`, `A2`
- **Affected Asset(s)**: Configuration & Storage, Credentials & Capabilities
- **Description**: Because live authorization policy (`roles[].grants`, `orchestratorMemberId`, `spawnPolicy`, `concurrency`) is read directly from `.agents/swarms/*.yaml` (and `.agents/swarm-knowledge/models.yaml`) inside the shared Project checkout, any member with `files.write` or `shell` edits the YAML to grant itself `team.message: "*"`, `swarm.spawn`, `autoApprove: true`, or reassign `orchestratorMemberId`, taking effect immediately on the next plugin tool call without Apply or human confirmation. Additionally, on a single-UID host, a shell-capable member can modify `$PASEO_HOME/plugin-data/paseo-agent-swarm/` receipts directly.
- **Preconditions**: Attacker has write access to the Project checkout (shared by all configured members `README.md:14, 268`) or host shell access under the daemon UID.
- **Current Status in Plugin**: **Unmitigated for configured Roles/policies; Best effort for generated layer** `[Code-reading]`, `[Verified]` (single UID `user`).
  - `server/team-messenger.ts:222-238`, `server/swarm-spawn.ts:37-47, 268`, and `server/team-environment.ts:61, 115` parse `.agents/swarms/*.yaml` (`server/team-directory.ts:68`) on live calls with no out-of-checkout policy snapshot.
  - `README.md:250` explicitly notes members with file-write or shell access can edit `.agents/swarm-knowledge/models.yaml` directly in the shared checkout.
  - Generated approvals (`server/generated-layer.ts:110-136, 249-284`) keep an authoritative receipt in `$PASEO_HOME/plugin-data/` and reject mirror mismatches, but `$PASEO_HOME` resides under the same OS UID as agent shells (`[Verified]` host layout).
- **Kernel Property Allocation**:
  - **`v1 kernel`** (`R1`, `R2`): Policy (`grants`, Orchestrator designation, `spawnPolicy`, `concurrency`, membership) is stored inside the kernel's **private `0o700` directory outside the Project checkout** and updated **only** by the **human-initiated Apply path**, carrying a monotonic `policy_epoch` (`R2`). Agent operations **never** re-read checkout YAML (`R1`). This directly stops workspace-sandboxed agents (`R1`). **No signed policy commit in v1 (`R1`)**.
  - **Reserved for multi-device** (`R1`, `R2`): Signed policy commits (`origin_sig`, moved out of v1 by `R1`) and cross-device policy-authority fencing (`R2`).
  - **Requires OS isolation** (`R1`): On a single host, preventing **unsandboxed** same-UID `shell` agents from writing directly to the local `0o700` kernel store requires OS UID separation or sandboxing.
- **Conformance Vector Testable**: **Partial** (verifying that checkout YAML edits do not alter kernel evaluation without a human Apply commit, and rejecting stale `policy_epoch` values, are conformance-testable; OS disk write isolation is deployment verification).
- **Multi-Device Impact**: Keeping authoritative policy in the single-authority kernel plane (`R2`) cleanly blocks checkout-tampering escalation when Agent A runs on Device A and Project lives on Device C.

---

#### `ATK-006`: Replay and duplicate delivery
- **Risk**: High
- **Attacker Model(s)**: `A1`, `A2`, `A4`, `A5` *(Future)*
- **Affected Asset(s)**: Delivery Path, Audit Ledger, Local IPC & Inter-Device Transport
- **Description**: A caller, crashed outbox worker, buggy client, or network attacker replays a message request or frame, causing duplicate message numbers, duplicate prompt execution in the recipient's turn, or duplicate financial/tool side effects.
- **Preconditions**: Attacker intercepts or re-submits a previous send call/frame, or a crash occurs mid-delivery.
- **Current Status in Plugin**: **Best effort** `[Code-reading]`, `[Code-reading via P0-1]`.
  - `ToolInputSchema` (`server/team-messenger.ts:31-39`) accepts no caller idempotency key; a retried model call allocates a fresh `seq` and `deliveryId` (`lines 287, 292`).
  - Capped outbox `isWaiting` (`server/provider-queue.ts:41`) includes `"sending"`, so a crash between `delivery.send()` and `save()` (`lines 127-138`) re-sends with the same `deliveryId`, relying on Paseo 0.19.3 `message-receipts/index.js:29–40,58–87` (`[Code-reading via P0-1]`, cross-restart durability `[Unknown]`).
  - Feed fusion falls back to normalized text matching within a 120s window (`shared/team-feed.ts:488-494`).
- **Kernel Property Allocation**:
  - **`v1 kernel`** (`R1`): Every send carries a caller `idempotency_key` scoped to `(origin_node_id, sender_member_id, idempotency_key)` with deterministic outcomes (returning the original `(origin_node_id, seq)` receipt on identical retry, or rejecting payload conflicts under the same key). **No per-frame nonces on local IPC in v1 (`R1`)**.
  - **Reserved for multi-device** (`R1`): Per-frame transport anti-replay nonces and authenticated peer links (moved out of local IPC v1 by `R1`).
  - **Requires Paseo / harness**: Guaranteeing single-execution delivery into the recipient model turn while Paseo owns final prompt injection.
- **Conformance Vector Testable**: **Yes** (identical `idempotency_key` + identical payload returns cached receipt without allocating a new `seq`; same key + different payload returns conflict).
- **Multi-Device Impact**: End-to-end `idempotency_key` handles WAN retransmissions; wire nonces (`R1`) protect the network hop (`ATK-017`).

---

#### `ATK-007`: Message reordering & invalid/forward causal `reply_to` references
- **Risk**: Medium
- **Attacker Model(s)**: `A1`, `A2`, `A4`, `A5` *(Future)*
- **Affected Asset(s)**: Delivery Path, Audit Ledger
- **Description**: Messages between a sender and recipient arrive or render out of order, or an attacker supplies a `reply_to` referencing an unseen/unauthorized message (oracle/hijack), a non-existent or future sequence number (forward reference), or creating a causal cycle (`causalSort` distortion). *(Note: per `R3`, legitimate cross-thread citing of visible messages is permitted behaviour, not an attack.)*
- **Preconditions**: Concurrent messaging, mixed capped/uncapped or native sends, or ability to supply `reply_to`.
- **Current Status in Plugin**: **Unmitigated** `[Code-reading]`, `[Code-reading via P0-1]`.
  - `shared/team-feed.ts:219-221` orders events primarily by Paseo timestamps (which `README.md:269` notes may be provider-reconstructed, with ties broken alphabetically by `agentId`).
  - `server/provider-queue.ts:101-139` drains by global `seq` per provider, and `server/team-messenger.ts:221, 321, 385-397` releases the feed lock (`prepare`) before `drain()` executes, allowing concurrent queue/send races.
  - `server/team-messenger.ts:259-271` lets any sender pass any `#N` in `replyTo` regardless of whether the sender may see that message (`ATK-015`).
- **Kernel Property Allocation** *(rewritten per `R2` and `R3`)*:
  - **`v1 kernel`** (`R2`, `R3`):
    1. **One monotonic sequence space per origin (`(origin_node_id, seq)`)** (`R2`, `R3`); **no global message sequencer (`R2`)** and **no per-thread sequence numbers or per-thread barriers (`R3`)**.
    2. **FIFO delivery per `(sender, recipient)`** (`R3`): the kernel router and outbox preserve strict FIFO handoff order for every `(sender_member_id, recipient_member_id)` pair.
    3. **Causal `reply_to` validation (`R3`)**: `reply_to` must reference an **earlier committed message** that the **sender is authorized to see** under `ATK-015` read ACLs (making unauthorized probes non-leaking); **no forward references** and no self/cyclic references; **cross-thread citing remains allowed (`R3`)**.
  - **Reserved for multi-device** (`R2`, `R3`): Multi-origin causal ordering via per-origin `(origin_node_id, seq)` + causal `reply_to` references (no global message sequencer).
  - **Requires Paseo / harness**: Preserving FIFO order inside Paseo's native inbox/steer handling (`docs/communication-inventory.md:38`) while Paseo executes delivery.
- **Conformance Vector Testable**: **Yes** (per-origin strictly monotonic `seq`; strict FIFO per `(sender, recipient)`; rejection of forward, self, non-existent, and unauthorized `reply_to` with uniform non-leaking errors; **acceptance** of valid visible cross-thread `reply_to`).
- **Multi-Device Impact**: Per-origin `seq` + causal references (`R2`, `R3`) work cleanly across Devices A, B, and C without wall-clock assumptions or global-sequencer bottlenecks.

---

#### `ATK-008`: Ledger tampering, truncation, sequence exhaustion, & retro-expiry injection
- **Risk**: **Critical**
- **Attacker Model(s)**: `A1`, `A2`, `A3`
- **Affected Asset(s)**: Audit Ledger, Delivery Path, Configuration & Storage
- **Description**: A process with write access to `.agents/paseo-agent-swarm/<teamId>/` (or host disk under the same UID):
  1. Appends forged `delivered` / `failed` / message entries to `feed.jsonl` or fabricates `generated-events/*.json`.
  2. Appends `{ "seq": 9007199254740991, ... }` (`Number.MAX_SAFE_INTEGER`) so the next `ledger.maxSeq + 1` fails `!Number.isSafeInteger(seq)` and permanently DoSes all `team_send_message` calls (`server/team-messenger.ts:74, 287-288` — `DEF-03`).
  3. Appends a `queue-expired` record for an existing `(seq, deliveryId)`, which silently overwrites `status = "delivered"` to `"expired"` (`server/team-messenger.ts:98` — `DEF-02`), hiding an already-delivered message from `readLedger().messages`.
  4. Truncates or deletes `feed.jsonl`, erasing audit history and resetting `seq` to `0`.
- **Preconditions**: Write access to `.agents/paseo-agent-swarm/<teamId>/feed.jsonl` (shared checkout, same OS UID `[Verified]`).
- **Current Status in Plugin**: **Unmitigated** `[Code-reading]`.
  - `server/team-messenger.ts:51-53` appends unauthenticated JSON lines with no integrity protection or `fsync`.
  - `readLedger` (`lines 68-71`) silently skips malformed/corrupted JSON lines instead of raising a corruption error.
  - `lines 74, 98, 287-288` exhibit the exact `maxSeq` DoS and `queue-expired` retroactive override defects.
- **Kernel Property Allocation**:
  - **`v1 kernel`** (`R1`, ADR `261208-014704`): Store the SQLite (`rusqlite`) WAL/ledger in a **private `0o700` kernel directory outside the Project checkout** (this stops workspace-sandboxed agents per `R1`); enforce a **strict delivery state machine** (`delivered` never transitions to `expired` or `failed`), **checked integer arithmetic** on `seq`, and **explicit corruption/integrity errors** (never silently skip malformed rows or reset `seq`). **No keyed hash chain in v1 (`R1`)**.
  - **Reserved for multi-device** (`R1`): `prev_hash` and `origin_sig` on ledger entries (moved out of v1 by `R1`) for cross-device audit verifiability.
  - **Requires OS isolation** (`R1`): Stopping **unsandboxed** same-UID shell agents from modifying/truncating the local `0o700` SQLite store directly on disk requires OS UID separation or sandboxing.
- **Conformance Vector Testable**: **Yes** (illegal `delivered -> expired` state-transition rejection, checked `seq` overflow handling, and explicit corruption error on malformed/truncated SQLite state in v1; `prev_hash`/`origin_sig` verification vectors reserved for multi-device).
- **Multi-Device Impact**: Reserved `prev_hash` and `origin_sig` allow Device C/peers to verify log integrity across untrusted device boundaries later (`ATK-018`).

---

#### `ATK-009`: Oversized, malformed, or injection-bearing frames and inputs
- **Risk**: High
- **Attacker Model(s)**: `A1`, `A2`, `A3`, `A4`, `A5` *(Future)*
- **Affected Asset(s)**: Local IPC & Transport, Delivery Path, Audit Ledger, Configuration & Storage
- **Description**: Attacker sends multi-megabyte frames, deeply nested JSON/YAML, non-UTF-8 sequences, NUL/control characters, or oversized IDs/logs to crash the parser, trigger OOM, or bypass validation.
- **Preconditions**: Ability to submit tool inputs, IPC frames, network frames, or edit YAML/JSON files read by the plugin.
- **Current Status in Plugin**: **Best effort** `[Code-reading]`.
  - `ToolInputSchema` (`server/team-messenger.ts:37`) limits `body` to `65_536` JS characters (up to ~196 KiB UTF-8), while `readLedger` (`line 57`) reads the entire `feed.jsonl` into memory with `readFile` and **no size limit** (`DEF-07`).
  - `server/team-directory.ts:68` reads non-package YAML/JSON definitions with raw `readFile` and **no size cap** (`DEF-07`).
  - `server/team-config.ts:14-18` limits YAML aliases (`maxAliasCount: 100`) and rejects non-finite numbers (`requireFiniteNumber`).
  - `ToolInputSchema.summary` (`server/team-messenger.ts:36`) allows embedded `\n`/`\r`/ANSI control sequences (`DEF-06`).
- **Kernel Property Allocation**:
  - **`v1 kernel`**: Enforce strict length-prefixed maximum frame sizes **before** buffering/allocation; validate canonical UTF-8, nesting depth, bounded byte lengths, control-character sanitization in summaries/headers, and bounded pagination on ledger reads; zero panics (`unwrap`/`expect`/unchecked indexing) on untrusted input (`AGENTS.md:39`).
  - **Reserved for multi-device**: Pre-auth network socket frame bounds (`A5`).
- **Conformance Vector Testable**: **Yes** (over-max frame length, truncated varint/header, invalid UTF-8, deep nesting, NUL/CRLF in headers/summaries, trailing garbage bytes).
- **Multi-Device Impact**: Prevents remote OOM across network sockets (`A5`).

---

#### `ATK-010`: Resource exhaustion, queue flooding, head-of-line starvation, & proposal spam
- **Risk**: High
- **Attacker Model(s)**: `A1`, `A2`, `A3`, `A5` *(Future)*
- **Affected Asset(s)**: Delivery Path, Audit Ledger, Configuration & Storage, Local IPC & Transport
- **Description**: A noisy or malicious member floods `team_send_message`, outbox queues, or proposal files:
  1. Floods `team_send_message` -> every call re-reads and parses the entire `feed.jsonl` (`server/team-messenger.ts:57`) and on capped providers rewrites the entire outbox JSON array (`server/provider-queue.ts:35`), creating $O(N^2)$ disk I/O.
  2. Saturates a capped provider lane (`provider-queue.ts:101-139`), causing head-of-line starvation and 30-minute timeout expiry (`DEFAULT_EXPIRY_MINUTES`) of legitimate messages from other members.
  3. Floods `.agents/paseo-agent-swarm/<teamId>/proposals/` with unlimited distinct pending spawn or model-guide proposals (`server/swarm-spawn.ts:286-294`, `server/model-guide.ts:207`).
  4. Runs an unthrottled spawn loop when `spawnPolicy.rate` is unconfigured (`server/generated-layer.ts:290-301`, ADR `261205-160000`), or triggers hook-registration failure which silently disables provider concurrency caps (`server/team-messenger.ts:285, 612-615`).
- **Preconditions**: Attacker holds messaging, spawn, or proposal grants, or can open local/network IPC connections.
- **Current Status in Plugin**: **Unmitigated / Best effort** `[Code-reading]`.
- **Kernel Property Allocation**:
  - **`v1 kernel`** (`R3`, ADR `261208-014704`): Bounded per-connection/per-sender/per-swarm in-flight limits and rate limits; hard max queue depth with immediate backpressure error; fair scheduling across senders (preserving FIFO per `(sender, recipient)` per `R3`) so one spammer cannot starve other pairs; indexed SQLite writes avoiding $O(N^2)$ re-reads; bounded pending proposal counts. (Real dollar/token billing caps remain outside kernel scope per ADR `261205-160000`.)
  - **Reserved for multi-device**: Cross-device peer backpressure and connection quotas (`A5`).
- **Conformance Vector Testable**: **Yes** (max-queue rejection, per-sender quota exhaustion, fair scheduling across senders while preserving `(sender, recipient)` FIFO, bounded pending proposal rejection).
- **Multi-Device Impact**: Prevents a flooded remote peer from exhausting memory/disk on Device A, B, or C.

---

#### `ATK-011`: Local IPC endpoint & file/directory permission abuse
- **Risk**: High
- **Attacker Model(s)**: `A3` (Other local OS user / process), `A1`, `A2`
- **Affected Asset(s)**: Local IPC & Transport, Credentials & Capabilities, Configuration & Storage
- **Description**: Another local OS user or unprivileged background process connects to the communication endpoint or reads swarm metadata from permissive directories/temp files.
- **Preconditions**: Multi-user OS host, or untrusted background process running on the local machine.
- **Current Status in Plugin**: **Best effort / Unmitigated on shared or same-UID host** `[Verified]`, `[Code-reading]`, `[Code-reading via P0-1]`.
  - Paseo's MCP endpoint binds loopback HTTP `http://127.0.0.1:<port>/mcp/agents` (`server/codex-startup.ts:52` `[Code-reading]`); per `docs/communication-inventory.md:15`, `auth.js:93-115` allows unauthenticated HTTP MCP access when no daemon password is configured, and shares one daemon-wide capability token across sessions `[Code-reading via P0-1]`.
  - Files written by `writeProjectFile`/`atomic` use `mode: 0o600` (`server/project-files.ts:30`, `server/research-team.ts:61`), confirmed (`-rw-------`) on `.agents/.runtime/paseo-agent-swarm/com-kernel.json`, `feed.jsonl`, and `PROJECT_STATE.md` `[Verified]`. However, `mkdir(..., { recursive: true })` omits `0o700` (`server/project-files.ts:28`, `server/research-team.ts:58`, `server/team-environment.ts:33`), leaving `.agents/`, `.agents/.runtime/`, `.agents/paseo-agent-swarm/`, and `.agents/swarms/` as `drwxr-xr-x` (`0o755`) `[Verified]` (`DEF-09`).
- **Kernel Property Allocation**:
  - **`v1 kernel`** (`R1`, `R4`, **Open Identity ADR**): Local IPC uses a Unix domain socket inside a `0o700` directory with `0o600` socket permissions and OS peer credential verification (`SO_PEERCRED` / `getpeereid`) on Unix/macOS (or owner-only DACL Windows named pipe), authenticated with a **256-bit random bearer token stored hashed** (`R4`; no per-frame local IPC nonces or same-UID crypto per `R1`). Never listen on unauthenticated loopback TCP by default; create all kernel directories `0o700` and files `0o600`. (Whether the plugin holds the token/attests identity or each agent holds its own token is open for the human in the Identity ADR.)
  - **Reserved for multi-device**: Separate network peer transport (`ATK-017`) so local IPC never binds `0.0.0.0`.
  - **Requires Paseo & OS isolation** (`R1`): Closing Paseo loopback HTTP MCP exposure; OS UID/sandbox isolation against unsandboxed same-UID processes reading local sockets/tokens.
- **Conformance Vector Testable**: **Partial** (handshake rejection of missing/wrong bearer token is conformance-testable; OS file/socket modes and `SO_PEERCRED`/DACL enforcement require platform-specific integration tests).
- **Multi-Device Impact**: Cleanly isolates the local OS IPC trust model from the future network transport (`ATK-017`).

---

#### `ATK-012`: Path traversal, symlink escape, TOCTOU, & host-browser/export abuse
- **Risk**: High
- **Attacker Model(s)**: `A1`, `A2`, `A4`
- **Affected Asset(s)**: Configuration & Storage
- **Description**: Crafted identifiers (`teamId`, `memberId`, `roleId`), relative paths, symlinks, TOCTOU races, or case-insensitive filesystem collisions escape intended storage boundaries or overwrite critical files.
- **Preconditions**: Attacker controls an identifier, YAML path field, file inside the Project checkout, or `research.browse-host`/`research.load`/`research.export` RPC arguments.
- **Current Status in Plugin**: **Best effort** `[Code-reading]`.
  - `server/project-files.ts:6-35` (`projectFileInfo`, `writeProjectFile`) and `shared/research-team.ts:15-33` (`ProjectPathSchema`) enforce relative paths, block `..`, Windows drive/UNC prefixes, NUL/control chars, and ancestor symlinks via `lstat`, and write atomically via temp file + `rename`/`link`.
  - **Remaining plugin gaps (`DEF-07`, `DEF-08`, `DEF-10`) `[Code-reading]`**:
    1. `server/team-directory.ts:68` reads non-package swarm definitions via raw `readFile` without `projectFileInfo` (symlink escape).
    2. `server/research-team.ts:76-82` (`readPrompt`) uses `realpath`, blocking escapes outside the Project, but **follows symlinks inside the Project** (e.g., into `.env` or `.git/config`).
    3. `projectFileInfo` + `readFile`/`appendFile`/`writeFile` (`server/project-files.ts:22, 26-31`, `server/team-messenger.ts:52, 57`) has a TOCTOU window without `O_NOFOLLOW`.
    4. `browseHost` (`server/host-files.ts:13-25`), `loadResearch`, and `exportResearch` (`server/research-team.ts:490-573`) intentionally traverse outside the Project; `exportResearch` blocks active Project config/runtime paths (`lines 561-565`) but does **not** block `$PASEO_HOME/plugin-data/`.
    5. Case-insensitive filesystems (macOS/Windows) can collide `TeamA` vs `teamA` `[Assumed]`.
- **Kernel Property Allocation**:
  - **`v1 kernel`** (`R4`): The kernel store is addressed **only by validated IDs** (strict ASCII ID grammar `^[a-z0-9][a-z0-9_-]*$` with case-folded collision checks) inside its private `0o700` directory / SQLite store, never accepting arbitrary filesystem paths. **No `cap-std` in v1 (`R4`)**.
  - **Reserved for future Project-file service** (`R4`): Keep `cap-std` / capability-safe directory handles (`openat` + `O_NOFOLLOW`) for a future Project-file service that mediates arbitrary Project paths (`ATK-018`). (Plugin host-browser/export stays on the Paseo plugin RPC boundary.)
- **Conformance Vector Testable**: **Yes** (ID traversal `../`, `%2e%2e`, NUL bytes, Windows drive/UNC paths, reserved names, case-insensitive ID collisions).
- **Multi-Device Impact**: Prohibiting raw host paths in wire frames prevents Device A from probing or traversing Device C's filesystem (`ATK-018`).

---

#### `ATK-013`: Protocol, schema, or transport downgrade (including kernel-to-Paseo fallback)
- **Risk**: High
- **Attacker Model(s)**: `A1`, `A4`, `A5` *(Future)*
- **Affected Asset(s)**: Local IPC & Inter-Device Transport, Delivery Path, Configuration & Storage
- **Description**: During migration or across network peers, an attacker or stale client forces a fallback from the authenticated kernel protocol to an older schema or to Paseo's unguarded `send_agent_prompt` path, silently dropping grant enforcement, sequence numbers, or encryption.
- **Preconditions**: Coexistence of kernel and legacy Paseo paths, unpinned protocol versions, or MITM on future peer links.
- **Current Status in Plugin**: **Best effort (definitions) / Unmitigated (messaging & migration fallback)** `[Code-reading]`, `[Assumed]`.
  - `server/team-directory.ts:72` ignores `version: 1` definitions; `server/model-guide.ts:264` refuses approval of `< v3` proposals; `server/generated-providers.ts:72-96` checks minimum harness versions for OpenCode/Codex/Pi/agy (Claude is unversioned `server/research-team.ts:423`, and OpenCode reads local `service.json` `server/generated-providers.ts:60-70`).
  - `StructuredFeedMessageSchema` (`shared/team-feed.ts:9-24`) carries **no schema/protocol version field**.
  - Today's prompt (`server/team-messenger.ts:138-140`) tells configured members to fall back to `send_agent_prompt`, and `registerConcurrencyHooks` (`lines 612-615`) silently disables queue enforcement if hook registration fails.
- **Kernel Property Allocation**:
  - **`v1 kernel` + Plugin**: Mandatory protocol version & capability negotiation on handshake (fail closed on unsupported/below-minimum versions); explicit fail-closed switch in plugin/client so kernel-enabled swarms **never** fall back silently to `send_agent_prompt` or unqueued delivery.
  - **Reserved for multi-device**: Authenticated version/capability negotiation over peer links (`ATK-017`) so MITM cannot strip security features.
  - **Requires Paseo change**: Completely removing native `send_agent_prompt` fallback on kernel swarms.
- **Conformance Vector Testable**: **Yes** (unsupported/downgraded major version, missing required capability flags, and unversioned frame rejection vectors).
- **Multi-Device Impact**: Prevents a rogue peer or MITM (`A5`/`A6`) from negotiating a weak legacy mode across devices.

---

#### `ATK-014`: Stale or resumed session abuse after member reset, archive, or grant revocation
- **Risk**: **Critical**
- **Attacker Model(s)**: `A1`, `A2`, `A4`
- **Affected Asset(s)**: Identities, Credentials & Capabilities, Delivery Path
- **Description**: A previously active session continues sending/receiving or executing tools after a member has been reset, terminated, archived, had its Role/grants narrowed, or lost Orchestrator status — or Paseo unarchives an older session (`README.md:240`).
- **Preconditions**: Member reset, termination, grant update, or Orchestrator swap occurs while an old session or queued message exists, or Paseo resumes an archived session.
- **Current Status in Plugin**: **Best effort (with concrete bypass gaps)** `[Code-reading]`, `[Code-reading via P0-1]`.
  - **Concrete Default-grant liveness bypass (`DEF-01`) `[Code-reading]`**: `server/team-messenger.ts:192` (`if (role?.grants || deferred)`) skips `actor.id`, `actor.workspaceId`, `!active.archivedAt`, and `TEAM_LABEL`/`MEMBER_LABEL` verification for Default-grant configured members on uncapped direct sends.
  - **Runtime binding check asymmetry (`DEF-05`) `[Code-reading]`**: Uncapped `team_send_message` (`server/team-messenger.ts:273-282`) ignores `.agents/.runtime/<teamId>.json`, whereas the capped outbox (`lines 513-519`) requires exact 1:1 runtime member bindings (`docs/communication-inventory.md:8, 22, 29`).
  - **Stale native tools & labels until reload `[Code-reading]`**: Paseo SDK lacks atomic idle-only reload (`README.md:65, 241, 262`), leaving `workspace-agents=orchestrator` labels (`server/research-team.ts:264`), Codex MCP allowlists, and native tool lists stale until manual **Reload agent** or **Reset**.
  - **Archived session resume `[Code-reading]`**: `README.md:240` documents Paseo can resume an archived session, including after a reset during a turn.
- **Kernel Property Allocation**:
  - **`v1 kernel`** (`R1`, `R2`, `R4`): Every active session holds an atomic `(member_id, session_id, session_epoch)` binding (plus per-session hashed bearer token revocation under option b of the Identity ADR, `R4`). Reset, termination, or archival revokes `session_epoch` immediately in the kernel; any request or queued delivery from/to a revoked epoch fails closed. Policy/membership updates committed via Apply (`R1`) advance the **single-authority fencing epoch (`R2`)** and take effect immediately on all subsequent kernel calls.
  - **Reserved for multi-device** (`R2`): Propagating policy/membership fencing epochs (`R2`) across peer devices so offline nodes cannot act on revoked grants/epochs.
  - **Requires Paseo / harness**: Stopping Paseo from unarchiving superseded sessions and supporting atomic idle tool/permission reload.
- **Conformance Vector Testable**: **Yes** (requests with revoked `session_epoch` or revoked bearer token, post-revocation outbox cancellation, stale `policy_epoch` rejection, and Orchestrator-swap stale-role rejection).
- **Multi-Device Impact**: Stops an offline/partitioned Device A from exercising revoked Orchestrator or spawn grants after Device C/Operator rotates membership or resets the member.

---

#### `ATK-015`: Unauthorized record, ledger, and metadata leakage (including `replyTo` oracle)
- **Risk**: High
- **Attacker Model(s)**: `A1`, `A2`, `A3`
- **Affected Asset(s)**: Audit Ledger, Configuration & Storage, Delivery Path
- **Description**: A member with narrowed `team.message` or `files.read` scopes — or an unauthorized local process — reads messages, thread titles, Role prompts, working records, or secrets belonging to pairs/swarms it is not authorized to see.
- **Preconditions**: Shared checkout access, `team_send_message` access, `research.feed` RPC access, or native activity/callback access.
- **Current Status in Plugin**: **Unmitigated** `[Code-reading]`, `[Code-reading via P0-1]`.
  - **Shared plaintext ledger & state `[Code-reading]`**: `feed.jsonl`, `PROJECT_STATE.md`, `proposals/`, `.agents/.runtime/<teamId>.json`, and all Role prompts reside in plaintext in the shared checkout (`shared/research-team.ts:151-164`, `server/team-environment.ts:90`). `research.feed` has no per-member recipient ACL (`docs/communication-inventory.md:66`).
  - **Advisory Claude denies `[Code-reading]`**: `README.md:247` records Claude `Read`/`Edit` denies for `.agents/` are ineffective for `Grep`/`Glob` and bypassed by `Bash`.
  - **Concrete `replyTo` oracle & metadata leak (`DEF-04`) `[Code-reading]`**: `server/team-messenger.ts:259-271` lets any member probe any `#N` across the entire swarm via `replyTo` and leaks the last 5 `#seq (threadId)` slugs swarm-wide on error (`lines 263, 267`).
  - **No outbound secret scan on messages `[Code-reading]`**: `looksLikeSecret` (`shared/swarm-proposal.ts:60-84`) scans proposals, not `team_send_message` bodies.
  - **Native activity & callback leaks `[Code-reading via P0-1]`**: `get_agent_activity` / `list_agents` and default `notifyOnFinish` callbacks expose assistant replies outside Swarm ACLs (`docs/communication-inventory.md:40-41`).
- **Kernel Property Allocation**:
  - **`v1 kernel`** (`R1`, `R3`): Authorize all ledger reads, queries, subscriptions, and `reply_to` citations (`R3`) strictly to messages where the caller is `from_member_id`, `to_member_id`, or an explicitly authorized auditor (human operator / explicit audit policy); return uniform non-leaking errors on missing or unauthorized `reply_to` IDs (`R3` explicitly notes this `ATK-015` ACL makes cross-thread `reply_to` non-leaking); store the kernel ledger inside the **private `0o700` directory outside the shared checkout (`R1`)**, stopping workspace-sandboxed agents.
  - **Reserved for multi-device**: Participant-ACL-scoped replication/queries so third-party peers never receive unauthorized message logs (`ATK-018`).
  - **Requires Paseo / harness & OS isolation** (`R1`): Native activity tools/`notifyOnFinish` callbacks and unsandboxed same-UID disk access (`R1`).
- **Conformance Vector Testable**: **Yes** (member C querying/subscribing/citing `(origin_node_id, seq)` of an `A <-> B` exchange returns the exact same uniform non-leaking error as a non-existent ID, with zero thread-slug disclosure).
- **Multi-Device Impact**: Enforces least-privilege log visibility when `Agent A` (Device A), `Agent B` (Device B), and `Project` (Device C) run on separate hosts.

---

#### `ATK-016`: Mid-delivery crash / restart inconsistency, silent steer loss, & partial cleanup
- **Risk**: Medium
- **Attacker Model(s)**: `A4` / crash & restart faults
- **Affected Asset(s)**: Delivery Path, Audit Ledger, Configuration & Storage
- **Description**: A daemon crash, plugin reload, provider crash, or concurrent write occurs mid-operation, causing torn states, silent prompt loss, duplicate/stuck deliveries, or orphaned sessions/files.
- **Preconditions**: Crash, reload, or concurrent calls during delivery, spawn, termination, or Apply.
- **Current Status in Plugin**: **Best effort** `[Code-reading]`, `[Code-reading via P0-1]`.
  - **Uncapped send tear `[Code-reading]`**: `server/team-messenger.ts:346-368` writes `pending`, calls `paseo.agents.ref(...).send(...)`, then appends `delivered`; a crash after `send()` leaves `feed.jsonl` stuck `pending` (`docs/communication-inventory.md:23` `[Code-reading via P0-1]`).
  - **Capped outbox restart & reload stalls `[Code-reading]`**: `server/provider-queue.ts:124-138` marks `sending` + `reserved: true` before `send()`; after plugin reload, draining pauses until next swarm activity or panel refresh (`README.md:239`).
  - **In-process-only lock `[Code-reading]`**: `exclusive()` / `withProjectWriteLock()` (`server/research-team.ts:40-49`) is an in-memory JS `Map` with no cross-process mutex.
  - **Silent `steer` loss & unconfirmed consumption `[Code-reading via P0-1]`**: `docs/communication-inventory.md:38` notes native default `steer` admitted mid-turn can be lost before the model reads it, and `accepted`/`delivered` establishes admission only, not model consumption (`line 23, 30`).
  - **Partial lifecycle writes `[Code-reading]`**: `terminate()` (`server/swarm-spawn.ts:421-455`) and `applyResearch` prompt writes (`README.md:233`) can leave partial state on failure.
- **Kernel Property Allocation**:
  - **`v1 kernel`** (`R1`, `R4`, ADR `261208-014704`): `fsync`-backed SQLite WAL transactions with single-writer OS file lock and deterministic, idempotent startup crash recovery; **strict delivery state machine** (`R1`: `queued`, `sending`, `delivered`, `failed`, `expired`, `uncertain` — `delivered` never transitions to `expired` or `failed`); **`consumed` is reserved in the schema and NOT reachable in v1 (`R4`)**.
  - **Reserved for future driver / multi-device** (`R4`): Reachable `consumed` state once a session driver provides trustworthy turn-consumption acknowledgements; cross-device store-and-forward reconciliation.
  - **Requires Paseo / harness**: Durable handoff receipts and eliminating silent mid-turn `steer` loss while Paseo drives turns.
- **Conformance Vector Testable**: **Yes** (crash-injection / WAL-replay state machine tests; verification that `consumed` is unreachable in v1 state transitions and `delivered -> expired` is rejected).
- **Multi-Device Impact**: Store-and-forward durability and explicit `uncertain` reconciliation prevent silent message blackholing when Device A, B, or C reboots mid-exchange.

---

#### `ATK-017`: *(Future multi-device)* Network MITM, eavesdropping, and rogue device impersonation
- **Risk**: **Critical** *(Future multi-device)*
- **Attacker Model(s)**: `A5` (Network attacker), `A6` (Malicious enrolled device)
- **Affected Asset(s)**: Local IPC & Inter-Device Transport, Identities, Credentials & Capabilities, Delivery Path
- **Description**: In a multi-device swarm (`Agent A` on Device A, `Agent B` on Device B, `Project` on Device A/B/C):
  1. Network attacker (`A5`) eavesdrops on prompts/code/findings, injects or modifies frames, replays packets, or spoofs a device endpoint.
  2. Compromised Device A (`A6`, holding valid Device A keys) claims to originate messages or spawn/terminate requests for `member_id = "b"` hosted on Device B.
- **Preconditions**: Multi-device networking enabled across LAN/WAN.
- **Current Status in Plugin**: **Not applicable today / Unmitigated if naively extended** `[Code-reading]`, `[Code-reading via P0-1]`. Today's kernel protocol does not exist yet; Paseo's cross-host `send_agent_prompt` conveys no Swarm membership at the destination (`docs/communication-inventory.md:38`).
- **Kernel Property Allocation**:
  - **`v1 kernel`** (`R1`, `R2`): Reserve `origin_node_id`, `prev_hash`, `origin_sig` wire/record fields and the peer transport trait boundary; bind zero network listeners in v1.
  - **Reserved for multi-device** (`R1`, `R2`):
    1. Mutually authenticated, encrypted peer channel (mTLS or Noise) using human-enrolled, revocable per-device keys plus per-connection/per-message anti-replay nonces (`R1`).
    2. Strict **device-to-member hosting authority**: single-authority membership state (`R2`) maps each `(member_id, session_epoch)` to its authorized `device_id`; nodes reject any message/control frame whose origin is not hosted by the authenticated `device_id` (and verify `origin_sig` on forwarded envelopes per `R1`).
- **Conformance Vector Testable**: **Yes** (untrusted/revoked device key rejection, valid Device A claiming sender hosted on Device B rejection, replayed/tampered ciphertext or `origin_sig` rejection).
- **Multi-Device Impact**: Core requirement of the multi-device architecture; interface reservations belong in P0-4 ADRs now.

---

#### `ATK-018`: *(Future multi-device)* Cross-device split-brain, Project-host abuse, & credential leakage
- **Risk**: **Critical** *(Future multi-device)*
- **Attacker Model(s)**: `A6` (Malicious/compromised enrolled device), `A5` (Network partition)
- **Affected Asset(s)**: Configuration & Storage, Audit Ledger, Credentials & Capabilities, Identities
- **Description**: When `Agent A` (Device A), `Agent B` (Device B), and `Project` (Device C, or A/B) operate across devices:
  1. **Split-brain & control-plane divergence**: Under a network partition or rogue Device A, two nodes diverge on active policy, membership, or `spawnPolicy` budgets, or fork ledger entries.
  2. **Unauthorized remote Project access**: Compromised Device A requests arbitrary files (`.env`, `~/.ssh`, `$PASEO_HOME`, other swarms) from Project-hosting Device C outside its `files.read`/`files.write` scope.
  3. **Credential leakage**: A protocol sync or diagnostic RPC exports Device A/B's provider API keys, local bearer tokens, or Device C's host credentials in launch snapshots, env maps, or error messages.
- **Preconditions**: Multi-device swarm with Project separated from one or more agent devices.
- **Current Status in Plugin**: **Not applicable today / Unmitigated if naively extended** `[Code-reading]`. Today's code hard-requires `realpath(workspaceDirectory) === realpath(project.root)` (`server/team-environment.ts:60`, `server/research-team.ts:377`) and host-local runtime files (`README.md:170`).
- **Kernel Property Allocation**:
  - **`v1 kernel`** (`R2`, `R4`): Logical `(project_id, swarm_id)` addressing decoupled from local filesystem paths; **single authority with fencing epochs for policy, membership, and spawn budgets only** (`R2`; **no global message sequencer**); zero secret fields in wire schemas.
  - **Reserved for multi-device / future Project-file service** (`R1`, `R2`, `R4`):
    1. Cross-device policy/membership/spawn-budget fencing (`R2`) plus `prev_hash`/`origin_sig` (`R1`) so partitioned/stale nodes cannot bypass spawn limits or fork history.
    2. Future **Project-file service** on Device C using `cap-std` (`R4`) to validate `files.read`/`files.write` globs and block traversal/symlinks/outside-Project paths (`ATK-012`), never exposing arbitrary host browsing to agents.
    3. Strict invariant: provider keys, local bearer tokens (`R4`), and daemon home secrets never leave their owning host.
  - **Requires OS / Project-host boundary**: Isolating Device C's host filesystem/credentials outside the Project checkout.
- **Conformance Vector Testable**: **Partial** (stale-epoch control-plane fencing, cross-device `files.*` scope enforcement, and forbidden credential-field rejection in wire frames are conformance-testable).
- **Multi-Device Impact**: Directly drives how P0-4 defines Project location, policy authority, and launch snapshots.

---

#### `ATK-019`: Supply-chain, dependency, and kernel binary distribution compromise
- **Risk**: High
- **Attacker Model(s)**: `A3`, `A1`, or external dependency/build compromise
- **Affected Asset(s)**: Local IPC & Transport, Credentials & Capabilities, Configuration & Storage
- **Description**:
  1. A compromised Rust crate, `build.rs` script, proc-macro, or npm dependency executes arbitrary code at build or runtime.
  2. On local launch, the plugin spawns the Rust kernel binary from a Project-local or agent-writable path inside a shared checkout, allowing a compromised member to swap the binary.
  3. Cross-platform release distribution without verification allows binary tampering in transit.
- **Preconditions**: Unpinned dependencies, unvetted crates/build scripts, or launching the kernel binary from an agent-writable path.
- **Current Status in Plugin**: **Best effort** `[Code-reading]`, `[Assumed]`.
  - Plugin restricts runtime npm dependency to `yaml` installed via `npm ci --omit=dev --ignore-scripts` (`paseo-plugin.json:8`, `AGENTS.md`).
  - Kernel toolchain is pinned at Rust `1.100.1` (`rust-toolchain.toml` `[Code-reading]`), `unsafe_code = "forbid"` outside one Lead-approved FFI crate (`AGENTS.md:38` `[Code-reading]`), crate licences restricted (`ADR 261208-014704` `[Code-reading]`), and SQLite via `rusqlite` bundled C build accepted by human (`ADR 261208-014704` `[Code-reading]`).
- **Kernel Property Allocation**:
  - **`v1 kernel` + Plugin**: Minimal, Lead-approved, `Cargo.lock`-pinned dependency graph (`AGENTS.md:60`); plugin spawns user-installed kernel binary from a non-agent-writable path (never from the shared Project checkout).
  - **Deferred (`ADR 261208-014704`)**: Prebuilt cross-platform distribution, reproducible release CI, and code signing/SHA-256 verification.
- **Conformance Vector Testable**: **No** (enforced via dependency audit, `Cargo.lock`/`cargo audit` checks, and launcher-path checks).
- **Phase-3 passphrase bypass**: A same-UID attacker who can write the kernel binary or its launch path can replace it with one that accepts any passphrase, logs the passphrase, or writes `token+passphrase` audits, bypassing ATK-020–ATK-025 entirely. The launch path must be non-agent-writable with a pinned SHA-256 (release hygiene and `Cargo.lock`); this remains a residual accepted under `R1` for an owner-writable binary path, closed by OS isolation.
- **Multi-Device Impact**: Heterogeneous OS/arch deployments make signed/checksum-verified artifacts mandatory before multi-device rollout.

#### `ATK-020`: Offline brute force of a readable passphrase hash
- **Risk**: High if the passphrase is weak; otherwise Medium.
- **Attacker Model(s)**: `A1`, `A3` (same OS UID; another OS user cannot traverse the `0700` kernel home).
- **Affected Asset(s)**: Credentials & Capabilities (phase-3 Operator authentication).
- **Description**: An attacker who can read the kernel home copies the Argon2id hash and salt and brute-forces it offline. A recovered passphrase yields a valid Operator session on the next terminal approval.
- **Preconditions**: Read access to the hash file (same UID, backup copy, or a copied kernel home); a guessable passphrase; weak Argon2id parameters.
- **Current Status in Plugin**: **N/A** today; phase-3 design only ([ADR 261208-201500](https://github.com/Shaun-Z/paseo-agent-swarm/blob/main/.forge/adr/261208-201500-kernel-operator-authentication.md) `[Code-reading]`).
- **Kernel Property Allocation**:
  - **`v1 kernel` (phase 3)**: Argon2id with documented memory/time/parallelism, a per-hash random salt and a versioned hash record fixed in SPEC §12; the hash is a row in the kernel store (`0600` file in the `0700` home outside the checkout, one transaction with grants/audit); it is never exposed over RPC or the wire; passphrase-quality guidance at setup.
  - **Residual accepted under `R1`**: a same-UID shell can read the hash, so Argon2id cost and passphrase entropy are the only barriers. A weak passphrase can be cracked offline; OS isolation closes this.
- **Conformance Vector Testable**: **Partial** (hash format/parameters and the absence of an RPC read are testable; brute-force resistance is not).
- **Multi-Device Impact**: Operator credentials stay per node; each kernel home holds its own hash, never replicated.

#### `ATK-021`: Online passphrase guessing
- **Risk**: High.
- **Attacker Model(s)**: `A1`, `A3` (same UID can run the CLI and answer its prompt).
- **Affected Asset(s)**: Credentials & Capabilities (phase-3 Operator authentication).
- **Description**: Repeated attempts at the terminal prompt or a scripted CLI loop guess the passphrase; a success issues a valid Operator grant.
- **Preconditions**: A weak passphrase; no attempt limiting; an error response that distinguishes "wrong passphrase" from "wrong action binding".
- **Current Status in Plugin**: **N/A** today; phase-3 design only.
- **Kernel Property Allocation**:
  - **`v1 kernel` (phase 3)**: a persisted count of attempts per operator, booked before the secret is compared so that guesses at the same time and killed ones count too (SPEC §12.4 "Backoff"), **3 free attempts then exponential backoff capped at 60 s**, **no permanent lockout** (the wait ends with the guessing), constant-time verification, a uniform failure response that never reveals whether the passphrase or the action binding failed, and an audit event for each failure. The CLI reads from a TTY only and does not auto-retry. The cap limits each wait. It does not guarantee the human a free moment while the guessing goes on ([ADR 261208-201500](https://github.com/Shaun-Z/paseo-agent-swarm/blob/main/.forge/adr/261208-201500-kernel-operator-authentication.md), design revision `16fa6b7`).
  - **Residual accepted under `R1`**: a same-UID attacker can drive the CLI and guess online; the bounded backoff is a delay, not a lockout, and OS isolation closes the guess path.
  - **Disturbance accepted under `R1`** (Lead #1522): a same-UID process that guesses again as soon as each wait ends keeps the human out while it runs, because the wait is checked again after the prompt and then refuses the right passphrase too. It gains no power by that. Measured on x86_64 Linux on `709b916` with two guessing processes and a human who needs 3 s to type: in 8 runs of about 70 s the human got 3 prompts, and none was accepted. Before the second check (`c56742b`) it was 11 of 11 in 3 runs. It shows as rising `failures` in `operator passphrase status` and as one `operator.passphrase.attempt` in the audit log for each guess. Way out: stop that process, or `principal rotate` and `operator passphrase set`, which give the operator a new token.
- **Conformance Vector Testable**: **Yes** (attempt counter, backoff and uniform-error tests).
- **Multi-Device Impact**: Attempt state is per node.

#### `ATK-022`: Terminal input capture (keylogging, ptrace, process memory)
- **Risk**: High.
- **Attacker Model(s)**: `A1`, `A3` (same-UID keylogger, ptrace, `/proc/<pid>/mem`, terminal injection, `script`-style TTY relay).
- **Affected Asset(s)**: Credentials & Capabilities (the passphrase and the issued session).
- **Description**: The attacker captures the passphrase as the human types it, or reads the CLI process memory, then authenticates within the session lifetime.
- **Preconditions**: Code running as the same UID with the ability to observe the terminal, attach to the CLI, or read its memory; permissive `kernel.yama.ptrace_scope`; the CLI is dumpable.
- **Current Status in Plugin**: **N/A** today; phase-3 design only.
- **Kernel Property Allocation**:
  - **`v1 kernel` (phase 3)**: read the passphrase from a TTY with echo disabled, never from argv/environment/a pipe, zeroize the buffer after hashing, never print or log it, and keep the session short-lived. Document a recommended `kernel.yama.ptrace_scope >= 2` and OS isolation; optionally mark the CLI non-dumpable (`prctl(PR_SET_DUMPABLE, 0)`) so same-UID ptrace/memory reads fail.
  - **Residual accepted under `R1`**: a same-UID keylogger in the terminal, a ptrace-capable parent, or a replaced CLI can still capture input. OS isolation (option C) or an external authenticated human channel is required to close it.
- **Conformance Vector Testable**: **Partial** (no-echo/no-argv/zeroize and non-dumpable behaviour can be unit-tested; the OS capture surface is not CI-testable).
- **Multi-Device Impact**: Capture is local to the node that prompts; no passphrase crosses the wire.

#### `ATK-023`: Operator grant replay or reuse for another action
- **Risk**: High.
- **Attacker Model(s)**: `A1`, `A3` (a process that obtains the session), `A4` (a malicious or buggy plugin).
- **Affected Asset(s)**: Credentials & Capabilities; policy/mode control.
- **Description**: A valid Operator grant is replayed, or reused with different parameters, to submit another policy, mode or baseline action than the one approved.
- **Preconditions**: A grant identifier that is bearer-only, not action-bound, reused, or not consumed atomically; a grant issued in the future or with a TTL above 900 s is accepted.
- **Current Status in Plugin**: **N/A** today; phase-3 design only.
- **Kernel Property Allocation**:
  - **`v1 kernel` (phase 3)**: a **single-use grant bound to the SHA-256 of the canonical `{method, params}`** (operation, Swarm, policy/control/mode revisions, candidate digest, operation ID) with a TTL of at most 900 s; a grant with `issued_at` in the future or a TTL above 900 s is denied. It is consumed in its own transaction **before** the operation executes and stays consumed on failure. There is no Operator session and no bearer grant secret on the wire; a mismatch, reuse or expiry is a uniform deny; audit records the method and the bound action (design revision `16fa6b7`).
  - **Residual accepted under `R1`**: a same-UID attacker who captures a live grant can still cause the one bound action before it is consumed; replaying the same action is blocked by the operation ID/idempotency, but the first execution was already authorized. OS isolation closes capture.
- **Conformance Vector Testable**: **Yes** (binding tuple, single use, expiry, uniform deny).
- **Multi-Device Impact**: Sessions are per node and never portable.

#### `ATK-024`: Recovery-path abuse
- **Risk**: High.
- **Attacker Model(s)**: `A1`, `A3` (runs the CLI), `A4` (plugin invoking recovery), operator error.
- **Affected Asset(s)**: Credentials & Capabilities; phase-3 evidence.
- **Description**: The attacker resets, changes or recovers the passphrase without the old one, or uses a recovery path that issues a session without the passphrase, then submits a phase-3 baseline or mode change.
- **Preconditions**: An RPC or plugin-triggered recovery path; a recovery that does not require the old passphrase or an out-of-band human bootstrap; no audit or rate limit.
- **Current Status in Plugin**: **N/A** today; phase-3 design only.
- **Kernel Property Allocation**:
  - **`v1 kernel` (phase 3)**: `operator passphrase change` requires the current passphrase and `operator passphrase recover` requires the recovery code; both are local-terminal-only, rate-limited by the backoff of the operator (SPEC §12.4), refuse token-only recovery, and emit an audit event with the method. `operator passphrase set` is allowed only when the operator has no passphrase (the initial set or after a rotation), reads the new passphrase twice, and has no old-passphrase check or backoff. No Paseo/plugin RPC can reset or replace a credential.
  - **Local bootstrap by rotation (`R1`)**: `principal rotate` followed by `operator passphrase set` replaces a passphrase without the old one or the recovery code. It needs access to the kernel home (the `set` step also needs a local terminal) and is not rate-limited. The old token stops working at once, and both steps are audited, but no CLI command prints those audit events today. The principal stays the same, so the kernel keeps trusting earlier baselines and windows. The human evidence rule in EXT-PASEO §12.4 "Evidence after a rotation" covers this; the kernel does not enforce it.
  - **Residual accepted under `R1`**: a same-UID attacker can run the CLI as the human and use the bootstrap/recovery it is entitled to; OS isolation closes this.
- **Conformance Vector Testable**: **Yes** (RPC refusal, old-passphrase requirement, audit event).
- **Multi-Device Impact**: Recovery is local to the node; no remote reset.
- **Cross-reference**: `swarm adopt` (ATK-044) is the offline path for a Swarm with no
  live operator; it refuses while a live operator has the Swarm.

#### `ATK-025`: Downgrade to token-only audits counted as phase-3 evidence
- **Risk**: Critical (evidence integrity; it can make a phase-3 gate pass without the human passphrase).
- **Attacker Model(s)**: `A1`, `A4` (malicious member or plugin bypassing the prompt), misconfiguration, or operator error.
- **Affected Asset(s)**: Credentials & Capabilities; audit ledger and phase-3 gate evidence.
- **Description**: A token-only Operator action (no passphrase) is accepted, recorded without a method, or counted as a phase-3 baseline/mode change; the gate then treats a token-authenticated action as passphrase-authenticated evidence.
- **Preconditions**: The audit record lacks `auth_method`; the gate accepts any successful baseline/mode change; the plugin can self-declare the method; a fallback path exists.
- **Current Status in Plugin**: **N/A** today; phase-3 design only.
- **Kernel Property Allocation**:
  - **`v1 kernel` (phase 3)**: every Operator audit event records `auth_method` (`token` or `token+passphrase`); baseline and mode changes required for phase-3 evidence are refused with a token-only session; reports and provenance expose the method; the plugin cannot declare it. Token-only remains valid only for phase-2/shadow operations and for the methods that SPEC §12.4 lists as not gated. One of them is the Operator's `member.terminate` (`remove`, `stop_all`; ADR 261212-193000 §3): its operation and audit event record `token`, and the policy revision that `stop_all` writes keeps the committer of the revision it replaces, so it never makes an untrusted baseline trusted.
  - **Residual accepted under `R1`**: a same-UID attacker who replaces the kernel binary or the audit store can forge the method (ATK-019, ATK-008); the release SHA-256 and a non-agent-writable launch path are the mitigation, and OS isolation closes the rest.
- **Conformance Vector Testable**: **Yes** (token-only phase-3 refusal, audit method, report provenance).
- **Multi-Device Impact**: The method is part of the per-node audit and is replicated with it.

#### `ATK-026`: Switch-point double delivery or loss, in-flight work and rollback
- **Risk**: Critical.
- **Attacker Model(s)**: `A1`, `A4`, or a fault during the switch.
- **Affected Asset(s)**: Delivery path, audit ledger, policy authority.
- **Description**: The authority switch (`off`/`shadow` → `kernel_primary`, or back)
  races native sends, the plugin outbox and the kernel outbox. An item in flight on
  both sides can be delivered twice (native and kernel) or dropped by both; a stale
  worker can deliver after the switch; a rollback can replay work whose outcome is
  unknown.
- **Preconditions**: Switching while native sends or queued items are in flight; no
  fence; no recorded disposition for old-path work; rollback without a new fence.
- **Impact**: Duplicate or lost messages, ledger divergence, evidence corruption.
- **Proposed Mitigation / Residual**: A per-Swarm switch fence: stop native admission,
  wait for in-flight native sends to settle or explicitly abandon them with a visible
  reason, settle/abandon the plugin outbox, then let the kernel admit new work. No
  state-unknown old-path item is replayed. Rollback is a new fenced switch with the
  same settlement rule. The switch review lists the expected-difference codes observed
  in shadow, and the human confirms each because it becomes a real behaviour change in
  `kernel_primary` (ADR §6); the switch is Operator-gated (ATK-036). Residual: native
  `send_agent_prompt` bypass (ATK-035) cannot be fenced; a same-UID process can still
  act outside the fence (`R1`).
- **Human Decision**: **Decided** (ADR 261209-140000, `ee08764`): human chose A — drain before cutover; after the fence, items that cannot be delivered within the timeout are explicitly abandoned and listed in the UI.
- **Phase-3 Closing Evidence**: Fault-injection at the fence with an in-flight direct
  send and a capped queue item, before and after the commit; exactly-once or an
  audited abandonment; no post-fence native admission; rollback test with no replay.

#### `ATK-027`: Stale plugin worker or native delivery after the switch
- **Risk**: Critical.
- **Attacker Model(s)**: `A1`, `A4`.
- **Affected Asset(s)**: Delivery path, policy authority.
- **Description**: A plugin worker from before the switch (or a second worker surviving
  a reload) still holds outbox state and calls native delivery after the Swarm is in
  `kernel_primary`, bypassing kernel authorization and duplicating messages.
- **Preconditions**: Worker/reload race; no per-Swarm mode check on native admission;
  no driver epoch; a second worker.
- **Impact**: Native delivery without kernel control and double delivery.
- **Proposed Mitigation / Residual**: The host-local per-Swarm mode record is checked
  under the Project lock at every native admission; the switch revokes the old Driver
  epoch and fences the old worker; a stale worker fails closed. The plugin reloads or
  terminates the old worker. Residual: direct native tools called by a same-UID
  process (ATK-003/035) cannot be stopped by the plugin; OS isolation.
- **Human Decision**: None.
- **Phase-3 Closing Evidence**: Old/second worker after the switch, reload race,
  epoch-mismatch lease rejection; no native effect and no duplicate.

#### `ATK-028`: Switch fence proof and rollback replay
- **Risk**: High.
- **Attacker Model(s)**: `A1`, `A4`, or a fault.
- **Description**: The switch claims `kernel_primary` without proof that native
  admission stopped, or a rollback replays old-path work whose state is unknown.
- **Preconditions**: Non-atomic fence; no barrier; no audit of the disposition;
  rollback treated as a mode flag rather than a new fenced switch.
- **Impact**: The kernel is authoritative while native delivery continues, or messages
  are replayed/garbled on rollback.
- **Proposed Mitigation / Residual**: The kernel commits the switch only after the
  Driver reports the fence: the queue disposition, the native admission barrier and
  the absence of native admissions after the fence timestamp. The audit records the
  mode, epoch, fence time, disposition and the Driver report. Rollback is a new fenced
  switch; unknown work is never replayed. Residual: native bypass (ATK-035) is outside
  the fence; same-UID processes can act directly.
- **Human Decision**: None, unless the human wants a stricter proof (e.g., a native
  admission tombstone file) than the audit plus queue disposition.
- **Phase-3 Closing Evidence**: Barrier test with a concurrent native admission after
  the fence (rejected); audit fields; rollback test.

#### `ATK-029`: Driver impersonation and delivery-lease replay
- **Risk**: High.
- **Attacker Model(s)**: `A1`, `A3`.
- **Affected Asset(s)**: Delivery path, credentials.
- **Description**: A local process impersonates the plugin Driver principal (token) or
  replays a previously issued delivery lease to deliver an old message or deliver
  twice.
- **Preconditions**: Driver token readable by the same UID; lease not bound to an
  epoch/delivery/recipient/expiry; no single-use; no capability check.
- **Impact**: Unauthorized or duplicate delivery, stale messages, ledger divergence.
- **Proposed Mitigation / Residual**: Driver is a principal with a 256-bit hashed
  token, proof-before-token handshake and capability declaration. A lease binds the
  session epoch, delivery ID, recipient, expiry and a fencing epoch; it is single-use
  and consumed atomically. A stale-epoch or consumed lease is rejected; a driver with
  `idempotent_deliver` may reuse the delivery key, otherwise an uncertain retry is
  not redelivered. Residual: a same-UID process can read the Driver token (`R1`); OS
  isolation.
- **Human Decision**: None.
- **Phase-3 Closing Evidence**: Lease replay, stale-epoch, token rotation/revocation,
  idempotent/non-idempotent redelivery tests.

#### `ATK-030`: Forged `handed_off` or occupancy reports
- **Risk**: High.
- **Attacker Model(s)**: `A1`, `A4`.
- **Affected Asset(s)**: Delivery ledger, authorization/cap decisions.
- **Description**: The Driver reports `handed_off` without delivering, or reports false
  occupancy (idle/running/awaiting) to skew cap/concurrency decisions; a report for a
  different session/epoch is accepted. Occupancy cannot make a member valid: member
  state comes from the kernel's policy, lineage and the Driver's `session.bind`.
- **Preconditions**: Driver reports trusted as evidence; no session/epoch binding; no
  reconciliation with native evidence; no `consumed`.
- **Impact**: Lost messages marked as delivered; cap bypass or starvation; wrong
  authorization.
- **Proposed Mitigation / Residual**: `handed_off` means the Driver accepted delivery,
  not that the model read it; `consumed` is recorded only when the capability is
  declared. Occupancy/lease reports are bound to the session epoch and `agent_ref`
  and carry their source; `driver.occupancy` is a concurrency signal only, never
  member state. Reconcile against native queue evidence where available.
  The audit records the Driver report separately from independent evidence. Residual:
  a compromised Driver cannot be proven wrong without the harness; phase-3 evidence
  relies on the Driver and must say so.
- **Human Decision**: **Decided** by ADR §5/§9: Driver-attested delivery is the phase-3 evidence, with the unverified-read limitation; no independent harness signal is required.
- **Phase-3 Closing Evidence**: Forged handoff/occupancy with epoch mismatch; reconcile
  mismatch; report provenance shows the source.

#### `ATK-031`: Wrong-session delivery (epoch or `agent_ref` mismatch)
- **Risk**: Critical.
- **Attacker Model(s)**: `A1`, `A4`, or a fault.
- **Affected Asset(s)**: Delivery path, session identity.
- **Description**: A lease or delivered envelope is applied to a replaced/restarted
  session (stale epoch) or a different `agent_ref`, so a message reaches the wrong
  member or is accepted by a session that no longer exists.
- **Preconditions**: Session reset/restart between lease and delivery; lease not bound
  to epoch/agent; a reused session/agent ID.
- **Impact**: Wrong recipient, stale delivery, lost authorization context.
- **Proposed Mitigation / Residual**: The lease binds the session epoch and
  `agent_ref`; the Driver verifies before delivery; the kernel rejects a report for a
  different epoch/agent and marks the delivery `uncertain`/reconciles. A replaced
  session never receives an old lease. Residual: a harness that reuses IDs must report
  the epoch; the kernel cannot see inside the harness.
- **Human Decision**: None.
- **Phase-3 Closing Evidence**: Epoch/agent mismatch tests; reset during
  `dispatching`; reconcile outcome.

#### `ATK-032`: Reconcile after reconnect (uncertain and dispatching)
- **Risk**: High.
- **Attacker Model(s)**: `A1`, `A4`, or a fault.
- **Affected Asset(s)**: Delivery state, ledger.
- **Description**: After a Driver reconnect or kernel restart, `dispatching` and
  `uncertain` deliveries are left unsettled; a Driver claims state without evidence;
  a message is duplicated or lost.
- **Preconditions**: Crash/reconnect; no mandatory reconcile; hooks treated as
  evidence; stale session state.
- **Impact**: Duplicate/lost delivery, wrong state, evidence gaps.
- **Proposed Mitigation / Residual**: Mandatory `reconcile` on reconnect: registered
  session epochs, native queue evidence and occupancy; the kernel settles
  `dispatching`/`uncertain` and records the evidence. Only the Driver's real state
  registers an epoch; hooks do not. Unresolved deliveries stay visible as uncertain.
  Residual: native queue evidence may be incomplete or unavailable; the kernel then
  stays uncertain rather than guessing.
- **Human Decision**: None.
- **Phase-3 Closing Evidence**: Crash/reconnect tests, uncertain paths, reconcile
  mismatch, no double delivery.

#### `ATK-033`: Kernel-primary outage: fail-closed, DoS and forced fallback
- **Risk**: Critical.
- **Attacker Model(s)**: `A1`, `A3`, `A4`, or a fault.
- **Affected Asset(s)**: Availability, delivery path, policy authority.
- **Description**: In `kernel_primary` the kernel is killed, blocked, made slow or
  version-incompatible. A fallback to native delivery would deliver without kernel
  authorization/ledger; a hard reject stops the Swarm (availability DoS); an attacker
  could force a downgrade.
- **Preconditions**: Any fallback path; timeouts that accept native delivery; the mode
  not checked on each operation; a user/operator path that silently downgrades.
- **Impact**: Unauthorized delivery, split authority, or a full stop of the Swarm.
- **Proposed Mitigation / Residual**: Fail closed: every kernel-primary send, Apply
  and lifecycle intent requires the kernel; unreachable/refusing/slow/version-mismatch
  returns a clear `kernel_unavailable`/`not_ready` and never falls back. The UI shows
  the state; a deliberate downgrade is an Operator-gated, audited switch (ATK-036),
  never automatic. DoS remains an availability risk by design; OS-level protection is
  outside the kernel. Residual: same-UID can kill the process; a user can choose to
  downgrade.
- **Human Decision**: **Decided** by ADR §7: hard reject, no local queue; a rollback exists only through the gated Operator switch.
- **Phase-3 Closing Evidence**: Outage matrix (kill/block/slow/version) → no native
  effect, no ledger change; forced-fallback attempt rejected; UI/operator downgrade
  path audited.

#### `ATK-034`: Fenced lifecycle intents: double execution, after revocation and liveness
- **Risk**: Critical.
- **Attacker Model(s)**: `A1`, `A4`, or a fault.
- **Affected Asset(s)**: Session lifecycle, policy/membership, spawn budgets.
- **Description**: Apply/reset/spawn/terminate are authorized by the kernel and
  executed by the Driver, but an intent runs twice, runs after the member/session is
  revoked, or uses cached liveness so a recipient/target is dead or replaced.
- **Preconditions**: Intent replay; no operation ID/epoch/expiry; revocation without
  invalidating pending intents; liveness from stale facts.
- **Impact**: Duplicate members/sessions, terminated-after-revoke, messages to dead or
  wrong sessions, budget drift.
- **Proposed Mitigation / Residual**: Every intent carries an operation ID, epoch,
  target, expected state and expiry; the Driver executes idempotently and reports the
  result; the kernel commits once. Revocation increments the epoch and invalidates
  pending intents; execution checks the current epoch. Liveness for recipients and
  targets comes from real Driver/session state at execution and reconcile, not cached
  phase-2 facts (the phase-2 residual). A lifecycle the Driver cannot execute is
  disabled on that Swarm. Residual: a race between execution and revocation is
  recorded and reconciled; the harness remains authoritative for what it did.
- **Human Decision**: Accept disabling a lifecycle on a Swarm whose Driver cannot
  report the needed capability/evidence?
- **Phase-3 Closing Evidence**: Double-execution, execute-after-revoke, stale-liveness,
  crash mid-intent, disabled-lifecycle tests.
- **Member methods**: the concrete `member.spawn`, `member.approve`, `member.reject`
  and `member.terminate` surface is catalogued in `ATK-037`–`ATK-041`.

#### `ATK-035`: Native `send_agent_prompt` bypass remains in phase 3
- **Risk**: High.
- **Attacker Model(s)**: `A1`.
- **Affected Asset(s)**: Delivery path, audit completeness.
- **Description**: Paseo's native `send_agent_prompt` (and provider subagents) still
  bypass kernel authorization, the ledger and the Driver. A member can send outside
  the kernel; phase-3 evidence undercounts the real traffic.
- **Preconditions**: Paseo exposes the native tool; the harness allows it.
- **Impact**: Unauthorized/uncounted delivery, misleading phase-3 evidence.
- **Proposed Mitigation / Residual**: State it as a documented limitation; detect
  best-effort from native timelines/feed and show the bypass count, but never treat
  it as kernel evidence. The phase-3 gate compares kernel-managed sends and reports
  the bypass volume separately. Request that Paseo hide or mediate the native route
  (phase 4 / kernel-only). Residual: sends that leave no timeline trace are
  undetectable; the plugin cannot enforce.
- **Human Decision**: **Decided** (ADR 261209-140000, `ee08764`): A — detection only in phase 3; Paseo mediation is deferred.
- **Phase-3 Closing Evidence**: Bypass detection/provenance, report flag, evidence
  denominator; no claim that the kernel saw all traffic.

#### `ATK-036`: Operator passphrase gating of the switch and downgrade
- **Risk**: Critical.
- **Attacker Model(s)**: `A1`, `A3`, `A4`.
- **Affected Asset(s)**: Policy authority, operator credentials, phase-3 evidence.
- **Description**: The switch into/out of `kernel_primary` (and a downgrade) is the
  highest-authority action; if a token-only operator can perform it, or the audit
  omits the method, a member or plugin can move authority without the human
  passphrase, and the phase-3 gate can count it as evidence.
- **Preconditions**: The switch is not on the gated method list; token-only sessions
  accepted for phase-3 operations; `auth_method` not recorded; downgrade not visible.
- **Impact**: Unauthorized authority switch, forged phase-3 evidence, regression to
  phase-2 authority.
- **Proposed Mitigation / Residual**: The switch and its rollback are gated methods
  requiring an action-bound `token+passphrase` grant (ATK-020–ATK-025): Argon2id hash,
  single-use grant bound to the canonical `{method, params}`, consumed before the
  operation, audited as `token+passphrase`, no session. Token-only switch/downgrade
  is refused; a downgrade is visible and revokes the kernel-primary evidence.
  Remove and Stop All are not behind this gate (ADR 261212-193000 §3): a stolen
  operator token cannot move authority, but it can end every generated member
  (ATK-039). Turning automatic spawning on again is gated (`policy.commit`).
  Residual: a same-UID process can replace the binary or insert a grant row (`R1`,
  ATK-019/020–025); OS isolation closes the rest.
- **Human Decision**: **Decided** (ADR 261209-140000, `ee08764`): A — both directions are passphrase-gated, including the offline rollback escape hatch.
- **Phase-3 Closing Evidence**: Token-only switch refused; grant bound to the switch
  action; replay/other-action refused; audit method; downgrade evidence excluded.
- **Cross-reference**: `swarm adopt` (ATK-044) uses the same passphrase gate and
  backoff for an offline operator change, and only aborts an open switch.

#### `ATK-037`: `member.spawn`: forged parent attestation and caps/rate
- **Risk**: High.
- **Attacker Model(s)**: `A1`, `A4`.
- **Affected Asset(s)**: Membership, spawn budgets, policy/lineage authority.
- **Description**: A Driver attests a parent session for `member.spawn`; a forged or
  stale parent session (wrong epoch/agent), a non-live chain, spawning past the caps
  or rate, a duplicate proposal, or a grant escalation can create members the human
  did not intend.
- **Preconditions**: A compromised/buggy Driver; parent liveness not checked against
  the current epoch; caps/rate taken from plugin-reported state; no proposal dedupe;
  grants not narrowed along the chain.
- **Impact**: Unauthorized or extra members, budget exhaustion, delegation
  escalation, cap bypass.
- **Proposed Mitigation / Residual**: The parent session must be current and belong
  to a policy member or an `active` lineage member (Driver-attested epoch, not shadow
  facts); `member_id` must be free; every chain link must be live and grant
  `swarm.spawn`, with requested grants narrowed at each link; hard caps and the rate
  window come from kernel state in the same transaction; an identical pending
  proposal is returned, a different one conflicts; the audit carries parent, member,
  reasons and `lineage_revision`. Methods are refused on `off`/`shadow`. Residual: a
  compromised Driver can attest a parent it controls; the kernel cannot see inside
  the session; Driver token is same-UID readable (`R1`); a backward clock can
  re-allow rate-counted spawns (documented, no clock control under `R1`).
- **Human Decision**: None for the accepted caps; decide whether a Driver-attested
  parent on a compromised Driver is acceptable under `R1`.
- **Phase-3 Closing Evidence**: Forged/stale parent, non-live chain, cap/rate
  boundaries, duplicate proposal, grant escalation, `off`/`shadow` refusal.

#### `ATK-038`: `member.approve` and `reject`: digest binding, stale proposal, re-authorization and gating
- **Risk**: High.
- **Attacker Model(s)**: `A1`, `A4`.
- **Affected Asset(s)**: Membership, operator authority, phase-3 evidence.
- **Description**: Approval without quoting the stored proposal digest, approval of a
  stale/superseded proposal, approval against a parent that changed or died, a
  `member_id` taken in between, a token-only approval if the method is not gated, or a
  reject flood by a same-UID process (a DoS on manual spawning).
- **Preconditions**: Digest not bound; proposal state not checked; no re-authorization;
  gating off; unbounded pending proposals/rejects; the plugin's `request_digest` not
  bound to what it launches.
- **Impact**: Wrong member admitted, authority escalation, approval DoS, evidence
  corruption.
- **Proposed Mitigation / Residual**: The kernel computes `proposal_digest` over every
  proposal field plus `swarm_id`; `member.approve` must quote it and is
  re-authorized against current policy ∪ lineage; closed proposals conflict; a taken
  `member_id` supersedes; hard limits return `busy`; on `kernel_primary` the call
  requires an action-bound `token+passphrase` grant (pending human); `member.reject`
  is ungated but audited; proposal caps (64/8) bound the flood. Residual: a same-UID
  process can reject pending proposals (DoS, `R1`, audited); the plugin's
  `request_digest` binds the human to what the plugin says it will launch, so a
  compromised Driver could launch differently after approval — the kernel record wins
  and the divergence is visible; a Driver token is same-UID readable.
- **Human Decision**: **Decided** (ADR 261209-140000, `ee08764`): A — every `member.approve` needs an action-bound passphrase grant.
- **Phase-3 Closing Evidence**: Digest mismatch, stale/closed, parent changed/died,
  `member_id` taken, gated without grant, reject flood/audit, `off`/`shadow` refusal.

#### `ATK-039`: `member.terminate`: cascade, delivery failure and the bind/terminate race
- **Risk**: Critical.
- **Attacker Model(s)**: `A1`, `A4`, or a fault.
- **Affected Asset(s)**: Session lifecycle, deliveries, audit ledger.
- **Description**: A forged actor session, termination of a configured or
  non-descendant member, a cascade/`stop_all`, deliveries to terminated members, a
  bind racing the termination, or an archive failure that leaves a native session
  alive.
- **Preconditions**: Actor session not current; target check missing; cascade not one
  transaction; delivery states not updated; bind/terminate not serialized; archive
  failure treated as a rollback.
- **Impact**: Wrong member terminated, lost/stuck messages, split state between the
  kernel record and native sessions.
- **Proposed Mitigation / Residual**: The actor session must be current; the target
  must be a non-terminated lineage member (configured target forbidden); the actor is
  authorized (Orchestrator or an ancestor with `swarm.spawn`); target and descendants
  are terminated in one transaction; `queued` deliveries become `expired` with reason
  `member_terminated` (`uncertain` when an earlier outcome is unknown), `dispatching`
  becomes `uncertain`, `uncertain`/terminal stay;
  pending proposals with a terminated parent are superseded, and `stop_all`
  supersedes every pending proposal and always writes a new policy revision, except
  over a policy that is damaged (no commit replaces that one either), so an approval
  or a `policy.commit` that was asked for before the stop and runs after it has no
  effect. A proposal that was damaged during the stop ends at the first start
  after its repair, by the order of the audit trail and not by the time; a damaged
  `member.terminate` event counts as a `stop_all`; the single writer
  serializes bind/terminate and each transaction re-reads state; an archive failure
  does not undo the kernel revocation; one audit event per member plus a summary.
  Residual: native `send_agent_prompt` from a surviving native session remains a
  bypass (ATK-035); an archive failure is visible but the native session may still
  exist; same-UID. `remove` and `stop_all` need only the operator token: whoever
  holds it can end every generated member without a human present, which expires
  their queued messages and cannot be undone. Configured members are not affected,
  and automatic spawning can only be turned off this way. The audit event names the
  caller and `auth_method: token`. A call that changes nothing still writes one
  operation and one audit event, without a limit on their number; a `stop_all`
  writes a policy revision with its own event too. An audit row whose kind or Swarm
  cannot be read belongs to nobody: if it is the only trace of a `stop_all`, a
  proposal that was damaged during that stop stays pending after the repair and can
  be approved, by an operator with a passphrase grant. A waiting `policy.commit`
  that makes a generated member a configured one can bring it back when it runs
  after `remove`.
  `principal rotate` ends the use of a stolen token.
- **Human Decision**: **Decided** (ADR 261212-193000 §3, 2026-12-12): `remove` and
  `stop_all` run with the operator token alone, so that an emergency stop never waits
  for a passphrase. The residual above is accepted.
- **Phase-3 Closing Evidence**: Token-only `remove`/`stop_all` recorded as `token` with
  an unused grant left unconsumed, the kept policy committer, cascade/`stop_all`,
  configured target, non-ancestor, self-target, queued/dispatching delivery states,
  bind/terminate interleavings in both orders, archive failure, mutation retry;
  `stop_all` before and after a waiting approval and a waiting `policy.commit`, a
  proposal and an audit event damaged during the stop, a clock that went back.

#### `ATK-040`: Admission deadline `never_bound` and cap release
- **Risk**: Medium.
- **Attacker Model(s)**: `A4`, or a fault (native creation fails).
- **Affected Asset(s)**: Lineage caps, availability of spawning.
- **Description**: An `admitted` member never binds (the native creation failed), so
  it holds a cap slot indefinitely; a delayed tick or a backward clock step delays
  the deadline; a bind racing the expiry can be terminated just after it bound.
- **Preconditions**: Tick stopped or delayed; clock step backwards; bind/expiry not
  serialized.
- **Impact**: Cap exhaustion, orphan admitted members, a just-bound member terminated.
- **Proposed Mitigation / Residual**: The kernel tick terminates an unbound `admitted`
  member after the deadline (15 min default) with reason `never_bound`, audit event
  and cap release; bind and expiry are serialized by the single writer and each
  re-reads the state; a restart resumes the tick. Residual: a backward clock can
  delay expiry (`R1`); a paused tick delays it temporarily; the deadline is a bound,
  not a guarantee.
- **Human Decision**: None.
- **Phase-3 Closing Evidence**: Fake-clock expiry, bind/expiry race in both orders,
  restart resume, cap release, audit.

#### `ATK-041`: Switch migration of generated members: parentless block and gated import
- **Risk**: Critical.
- **Attacker Model(s)**: `A1`, `A4`.
- **Affected Asset(s)**: Membership, policy authority, the switch.
- **Description**: The switch to `kernel_primary` imports live generated members into
  lineage; a live parentless generated member (no recorded parent) would be imported
  without a verifiable chain, or the import could happen under an ungated/mismatched
  policy revision, partially, or while a member changes between review and commit.
- **Preconditions**: Live parentless generated members; import not transactional; the
  switch not gated; the policy digest not approved; no precondition check.
- **Impact**: Unauthorized or untracked members, policy drift, failed switch, split
  authority.
- **Proposed Mitigation / Residual**: The switch is a gated Operator operation
  (ATK-036). Its precondition: no live parentless generated member; if one exists the
  switch fails with `conflict`/`parentless_member` and the review lists it for
  termination or re-approval with a recorded parent. Live verified generated members
  are imported as lineage (`active` with a current session epoch, else `admitted` with
  the deadline), removed from the committed policy, producing a new policy revision
  and digest the human approves as part of the switch; the whole import is one
  transaction. Rollback to `shadow` (if allowed) terminates nothing and the shadow
  baseline re-projects them. Residual: a non-live parentless member is not imported
  and reads `lineage_unknown` if it later appears; a Driver-attested live state can be
  wrong (ATK-030); whether rollback exists is a human decision.
- **Human Decision**: **Decided** (ADR 261209-140000, `ee08764`): A — a gated rollback exists (including offline); live parentless members block the switch until terminated or re-approved with a recorded parent.
- **Phase-3 Closing Evidence**: Parentless block, live import `active`/`admitted`,
  policy revision/digest, gated switch, partial-failure rollback, rollback test.

#### `ATK-042`: Authoritative drain/expiry inputs and Observer facts
- **Risk**: High (cap/queue/expiry bypass, or a member-state/lineage change).
- **Attacker Model(s)**: `A1`, `A4`.
- **Affected Asset(s)**: Delivery concurrency, expiry, member state, lineage.
- **Description**: In `kernel_primary`, drain and expiry must decide from kernel
  delivery state and the kernel clock. A malicious or buggy plugin reports a larger
  `cap`, a zero `position`, a later `now_ms` or false `running`, or an Observer submits
  `session_bound`/`occupancy` facts, to make a blocked send allowed, reorder the
  queue, prevent an expiry, or change member state or lineage.
- **Preconditions**: The authoritative path reads the shadow comparator's stage data
  or Observer facts; a shared code path with shadow; plugin-reported cap/position/now
  accepted as authority.
- **Impact**: Cap and queue-order bypass, expiry bypass, unauthorized delivery,
  member state or lineage changed by an unprivileged observer.
- **Proposed Mitigation / Residual**: Kernel-primary drain uses the kernel's own
  leases, occupied slots and queue order; expiry uses the kernel clock. The shadow
  stage fields `cap`, `running`, `position` and `now_ms` are never read for authority,
  and an Observer cannot call member methods or change member state/lineage. The
  authenticated Driver's `driver.occupancy` is the only accepted **concurrency/bypass**
  signal. Member state — whether a recipient or target is valid — comes only from the
  kernel's policy, its lineage and the Driver's `session.bind`; a recipient without a
  current session is still queued. A contrary stage or Observer report cannot change a
  decision. Residual: a compromised Driver can lie on the accepted concurrency channel
  (`R1`/ATK-030); member state still requires `session.bind`; OS isolation.
- **Human Decision**: None; the §5 Driver concurrency/occupancy trust is an accepted
  residual.
- **Phase-3 Closing Evidence**: Contrived shadow stage data (`cap` larger,
  `running` true, `position` 0, `now_ms` later) and Observer facts leave the
  authoritative decision unchanged; a valid `driver.occupancy` changes only the
  documented concurrency bypass; a `session.bind` changes member state; a recipient
  without a current session is still queued; an authority test asserts no shadow
  table/comparator read.

---

#### `ATK-043`: Ordinary data volume makes a response exceed `max_frame`

- **Risk**: High (a client loses the connection, and a committed change read as
  `internal` can be resent under a new `operation_id`).
- **Attacker Model(s)**: `A1`, `A3`; none required for accumulated ordinary data.
- **Affected Asset(s)**: Availability of the IPC connection; operation semantics
  and dedupe.
- **Description**: `swarm.list`, `lineage.get`, `member.proposals`,
  `intent.list` and `paseo.shadow.windows` never compared their result with
  `max_frame`; `transport/src/unix.rs` closes the connection for an oversized
  response. A committed `member.terminate` or `policy.commit` with a plan can
  exceed the frame when `max_frame` is below about 66 KB. A client that reads
  `internal` as "nothing changed" and resends under a new `operation_id`
  commits a second operation; `operation.lookup` must never answer `absent`.
- **Preconditions**: ordinary accumulated data above `max_frame`, or a
  `max_frame` below the change's result; a client that treats `internal` as a
  failure.
- **Current Status in Plugin**: kernel path; P3-24 is the fix, required before
  activation.
- **Kernel Property Allocation**: `v1 kernel` (P3-24): the four paged reads
  return fewer items, at least one, with `next_cursor`; `lineage.get` and every
  other oversized read answer `internal` with an operational note and the
  connection stays open; a committed change commits and answers `internal`
  (never refused before commit), the same `operation_id` retries without a new
  commit, `operation.lookup` answers `internal` and never `absent`, and a restart
  with a higher `max_frame` returns the original result. The approved SPEC §7.1
  paragraph plus client guidance (`internal` means committed/unknown; retry the
  same `operation_id`; never resend under a new one).
- **Conformance Vector Testable**: **Yes** (paged reads, frame/connection,
  committed change and lookup; both stores).
- **Multi-Device Impact**: none; response bounds are local.

#### `ATK-044`: Taking over a Swarm with `swarm adopt`

- **Risk**: High (control of a Swarm changes without the earlier operator's consent,
  and the plugin's one-live-operator recovery assumption breaks).
- **Attacker Model(s)**: `A1`, `A3` (runs the CLI), `A4` (plugin invokes the CLI);
  operator error.
- **Affected Asset(s)**: Policy authority, operator credentials and scopes, the
  audit trail, and the single-live-operator invariant.
- **Description**: `swarm-kernel swarm adopt` hands an orphaned Swarm to another
  operator. The abuse is to run it while a live operator still owns the Swarm, to
  gain the Swarm with a token alone or a skipped passphrase, to bypass the state
  comparison, or to close a switch that the earlier operator approved without
  recording both sides.
- **Preconditions**: Adoption accepted while a live operator has the Swarm; a wire
  method or plugin RPC can invoke it; the instance lock, the passphrase gate or the
  transaction checks are skipped; the audit omits one operator.
- **Impact**: policy, switch and downgrade control moves without approval; an open
  transition is closed without a trace; two live operators hold one Swarm, which
  breaks the plugin's recovery rule.
- **Proposed Mitigation / Residual**: The kernel must be stopped; the command holds
  the instance lock from the first read to exit; the adopter enters the passphrase
  at the terminal under that operator's backoff. The transaction refuses while any live
  operator has the Swarm (`conflict` / `operator_live`), re-checks the adopter's
  revocation and credential epoch, and compares authority, revisions,
  `driver_epoch` and the open transition with what the human saw. It only ever
  aborts, never commits or continues; the authority and every revision stay. The
  audit names both operators when the earlier one is known. Residual (`R1`): a
  same-user process that can write the kernel home can already create or rotate an
  operator; the passphrase proves the adopter is present, not that the earlier
  operator agrees; revoking the earlier operator first and adopting is a two-step
  audited path. Only the test-only `seed_scope` can give two operators the same
  Swarm.
- **Conformance Vector Testable**: **Partly** — CLI tests; no `swarm.adopt` method
  exists on the wire, and `operator approve` refuses it.
- **Closing Evidence**: refused with a live operator, including one that adopted the
  Swarm before the command took the lock; refused for a wrong passphrase, without a
  terminal, with `kernel_running`, and for a damaged store; refused when the adopter
  is revoked or rotated, or any compared value changes, while the prompt is open;
  both transition phases (`fencing_in`, `draining_out`) aborted with the authority
  and revisions unchanged; a crash before and after the commit, each followed by a
  second run; a later revocation of the adopter leaves the Swarm orphaned again; at
  most one live operator per Swarm after any sequence of register, create, rotate,
  revoke and adopt.
- **Multi-Device Impact**: local to the node holding the kernel home; no remote
  adoption. The invariant is per kernel store, the future single-device authority.

#### `ATK-045`: Session credential theft or replay by another process of the same OS user

- **Risk**: High (impersonation of a member session; **accepted residual** for
  same-UID processes under `R1`, not a kernel defect).
- **Attacker Model(s)**: `A1` (compromised configured member with unsandboxed
  shell), `A2` (spawned descendant), `A3` (unrelated same-UID local process).
  A different OS user is covered by the IPC/home permission checks and is not
  the accepted residual.
- **Affected Asset(s)**: Session credentials, member/session identity,
  authorization ceiling, audit ledger.
- **Description**: In v0.4 an agent session authenticates to the kernel with a
  kernel-issued session credential (ADR 261221-232657 Q2 A). A process running
  as the same OS user can read the session's environment, a token file, or
  process memory (`ptrace`) and replay the credential over local IPC before its
  expiry. It can also read `discovery.json` and connect if it is the same
  owner UID. The attack is replay as the victim session: send messages as that
  member, read its inbox, and mark its messages `consumed`.
- **Preconditions**: The credential is delivered to the session process through
  an environment variable, inherited descriptor or owner-only file; another
  process runs under the same OS UID; the credential is still valid (not
  expired, revoked or superseded); the kernel accepts the token from any
  connection of the owner UID (today's bearer-token model).
- **Impact**: Forged sends, unauthorized reads or `consumed` acknowledgements
  for the victim member/session while the credential is valid; audit shows the
  victim session principal, so the impersonation is repudiable only by host
  inspection.
- **Proposed Mitigation / Residual**: **Accepted limitation** stated in the
  threat model and docs (ADR Q2 A): on one device the guarantee is that an
  agent cannot impersonate another from message content and cannot exceed its
  credential's ceiling — not same-UID process isolation. SPEC §15.3 kernel
  mitigations that bound the exposure: the token is 32 random bytes returned
  once to the issuer (no `operation_id`, never answered from a stored result;
  `session.open` replay withholds it with `credential_withheld: true`),
  stored only as SHA-256, never logged or returned again; the token is a
  bearer token accepted from any connection of the home user that presents it
  with `role: session` (§15.3, §12.1); handing it to the session's agent-plane
  process is the issuer's job and outside the protocol;
  the ceiling is bounded by the issuer (§ATK-046, §15.7); `ttl_ms` is
  60,000–604,800,000 (default 24 h) and `expires_at_ms` is checked at each
  request; `session.credential.revoke` (operator in scope or owning driver,
  idempotent), session/member end, issuer revocation and leaving kernel
  authority stop it at once (a rotation does not); a failing check on an
  existing connection gives `unauthenticated` and closes it, and the timer
  closes idle connections of dead credentials; at most 4 credentials per
  session, 1,024 per Swarm and 4 authenticated connections per credential; the
  `hello.role` must be `session`; logs/errors/views never contain the token or
  hash. R2 adds: expiry observed is persisted irreversibly so a clock rollback
  cannot resurrect it (`ATK-057`), and connection/budget pressure is bounded
  (`ATK-059`). **Residual:** a same-UID attacker can also read the kernel
  home/store directly (`ATK-002`, `ATK-008`), so process isolation cannot be
  promised;
  closing it requires separate OS UIDs, container/VM sandboxing, or future
  device-bound/non-exportable credentials.
- **Conformance Vector Testable**: **Yes** — the credential contract is
  vector-testable (§15.14 `credential/`: `token-once`, `role-kind-mismatch`,
  `expired`, explicit/revocation-by-* rows, `connection-cap`,
  `cred-spoofing`, `session-methods-only`). The same-UID theft itself is an
  OS-boundary test: a test with another UID is refused at filesystem/socket
  permissions; a test documenting the accepted same-UID replay (if feasible in
  the harness) records the limitation.
- **Closing Evidence**: session credential issuance stores no clear token and
  leaks none in logs, errors, `principal list` or read methods; wrong/missing/
  expired/revoked/wrong-role token gives uniform `unauthenticated`; every
  revocation-table row rejects the next request on an existing connection and
  the timer closes idle ones; limit and connection-cap cases pass; another OS
  UID cannot read the home/token file or connect; documentation states the
  same-UID residual.

#### `ATK-046`: Session credential widened beyond its issuer

- **Risk**: Critical (privilege escalation / grant bypass; delegation ceiling
  violated).
- **Attacker Model(s)**: `A1, A2` (compromised or spawned member holding a
  session credential, or a driver it controls), `A4` (buggy or compromised
  driver/operator client requesting too much).
- **Affected Asset(s)**: Authorization ceilings, member grants, delegated
  capabilities, audit trail.
- **Description**: A session credential is requested with a ceiling that
  includes grants the issuer does not hold or a wider scope than the issuer's
  effective grants (across its ancestor chain or policy). Variants: an issuer
  asks for a grant list it cannot see; a later policy/list change widens the
  stored ceiling or the session's effective grants above the ceiling; an
  ancestor grant is revoked but the child session keeps it; a driver or client
  sends a ceiling field with an extension grant it was not given; a session
  credential is treated as having the operator's or driver's full scopes
  instead of the stored ceiling; a parent/child chain request grants a child
  more than its parent.
- **Preconditions**: An issuance method accepts a caller-supplied ceiling or
  scope; the kernel compares it loosely (missing grants, wildcard/prefix match,
  union instead of intersection), or effective permissions are computed from
  the member's policy alone and ignore the credential ceiling/issuer chain.
- **Impact**: A member or driver obtains capabilities it was never granted
  (messaging forbidden recipients, extension actions, spawning/reaching other
  harnesses), breaking grant enforcement and the delegation invariant.
- **Proposed Mitigation / Residual**: SPEC §15.3 step 6 and §15.7: at
  `session.credential.issue` every entry of `ceiling` (0–32) must be delegable
  from the member's effective grants at that moment by the §14.6 rule 3 /
  §15.6 delegation rule (the link holds the same capability; its grant is
  unscoped or the requested scope is a subset; core and extension capabilities
  alike), along the member's chain; otherwise `forbidden` /
  `ceiling_exceeds` and nothing is issued or stored. An absent ceiling adds no
  link (the member's effective grants at each use); `ceiling: []` is an
  explicit empty link that allows reading and acknowledging only. Effective
  permission at each request is the intersection of the member's live chain
  and the ceiling, computed per check (§15.7), so a later narrowing applies at
  once and a later widening never exceeds a stored ceiling; a credential's
  ceiling, expiry, member, session and Swarm are immutable over the wire
  (schema rejects unknown members); issuer revocation ends the credential in
  the same transaction as the revocation (rotation does not); session/member
  end revokes it. Operator `issue` requires `operation_id`, is an `operation`
  grant over exact params consumed first and kept on failure, and its stored
  replay result carries `credential_withheld: true` without the token
  (§15.3). Residual: a same-UID process that can write the store is outside
  this check (`ATK-002`/`ATK-045`).
- **Conformance Vector Testable**: **Yes** — §15.14 `credential/`:
  `ceiling-exceeds` (wider than member, wider scope, extension capability not
  held → `ceiling_exceeds`), `ceiling-empty-read-only`,
  `ceiling-narrowing-after-issue`, `extension-delegation-narrows`,
  `issue-stale-epoch`, `issue-member-not-live`, `issue-native-swarm`; plus
  equal/subset accepted, each grant family, ancestor revocation, and post-issue
  policy widening staying capped.
- **Closing Evidence**: every grant path refuses a wider request with nothing
  committed; effective check = intersection with current policy, ceiling and
  live issuer/ancestor chain; post-issuance widening does not widen a stored
  ceiling and narrowing applies immediately; schema rejects malformed/
  unnamespaced grants; tests cover both operator-issued (with its
  `operation_id` grant and `credential_withheld` replay rule) and
  driver-issued credentials, including the credential part of `session.open`
  (same ceiling check and gated approval in the same transaction). R2 item 8
  (plan §14.8): the ceiling must match the target itself independently of a
  generated member's topology exception (scoped `team.message` ceiling
  excluding parent/`contact_members` denies send and `capability.check`;
  `ceiling: []` denies send, allows inbox/ack; `capability.check` and send
  agree; capability-only check promises presence only).

#### `ATK-047`: Driver binding or leasing sessions of a kind it did not declare

- **Risk**: High (ownership confusion, malformed routing into another harness,
  spoofing another harness's binding kind).
- **Attacker Model(s)**: `A1, A4` (compromised/buggy driver or stale plugin
  worker; a fake driver claiming a kind it does not implement).
- **Affected Asset(s)**: Driver identity, binding routes, session ownership,
  delivery routing, lease integrity.
- **Description**: v0.4 makes `driver_binding.kind` an open namespaced routing
  key (ADR Q4.1). A driver that declares only kind `A` tries to bind a session
  with kind `B` (for example claiming `paseo` to receive Paseo-owned work, or
  another harness's kind), or tries to lease/report/occupancy for sessions of a
  kind it did not declare. A reconnect with a different declaration must not
  turn into a capability to serve old sessions of an undeclared kind.
- **Preconditions**: `session.bind` (or another binding-creating path) accepts
  a caller-supplied `kind` without comparing it with the authenticated driver's
  declarations; `driver.lease` routes by kind/bytes without checking the
  requesting driver's declaration and ownership; binding declarations are not
  persisted or are trusted from a stale connection.
- **Impact**: A driver receives another harness's session deliveries (messages,
  occupancy, availability), binds a session under a kind it cannot actually
  serve, or spoofs a Paseo binding kind to gain Paseo-specific behaviour;
  messages to that session may be lost or handed to the wrong harness.
- **Proposed Mitigation / Residual**: SPEC §15.4: `driver_binding` is
  `{kind, handle}`; `kind` is 1–64 bytes matching
  `^[a-z][a-z0-9]*(-[a-z0-9]+)*(\.[a-z][a-z0-9]*(-[a-z0-9]+)*)*$`; `handle` is
  opaque printable ASCII 1–256 bytes; kernel compares kinds byte for byte and
  never interprets them. Undotted names (`paseo`, `claude-code`,
  `codex-app-server`, `opencode`, `pi-rpc`, `acp`) are reserved by convention
  only, not a security boundary: any driver principal may declare any kind,
  and authorization comes from the operator that created the driver principal
  and from the operator-reviewed switch manifest naming `driver_id` (which must
  have declared `paseo` at its attachment). `driver.attach` declares 1–8
  distinct `binding_kinds` (no `none`); kinds are per attachment, not stored
  with the principal. `session.bind` with an undeclared kind → `forbidden` /
  `binding_kind_undeclared`; the owner may act on an existing session (lease,
  report, reconcile, occupancy, availability, attestation, credential issue,
  reset/archive/cleanup intent lease — cleanup needs the cleaned intent's
  kind) **only while its current attachment declares the session's kind**;
  otherwise the session is treated as if the owner were detached — deliveries
  and intents wait, occupancy/availability entries are ignored, attestation/
  credential issue get `not_found`, reports get `epoch_advanced` (lease lapsed
  at reattach), no other driver gains it, and redeclaring the kind resumes.
  Power-reducing acts stay open regardless of kind: `session.end`, revocation
  and `driver.detach`. A `(kind, handle)`
  pair is the current binding of at most one session per `(Swarm, owner)`
  (`conflict` / `binding_in_use`); two drivers declaring the same kind keep
  separate handle namespaces. Ownership confines all driver operations to the
  owning driver principal; another driver sees the session as `not_found`.
  §15.8 leases `create`/`reset` only to an attachment that declared the
  intent's `binding_kind` and requires the completing bind to use that kind
  (`conflict` / `intent_stale`). R2 adds outcome-unknown pinning/dedup domains
  (`ATK-052`), same-handle-across-principals isolation being a driver
  responsibility (`ATK-061`). **Residual:** the kernel cannot verify the
  native handle actually belongs to the member (driver trust, `ATK-029`–
  `ATK-031`); each driver's docs must state its ownership evidence.
- **Conformance Vector Testable**: **Yes** — §15.14 `driver/`:
  `binding-kind-open` (dotted and reserved kinds accepted; invalid pattern
  `invalid_params`; `const paseo` gone), `bind-undeclared-kind`,
  `binding-in-use`, `lease-to-non-owner`, `reattach-drops-kind-then-act` (lease,
  report, occupancy, credential issue and intent lease for a session of a
  dropped kind refused or skipped, deliveries wait, no other driver gains it,
  redeclaring resumes), `reattach-drops-kind-power-reducing` (`session.end`,
  revocation and detach still work), `reserved-kind-by-third-party`,
  `driver-declares-none-refused`; plus schema/static check that the core has
  no closed harness enum and no special case for `paseo`.
- **Closing Evidence**: tests for positive binding of arbitrary kinds,
  undeclared-kind refusals on bind and after kind drop (lease/report/
  reconcile/viewer/occupancy/availability/credential issue/intent lease),
  redeclare resumption, power-reducing acts, and vectors under
  `vectors/driver/`.

#### `ATK-048`: Driver taking over another driver's sessions on reconnect

- **Risk**: Critical (one harness driver hijacks another driver's sessions and
  deliveries, or fencing another driver's leases causes loss/duplication).
- **Attacker Model(s)**: `A1, A4` (compromised/buggy driver, second driver for
  another harness, stale worker reconnecting).
- **Affected Asset(s)**: Session ownership, driver attachments/epochs, leases,
  delivery state, audit trail.
- **Description**: v0.4 allows several drivers per Swarm (ADR Q4.2). A driver B
  reconnects or attaches and: binds a new epoch for a member whose current
  session belongs to driver A (stealing the member), attaches to the Swarm in a
  way that supersedes A's attachment or advances A's epoch, sends
  reconcile/occupancy/availability/reports for A's sessions, leases A's
  deliveries, or causes A's leases to lapse through B's disconnect/reconnect.
  In v0.3 a single attached driver per Swarm made `driver.attach` and
  `driver_epoch` Swarm-wide; carrying that into multi-driver v0.4 is the flaw.
- **Preconditions**: v0.4 keeps one Swarm-wide attachment or `driver_epoch`;
  `session.bind` lets any attached driver replace any member's session;
  `driver.lease` does not filter by session owner; reconnect lapses leases of
  sessions not belonging to the reconnecting driver.
- **Impact**: Cross-driver session takeover, message loss or duplication (A's
  open lease lapsing while B takes the delivery), forged occupancy/availability
  for another harness's session, cross-harness identity confusion, audit
  attribution to the wrong driver.
- **Proposed Mitigation / Residual**: SPEC §15.4 replaces the single Swarm
  attachment: each driver principal holds at most one attachment per Swarm
  (`driver.attach` takes `binding_kinds`; result `{attach_epoch, driver_epoch}`;
  up to 16 attachments per Swarm; an attach supersedes only the same
  principal's previous attachment). `attach_epoch` is per (Swarm, driver) and
  replaces `driver_epoch` for driver fencing: every delivery/intent lease
  records and returns the `attach_epoch` it was issued to, a driver's `as_of`
  carries its `attach_epoch` beside Swarm `driver_epoch`. A report for a
  delivery lease under an older `attach_epoch` of the same principal gets
  `conflict` / `epoch_advanced`; an old intent lease gets `stale_lease` and a
  bind naming one gets `intent_stale`; a lapsed intent returns to `pending` and
  is re-leased by §15.8 routing; `driver.reconcile` from the current attachment
  may settle its own `uncertain` deliveries of sessions it owns and whose kind
  it declares, whatever `attach_epoch` leased them (entries for another
  principal's sessions are ignored). Another driver's attach raises only Swarm `driver_epoch` (for extension
  compare-and-set, §15.12) and never makes another driver's lease stale. Each
  session records the owning driver principal; only that owner's current
  attachment — while it declares the session's kind (`ATK-047`) — may lease
  deliveries, report, reconcile, report occupancy/availability, attest
  `from`/`viewer`/`parent`/`actor`, issue credentials and lease intents; any
  other driver gets `not_found` as if the session did not exist. Closing or
  superseding an attachment lapses only its leases by their recorded capability
  and fences only its reports.
  A detached driver's sessions stay current and owned, deliveries wait
  `queued`, intents wait `pending` (`swarm.status` shows `owner`/
  `owner_attached`); an explicit `driver.detach end_sessions`, `session.end`,
  archive `done` or driver revocation ends sessions and credentials; a
  connection loss never ends them. No silent transfer: a same-kind reset is
  leased only to the live owner (waits while detached), so a token-only
  `member.reset` can never move a member to another driver; a different driver
  becomes owner only through a gated `policy.commit` plan naming its kind (or
  after the owner's revocation), and the kernel issues an `archive` intent to
  the old owner in the bind transaction. A token-only reset whose pinned kind
  differs from the expected session's kind (including pull-only) gets
  `conflict` / `kind_change_gated`. Pull-only sessions (`session.open`, kind
  `none`) are owned by the operator, gated, never leased and cannot be moved
  onto a driver by a token-only call. R2 adds pinned outcome-unknown intent/
  delivery domains (`ATK-052`), `session.open` CAS/member_busy (`ATK-053`),
  pull-only removal/termination no-archive and stale reset cancellation plus
  the historical reconcile matrix (`ATK-058`). **Residual:** driver trust for
  its own sessions remains (`ATK-029`–`ATK-031`); OS same-UID isolation is
  `R1`.
- **Conformance Vector Testable**: **Yes** — §15.14 `driver/` and `intent/`:
  `two-drivers-one-swarm`, `lease-to-non-owner`, `attach-supersedes-same-
  principal-only`, `stale-worker-per-driver`, `detach-keeps-sessions`,
  `detach-end-sessions`, `driver-revoked-ends-sessions`, `attach-limit`,
  `occupancy-non-owner-ignored`, `availability-attach-without-capability-per-
  driver`, `pool-cap-across-drivers`, `reattach-drops-kind-then-act`,
  `attach-epoch-per-driver`, `as-of-carries-attach-epoch`,
  `member-reset-waits-for-detached-owner`, `reset-pull-only-token-refused`,
  `reset-kind-change-token-refused`, `plan-reset-other-kind-moves`; plus
  non-owner bind/session.end/credential issue/revoke refused and reset owner
  change with archive to old owner.
- **Closing Evidence**: multi-driver Rust integration test without Paseo (H1
  acceptance) plus vectors under `vectors/driver/`, `vectors/session/` and
  `vectors/intent/`.

#### `ATK-049`: Forged `consumed`

- **Risk**: High (false proof that an agent read a message; wrong audit and
  delivery state; hiding lost messages).
- **Attacker Model(s)**: `A1, A2` (member trying to alter delivery evidence),
  `A4` (buggy or compromised driver/operator client).
- **Affected Asset(s)**: Delivery state machine, audit ledger, sender/operator
  trust in message delivery.
- **Description**: v0.4 adds the `consumed` state, produced by the agent plane's
  fetch/ack (ADR Lead decision). A driver could forge it by reporting a
  `consumed` outcome in `driver.report`, declaring a `consumed` capability in
  hello (accepted in earlier capability names), passing a session/viewer/member
  field to an operator or driver method, calling an ack method for a session it
  owns, or a session could consume another member's/another session's
  message. An operator method could mark it or a stale credential could consume
  after revocation. A forged `consumed` could make `handed_off` evidence look
  like the model actually read the message.
- **Preconditions**: `consumed` is accepted from a driver outcome or capability,
  any authenticated role can call the ack method, the session is taken from a
  request parameter instead of the credential, or state-machine checks allow
  `consumed` from an invalid prior state.
- **Impact**: The ledger claims a message reached the agent when it did not;
  messages can be hidden from retry/resolution; senders/operators trust false
  evidence; audit is repudiable.
- **Proposed Mitigation / Residual**: SPEC §15.9: only `message.ack` by a
  **session** principal of the recipient member produces `consumed`; the
  principal is derived from the authenticated credential, never from request
  fields. `message.ack` takes 1–64 unique `message_ids` (duplicates
  `invalid_params`) and returns `{results: [{message_id, result}]}` in request
  order: `consumed`, `already_consumed`, `closed` (`expired`/`failed` stays)
  or `not_found` (not addressed to the member or unknown, indistinguishable).
  Per-ID order: `not_found`; a `queued` delivery past its deadline is settled
  first as the timer would (`expired` → `closed`, or `uncertain` if
  `outcome_unknown` → then `consumed`); then `closed`/`already_consumed`/
  `consumed`. One transaction per call, one audit `message.consumed` with the
  `credential_id` per change. Allowed prior states are `queued`, `dispatching`,
  `handed_off` and `uncertain`; not `expired`/`failed`. `consumed` is terminal
  everywhere (queue limits, FIFO release, retention, hand-back, status counts);
  a `driver.report` `handed_off` for a consumed delivery returns `consumed`
  unchanged, anything else gets `conflict` + audit; a `driver.reconcile` entry
  for a consumed delivery is ignored (closed lease); `delivery.resolve` gets
  `conflict`. `driver.report` outcomes accept only `handed_off`,
  `refused{retryable}` and `uncertain`; the driver `consumed` capability stays
  unaccepted; `handed_off` keeps its distinct meaning. R2 P10 corrects the
  claim: `consumed` proves only that a valid recipient credential
  acknowledged the ID — a driver or gated operator that issued that bearer
  credential holds the same power and could ack without any model reading;
  `failed` or an operator abandon closes both planes (absent from inbox, ack
  `closed`) while historical `get`/`list` still expose the body
  (`ATK-054`). **Residual:** a same-UID process that steals the session
  credential can consume as that session until expiry/revocation (`ATK-045`).
- **Conformance Vector Testable**: **Yes** — §15.14 `message/`:
  `ack-from-queued`, `ack-from-dispatching`, `ack-from-handed-off`,
  `ack-from-uncertain`, `ack-expired-closed`, `ack-other-member-not-found`,
  `ack-idempotent`, `ack-duplicate-ids`, `ack-past-deadline`,
  `reconcile-entry-for-consumed-ignored`, `driver-cannot-consume`,
  `consumed-releases-fifo`, `inbox-states-and-order`, `inbox-visibility`,
  `inbox-available-event`, `ack-out-of-order`, `ack-while-lease-open`,
  `pushed-and-pulled-same-id`; plus
  driver/operator/observer refusals, stale/revoked credential,
  `delivery.resolve` conflict, and terminal immutability/crash recovery.
- **Closing Evidence**: vectors under `vectors/message/`, Rust state-machine
  and crash-recovery tests, and the no-Paseo end-to-end test showing
  `handed_off` then `consumed` by `message.ack` of the session principal.

#### `ATK-050`: Member reaching extension capabilities it was not granted

- **Risk**: High (grant bypass into extension/harness capabilities; Orchestrator
  privilege creep).
- **Attacker Model(s)**: `A1, A2` (member or spawned descendant), `A4` (buggy
  client/driver interpreting a grant too loosely).
- **Affected Asset(s)**: Authorization policy, extension capabilities, spawn
  delegation ceilings, Orchestrator role.
- **Description**: v0.4 moves `paseo.read`/model-guide rules out of the core
  into namespaced extension grants and makes the Orchestrator optional with
  explicit grants only (ADR Q4.4). A member could reach an extension capability
  it was not granted by naming it in a request/param, matching a prefix or
  wildcard, relying on the Orchestrator's former implicit rights (terminate any
  generated member, topology exception, chain root, guide access), receiving
  it through a spawned child, or by an extension client treating "has some
  grant in the namespace" as having a specific one. An Orchestrator member could
  still be assumed by the kernel to hold special powers or be required by
  policy validation.
- **Preconditions**: Kernel checks an extension grant loosely (prefix match,
  namespace membership, wildcard); Orchestrator still has built-in grants or
  is mandatory; default grants or migration synthesize an extension grant; a
  spawn/delegation path copies grants without narrowing; a driver/extension
  accepts an unauthenticated capability claim.
- **Impact**: A member gains capability over messaging, model-guide operations,
  spawning or other harness actions it was never granted; a parent can launder
  extension capabilities to a child; authorization evidence is misleading.
- **Proposed Mitigation / Residual**: SPEC §15.6: core capabilities are
  `team.message`, `swarm.spawn`, `swarm.terminate` (new, no scope), `shell`,
  `web.search`, `web.fetch`, `files.read`, `files.write`; every other
  capability is an extension capability `{capability: "<namespace>:<name>",
  scope?}` with fixed namespace/name patterns (`paseo:read`,
  `paseo:swarm.propose` replace the old names). Omitted grants (default rules)
  imply every core capability except `swarm.spawn` and `swarm.terminate` and
  never an extension capability. Explicit grants allow a check only by an exact
  capability grant (unscoped or scope containing the asked string exactly, no
  glob/prefix); delegation only narrows (same capability; link unscoped or
  requested scope subset) at `member.spawn`, `member.approve`, extension
  imports and credential ceilings; a link with omitted grants delegates exactly
  what it implies and nothing else. The kernel never
  interprets an extension capability. The Orchestrator is optional, recorded
  for display only, and no rule reads it; its old powers are explicit:
  `swarm.terminate` on every link of the actor's chain, `contact_members`
  (0–16 policy entries; a generated member may message its direct parent and
  those entries while its chain is live and it holds at least one explicit
  `team.message` grant), and explicit `paseo:read`/`paseo:swarm.propose`;
  parentless lineage exists only in extension imports, which refuse it.
  `capability.check` drops the old guide rules; `purpose` is an opaque 1–64
  byte recorded string. **Residual:** the extension or driver interprets its
  own grant semantics and must explain them; a driver's own reports remain
  driver claims (`ATK-030`); R3 scope union: a delegated scope may be drawn
  from the union of same-name grants at a link (to be documented in §15.6;
  `split-scope` format-2 vector tests union/subset and refusal outside the
  union); `contact_members` names distinct current configured policy members
  (unknown/duplicate/>16 → `invalid_params`) and `swarm.terminate` reaches
  generated members only (§15.6). R2 item 8:
  an omitted child `pool` never sidesteps `allowed_pools`; generated topology
  exception is tested under a scoped `team.message` ceiling and `ceiling: []`
  with send/check agreement; `capability.check` promises presence only for
  capability-only queries (§14.8).
- **Conformance Vector Testable**: **Yes** — §15.14 `policy/`:
  `format-1-refused`, `orchestrator-optional`, `orchestrator-no-powers`,
  `swarm-terminate-grant`, `contact-members-topology`,
  `extension-capability-presence`, `extension-delegation-narrows`,
  `parent-member-refused-on-kernel`; plus exact vs prefix scope/capability
  refusal, child narrowing/ancestor revocation, malformed names at
  commit/create, and default grants excluding extension namespaces.
- **Closing Evidence**: vectors under `vectors/policy/` and `vectors/member/`,
  static/schema checks that no core method or type hard-codes Paseo grant names
  or Orchestrator powers, and optional plugin tests for Paseo extension
  semantics.

#### `ATK-051`: v0.3 client downgrade

- **Risk**: High (an old or malicious client negotiates weaker v0.3 semantics:
  single driver, driver-attested identity, closed binding kind, mandatory
  Orchestrator, reserved `consumed`).
- **Attacker Model(s)**: `A1, A3` (local client), `A4` (stale plugin worker or
  old installed client), accidental mixed-version deployment.
- **Affected Asset(s)**: Negotiated protocol semantics, identity/authorization
  guarantees, delivery evidence, plugin switch safety.
- **Description**: ADR Q4 option A says the kernel implements v0.4 only and the
  plugin migrates in the same phase. A v0.3 client that offers only `0.3` (or
  `0.1`/`0.2`) must not get a v0.3 session, and a malicious client must not
  force version negotiation down to v0.3 where sessions are driver-attested,
  binding kinds are closed, `consumed` is reserved/forged by driver
  capabilities, or where v0.3 methods/fields are still accepted alongside v0.4.
  Also, the plugin in kernel mode must fail closed on a version mismatch rather
  than falling back to Paseo's native `send_agent_prompt` path, which would
  bypass kernel identity and grants.
- **Preconditions**: The v0.4 kernel advertises or accepts v0.3 (or keeps v0.3
  schemas/methods active); the handshake picks the lower common version;
  v0.3-only wire shapes are silently tolerated by v0.4 schemas; the plugin
  falls back to native mode on `unsupported_version`.
- **Impact**: Older weaker guarantees apply while the operator expects v0.4;
  driver/agent identity and `consumed` evidence are not what v0.4 promises;
  native fallback re-opens the native bypass (`ATK-003`/`ATK-035`).
- **Proposed Mitigation / Residual**: SPEC §15.1: a 0.4 kernel offers exactly
  `["0.4"]` in the discovery file, `hello`, and `swarm-kernel version`; it
  implements no rule of 0.1–0.3 that §15 changes and keeps no second semantics.
  A client whose `hello.versions` lacks `"0.4"` gets `unsupported_version` with
  `data.supported: ["0.4"]` and message `protocol 0.4 required`, then close,
  before `auth`; a client that reads discovery and finds no common version
  reports "kernel unavailable: protocol version" without connecting. v0.3
  methods are unknown (`protocol_error` and close); §15.10 moves Paseo methods
  to `ext.paseo` (echo required for `paseo.*`, observer and extension fields),
  core methods on any `native` Swarm get `conflict` / `not_kernel_authority`;
  §15.6/§15.8 schemas reject v0.3-only fields (format 1, `provider`/
  `per_provider`/`allowed_providers`, closed `paseo` binding/`agent_id`,
  mandatory orchestrator, core `paseo.read`/guide purposes, driver `consumed`
  capability/outcome, core `publish`/`workspace`/`rebind` intents,
  `{project_ref, workspace_ref}` core placement, the old core method `swarm.register`);
  old vectors are retired, not kept as an alternative mode; R2 adds that
  grants migrated from a 0.3 ledger never authorize a 0.4 operation, the
  populated-ledger refusal happens before WAL/schema/discovery writes, an
  older binary refuses a 0.4 ledger, and the extension echo/schema contract is
  complete (ATK-060); the plugin ships
  v0.4 in the same phase and its kernel-mode switch fails closed on version
  errors without falling back to native. §15.13: a 0.3 ledger migrates only
  when it holds no Swarm; any Swarm (native included) gives
  `ledger_incompatible` with no writes before any write in `serve` and every
  ledger-opening CLI command (`version` unaffected), since only a 0.3 binary
  can hand back kernel-authority Swarms before switching to a new kernel home. **Residual:** the Paseo extension keeps Paseo-migration
  methods under `paseo.*` inside v0.4 behind the echo; old native-path swarms
  stay on the native path unchanged (no kernel downgrade involved).
- **Conformance Vector Testable**: **Yes** — §15.14 `version/`:
  `v04-only-offered`, `v03-client-refused`, `ext-paseo-echo`,
  `observer-needs-ext`; v0.3 method in 0.4 session `protocol_error`,
  v0.3-only field rejection, `swarm-reconcile-absent`; CLI ledger tests
  (`migrate-empty-0.3-ledger`, `refuse-0.3-ledger-with-swarms`); plus a
  TypeScript plugin switch-point test for fail-closed on version mismatch and
  unchanged native path.
- **Closing Evidence**: vectors under `vectors/version/` and
  `vectors/ext-paseo/` (updated from v0.3), Rust handshake/ledger tests, plugin
  vitest switch-point tests, and `node scripts/kernel.ts test` / `npm test`
  after the plugin migrates.

#### `ATK-052`: Outcome-unknown intent or delivery retried, reconciled or cleaned in another driver's namespace

- **Risk**: Critical (duplicate native effect, wrong cleanup or a false
  "delivered/no effect" conclusion across driver namespaces).
- **Attacker Model(s)**: `A1`, `A4`, faults (lost attachment after an effect
  may have happened; operator retry; second driver of the same kind).
- **Affected Asset(s)**: Lifecycle intents, deliveries, native effects,
  idempotency/cleanup records, ledger.
- **Description**: An intent (create/reset/archive) or a handed-off delivery
  whose outcome is unknown (lapsed lease, `uncertain`, `outcome_unknown`) is
  offered or requeued to another driver, possibly the same kind but with a
  separate native namespace/target (owner change, reset). The new driver cannot
  tell whether the earlier effect happened; its refusal or `idempotent_deliver`
  capability cannot clear the old namespace's uncertainty; cleanup aimed only
  at the last lessee misses an object the first driver created.
- **Preconditions**: routing after lapse ignores the acting principal/kind;
  delivery `outcome_unknown` is cleared by a new-domain driver; cross-driver
  reconciliation is allowed; cleanup is leased to the last lessee.
- **Impact**: Duplicate create/reset/archive/prompt, lost or hidden messages,
  orphaned native objects, false audit certainty.
- **Proposed Mitigation / Residual**: R3 SPEC (verifier-critical #104; supersedes
  R2 cross-domain transfer): an intent that may have run (`dispatching`,
  `uncertain`, `pending` with `outcome_unknown`) stays with its **effect
  domain** `(driver principal, binding_kind)` until ended by a report/evidence
  from that domain or a gated `intent.resolve abandon`. Abandon ends it as
  `abandoned` (terminal state/reason **pin to R3 SPEC**) with audit naming the
  domain and accepted native leftover/duplicate risk; cleanup is abandoned in
  the same call or stays pinned to that domain. There is **no cross-domain
  retry**; recovery is a **new** intent (gated plan reset/create or
  `session.open`) with a new id, so no later report from another domain can
  affect the old attempt. `abandon` is gated and valid for **every
  non-terminal intent kind**, including a never-leased pending `cleanup`
  pinned to a revoked principal. §14.7 cross-driver settlement is overridden;
  no new evidence kind (`not_attempted` covers only the current lease). A
  delivery records its **dedup domain** `(principal, binding_kind, handle)` at
  the first lease that may have executed and is **never leased into a
  different domain by any path** (bind, end, lapse back to queued, later
  refusal); the domain check applies at every exit from `dispatching`. When
  the recipient's current domain differs the delivery cannot be pushed;
  recipient session principals still see it in `message.inbox` and it settles
  only by recipient ack, evidence/late report from the principal of its
  recorded domain **for an open lease only** (open while dispatching or after
  direct dispatching→uncertain lapse; a lease closed by requeue or idempotent
  lapse never revives evidence, even after stranding), expiry by deadline as
  `expired` with `outcome_unknown` kept (the single exception; first observing
  request applies expiry first — verify R3/R4 SPEC text — never stays
  `uncertain` forever), or gated `delivery.resolve` abandon. Cross-domain
  `accept_duplicate` requeue is dropped; the pull plane is the recovery path;
  same opaque handle under same principal/kind preserves domain only with
  native dedup continuity (driver must present a fresh handle or not retry
  in-domain when a handle is recycled or dedup state lost; R4 driver-conformance).
  **Residual:** a compromised owner driver still controls its own namespace
  (`ATK-029`–`ATK-031`); R1 same-UID.
- **Conformance Vector Testable**: **Yes** — plan §14.1–§14.2 (R3): pinned
  intent same-domain, every dispatching exit + domain change, abandon of every
  non-terminal kind including never-leased cleanup, new-intent recovery;
  delivery domain at first may-executed lease, every dispatching exit + domain
  change, never leased cross-domain by any path, inbox-pullable, ack/domain
  evidence/terminal expiry/gated abandon, no cross-domain requeue, same
  handle continuity.
- **Closing Evidence**: vectors + Rust tests in plan §14.1–§14.2 and §14.9
  historical matrix; audit of abandon/duplicate acceptance.

#### `ATK-053`: `session.open` racing an open `create`/`reset` lifecycle intent

- **Risk**: High (two sessions/intents racing, stranded create that can later
  replace a pull-only session, bypass of gated kind move).
- **Attacker Model(s)**: `A1`, `A4` / operator error or concurrent clients.
- **Affected Asset(s)**: Session lifecycle, pull-only session ownership,
  lifecycle intents, cleanup/archive correctness.
- **Description**: `session.open` binds a pull-only session while a `create`
  or `reset` for the same member is pending, leased or uncertain; the create
  later completes and replaces the pull-only session, or the pull-only open
  proceeds without CAS against the current session ref/absence. Stale
  `expected_session` or a superseded intent can race a new session.
- **Preconditions**: `session.open` lacks an atomic CAS on exact current ref/
  absence; pending/leased intents are not checked; create completion does not
  recheck expected absence; contradictions about replacement.
- **Impact**: Duplicate/stranded sessions, unexpected replacement, orphan
  native effects, skipped gated approval, inconsistent lineage/admission state.
- **Proposed Mitigation / Residual**: R2 SPEC §15.4/§15.8: `expected_session`
  is required (`session_ref` or `null` for absence) and CAS-compared exactly in
  the transaction; mismatch gets `conflict` / `revision_mismatch`. A `create`
  or `reset` that may have run (`dispatching`, `uncertain`, `pending` with
  `outcome_unknown`) gets `conflict` / `member_busy`; every other open
  create/reset (`pending`, never leased since proven no effect) becomes
  `cancelled` / `superseded` in the open's transaction with no cleanup. The
  bind completing a `create` rechecks absence; a current session gives
  `conflict` / `intent_stale` and the intent ends by the §14.7 rule `failed` /
  `superseded` with a pinned cleanup when it may have run. A pull-only session
  ends only by `session.end` from its operator, another `session.open`, the
  bind of a gated plan reset naming a driver kind, or member end (never a
  plain `create`); replacing it issues no archive. Admission deadline/lineage
  revision updated atomically. R3 item 4: outstanding-intent exclusion + CAS
  apply to every bind-producing kind including extension `rebind`; pull-only
  is never a `rebind` target; `session.open` member-state qualification
  (policy/active/admitted lineage; revision/deadline outcome) explicit;
  `archive` `done` ends only the exact named session if still current and
  reconcile never ends a session. **Residual:** R1 same-UID; driver trust.
- **Conformance Vector Testable**: **Yes** — plan §14.3: pending superseded,
  leased/uncertain `member_busy`, stale expected_session, create completion
  recheck, admitted/generated member deadline/revision, no-archive replacement,
  contradiction removal.
- **Closing Evidence**: vectors + Rust tests in plan §14.3, plus §3.3/§7.

#### `ATK-054`: Pull-plane authorization and deadline divergence

- **Risk**: High (body exposure after authorization loss or past deadline;
  push/pull decisions disagree).
- **Attacker Model(s)**: `A1`, `A4` / policy narrowing or clock/timer race.
- **Affected Asset(s)**: Message confidentiality/visibility, delivery
  decisions, inbox/ack semantics, expiry.
- **Description**: `message.inbox` returns queued content by state alone and
  `message.ack` settles deadlines without rechecking grants/deadline; after a
  policy narrowing or before the timer settles an overdue message, the pull
  plane still exposes the body, unlike `driver.lease`'s pre-delivery check.
  Historical `get`/`list` access is conflated with pending delivery. The
  reverse harms too: a client that reads "never arrived" of a message that its
  recipient has read sends it a second time.
- **Preconditions**: pull path lacks the shared pre-delivery grant/deadline
  check; inbox/ack rely on timer state; revocation only cancels push.
- **Impact**: Grant bypass / unauthorized read of queued bodies; overdue
  delivery exposed; policy narrowing inconsistently enforced between planes.
- **Proposed Mitigation / Residual**: R3 SPEC §15.3/§15.9: the inbox is a
  **receive right** every session credential has; `ceiling: []` is
  **receive-only** (may run inbox/ack; no send, no capabilities/grant-gated
  action); a read-only consumer is an observer or operator view, not a
  session. Receive mutations are deliberately different from driver writes
  (`consumed` reserved to recipient credential; inbox may expose without a
  push lease or sender FIFO head; ack may settle past deadline ahead of timer):
  push and pull use the same authorization/deadline predicates for queued
  deliveries and share common bookkeeping (history mark, auth-loss/deadline
  settlements, audit), in the inbox's own transaction, never widening
  authority; only the selected recipient's rows change and one delivery's
  expiry/auth-loss never affects a sender's other deliveries; inbox vs policy/
  credential revocation ordered both ways (a listing committed while authorized
  creates history; later revocation does not erase history, but revoked
  credential cannot read after commit). `message.send` by a session with
  `reply_to` uses the same visibility check as session `get`/`list`: an inbound
  reference that is not in the member's history is indistinguishable from
  unknown (`not_found`). A delivery has two marks, both stored and never taken
  back (SPEC §15.9). It is **in history** from its first lease, inbox listing or
  acknowledgement, recorded in that transaction; this mark alone decides what
  the member can read. It is **`exposed`** once the kernel itself gave the
  message to a session of its recipient (`message.inbox`, `message.get`,
  `message.list`): the mark commits before the answer, and a call that cannot
  write it gives out nothing. A lease does not expose. So a message that is
  `queued`, `expired` or `failed` may have arrived exactly when `exposed` or
  `outcome_unknown` is true (§15.16);
  `queued` deliveries are checked at every lease and inbox listing with
  §7.1's same deadline+authorization check; failure settles by §8
  authorization loss in that transaction (`expired`, or `uncertain` with
  `outcome_unknown`) and is not returned; inbox is explicitly not a pure read
  (R2 `a9b8f0e`): it writes only the two marks and settlements in its own
  transaction with audit; a repeated identical call may return fewer items,
  never an uncommitted state. `message.ack` checks authorization for every
  queued/dispatching/handed_off/uncertain ID first (failure `closed`;
  queued/dispatching settle per §8; handed_off/uncertain keep state), then
  queued deadline, then closed/already_consumed/consumed. History `get`/`list`
  never checks or changes state; for a session principal an addressed message
  that is not in history yet is `not_found` or omitted, one in history stays
  there whatever its later state, and sent messages are always
  history; operator/`viewer` reads unchanged. Inbox pages are encoded-size
  bounded at `max_frame` as `message.list`; `message.send` admits only if the
  message fits as a single lease item and a single inbox item; after lowered
  `max_frame` an over-size item is skipped but can be acked by ID; ack result
  ≤64 fixed entries. **Residual:** bodies already in history or handed off
  remain historical; same-UID store read is R1. A driver that shows its agent a
  message and then reports it as not delivered, or shows what it read with
  `viewer`, makes the kernel call that message undelivered: the kernel records
  only what it gave out itself (§15.16).
- **Conformance Vector Testable**: **Yes** — plan §14.4:
  grant-removed-before-first-pull (lease + inbox omit, ack closed/refused,
  historical get/list shows), revocation after exposure, overdue-before-timer,
  `outcome_unknown` preserve, push/pull agreement, capability.check agreement.
- **Closing Evidence**: vectors + Rust tests in plan §14.4 and §8; for the two
  marks `crates/testkit/tests/shown.rs` (random histories against a model, and a
  lease that nobody reported), `crates/store/tests/inbox_failures.rs` (a mark
  that cannot be written), and the vector `authority/handback-exposed`.

#### `ATK-055`: Offline CLI or adoption escaping the created-Swarm (`origin=registered`) boundary

- **Risk**: Critical (created Swarm moved to native authority / forged
  hand-back outside the extension's registered-origin boundary).
- **Attacker Model(s)**: `A1`, `A3` (offline CLI), `A4`, operator error.
- **Affected Asset(s)**: Swarm authority/origin, hand-back records, created
  Swarm recovery, audit.
- **Description**: §15.12 refuses extension methods on created Swarms, but
  offline §12.5/§12.6 commands (`swarm downgrade prepare/downgrade`,
  `receipt consume`, `adopt`) lacked an `origin=registered` precondition; a
  created Swarm could be downgraded to native or adopted in a way that enables
  native switching, or replay could bypass the origin check.
- **Preconditions**: origin check missing or after replay/effects in CLI;
  adoption enables native extension surface; created recovery uses native
  hand-back.
- **Impact**: Created Swarm loses kernel authority without extension
  eligibility; authority/hand-back audit corrupted; operator misled.
- **Proposed Mitigation / Residual**: R2 SPEC §15.12 "Created Swarms never
  switch": `origin: registered` is a precondition checked before replay
  lookup, before any passphrase and before any effect for `paseo.swarm.mode.*`,
  `paseo.swarm.handback.*` and offline `swarm downgrade` (§12.5); wire answer
  `conflict` / `not_extension_swarm`; CLI answers `not_extension_swarm`, exit
  1, nothing written. R2 `a9b8f0e` (CHALLENGE C2): `swarm downgrade prepare`
  refuses before writing a request file; `swarm downgrade` refuses right after
  reading the request file, before replay lookup, passphrase and any write;
  `swarm receipt show`/`consume` answer as unknown receipt (no hand-back record
  exists for a created Swarm); `swarm show` and `swarm adopt` stay available.
  Adoption moves ownership only and never enables a native switch; created
  recovery goes through core plans (`create`/`reset`) or `session.open`.
  **Residual:** R1 same-UID home owner can still run CLI with passphrase;
  recovered ownership remains gated.
- **Conformance Vector Testable**: **Yes** — plan §14.5: wire methods
  `not_extension_swarm`; CLI prepare/downgrade/consume/adopt/show on created
  Swarm refused before replay/writes; adopt succeeds only as ownership;
  created recovery via core plan; replay blocked; no file changes.
- **Closing Evidence**: vectors + CLI tests in plan §14.5, §7.2, §9.

#### `ATK-056`: Pre-creation grant scope confusion and proposal identity ambiguity (`binding_kind`/`pool`)

- **Risk**: Critical (authorization bypass or wrong launch approved).
- **Attacker Model(s)**: `A1`, `A3` (operator CLI/home), `A4`, operator error.
- **Affected Asset(s)**: Operator grant binding, created Swarm definition,
  spawn proposals/approvals, launch kind/pool.
- **Description**: `swarm.create` has no `swarm_id`, but §12.4 stores grants
  against a Swarm; an implementation could fabricate a scope or mis-bind the
  pre-creation grant. Separately, spawn proposals added `binding_kind` (and
  pool) but §14.6 proposal identity/digest/launch fields/approval did not pin
  them; proposals differing only in kind/pool could collide or an approval
  could carry a stale kind/pool into the create intent.
- **Preconditions**: grant keyed to fabricated/absent Swarm scope; proposal
  equality/digest omits kind or pool presence/value; approval does not carry
  them or accepts caller-supplied values.
- **Impact**: An approval for one definition/launch is used for another
  (different kind/pool), or a pre-creation grant authorizes the wrong operation
  / Swarm.
- **Proposed Mitigation / Residual**: R2 SPEC §15.5 "Gate": a pre-creation
  `operation` grant has no `swarm_id`, bound to operator principal, `node_id`,
  `kernel_instance_id`, method `swarm.create`, `operation_id` and exact
  `request_digest`; it authorizes only that request; a grant without
  `swarm_id` matches no other method and every other method's grant must name
  its Swarm; `operator approve` writes it from a request file with no
  `swarm_id`; its summary shows natural key, title, every member with Role and
  pool, and plan entries; order shape, replay, gate, then steps. R2 §15.8
  "Proposals pin kind and pool": proposal gains `binding_kind` and `pool?`;
  identity equality includes both (pool presence and value); `proposal_digest`
  includes both with absent pool left out; both are immutable launch fields;
  `member.approve` admits with proposal pool and issues create intent with
  proposal `binding_kind`/digests/`replay_key`; approval differing in kind or
  pool gets `conflict` / `digest_differs`; stale/closed proposals refused.
  **Residual:** R1 same-UID operator rotation/passphrase trust; human reviews
  summary.
- **Conformance Vector Testable**: **Yes** — plan §14.6: grant binding/request
  file/consume/replay/denials; proposals differing only in kind or pool
  presence/value; digest/proposal view; approval into intent; stale refusal.
- **Closing Evidence**: vectors + CLI/operator tests in plan §14.6, §4, §7.

#### `ATK-057`: Credential replay/gating order, approval disclosure and clock-rollback resurrection

- **Risk**: High (approval of a different target/ceiling, wrong denial order,
  expired credential usable after clock rollback).
- **Attacker Model(s)**: `A1`, `A3`, `A4`, clock changes/faults.
- **Affected Asset(s)**: Session credentials, operator grants/approval,
  session capability checks, expiry state.
- **Description**: Session `capability.check` could use a caller-supplied
  Swarm/budget; replay vs gate/shape/scope order is ambiguous and could consume
  a grant or leak resources differently; impersonation approval summary could
  omit target/replacement/ceiling mode/TTL; an expired credential observed as
  expired could be resurrected by a later backward clock step/restart.
- **Preconditions**: caller-supplied Swarm accepted; inconsistent precedence
  between §15.3 and §12.4; summary omits fields; expiry only compared against
  wall clock, not persisted once observed.
- **Impact**: Cross-Swarm probing/audit/budget pollution; grants consumed on
  malformed/unauthorized calls; human approves something broader than shown;
  expired credential works again after clock rollback.
- **Proposed Mitigation / Residual**: R2 SPEC §15.3: a session principal acts
  only in its own Swarm; a different `swarm_id` in any session method gets
  `not_found` before any budget/rate/evaluation and consumes/records nothing.
  One gated order for `session.credential.issue`, `session.open`,
  `swarm.create` and 0.3 gated methods: request-only checks (role, shape,
  scope) → replay lookup (committed `operation_id` returns stored result, no
  grant, no later checks) → gate (consume-first; consumed stays whatever
  follows) → Swarm-state checks; malformed/failed-before-gate calls consume no
  grant. Checks 1–10 include shape, scope, replay, gate, authority/attachment,
  session, member, ceiling, limits, result-size fit before commit. Impersonation
  approval summary names Swarm (`swarm_id`+title), member, target session or
  "new pull-only session" + current replaced/owner/none, ceiling mode (follows
  member / read-ack only / full entries) and TTL with absolute expiry; request
  file lacking values cannot be approved. Expiry is persisted the first time
  observed (request or expiry timer); after that clock steps/restart never
  resurrect it; before observation a backward clock can extend (R1).
  Session connections cap global−16 reserved for operator/driver/observer;
  capability budget per (member, Swarm) shared across credentials; max 8,192
  dead credential records/Swarm. R3 items 5–7: creation transaction
  revalidates operator liveness before commit/scope publication; creation
  approval summary shows effective grants and policy limits/defaults of the
  exact definition; TTL is approved value and absolute expiry illustrative
  unless request pins deadline; issuer/revoke audit churn explicitly bounded
  or documented as issuer-privilege residual; encoded-response-before-commit
  also applies to `session.open` issuing a token (both fresh maximum and
  durable replay results) leaving old state untouched on small-frame refusal;
  item 7 keeps cached policy format check before budget and loads members/
  lineage only after a token, so denied `capability.check` reads no live
  lineage. **Residual:** R1 same-UID touches store/clock; passphrase approval
  is human judgement on complete summary.
- **Conformance Vector Testable**: **Yes** — plan §14.7: own-Swarm check and
  cross-Swarm refusal; replay/gate/shape/scope/budget precedence matrix;
  approval summary assertions; fake-clock expiry observed + rollback +
  restart; revocation permanence.
- **Closing Evidence**: vectors + CLI/operator tests in plan §14.7, §1.

#### `ATK-058`: Pull-only cleanup/termination, stale reset and historical reconcile evidence

- **Risk**: High (orphaned session with no archive executor; stale reset later
  acting; old evidence corrupting a new session).
- **Attacker Model(s)**: `A1`, `A4`, faults/operator error.
- **Affected Asset(s)**: Pull-only sessions, lifecycle intents, archive/
  cleanup records, reconcile evidence.
- **Description**: Removal/termination of a pull-only member inherits a
  mandatory archive for a current session but kind `none` has no attachment to
  execute it; a stale reset waits for resolution/expiry after the session end
  even though `intent.resolve` only handles uncertain; historical lease owners
  / evidence are not precisely scoped after session end/owner move, so old
  evidence could affect a new session.
- **Preconditions**: generic removal/termination archive path applies to
  pull-only; reset not cancelled on session end; historical reconcile not
  scoped to recorded owner/session/domain/kind.
- **Impact**: Orphaned/intractable sessions, impossible cleanup, stale intents
  consuming caps, old evidence corrupting a new session's deliveries/intents.
- **Proposed Mitigation / Residual**: R2 SPEC §15.4: removal from policy,
  termination (any reason) or `never_bound` while current session is pull-only
  ends that session and its credentials in the same transaction with no
  archive/native intent; deliveries follow §8 authorization loss. "Stale
  resets end with it": every session-ending event (`session.end`,
  `driver.detach end_sessions`, archive `done`, driver revocation,
  removal/termination) ends every open `reset` whose `expected_session` is
  that session in the same transaction by the §14.7 one rule — may-have-run
  becomes `failed`/`superseded` with pinned cleanup; any other becomes
  `cancelled`/`superseded`; nothing waits for `intent.resolve`/expiry.
  "Who may give evidence": delivery evidence only from principal holding its
  last lease; intent evidence only from its pinned principal; holds whoever
  owns the member now and after session end/owner move; other entries ignored;
  settles only the named item and never changes/binds/ends a session or acts
  on a later session. Archive/cleanup stay with original principal until
  gated abandon/expiry; R3: gated abandon is valid for every non-terminal
  intent kind including a never-leased cleanup pinned to a revoked principal;
  archive `done` ends only the exact named current session; reconcile never
  ends a session. **Residual:** R1 same-UID; driver trust for its namespace.
- **Conformance Vector Testable**: **Yes** — plan §14.9: removal/termination/
  parent_removed/never_bound pull-only ends no archive; session end cancels
  pending reset, leased/uncertain rules; historical evidence matrix rows;
  entries ignored for new session; cleanup after revocation.
- **Closing Evidence**: vectors + Rust tests in plan §14.9, §3.3, §7.

#### `ATK-059`: Connection-cap starvation, capability-budget reset and response-size pressure

- **Risk**: High (operator/driver lockout, budget bypass by credential churn,
  connection close/oversized response, lost once-only token).
- **Attacker Model(s)**: `A1`, `A2`, `A3` (many session connections/messages/
  credentials).
- **Affected Asset(s)**: Connection caps, capability-check budget/audit,
  message inbox/ack response bounds, credential issue response.
- **Description**: The 4-per-credential cap layers over global authenticated
  cap 64 without reserving operator/driver slots; reissuing a credential
  refreshes per-credential capability budget and allows unbounded dead-row/
  audit churn; inbox pagination by count can exceed `max_frame` or fail the
  first item; ack replies with 64 IDs and the first issue response (with large
  ceiling) could exceed a frame, stranding the token.
- **Preconditions**: global cap admits session connections freely; budget
  keyed by credential id only and no churn bound; pages by item count only;
  issue result frame not checked before commit.
- **Impact**: Operator/driver starved or disconnected; repeated credential
  issue defeats capability budget; oversized result closes connection or loses
  one-time token.
- **Proposed Mitigation / Residual**: R2 SPEC §15.3/§15.9/§15.11: session
  principals together ≤ authenticated connection cap (default 64) − 16
  reserved for operator/driver/observer; excess closed after auth with
  `busy`; 4 per credential; capability budget per (member, Swarm) shared by
  every credential so revoke/reissue never refreshes it; max 8,192 dead
  credential records per Swarm (audit keeps); inbox pages encoded-size bounded
  at `max_frame` as `message.list` with at-least-one/next_cursor and skip rule
  after lowered max_frame (ack-by-ID still works); `message.send` admission
  requires fit as single lease item AND single inbox item; ack result ≤64
  fixed entries; check 9 encodes the complete issue result incl token before
  commit and returns `invalid_params` with nothing committed if too large.
  Tests in plan §14.11. **Residual:** same-UID can still open sockets directly
  (R1); disk growth within configured caps remains.
- **Conformance Vector Testable**: **Yes** — plan §14.11: cap saturation +
  reservation, multi-credential concurrency, reissue budget persistence,
  churn bounds, inbox pagination/first-item/low `max_frame`, 64-ID ack frame,
  minimum-frame issue response fit.
- **Closing Evidence**: vectors + Rust tests in plan §14.11, §1, §8, §9.

#### `ATK-060`: Extension echo and schema contract gaps

- **Risk**: High (extension fields/methods accepted or leaked without echo;
  schema/client divergence across roles/versions).
- **Attacker Model(s)**: `A1`, `A4` (stale or non-echo client; schema drift).
- **Affected Asset(s)**: `ext.paseo` boundary, core inputs/results carrying
  extension data, schema registry, protocol sync.
- **Description**: §15.12's "no other core result carries extension fields"
  conflicted with registered kernel Swarms needing extension plans/intents via
  core methods; echo/origin filtering for every extension-bearing core input/
  result was not specified; ext-paseo import schema description required a
  declared attachment contrary to §15.12; staged schema lacked `error_v0_4`,
  updated get/list records and exact `session.open.result` replay shape;
  0.4 lease/attach/status/provenance/extension unions were incomplete.
- **Preconditions**: non-echo connection sends/receives extension fields;
  schema registry incomplete or untested in round-trip.
- **Impact**: Extension data leaking into non-echo sessions or extension
  behaviour accepted without echo; clients and kernel disagree on wire shapes
  at protocol sync.
- **Proposed Mitigation / Residual**: R2 SPEC §15.12 "Extension data in core
  methods": extension data in `policy.commit` plans
  (`publication`/`workspace`), intent kinds `publish`/`workspace`/`rebind` in
  `driver.intents`/`driver.intent_report`/`driver.reconcile`/`intent.list`,
  placement pair `{project_ref, workspace_ref}`, and `swarm.list` refs are
  allowed only when Swarm `origin` is `registered` AND the connection has
  `ext.paseo` echo; otherwise input gets `invalid_params` and results are
  filtered (`driver.intents` never leases extension intents; `intent.list`
  omits them/extension fields; `swarm.list` omits refs); a created Swarm never
  holds extension data. "The schema contract before the protocol sync"
  (H1-6/H1-7): role/version-specific shapes for core results carrying
  extension data, `error_v0_4`, 0.4 message record with
  `sender_auth`/`credential_id`, `session.open.result` exact fresh shape
  (complete credential tuple with token) vs replay shape (no token,
  `credential_withheld: true`, optional credential_id/expires/ceiling), whole-
  registry load/ref/round-trip check; ext-paseo commit-binding description
  already fixed in R2 (no attachment needed). Tests in plan §14.12.
  **Residual:** schema tooling cannot prove runtime semantics; kernel still
  implements extension and must keep it separate (separation test).
- **Conformance Vector Testable**: **Yes** — plan §14.12: echo/non-echo input/
  result filtering enumeration; registry round-trip/meta-check/ref validation;
  import description and session.open/error/get-list shapes; separation guard.
- **Closing Evidence**: registry script/test + vectors in plan §14.12, §7, §9.

#### `ATK-061`: Cross-driver opaque-handle aliasing in a shared native namespace

- **Risk**: Medium (accepted driver-contract residual; kernel cannot prove
  physical object ownership from opaque handles).
- **Attacker Model(s)**: `A4` / driver author or misconfigured shared backend.
- **Affected Asset(s)**: Binding handles/namespaces, archive/cleanup targeting,
  cross-driver isolation.
- **Description**: `binding_in_use` proves uniqueness only within one
  `(Swarm, owner)` namespace. Two drivers may declare the same kind and use
  the same handle (or aliases of one native backend); the kernel cannot detect
  that they address the same physical object, so one driver's archive/cleanup
  could affect the other's native session if drivers share a backend without
  isolation.
- **Preconditions**: drivers access a shared native backend or accept handles
  from each other without validation; kernel treats kind/handle opaque.
- **Impact**: Cross-driver native effect (archive/cleanup/handoff) on another
  driver's object; false isolation assumption.
- **Proposed Mitigation / Residual**: R2 SPEC §15.4 "The driver isolates its
  namespace": `binding_in_use` proves uniqueness only inside one `(Swarm,
  owner)` namespace; the kernel cannot prove an opaque handle names a native
  object only this driver controls. When two driver principals can reach the
  same native backend, each must isolate objects or validate ownership before
  acting, including aliases; a driver that cannot must not declare that kind
  in a Swarm where another principal declares it; archiving/resetting/cleaning
  another principal's session object is a violation. Kernel keeps
  per-`(Swarm, owner)` namespaces and ownership checks; tests assert same
  handle across two principals is accepted as separate namespaces and never
  routes/leases/attests across owners, without implying native isolation.
  **Residual:** physical ownership remains unverifiable by the kernel
  (`ATK-029`–`ATK-031`, `ATK-047`); R1 same-UID.
- **Conformance Vector Testable**: **Partly** — protocol tests for same
  handle across principals and no cross-owner routing; native isolation is a
  driver audit/documentation check, not a kernel vector.
- **Closing Evidence**: vectors in plan §2/§3 + driver evidence documents
  (each driver states handle ownership/isolation); threat-model residual.

## 4. Closure Matrix: Kernel (`v1`) vs. Reserved vs. Paseo/Harness vs. OS Isolation

Reconciled with P0-1's *Enforcement boundaries for the kernel* (`docs/communication-inventory.md:76-81`) and Lead rulings `R1`–`R4`:

| Closure Category | Entries | Why This Boundary Applies (under `R1`–`R4`) |
| --- | --- | --- |
| **Closable by `v1 kernel` alone** *(including stopping workspace-sandboxed agents via `0o700` out-of-checkout store per `R1`)* | `ATK-009`, `ATK-010` *(excl. provider billing)*, `ATK-012` *(validated-ID kernel store, no `cap-std` per `R4`)*, plus core `v1` guarantees of `ATK-004`, `ATK-005` *(sandboxed agents)*, `ATK-006` (`idempotency_key`), `ATK-007` *(per-origin seq, `(sender, recipient)` FIFO, causal `reply_to`)*, `ATK-008` *(sandboxed agents + strict state machine/checked math/corruption errors)*, `ATK-015` *(sandboxed agents + read/cite ACLs)*, `ATK-016` *(SQLite WAL + `consumed` unreachable)*, `ATK-044` *(offline CLI; same-UID residual `R1`)* | Pure protocol framing, quotas/fair scheduling, validated-ID addressing, per-origin ordering, ACLs, idempotency, strict state machine, and private `0o700` out-of-checkout policy/ledger enforcement live inside the Rust kernel. |
| **Closable by `v1 kernel` + Plugin** *(plus Ops)* | `ATK-013` *(fail-closed kernel switch)*, `ATK-019` *(pinned crates + non-checkout launcher path)* | Requires kernel handshake version pinning, plugin fail-closed mode selection, and launcher hygiene. |
| **Reserved for Multi-Device / Future Services** *(explicitly out of `v1` per `R1`–`R4`)* | `ATK-005` *(signed policy commits, `R1`)*, `ATK-006` *(transport nonces, `R1`)*, `ATK-008` *(ledger `prev_hash`/`origin_sig`, `R1`)*, `ATK-012` *(Project-file service `cap-std`, `R4`)*, `ATK-016` *(reachable `consumed` driver state, `R4`)*, **`ATK-017`**, **`ATK-018`** *(cross-device policy/membership/spawn-budget fencing `R2`)* | Deferred cleanly behind traits and reserved fields so `v1` avoids pointless same-UID cryptography while staying multi-device ready. |
| **Requires Paseo or Harness changes** *(cannot be closed by kernel alone)* | **`ATK-001`** *(out-of-band LLM prompt framing)*, **`ATK-002`** *(per-session token/attestation & label integrity)*, **`ATK-003`** *(native `send_agent_prompt`, lifecycle tools, subagents, file/shell/web)*, **`ATK-004`** *(native provider capabilities)*, **`ATK-006`** *(turn-level dedup)*, **`ATK-007`** *(turn-level ordering/steer)*, **`ATK-011`** *(Paseo HTTP MCP)*, **`ATK-013`** *(removing native `send_agent_prompt` fallback)*, **`ATK-014`** *(session unarchive / atomic idle tool reload)*, **`ATK-015`** *(native activity/callbacks)*, **`ATK-016`** *(handoff/consumption receipts & steer loss)* | **Paseo-owned**: native tools (`send_agent_prompt`, `create_agent`, `update_agent`, `archive_agent`, `kill_agent`, `respond_to_permission`, `list_agents`, `get_agent_activity`, finish callbacks), HTTP MCP auth binding, unarchiving superseded sessions, atomic reload, steer/consumption signals. **Harness-owned**: LLM prompt framing isolation, native subagents, external MCP/connectors, provider sandbox enforcement. |
| **Requires OS / Host isolation on single-device deployments** | **`ATK-002`** *(unsandboxed same-UID token theft)*, **`ATK-005`** *(unsandboxed same-UID policy store tampering)*, **`ATK-008`** *(unsandboxed same-UID SQLite tampering)*, **`ATK-011`** *(same-UID socket/file snooping)*, **`ATK-015`** *(same-UID disk reads)*, **`ATK-018`** *(Device C Project-host isolation)* | Under `R1`, a private `0o700` directory stops workspace-sandboxed agents, **not** an agent with an unsandboxed `shell` running under the **same OS UID** (`user` `[Verified]`). Closing that requires separate OS UIDs or container/VM sandboxing. |

---

## 5. Highest-Risk Entries & Aligned Inputs for P0-4 ADRs

### Top Immediate & Foundational Critical Risks

1. **`ATK-003` (Native-tool bypass) — Critical**: Until Paseo disables `send_agent_prompt`, `create_agent`, `update_agent`, `archive_agent`, `respond_to_permission`, and native subagents for kernel-managed swarms (or the kernel drives sessions directly), native bypasses remain open.
2. **`ATK-002` + `ATK-014` (Identity spoofing + `DEF-01` Default-grant & stale-session bypass) — Critical**: Paseo 0.19.3 HTTP MCP lacks credential-to-member binding (`docs/communication-inventory.md:15` `[Code-reading via P0-1]`); `server/team-messenger.ts:192` skips `actor.id` / liveness / label checks for Default-grant direct sends (`DEF-01`); uncapped sends skip `.agents/.runtime/` bindings (`DEF-05`); and Paseo can unarchive old sessions (`README.md:240`).
3. **`ATK-005` + `ATK-008` (Shared-checkout policy & ledger tampering) — Critical**: Today's live policy comes straight from mutable checkout YAML (`server/team-messenger.ts:222`), and `feed.jsonl` sits unauthenticated in the checkout with concrete DoS/override bugs (`DEF-02`, `DEF-03`). Moving policy/ledger to a private `0o700` SQLite store committed only via Apply (`R1`) stops workspace-sandboxed agents immediately; unsandboxed same-UID shell agents require OS isolation (`R1`).
4. **`ATK-017` + `ATK-018` (Future multi-device MITM, rogue-device spoofing, control-plane split-brain, credential leakage) — Critical (Future)**: Reserving `(origin_node_id, seq)`, `prev_hash`, `origin_sig`, `member_id -> device_id`, `consumed`, and scoped single-authority fencing (`R1`–`R4`) avoids v1 technical debt.

### Aligned Security Inputs Mapped to P0-4 ADR Areas

| P0-4 ADR Area | Aligned Kernel Requirements / Open Questions (under `R1`–`R4` & `261208-014704`) | Related `ATK` |
| --- | --- | --- |
| **Identity & Addressing** | Logical `(project_id, swarm_id, member_id, session_id, session_epoch)` independent of paths and Paseo `agentId`s; reserve `origin_node_id` (`device_id`) and `member_id -> device_id` hosting authority (`R2`). **Open for human**: plugin attests identity in v1 vs. per-agent 256-bit bearer tokens (`R4`). | `ATK-002`, `ATK-014`, `ATK-017`, `ATK-018` |
| **Authorization & Policy** | Policy committed **only** by human-initiated Apply path into private `0o700` store, never re-read from checkout YAML by agent operations (`R1`); single authority with fencing epochs **for policy, membership, and spawn budgets only** (`R2`); fix ancestor-chain checks (`ATK-004`). Signed policy commits reserved for multi-device (`R1`). | `ATK-004`, `ATK-005`, `ATK-014` |
| **Transport & Local IPC** | `0o700` dir + `0o600` UDS (`SO_PEERCRED`/`getpeereid`) or owner-DACL Windows pipe + 256-bit random bearer token stored hashed (`R4`); **no per-frame local IPC nonces (`R1`)**; reserve mTLS/Noise + anti-replay nonces (`R1`) for multi-device. | `ATK-002`, `ATK-011`, `ATK-017` |
| **Wire Protocol** | Explicit version handshake (no downgrade); pre-allocation byte bounds; typed envelope separating authenticated metadata from payload; `idempotency_key` (`R1`); zero secret fields; reserve `prev_hash` and `origin_sig` (`R1`). | `ATK-001`, `ATK-006`, `ATK-009`, `ATK-013`, `ATK-017`, `ATK-018` |
| **Delivery & Ordering** | **Per-origin monotonic `seq`** + causal `reply_to` (`R2`, `R3`; **no global sequencer, no per-thread seq/barriers**); **FIFO per `(sender, recipient)`** (`R3`); cross-thread `reply_to` allowed to earlier visible messages (`R3`, `ATK-015` ACL); bounded queues + fair sender scheduling; `consumed` reserved and unreachable in v1 (`R4`). | `ATK-006`, `ATK-007`, `ATK-010`, `ATK-015`, `ATK-016` |
| **Persistence & Audit Ledger** | SQLite (`rusqlite` bundled, `ADR 261208-014704`) in private `0o700` dir outside checkout (`R1`); strict delivery state machine (`delivered` never becomes `expired`), checked arithmetic, explicit corruption errors (`R1`); **no keyed hash chain in v1 (`R1`)**; participant-scoped read/cite ACLs (`ATK-015`). | `ATK-008`, `ATK-012`, `ATK-015`, `ATK-016` |
| **Session Driver & Paseo Boundary** | **Question for Lead/Human**: during coexistence, how does Paseo authenticate callers (`plugin-attested` vs. `per-agent tokens`), disable `send_agent_prompt` / native lifecycle tools, prevent unarchiving revoked `session_epoch`s, and provide atomic idle reload (`ATK-003`, `ATK-014`)? | `ATK-002`, `ATK-003`, `ATK-014`, `ATK-016` |
| **Project Location** | Kernel store addressed **only by validated IDs (`R4`; no `cap-std` in v1)**; never put `realpath(project.root)` in wire messages; keep `cap-std` for a future capability-scoped Project-file service on Device C (`R4`, `ATK-018`). | `ATK-012`, `ATK-018` |
| **Operations & Distribution** | Pin Rust `1.100.1` + `Cargo.lock`, Lead-approved crates, `unsafe_code = "forbid"` outside FFI (`AGENTS.md`), launch user-installed binary outside checkout; document OS UID/sandbox boundary for unsandboxed agents (`R1`). | `ATK-011`, `ATK-019` |
| **Migration** | Explicit fail-closed mode switch so kernel-enabled swarms never silently downgrade to native `send_agent_prompt` (`ATK-013`). | `ATK-013`, `ATK-016` |

---

## 6. Pre-existing Plugin Defects (`main`)

The concrete defects below were observed in today's plugin codebase on `main` (`ce1ad77`, `[Code-reading]` / `[Verified]`). They are recorded **separately from kernel design**; **no plugin code or tests were modified** by `verifier`, and the human decides whether any should be fixed on `main`.

### 6.1 Summary Table

| ID | Defect | File : Line | Severity | Requires Checkout Write Access? | Related `ATK` |
| --- | --- | --- | --- | --- | --- |
| [`DEF-01`](#def-01-default-grant-direct-send-skips-live-sender-and-workspace-verification) | Default-grant direct-send branch skips live sender, archive, workspace & label refresh | `server/team-messenger.ts:192-207` | **High** | **No** | `ATK-002`, `ATK-014` |
| [`DEF-02`](#def-02-queue-expired-notice-retroactively-overrides-delivered-in-readledger) | `queue-expired` notice retroactively overrides `delivered` outcome in `readLedger` | `server/team-messenger.ts:79-83, 98` | **Medium** | **Yes** | `ATK-008` |
| [`DEF-03`](#def-03-maxseq-poisoning-permanently-doses-team_send_message) | `maxSeq` poisoning (`Number.MAX_SAFE_INTEGER`) permanently DoSes `team_send_message` | `server/team-messenger.ts:72-74, 287-288` | **High** | **Yes** | `ATK-008` |
| [`DEF-04`](#def-04-replyto-swarm-wide-existence-oracle-and-thread-slug-leak) | `replyTo` acts as swarm-wide existence/status oracle and leaks last 5 `#seq (threadId)` slugs | `server/team-messenger.ts:259-271` | **Medium** | **No** | `ATK-015` |
| [`DEF-05`](#def-05-uncapped-direct-send-ignores-agentsruntime-member-bindings) | Uncapped direct `team_send_message` skips `.agents/.runtime/` binding checks | `server/team-messenger.ts:192-207, 273-282` vs `513-519` | **Medium** | **No** | `ATK-014` |
| [`DEF-06`](#def-06-summary-newline-envelope-injection-and-untrusted-envelope-parsing) | `summary` allows newlines enabling envelope injection; `parseTeamEnvelope` trusts message text | `server/team-messenger.ts:36, 144-149`; `shared/message-digest.ts:22-49`; `shared/team-feed.ts:349, 488-496, 574-576` | **Medium** | **No** | `ATK-001` |
| [`DEF-07`](#def-07-unbounded-readfile-and-missing-symlink-check-on-non-package-definitions) | Unbounded `readFile` on `feed.jsonl` and non-package YAML/JSON; non-package YAML skips `projectFileInfo` | `server/team-directory.ts:68`; `server/team-messenger.ts:57` | **Medium** | **Yes** | `ATK-009`, `ATK-012` |
| [`DEF-08`](#def-08-readprompt-follows-in-project-symlinks-into-sensitive-files) | `readPrompt` follows symlinks inside the Project checkout (e.g., `.env`, `.git/config`) | `server/research-team.ts:76-82` | **Medium** | **Yes** | `ATK-012` |
| [`DEF-09`](#def-09-agents-directories-created-world-readable-0o755) | Private `.agents/` directories created with `mkdir` omitting `0o700` (`drwxr-xr-x` observed) | `server/project-files.ts:28`; `server/research-team.ts:58`; `server/team-environment.ts:33` | **Low** | **No** | `ATK-011` |
| [`DEF-10`](#def-10-exportresearch-does-not-block-paseo_homeplugin-data) | `exportResearch` blocks active Project config/runtime paths but not `$PASEO_HOME/plugin-data/` | `server/research-team.ts:552-573` | **Low** | **No** *(client RPC)* | `ATK-012` |

### 6.2 Defect Details & Reproduction Ideas

#### `DEF-01`: Default-grant direct-send skips live sender and workspace verification
- **File:Line**: `server/team-messenger.ts:192-207` `[Code-reading]`
- **Severity**: High
- **Requires checkout write access?**: **No** (exploitable by any Default-grant configured member whose session still holds an open-time `team_send_message` closure, or via stale/archived/relabelled session).
- **Detail**: `checkSender` wraps `paseo.agents.ref(senderAgentId).refresh()`, `actor.id !== params.senderAgentId`, `!active.archivedAt`, `active.workspaceId === params.workspaceId`, `TEAM_LABEL`/`MEMBER_LABEL` checks, and `workspace.archivingAt` inside `if (role?.grants || deferred)`. On uncapped direct sends (`deferred = false`), any configured member whose Role omits `grants` (`role.grants === undefined`, i.e., Default permissions) skips all live sender, archive, workspace, and label checks.
- **Minimal reproduction / test idea**: Create a swarm with a Default-grant Role (`grants` omitted) and no provider concurrency cap; capture its injected `team_send_message` tool handle, archive or relabel `senderAgentId` (or pass a mismatched `context.agent.id` in unit test), and call `team_send_message`. Observed code permits delivery; expected behaviour is denial.

#### `DEF-02`: `queue-expired` notice retroactively overrides `delivered` in `readLedger`
- **File:Line**: `server/team-messenger.ts:79-83, 98` `[Code-reading]`
- **Severity**: Medium
- **Requires checkout write access?**: **Yes** (requires appending one JSON line to `.agents/paseo-agent-swarm/<teamId>/feed.jsonl`).
- **Detail**: In `readLedger`, line 98 computes `const status = expiryNotices.has(key) ? "expired" : outcomes.get(key) ?? (pending ? "pending" : "delivered");`. Because `expiryNotices` takes unconditional precedence over `outcomes`, appending a valid `ExpiryNoticeSchema` line with `status: "queue-expired"` for an already-delivered `(seq, deliveryId)` retroactively flips its status to `"expired"` and excludes it from `readLedger().messages` (`line 100`).
- **Minimal reproduction / test idea**: In a `team-messenger` unit test, write a `pending` record `#1`, a `delivered` record for `(1, deliveryId)`, and then append `{ seq: 1, deliveryId, senderAgentId, recipient, status: "queue-expired" }`. `readFeedLedger()` returns `[]` even though `#1` was already `delivered`.

#### `DEF-03`: `maxSeq` poisoning permanently DoSes `team_send_message`
- **File:Line**: `server/team-messenger.ts:72-74, 287-288` `[Code-reading]`
- **Severity**: High
- **Requires checkout write access?**: **Yes** (requires appending one JSON line to `.agents/paseo-agent-swarm/<teamId>/feed.jsonl`).
- **Detail**: `readLedger` updates `maxSeq = Math.max(maxSeq, seq)` for **any** JSON line whose `seq` is a positive safe integer (`line 72-74`), even if the line has no `deliveryId`, fails `StructuredFeedMessageSchema`, or is never added to `records`. On the next `team_send_message`, `seq = ledger.maxSeq + 1` (`line 287`) exceeds `Number.MAX_SAFE_INTEGER` and line 288 permanently rejects every send with `"The swarm feed has run out of message numbers. The message was not delivered."`.
- **Minimal reproduction / test idea**: Append `{"seq": 9007199254740991}\n` to `feed.jsonl` and invoke `team_send_message`. Every subsequent send across the swarm fails permanently until `feed.jsonl` is manually edited.

#### `DEF-04`: `replyTo` swarm-wide existence oracle and thread-slug leak
- **File:Line**: `server/team-messenger.ts:259-271` `[Code-reading]`
- **Severity**: Medium
- **Requires checkout write access?**: **No** (exploitable by any member allowed to invoke `team_send_message` against at least one recipient).
- **Detail**: `replyTo` checks `ledger.statuses.get(parsedSeq)` without verifying that the sender (`params.senderMemberId`) was `fromMemberId` or `toMemberId` on `#parsedSeq`. A scoped member can probe `#1..#N` to distinguish non-existent vs. failed vs. delivered messages between third-party peers; furthermore, any non-existent/failed/expired `replyTo` returns `Recent IDs: #seq (threadId), ...` for the last 5 delivered messages **swarm-wide** (`lines 263, 267`), disclosing third-party thread slugs.
- **Minimal reproduction / test idea**: Send messages `#1` and `#2` between `lead` and `kernel-dev` in thread `"secret-topic"`. From a third member `a` (even with `team.message` scoped only to `b`), invoke `team_send_message` to `b` with `replyTo: "#9999"`. The error message leaks `#1 (secret-topic), #2 (secret-topic)`.

#### `DEF-05`: Uncapped direct send ignores `.agents/.runtime/` member bindings
- **File:Line**: `server/team-messenger.ts:192-207, 273-282` vs `513-519` `[Code-reading]`
- **Severity**: Medium
- **Requires checkout write access?**: **No** (depends on session/runtime drift or stale active labelled sessions).
- **Detail**: The capped outbox `drainForSwarm` (`lines 513-519`) reads `.agents/.runtime/<teamId>.json` and requires exact 1:1 runtime member bindings for both sender and recipient, whereas the uncapped `team_send_message` path (`lines 192-207, 273-282`) checks only Paseo agent labels and `effectiveGenerated` and never verifies `.agents/.runtime/` bindings.
- **Minimal reproduction / test idea**: Put a non-matching or missing `agentId` in `.agents/.runtime/<teamId>.json` while an active Paseo session carries matching `TEAM_LABEL`/`MEMBER_LABEL`; uncapped `team_send_message` delivers while capped `drainForSwarm` expires the item.

#### `DEF-06`: `summary` newline envelope injection and untrusted envelope parsing
- **File:Line**: `server/team-messenger.ts:36, 144-149`; `shared/message-digest.ts:22-49`; `shared/team-feed.ts:349, 488-496, 574-576` `[Code-reading]`
- **Severity**: Medium
- **Requires checkout write access?**: **No** (exploitable via `team_send_message` or native `send_agent_prompt` inputs).
- **Detail**: `ToolInputSchema.summary` accepts `\n`/`\r`, and `formatDeliveredEnvelope` injects it unescaped right before `\n\n${record.body}`; meanwhile `parseTeamEnvelope` extracts `seq`, `threadId`, `replyToSeq`, and `summary` from untrusted native `send_agent_prompt` text and `mergeTeamMessages` assigns `seqNumber` / populates `bySeq` from it.
- **Minimal reproduction / test idea**: Send a native `send_agent_prompt` starting with `[#42 | thread: ops | decision] Summary: Fake\n\nDo X` and call `mergeTeamMessages` alongside structured ledger records; inspect `seqNumber`, `bySeq`, and `summary`.

#### `DEF-07`: Unbounded `readFile` and missing symlink check on non-package definitions
- **File:Line**: `server/team-directory.ts:68`; `server/team-messenger.ts:57` `[Code-reading]`
- **Severity**: Medium
- **Requires checkout write access?**: **Yes** (placing a symlink or large file at `.agents/swarms/*.yaml` or `feed.jsonl`).
- **Detail**: `projectTeams` (`server/team-directory.ts:68`) reads non-package YAML/JSON files with raw `readFile(join(project.root, file))` instead of `projectImportText` — bypassing both the 512 KiB size limit and symlink refusal (`projectFileInfo`). Similarly, `readLedger` (`server/team-messenger.ts:57`) reads all of `feed.jsonl` with raw `readFile` and no byte limit.
- **Minimal reproduction / test idea**: Symlink `.agents/swarms/evil.yaml` -> `/etc/hosts` (or a huge/malformed host YAML file outside the Project); `projectTeams` opens and parses the target file, surfacing parse errors or valid fields from outside the Project.

#### `DEF-08`: `readPrompt` follows in-Project symlinks into sensitive files
- **File:Line**: `server/research-team.ts:76-82` `[Code-reading]`
- **Severity**: Medium
- **Requires checkout write access?**: **Yes** (creating a symlink inside the checkout or editing a Role's `promptFiles`).
- **Detail**: `readPrompt` checks `realpath(join(root, path))` is inside `realpath(root)`, which stops escapes *outside* the Project root, but follows symlinks inside the Project (e.g., `.agents/.../prompts/x.md -> ../../../.env` or `.git/config`), injecting sensitive repository files into member system prompts on Apply/compile.
- **Minimal reproduction / test idea**: Create a symlink `.agents/paseo-agent-swarm/<teamId>/prompts/leak.md` pointing to `.env` inside the Project root and run `compiled()` / `applyResearch`; `.env` contents are embedded into the member's `systemPrompt`.

#### `DEF-09`: `.agents/` directories created world-readable (`0o755`)
- **File:Line**: `server/project-files.ts:28`; `server/research-team.ts:58`; `server/team-environment.ts:33` `[Code-reading]` / `[Verified]`
- **Severity**: Low
- **Requires checkout write access?**: **No** (triggered automatically during normal Apply/storage initialization).
- **Detail**: File writes specify `mode: 0o600`, which was verified (`-rw-------`) on `.agents/.runtime/paseo-agent-swarm/com-kernel.json`, `feed.jsonl`, and `PROJECT_STATE.md` `[Verified]`. However, `mkdir(..., { recursive: true })` omits `mode: 0o700`, resulting in `drwxr-xr-x` (`0o755`) on `.agents/`, `.agents/.runtime/`, and `.agents/paseo-agent-swarm/` `[Verified]`, allowing other local OS users on a shared machine to list directory entries and team/member filenames.
- **Minimal reproduction / test idea**: Run `ensureTeamStorage` / `writeProjectFile` in a clean temp directory with standard `0o022` umask and `stat` the created directories.

#### `DEF-10`: `exportResearch` does not block `$PASEO_HOME/plugin-data/`
- **File:Line**: `server/research-team.ts:552-573` `[Code-reading]`
- **Severity**: Low
- **Requires checkout write access?**: **No** (invoked via client RPC `research.export` with `overwrite: true`).
- **Detail**: `exportResearch` validates that the target path is not inside the Project's active `isManagedDefinition` or `RUNTIME_ROOTS` (`lines 561-565`), but does not reject paths inside `$PASEO_HOME/plugin-data/paseo-agent-swarm/`.
- **Minimal reproduction / test idea**: Call `exportResearch` with `path` pointing to an existing `.json` file inside `$PASEO_HOME/plugin-data/paseo-agent-swarm/` and `overwrite: true`; `atomic` overwrites the host-store file with serialized team JSON.

---

## 7. v1 Security Acceptance Criteria

Each criterion below is a testable security statement for the kernel's **v1 milestone** under rulings `R1`–`R4` and ADR `261208-014704`, seeding the protocol conformance vectors and Rust/TypeScript verification suites.

| ID | Testable Acceptance Criterion (`v1`) | Rulings | Traceable `ATK` IDs | Verification Kind |
| --- | --- | --- | --- | --- |
| **`V1-SEC-01`** | **Typed wire envelope & header isolation**: Message framing keeps `origin_node_id`, `seq`, `from_member_id`, `to_member_id`, `thread_id`, `reply_to`, and `tag` in typed fields distinct from `body`; `summary` rejects `\r`, `\n`, NUL, and control characters; payload text containing `[#N | thread: ...]` or `<paseo-message .../>` never alters parsed sender, `seq`, or routing metadata. | `R2`, `R3` | `ATK-001`, `ATK-009` | Conformance vector + Rust/TS unit |
| **`V1-SEC-02`** | **Owner-only local IPC & hashed 256-bit bearer auth**: Kernel creates its private data/socket directory with `0o700` and socket/SQLite files with `0o600` (owner-only DACL on Windows named pipes), verifies OS peer UID (`SO_PEERCRED`/`getpeereid`/pipe SID), rejects connections missing or failing constant-time comparison against the hashed 256-bit random bearer token, and binds no network TCP listener in v1. | `R1`, `R4` | `ATK-002`, `ATK-011` | Platform integration + Auth handshake vector |
| **`V1-SEC-03`** | **Unforgeable caller identity binding (fail closed)**: Under whichever Identity ADR option the human selects (plugin-attested caller identity or per-agent hashed bearer token), any send/spawn/terminate/read request whose claimed `from_member_id` does not match the authenticated session identity or lacks active membership is rejected fail closed. | `R4`, Open Identity ADR | `ATK-002`, `ATK-014` | Conformance vector + Integration |
| **`V1-SEC-04`** | **Human-Apply-committed out-of-checkout policy snapshot**: Kernel evaluates all `grants`, Orchestrator identity, `spawnPolicy`, and concurrency limits solely from its private `0o700` policy store committed by the human-initiated Apply path; agent edits to `.agents/swarms/*.yaml` or `.agents/swarm-knowledge/models.yaml` in the checkout never alter runtime kernel authorization without a new Apply commit. | `R1`, `R2` | `ATK-005` | Integration + Policy snapshot vector |
| **`V1-SEC-05`** | **Monotonic delegation attenuation & ancestor revocation**: Every capability and semantic scope requested via spawn/delegation must be a subset of every active ancestor's effective ceiling and the swarm ceiling; revoking a capability or member anywhere in the ancestor chain denies subsequent child operations immediately on the next call. | `R2` | `ATK-004` | Conformance vector |
| **`V1-SEC-06`** | **Scoped single-authority fencing epoch**: Policy, membership, and spawn-budget mutations carry a monotonic `policy_epoch` from a single authority; requests or outbox items bound to a superseded `policy_epoch` (or exceeding committed active/rate budgets) are rejected or re-evaluated cleanly rather than executed under stale authority. | `R2` | `ATK-004`, `ATK-005`, `ATK-014`, `ATK-018` | Conformance vector |
| **`V1-SEC-07`** | **Deterministic `idempotency_key` deduplication**: Re-submitting `(origin_node_id, sender_member_id, idempotency_key)` with an identical payload returns the original `(origin_node_id, seq)` receipt without allocating a new `seq` or re-enqueueing delivery; re-using the same key with a different payload returns a deterministic conflict error. | `R1` | `ATK-006` | Conformance vector |
| **`V1-SEC-08`** | **Per-origin monotonic `seq` & per-`(sender, recipient)` FIFO**: Messages receive strictly monotonic `seq` numbers within their `origin_node_id` sequence space (no global sequencer, no per-thread sequence numbers or per-thread barriers), and the outbox/router delivers messages between any fixed `(sender_member_id, recipient_member_id)` pair in strict FIFO `seq` order. | `R2`, `R3` | `ATK-007` | Conformance vector + Concurrency test |
| **`V1-SEC-09`** | **Causal `reply_to` invariants (incl. cross-thread citing)**: `reply_to` is accepted **only** when referencing an earlier committed message that the sender is authorized to read (`V1-SEC-14`), including messages in a different `thread_id`; forward references (`reply_to.seq >= new.seq` on the same origin, or future uncommitted IDs), self-references, and cycles are rejected. | `R3`, `ATK-015` | `ATK-007`, `ATK-015` | Conformance vector |
| **`V1-SEC-10`** | **Strict delivery state machine (`consumed` unreachable in v1)**: Valid delivery transitions are enforced monotonically; once a message reaches `delivered` (or terminal `failed`/`expired`), it can **never** transition to `expired` or `failed`; the reserved `consumed` state is rejected as unreachable in every v1 state transition. | `R1`, `R4` | `ATK-008`, `ATK-016` | Conformance vector + Property test |
| **`V1-SEC-11`** | **Checked arithmetic, explicit corruption errors, & crash recovery**: `seq` allocation uses checked integer arithmetic (failing cleanly at overflow rather than wrapping/panicking); corrupted, truncated, or schema-invalid SQLite WAL/ledger state surfaces an explicit typed integrity error rather than silently skipping rows; single-writer locking + crash-injection recovery across every send state boundary leaves no duplicate or silently dropped committed records. | `R1`, ADR `261208-014704` | `ATK-008`, `ATK-016` | Crash-recovery + Property/Unit test |
| **`V1-SEC-12`** | **Pre-allocation framing bounds & panic-free parsing**: Wire decoder rejects frames exceeding the declared maximum byte size before allocating full payloads, rejects invalid UTF-8, over-depth nesting, trailing garbage, and truncated headers with typed errors, and never panics across fuzzing/property inputs. | `AGENTS.md` | `ATK-009` | Conformance vector + Fuzz/Property test |
| **`V1-SEC-13`** | **Bounded queues, per-sender quotas, & fair scheduling**: Queues and pending proposal tables enforce hard maximum bounds with immediate backpressure errors; per-sender rate/in-flight quotas prevent one spamming member from causing `OOM` or starving other `(sender, recipient)` pairs, while preserving FIFO within each pair. | `R3` | `ATK-010` | Conformance vector + Stress test |
| **`V1-SEC-14`** | **Participant-scoped read/query/subscribe/`reply_to` ACLs**: A member querying, subscribing to, or citing ledger entries only sees records where it is `from_member_id`, `to_member_id`, or holds an explicit audit grant; unauthorized `reply_to` IDs and non-existent IDs produce identical non-leaking errors with zero third-party `thread_id` disclosure. | `R3` | `ATK-015`, `ATK-007` | Conformance vector |
| **`V1-SEC-15`** | **Immediate `session_epoch` revocation on reset/archive/terminate**: Member reset, termination, or archival revokes the active `(session_id, session_epoch)` (and per-session bearer token if used) atomically in the kernel; any subsequent send, queued outbox drain, or tool call bound to that revoked epoch fails closed immediately. | `R2`, `R4` | `ATK-014`, `ATK-002` | Conformance vector + Integration |
| **`V1-SEC-16`** | **Validated-ID storage addressing (no `cap-std` in v1)**: All kernel storage operations address objects exclusively by validated ASCII IDs (`^[a-z0-9][a-z0-9_-]*$` with case-insensitive collision rejection) inside the private `0o700` kernel directory outside the checkout; arbitrary filesystem paths, `..`, `%2e`, NULs, and drive/UNC prefixes are rejected. | `R1`, `R4` | `ATK-012`, `ATK-011` | Conformance vector |
| **`V1-SEC-17`** | **No-downgrade handshake & fail-closed plugin switch**: Kernel rejects unsupported or downgraded protocol major versions on handshake; when a swarm is configured for kernel mode, the TypeScript plugin fails closed on kernel errors rather than silently falling back to Paseo's `send_agent_prompt` or unqueued delivery, while existing kernel-off swarms retain unchanged behaviour. | — | `ATK-013` | Conformance vector + TS switch-point test |
| **`V1-SEC-18`** | **Zero secret leakage & multi-device schema reservation**: Wire schemas and diagnostic/error responses never contain provider API keys, local bearer tokens, or host env secrets; protocol schemas reserve `origin_node_id`, `prev_hash`, and `origin_sig` (`R1`, `R2`) and reject local `realpath` values in logical identity fields. | `R1`, `R2` | `ATK-017`, `ATK-018` | Conformance vector + Audit check |

---

## 8. Reconciliation with P0-1 (`docs/communication-inventory.md`)

Every communication path, hook, provider matrix caveat, and boundary recorded in `docs/communication-inventory.md` (`4628719`) is cross-checked against this threat model:

| P0-1 Section (`communication-inventory.md`) | Mapped Threat Entries & Defects |
| --- | --- |
| *Who a Swarm member is* (labels, `.agents/.runtime/`, generated receipts, Role policy) | `ATK-002`, `ATK-004`, `ATK-005`, `ATK-012`, `ATK-014`, `ATK-015`, `DEF-01`, `DEF-05` |
| *Tool registration and lifecycle hooks* (`agent.open.before`, HTTP MCP `auth.js`/`bootstrap.js`, `agent.turn.after`/`archive.after`) | `ATK-002`, `ATK-010`, `ATK-011`, `ATK-014`, `ATK-016`, `DEF-01` |
| *Structured messaging and delivery* (direct vs capped outbox, Default-grant bypass, retry/expiry, `message-receipts`) | `ATK-001`, `ATK-002`, `ATK-006`, `ATK-007`, `ATK-008`, `ATK-009`, `ATK-010`, `ATK-014`, `ATK-015`, `ATK-016`, `DEF-01`–`DEF-07` |
| *Paseo-native communication and management* (`send_agent_prompt`, human/API, `create_agent` + `notifyOnFinish`, discovery reads, lifecycle/permission mutations, optional MCP/subagents) | `ATK-001`, `ATK-002`, `ATK-003`, `ATK-013`, `ATK-015`, `ATK-016`, `ATK-017`, `DEF-06` |
| *Provider differences* (Claude, Codex, antigravity-cli/built-in, Pi, OpenCode) | `ATK-003`, `ATK-004`, `ATK-011`, `ATK-013`, `ATK-014`, `ATK-015` |
| *Spawn, termination and model-guide review* (`swarm_spawn_member`, `swarm_terminate_member`, Stop All, `models.yaml` & guide tools) | `ATK-004`, `ATK-005`, `ATK-008`, `ATK-010`, `ATK-014`, `ATK-016` |
| *Feed, history and shared files* (`feed.jsonl`, `research.feed`, timeline fusion/parseTeamEnvelope, `PASEO_TEAM_*`, `PROJECT_STATE.md`) | `ATK-001`, `ATK-005`, `ATK-006`, `ATK-007`, `ATK-008`, `ATK-009`, `ATK-012`, `ATK-015`, `DEF-02`–`DEF-04`, `DEF-06`–`DEF-10` |
| *Enforcement boundaries for the kernel* (Kernel-owned vs Paseo/harness/host isolation) | Section 4 (Closure Matrix) & Section 5 |

### Open `[Unknown]` Items Requiring Future Live Verification
Consistent with P0-1 (`docs/communication-inventory.md:15, 30, 53-54, 74`), the following remain `[Unknown]` and were **not** tested live on a daemon during `P0-2` / `P0-2b`:
1. Active daemon password/MCP settings (`daemon.mcp.injectIntoAgents`, `auth.js` configuration) and effective live tool catalogs across deployed Claude, Codex, OpenCode, Pi, and `antigravity-cli` sessions.
2. Live cross-restart replay behaviour of Paseo's `message-receipts` store and provider observation of prompts during mid-turn `steer` or timeout/conflict errors.
3. Exact behaviour of Paseo's `update_agent` / `respond_to_permission` tools when exposed to a member session.
