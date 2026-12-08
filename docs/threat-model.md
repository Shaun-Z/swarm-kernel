> **Channel notice (verifier):** `team_send_message` (and `send_agent_prompt`) are unavailable in this harness (`antigravity-cli` without Paseo tool injection); this deliverable is written directly to `kernel/docs/threat-model.md` and the human has been notified in the verifier conversation to relay the P0-2 REPORT to `lead` or arrange another channel.

# Swarm Communication Kernel: Threat Model & Attack Catalogue

- **Task**: `P0-2`
- **Owner**: `verifier` (Security Verifier)
- **Status**: Draft — reconciled with P0-1 ([`kernel/docs/communication-inventory.md`](communication-inventory.md))
- **Baseline**: Local branch `com-kernel` at commit `ce1ad77` `[Verified]`, plugin `paseo-agent-swarm` (`@getpaseo/plugin >=0.19.0`), Paseo server 0.19.3 internals as documented in P0-1 `[Code-reading via P0-1]`
- **Authority boundary**: Security and architectural decisions belong to `lead` and the human. Every kernel requirement in this document is a **proposal** from which P0-4 ADRs, the protocol specification, and conformance test vectors can be derived.

## Epistemic Tagging Legend

All factual claims in this document distinguish what was directly observed, read in source/docs, or inferred/unverified:

- **`[Verified]`**: Directly observed in tool output on this host during this session (e.g., `git log`, directory permissions, OS UID, declared harness tools).
- **`[Code-reading]`**: Derived directly by reading repository source files, ADRs, `README.md`, or `OVERVIEW.md` at `ce1ad77`.
- **`[Code-reading via P0-1]`**: Derived from Paseo 0.19.3 CLI server package findings documented in `kernel/docs/communication-inventory.md` (the external `@getpaseo/server` source was not independently re-read by `verifier`).
- **`[Assumed]` / `[Unknown]`**: Expected or unverified behaviour outside repository source (e.g., deployed daemon configuration, live model/harness behaviour on a specific provider build, future multi-device network conditions).

---

## 1. Assets and Trust Boundaries

The kernel program intends to take over identity, authorization, routing, delivery state, and the audit ledger from the plugin and Paseo's native messaging path, starting on a single device while reserving interfaces for a future multi-device topology (`Agent A` on `Device A`, `Agent B` on `Device B`, `Project` on `A`, `B`, or `C`).

### 1.1 Asset Inventory Across Phases

| Asset | (a) Today's Paseo Plugin | (b) Single-Device Standalone Kernel | (c) Future Multi-Device Deployment |
| --- | --- | --- | --- |
| **Identities** | `teamId`, `memberId`, `roleId`, `workspaceId`, Paseo `agentId`, labels (`paseo-agent-team.{team,member,config}`, `paseo-agent-swarm.approval`, `workspace-agents=orchestrator`), `.agents/.runtime/paseo-agent-swarm/<teamId>.json` `[Code-reading]`. | Kernel-issued canonical `swarm_id`, `member_id`, `role_id`, `session_id`, monotonic `session_epoch` / generation, bound to an authenticated per-session credential; Paseo `agentId` becomes an adapter handle rather than authority. | Adds cryptographic `device_id` (node identity), logical `project_id` / `workspace_id` independent of filesystem path, and an authoritative mapping of `(swarm_id, member_id) -> hosting device_id`. |
| **Credentials & Capabilities** | Role `grants` in `.agents/swarms/*.yaml`, `spawnPolicy`, `concurrency`, daemon-home generated approval receipts under `$PASEO_HOME/plugin-data/paseo-agent-swarm/<hash>/approvals/` `[Code-reading]`, daemon-wide HTTP MCP capability token (or unauthenticated loopback when no daemon password is set) `[Code-reading via P0-1]`, plus provider API keys/OAuth credentials in host environment. | Per-session cryptographic IPC credentials (tokens/keys) bound to `(swarm_id, member_id, session_epoch)`, human-committed policy snapshot (Role `grants`, delegation ceilings, spawn/rate/concurrency policies) outside the shared checkout. Provider API keys remain strictly outside the kernel protocol. | Adds per-device asymmetric identity keys and peer trust store (enrollment/revocation), scoped capability/delegation tokens or remote evaluation, and strict non-export of Device A/B provider keys or Device C host credentials. |
| **Audit Ledger** | `.agents/paseo-agent-swarm/<teamId>/feed.jsonl`, `generated-events/*.json` in checkout, `$PASEO_HOME/plugin-data/paseo-agent-swarm/<hash>/outbox/*.json` `[Code-reading]`, plus Paseo session timelines `[Code-reading via P0-1]`. | Kernel-owned, append-only, hash-chained/authenticated WAL + ledger stored outside the agent-writable checkout, with monotonic per-swarm and per-thread sequence numbers. | Replicated or causally ordered ledger with per-event origin attribution (`device_id`, `member_id`, `session_epoch`) and cryptographic integrity verifying no silent truncation, forgery, or split-brain rewrite across devices. |
| **Delivery Path** | `team_send_message` (direct `paseo.agents.ref(id).send` or `server/provider-queue.ts` outbox) alongside unguarded Paseo native `send_agent_prompt`, `create_agent`, finish/error/permission notices, and provider subagents `[Code-reading]`, `[Code-reading via P0-1]`. | Single authoritative kernel router + persistent per-provider/per-recipient outbox with explicit admission (`accepted`), queueing, expiry, causal ordering, idempotency deduplication, and explicit handoff vs consumption states. | Store-and-forward inter-device transport over authenticated peer links with end-to-end idempotency, partition handling, backpressure, and explicit distinction between remote kernel admission and target-harness execution. |
| **Local IPC & Inter-Device Transport** | Paseo loopback HTTP MCP `http://127.0.0.1:<port>/mcp/agents?callerAgentId=...` `[Code-reading]`, `[Code-reading via P0-1]`; Paseo plugin RPCs (`shared/research-rpc.ts`). | Authenticated local IPC endpoint (Unix domain socket in a `0o700` directory with `SO_PEERCRED`/`getpeereid`, or Windows named pipe with owner-restricted DACL) + session token handshake; no unauthenticated loopback TCP by default. | Mutually authenticated, encrypted peer transport (e.g., mTLS or Noise) between enrolled devices, version/capability negotiation, framing bounds, and anti-replay protection over untrusted networks. |
| **Configuration & Storage** | `.agents/swarms/*.yaml`, `.agents/paseo-agent-swarm/<teamId>/{prompts/,PROJECT_STATE.md,proposals/,generated/}`, `.agents/swarm-knowledge/models.yaml`, `.agents/.runtime/paseo-agent-swarm/` (including `create-drafts/`), `$PASEO_HOME/plugin-data/...` `[Code-reading]`. | Human-committed policy/configuration snapshot owned by kernel (or verified against human commit hash/signature); kernel state/ledger/outbox separated from Project working files (`PROJECT_STATE.md` / repo files). | Separates Project checkout storage (on Device A, B, or C) from Device A/B session runtime state and Kernel policy/ledger state; remote Project reads/writes go through capability-scoped storage interfaces, never raw local `realpath` assumptions. |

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
2. **Single-UID host & shared filesystem `[Verified]` / `[Code-reading]`**: On this host, directories under `.agents/` are `drwxr-xr-x` and files are `-rw-------` owned by one UID (`xiangyu`) `[Verified]`. All member harnesses and the daemon/plugin run under that same OS UID `[Assumed]`/`[Verified]`, so any member with `shell` (or unrestricted file tools like Pi/agy) can read/overwrite `feed.jsonl`, `PROJECT_STATE.md`, `.agents/.runtime/`, and `$PASEO_HOME/plugin-data/` directly.
3. **Unbound HTTP MCP caller selector & unprotected native tools `[Code-reading via P0-1]`**: In Paseo 0.19.3, `/mcp/agents` reads `callerAgentId` from the request and checks a daemon-wide token (or nothing if no daemon password is set) with no credential-to-member binding (`kernel/docs/communication-inventory.md:15`). Meanwhile, native `send_agent_prompt`, `create_agent`, `update_agent`, `archive_agent`, `kill_agent`, `respond_to_permission`, and provider subagents sit completely outside Swarm authorization (`kernel/docs/communication-inventory.md:34-43`).

### 1.3 (b) Single-Device Standalone Kernel Trust Boundaries

```text
+-------------------------------------------------------------------------+
| Paseo App / CLI (UI + Client)        Human Operator (Policy Authority)  |
+--------------------+---------------------------------+------------------+
                     | Plugin / Control RPC            | Signed / explicit policy commit
                     v                                 v
+-------------------------------------------------------------------------+
| Standalone Rust Kernel Process                                          |
|  - Per-session credential verification & epoch binding                  |
|  - Authoritative policy store (grants, delegation lattice, quotas)      |
|  - Thread-ordered router, bounded outbox, idempotency dedup             |
|  - Hash-chained / authenticated audit ledger (outside checkout)         |
+----+-------------------------------------------+------------------------+
     ^                                           ^
     | Authenticated Local IPC                   | Driver / Harness Control
     | (0o700 dir + 0o600 UDS / ACL pipe         | (injects session token,
     |  + SO_PEERCRED + session token)           |  delivers accepted turns)
+----+-------------------------------------------+------------------------+
| Member Sessions / Harnesses (Agent 1 .. Agent N)                        |
|  +---------------------------+      +--------------------------------+  |
|  | Shared Project Checkout   |      | [Residual Single-UID Caveat]   |  |
|  | (code, PROJECT_STATE.md)  |      | Same-UID shell can touch host  |  |
|  +---------------------------+      | disk unless OS UID/sandboxed   |  |
|                                     +--------------------------------+  |
+-------------------------------------------------------------------------+
```

Critical distinction for single-device design:

- **What the standalone kernel enforces strongly on one device**: Protocol framing, per-session caller identity (over authenticated IPC), policy evaluation against an authoritative out-of-checkout policy snapshot, delegation subset invariants, idempotency deduplication, per-thread ordering, bounded queueing, and tamper-evident ledger chaining.
- **What still depends on Paseo / harness / OS isolation**:
  1. Disabling or mediating Paseo's native `send_agent_prompt`, `create_agent`, `update_agent`, `archive_agent`, `respond_to_permission`, and native subagents (`ATK-003`).
  2. Preventing an agent with unrestricted `shell` or `files.write` running under the **same OS UID** as the kernel from reading kernel secrets/sockets or overwriting kernel storage directly on disk (`ATK-005`, `ATK-008`, `ATK-011`). OS-level user separation or container/VM sandboxing of agents is required to close disk/process-level bypasses on a single host.

### 1.4 (c) Future Multi-Device Deployment Trust Boundaries

```text
+---------------------------+          +---------------------------+
| Device A                  |          | Device B                  |
|  - Kernel Node A          |          |  - Kernel Node B          |
|  - Agent A (local IPC)    |          |  - Agent B (local IPC)    |
|  - Provider keys for A    |          |  - Provider keys for B    |
+-------------+-------------+          +-------------+-------------+
              \                                      /
               \   Untrusted Network (A5)           /
                \  (Mutually authenticated mTLS /  /
                 \  Noise + anti-replay + versioning)
                  v                              v
               +-------------------------------------+
               | Device C (or co-located on A or B)  |
               |  - Authoritative Project Checkout   |
               |  - Swarm Policy / Ledger Authority  |
               |    (or designated Swarm Coordinator)|
               +-------------------------------------+
```

Interfaces to reserve now so single-device choices do not become multi-device technical debt:

1. **Logical vs. physical addressing**: Never bake local filesystem paths (`realpath(project.root)`) or host-local Paseo UUIDs into wire identities or policy predicates. Address `(project_id, swarm_id, member_id, session_epoch)` logically, with explicit location/routing bindings per device.
2. **Device identity & hosting authority**: Every peer node needs a cryptographic `device_id`; policy/routing must explicitly record which `device_id` hosts which `member_id` so compromised Device A cannot originate messages claiming to be Agent B on Device B (`ATK-017`).
3. **Human/policy authority separation**: Policy commits and ledger authority must remain verifiable even when Agents A and B run on different devices from the Project on Device C (`ATK-018`).
4. **Wall-clock independence**: Cross-device ordering and expiry cannot rely on un-synchronized local wall clocks (`shared/team-feed.ts:219`); reserve logical/causal sequence numbers (`Lamport`/per-thread monotonic seq + authoritative coordinator seq) and monotonic TTL semantics.
5. **Zero secret portability**: Provider credentials, host MCP tokens, and local OS secrets on Device A/B/C must never cross the kernel wire protocol (`ATK-018`).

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

| ID | Attack | Attacker(s) | Current Plugin Status | Risk | Closure Boundary | Conformance Vector? |
| --- | --- | --- | --- | --- | --- | --- |
| [`ATK-001`](#atk-001-sender-spoofing-via-message-content--forged-prompt-envelopes) | Sender spoofing via message content & forged prompt envelopes | `A1, A2` | **Unmitigated** | High | Kernel + Paseo/harness | Yes |
| [`ATK-002`](#atk-002-transport-caller-and-label-identity-spoofing) | Transport, caller, and label identity spoofing | `A1, A2, A3, A4` | **Unmitigated** (HTTP MCP/labels) / **Best effort** (plugin) | Critical | Kernel + Paseo/harness | Yes |
| [`ATK-003`](#atk-003-native-tool-bypass-send_agent_prompt-lifecycle-tools-subagents-fileshellweb) | Native-tool bypass (`send_agent_prompt`, lifecycle tools, subagents, file/shell/web) | `A1, A2` | **Unmitigated** | Critical | **Paseo / harness required** | No (integration) |
| [`ATK-004`](#atk-004-grant-escalation-through-delegation--cross-provider-capability-laundering) | Grant escalation through delegation & cross-provider capability laundering | `A1, A2` | **Best effort** | High | Kernel (grants) + Paseo/OS (native) | Yes |
| [`ATK-005`](#atk-005-policy--configuration-tampering-via-shared-project-checkout) | Policy & configuration tampering via shared Project checkout | `A1, A2` | **Unmitigated** (spec) / **Best effort** (generated) | Critical | Kernel + OS isolation | Partial |
| [`ATK-006`](#atk-006-replay-and-duplicate-delivery) | Replay and duplicate delivery | `A1, A2, A4, A5` | **Best effort** | High | Kernel + Paseo/harness | Yes |
| [`ATK-007`](#atk-007-message-reordering-within-a-thread--cross-thread-replyto-hijacking) | Message reordering within a thread & cross-thread `replyTo` hijacking | `A1, A2, A4, A5` | **Unmitigated** | Medium | Kernel + Paseo/harness | Yes |
| [`ATK-008`](#atk-008-ledger-tampering-truncation-sequence-exhaustion--retro-expiry-injection) | Ledger tampering, truncation, sequence exhaustion & retro-expiry injection | `A1, A2, A3` | **Unmitigated** | Critical | Kernel + OS isolation | Yes |
| [`ATK-009`](#atk-009-oversized-malformed-or-injection-bearing-frames-and-inputs) | Oversized, malformed, or injection-bearing frames and inputs | `A1, A2, A3, A4, A5` | **Best effort** | High | Kernel-only | Yes |
| [`ATK-010`](#atk-010-resource-exhaustion-queue-flooding-head-of-line-starvation--proposal-spam) | Resource exhaustion, queue flooding, HoL starvation & proposal spam | `A1, A2, A3, A5` | **Unmitigated / Best effort** | High | Kernel-only (billing external) | Yes |
| [`ATK-011`](#atk-011-local-ipc-endpoint--filedirectory-permission-abuse) | Local IPC endpoint & file/directory permission abuse | `A3, A1, A2` | **Best effort / Unmitigated** | High | Kernel + Paseo + OS isolation | Partial |
| [`ATK-012`](#atk-012-path-traversal-symlink-escape-toctou--host-browserexport-abuse) | Path traversal, symlink escape, TOCTOU & host-browser/export abuse | `A1, A2, A4` | **Best effort** | High | Kernel-only (plugin browser separate) | Yes |
| [`ATK-013`](#atk-013-protocol-schema-or-transport-downgrade-including-kernel-to-paseo-fallback) | Protocol, schema, or transport downgrade (incl. kernel-to-Paseo fallback) | `A1, A4, A5` | **Best effort** (defs) / **Unmitigated** (fallback) | High | Kernel + Plugin + Paseo | Yes |
| [`ATK-014`](#atk-014-stale-or-resumed-session-abuse-after-reset-archive-or-grant-revocation) | Stale/resumed session abuse after reset, archive, or grant revocation | `A1, A2, A4` | **Best effort** (with bypass gap) | Critical | Kernel + Paseo/harness | Yes |
| [`ATK-015`](#atk-015-unauthorized-record-ledger-and-metadata-leakage-including-replyto-oracle) | Unauthorized record, ledger, and metadata leakage (incl. `replyTo` oracle) | `A1, A2, A3` | **Unmitigated** | High | Kernel + Paseo + OS isolation | Yes |
| [`ATK-016`](#atk-016-mid-delivery-crash--restart-inconsistency-silent-steer-loss--partial-cleanup) | Mid-delivery crash/restart inconsistency, silent steer loss & partial cleanup | `A4` / faults | **Best effort** | Medium | Kernel + Paseo/harness | Yes |
| [`ATK-017`](#atk-017-future-multi-device-network-mitm-eavesdropping--rogue-device-impersonation) | *(Future)* Network MITM, eavesdropping & rogue device impersonation | `A5, A6` | N/A today | Critical (future) | Kernel-only | Yes |
| [`ATK-018`](#atk-018-future-multi-device-cross-device-split-brain-project-host-abuse--credential-leakage) | *(Future)* Cross-device split-brain, Project-host abuse & credential leakage | `A6, A5` | N/A today | Critical (future) | Kernel + Project host boundary | Partial |
| [`ATK-019`](#atk-019-supply-chain-dependency--kernel-binary-distribution-compromise) | Supply-chain, dependency & kernel binary distribution compromise | `A3, A1` / upstream | **Best effort** | High | Kernel + Plugin + Release/Ops | No (audit/CI) |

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
  - `shared/team-feed.ts:349, 488-496, 574-576` fuses `parseTeamEnvelope` fields into `FeedMessage.seqNumber` and registers it in `bySeq`, enabling timeline spoofed `#seq` collisions or misleading citations (`kernel/docs/communication-inventory.md:67` `[Code-reading via P0-1]`).
- **Proposed Kernel Property**: Kernel-delivered messages must separate authenticated metadata (`from_member_id`, `seq`, `thread_id`, `reply_to`, `tag`) from opaque payload bytes in a typed wire frame; downstream rendering must never parse authority/routing headers back out of untrusted message body text, and `summary` must reject control characters/newlines.
- **Closure Boundary**: **Kernel + Requires Paseo / harness change**. The kernel guarantees authenticated wire/ledger envelopes, while closing prompt-level impersonation inside an LLM turn requires Paseo/the harness to pass authenticated sender attribution out-of-band (or tamper-resistantly isolated) rather than concatenating unescaped text.
- **Conformance Vector Testable**: **Yes** (payloads containing forged `[#N | thread: ...]`, embedded newlines in `summary`, fake `<paseo-message>` tags, and invalid control characters must not alter parsed sender/`seq`/thread metadata).
- **Multi-Device Impact**: Critical that remote nodes never infer sender identity from text envelopes; envelope framing must stay strictly typed across hops.

---

#### `ATK-002`: Transport, caller, and label identity spoofing
- **Risk**: **Critical**
- **Attacker Model(s)**: `A1`, `A2`, `A3` (Other local process), `A4` (Malicious/stale client or adapter)
- **Affected Asset(s)**: Identities, Credentials & Capabilities, Local IPC & Transport
- **Description**: A caller on the transport or tool interface claims another member's identity (e.g., `lead`), or registers/relabels a session to acquire another member's identity and Swarm grants.
- **Preconditions**: Attacker can reach Paseo's HTTP MCP endpoint, call native agent-management tools (`create_agent`/`update_agent`), or exploit unverified caller checks.
- **Current Status in Plugin**: **Unmitigated at HTTP MCP & native label boundary; Best effort in plugin** `[Code-reading]`, `[Code-reading via P0-1]`.
  - **Concrete Paseo MCP gap `[Code-reading via P0-1]`**: Per `kernel/docs/communication-inventory.md:15`, Paseo 0.19.3 HTTP MCP (`bootstrap.js:1263–1313,1339–1345`, `auth.js:93–115`) takes `callerAgentId` from the URL query (`server/codex-startup.ts:52-54` `[Code-reading]`) and checks only a **daemon-wide** capability token or daemon password (and permits the route with **no password** when unconfigured), with **no credential-to-member binding**. Any member with `shell` (or reading `.agents/.runtime/paseo-agent-swarm/<teamId>.json`) who obtains an `agentId` + the daemon-wide token can invoke `team_send_message`, `swarm_spawn_member`, or `swarm_terminate_member` as `lead`.
  - **Concrete native label gap `[Code-reading via P0-1]`**: `kernel/docs/communication-inventory.md:7, 42` notes that native `create_agent`/`update_agent` can supply/modify `paseo-agent-team.*` labels when permitted; configured members have no daemon-home receipt to cross-check against forged labels.
  - **Concrete plugin Default-grant gap `[Code-reading]`**: `server/team-messenger.ts:192-207` gates `actor.id !== params.senderAgentId`, `!active.archivedAt`, `workspaceId`, and label verification behind `if (role?.grants || deferred)`. On uncapped direct sends, a Default-grant configured member (`role.grants === undefined`) skips runtime `actor.id` / liveness / label checks altogether (`kernel/docs/communication-inventory.md:22`).
- **Proposed Kernel Property**: Every session connects with an unforgeable, per-session cryptographic credential bound strictly in the kernel to `(swarm_id, member_id, role_id, session_id, session_epoch)`. Sender identity is derived exclusively from the authenticated session context; any client-supplied `from_member_id` mismatch or unauthenticated selector is rejected (fail closed). Membership registry is kernel-owned, never read from mutable labels.
- **Closure Boundary**: **Kernel + Requires Paseo / harness change** (and OS isolation if same-UID agents have shell access). The kernel enforces bound per-session credentials; Paseo/harnesses must inject each session's distinct credential without sharing a daemon-wide token across sessions and must not allow sessions to forge labels/selectors.
- **Conformance Vector Testable**: **Yes** (spoofed sender IDs, mismatched session token vs member ID, missing/empty credentials, and cross-session credential reuse must all be rejected).
- **Multi-Device Impact**: Directly carries over to per-device/per-member credentials and device-to-member hosting authority (`ATK-017`).

---

#### `ATK-003`: Native-tool bypass (`send_agent_prompt`, lifecycle tools, subagents, file/shell/web)
- **Risk**: **Critical**
- **Attacker Model(s)**: `A1`, `A2`
- **Affected Asset(s)**: Credentials & Capabilities, Delivery Path, Audit Ledger, Identities
- **Description**: A member bypasses kernel/Swarm enforcement by invoking Paseo-native or provider-native tools instead of Swarm tools:
  1. `send_agent_prompt` bypasses `team.message` grants, recipient scoping, `provider-queue.ts` concurrency limits, and authoritative `feed.jsonl` recording; also supports cross-host addressing without Swarm membership at the target (`kernel/docs/communication-inventory.md:38` `[Code-reading via P0-1]`).
  2. Native `create_agent` and `notifyOnFinish` finish/error/permission callbacks (`kernel/docs/communication-inventory.md:40`) bypass `swarm_spawn_member`, `spawnPolicy` limits, and outbound grants, and inject notices containing the child's last assistant reply without a child tool call.
  3. Native `update_agent`, `set_agent_mode`, `cancel_agent`, `archive_agent`, `kill_agent`, and `respond_to_permission` (`kernel/docs/communication-inventory.md:42`) mutate labels/permissions/sessions outside Swarm termination or approval rules.
  4. Native `list_agents`, `get_agent_status`, `get_agent_activity` (`kernel/docs/communication-inventory.md:41`) bypass `paseo.read` scopes and leak session activity.
  5. Provider-native subagents (e.g., Claude `Agent`/`Task`), shell, external MCP, cloud connectors, and host files/extensions bypass Swarm capability boundaries (`README.md:71, 242-247, 264`, `OVERVIEW.md:142-161`).
- **Preconditions**: Member's harness exposes any of the above native tools (`[Unknown]` exact active catalog per deployed session without live inspection, per P0-1 line 74).
- **Current Status in Plugin**: **Unmitigated** `[Code-reading]`, `[Code-reading via P0-1]`.
  - Plugins cannot remove Paseo's native tools (`README.md:264`, ADR `261203-053435` Background).
  - Even for generated members, native restrictions are best-effort on Claude (`server/generated-layer.ts:391-425`), partial on OpenCode (`server/generated-providers.ts:31-43`) and Codex (`server/codex-startup.ts:58-79`), and completely absent on Pi and `antigravity`/`antigravity-cli` (`server/generated-members.ts:126-128`, `README.md:242-247`).
- **Proposed Kernel Property**: Kernel-managed sessions must operate in a mode where peer communication, spawning/termination, and discovery are exclusively routed through authenticated kernel interfaces, with recipient admission controlled by the kernel rather than unmediated native prompt injection.
- **Closure Boundary**: **Requires Paseo / harness change** (cannot be closed by the Rust kernel alone). As P0-1 concludes (`kernel/docs/communication-inventory.md:81`), closing native MCP/SDK/UI and lifecycle bypasses requires Paseo to disable/remove native orchestration tools for kernel-managed swarms, authorize all deliveries to managed recipients, or hand over session driving to the kernel; closing shell/file/connector bypasses requires host/harness sandboxing.
- **Conformance Vector Testable**: **No** (not testable as a pure protocol vector; requires Paseo/harness integration & negative capability verification tests).
- **Multi-Device Impact**: Cross-host `send_agent_prompt` (`kernel/docs/communication-inventory.md:38`) must be disabled/fenced once multi-device kernel routing is active, or it bypasses cross-device authorization.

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
  - However: (a) `mayMessageSpawnedMember` (`server/swarm-spawn.ts:104-113`) allows messaging direct parent or `orchestratorMemberId` whenever `chain[0]` has any `team.message` grant, without checking intermediate ancestors' `team.message` scopes; (b) `allowsDelegation` (`server/swarm-spawn.ts:57-69`) uses literal string membership in `source.scope` (`files.read`, `files.write`, `web.fetch`), failing semantic containment (e.g. parent `src/*.ts` vs child `src/a.ts` cannot be delegated, while `*` risks depend on exact strings); (c) native capability laundering across providers is explicitly unmitigated under T3/T4 rev 4 (`README.md:242-247`, `server/generated-providers.ts:11-58`).
- **Proposed Kernel Property**: Strict monotonic capability attenuation across any delegation edge: every capability and scope of a descendant must be a strict semantic subset of its parent's effective ceiling AND the swarm ceiling, evaluated on every call along the active ancestor chain (including topology exceptions if any are explicitly configured, or disallowing silent bypass of revoked ancestors). Provider/harness profile compatibility must gate whether a requested native capability ceiling can be honored before admission.
- **Closure Boundary**: **Kernel-only** for Swarm-owned capabilities (`team.message`, `swarm.spawn`, `swarm.propose`, `paseo.read` lattice and semantic scopes); **Requires Paseo / harness / OS sandbox** for native capabilities (`files.*`, `shell`, `web.*`) across providers.
- **Conformance Vector Testable**: **Yes** (multi-hop delegation chains, scope narrowing/widening attempts, ancestor revocation propagation, and forbidden-capability delegation vectors).
- **Multi-Device Impact**: Capability attenuation and ancestor-chain validation must hold across devices (e.g., member on Device A spawning a descendant on Device B cannot widen grants).

---

#### `ATK-005`: Policy & configuration tampering via shared Project checkout
- **Risk**: **Critical**
- **Attacker Model(s)**: `A1`, `A2`
- **Affected Asset(s)**: Configuration & Storage, Credentials & Capabilities
- **Description**: Because live authorization policy (`roles[].grants`, `orchestratorMemberId`, `spawnPolicy`, `concurrency`) is read directly from `.agents/swarms/*.yaml` (and `.agents/swarm-knowledge/models.yaml`) inside the shared Project checkout, any member with `files.write` or `shell` edits the YAML to grant itself `team.message: "*"`, `swarm.spawn`, `autoApprove: true`, or reassign `orchestratorMemberId`, taking effect immediately on the next plugin tool call without Apply or human confirmation. Additionally, on a single-UID host, a shell-capable member can modify `$PASEO_HOME/plugin-data/paseo-agent-swarm/` receipts directly.
- **Preconditions**: Attacker has write access to the Project checkout (shared by all configured members `README.md:14, 268`) or host shell access under the daemon UID.
- **Current Status in Plugin**: **Unmitigated for configured Roles/policies; Best effort for generated layer** `[Code-reading]`, `[Verified]` (single UID `xiangyu`).
  - `server/team-messenger.ts:222-238`, `server/swarm-spawn.ts:37-47, 268`, and `server/team-environment.ts:61, 115` parse `.agents/swarms/*.yaml` (`server/team-directory.ts:68`) on live calls with no human signature or out-of-checkout policy lock.
  - `README.md:250` explicitly notes members with file-write or shell access can edit `.agents/swarm-knowledge/models.yaml` directly in the shared checkout.
  - Generated approvals (`server/generated-layer.ts:110-136, 249-284`) keep an authoritative receipt in `$PASEO_HOME/plugin-data/` and reject mirror mismatches, but `$PASEO_HOME` resides under the same OS UID as agent shells (`[Verified]` host layout), and `team-directory.ts:68` reads non-package definitions without even `projectFileInfo` symlink checks.
- **Proposed Kernel Property**: Separate **authored design files** in the git checkout from the **authoritative runtime policy store**. Policy updates (grants, Orchestrator designation, spawn/rate/concurrency policies) take effect only through an authenticated human/operator commit path (carrying an explicit `policy_version` / hash), never by implicitly re-reading mutable checkout YAML on agent tool calls.
- **Closure Boundary**: **Kernel (authoritative out-of-checkout policy store) + Requires OS isolation** on a single host (if an agent runs with unrestricted `shell` under the same OS UID as the kernel, OS user/container isolation is needed to stop direct writes to the kernel's policy DB).
- **Conformance Vector Testable**: **Partial** (kernel policy-epoch verification and refusal of unsigned/uncommitted policy drift are conformance-testable; OS disk write isolation is deployment/integration verification).
- **Multi-Device Impact**: When the Project checkout lives on Device C and Agent A runs on Device A, keeping authoritative policy in the kernel/operator plane (rather than trusting checkout file mutations by Agent A) cleanly closes checkout-tampering escalation across devices.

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
  - Feed fusion falls back to normalized text matching within a 120s window (`shared/team-feed.ts:488-494`), which can mis-merge genuinely repeated short messages or fail to deduplicate edited replays.
- **Proposed Kernel Property**: Every message submission carries a `(sender_session, client_idempotency_key)` with deterministic idempotency outcomes (returning the original `seq`/`message_id` and state on retry, or rejecting conflicting payloads under the same key). Transport frames carry monotonic session/link sequence numbers or authenticated nonces to reject wire replay.
- **Closure Boundary**: **Kernel-only** for wire/ledger/outbox idempotency; **Requires Paseo / harness change** for guaranteed single-execution delivery into the recipient model turn while Paseo owns final turn injection.
- **Conformance Vector Testable**: **Yes** (identical idempotency key returns cached receipt without new `seq`; same key + different payload fails conflict; replayed transport frame/nonce rejected).
- **Multi-Device Impact**: Essential across unreliable WAN links (`A5`) where ACK loss triggers retransmissions between Devices A, B, and C.

---

#### `ATK-007`: Message reordering within a thread & cross-thread `replyTo` hijacking
- **Risk**: Medium
- **Attacker Model(s)**: `A1`, `A2`, `A4`, `A5` *(Future)*
- **Affected Asset(s)**: Delivery Path, Audit Ledger
- **Description**: Messages within the same thread arrive out of causal order, or an attacker supplies a `replyTo: #N` referencing a message in an unrelated thread (or future/non-existent sequence) to distort causal sort order (`causalSort`) or anchor a private thread onto an unrelated main-line thread.
- **Preconditions**: Concurrent messaging on a thread, mixed capped/uncapped or native sends, or ability to pass `replyTo`.
- **Current Status in Plugin**: **Unmitigated** `[Code-reading]`, `[Code-reading via P0-1]`.
  - `shared/team-feed.ts:219-221` orders events primarily by Paseo timestamps (which `README.md:269` notes may be provider-reconstructed, with ties broken alphabetically by `agentId`).
  - `server/provider-queue.ts:101-139` drains by global `seq` per provider, not per-thread barrier, and capped vs uncapped/native sends interleave freely.
  - `server/team-messenger.ts:221, 321, 385-397` releases the feed lock (`prepare`) before `drain()` executes, allowing concurrent queue/send races.
  - `server/team-messenger.ts:259-271` validates `replyTo` only for existence/non-failed status in the swarm ledger; it **does not check** that `#N` belongs to the same `threadId` (`kernel/docs/communication-inventory.md:23` `[Code-reading via P0-1]`).
- **Proposed Kernel Property**: Assign authoritative per-swarm and per-thread monotonic sequence numbers in the kernel; preserve FIFO delivery order per `(thread_id, recipient)` or enforce causal dependency ordering; reject `replyTo` targets outside the same `thread_id` (or require explicit cross-thread reference semantics) and forbid forward/cyclic `replyTo` links.
- **Closure Boundary**: **Kernel-only** for canonical ordering, ledger causality, and `replyTo` validation; **Requires Paseo / harness change** while Paseo's inbox queueing/steering (`kernel/docs/communication-inventory.md:38`) controls prompt injection order into a running model turn.
- **Conformance Vector Testable**: **Yes** (per-thread strict ordering under concurrent sends/drains, cross-thread `replyTo` rejection, and causal DAG cycle/forward-ref rejection).
- **Multi-Device Impact**: Critical for multi-device (`Device A` and `Device B` with clock skew): logical thread sequence numbers from an authoritative thread/swarm sequencer must replace wall-clock timestamps.

---

#### `ATK-008`: Ledger tampering, truncation, sequence exhaustion, & retro-expiry injection
- **Risk**: **Critical**
- **Attacker Model(s)**: `A1`, `A2`, `A3`
- **Affected Asset(s)**: Audit Ledger, Delivery Path, Configuration & Storage
- **Description**: A process with write access to the checkout `.agents/paseo-agent-swarm/<teamId>/` (or host disk under the same UID):
  1. Appends forged `delivered` / `failed` / message entries to `feed.jsonl` or fabricates `generated-events/*.json`.
  2. Appends `{ "seq": 9007199254740991, ... }` (`Number.MAX_SAFE_INTEGER`) so the next `ledger.maxSeq + 1` fails `!Number.isSafeInteger(seq)` and permanently DoSes all `team_send_message` calls (`server/team-messenger.ts:74, 287-288`).
  3. Appends a `queue-expired` record for an existing `(seq, deliveryId)`, which silently overwrites `status = "delivered"` to `"expired"` (`server/team-messenger.ts:98`), hiding an already-delivered message from `readLedger().messages`.
  4. Truncates or deletes `feed.jsonl`, erasing audit history and resetting `seq` to `0`.
- **Preconditions**: Write access to `.agents/paseo-agent-swarm/<teamId>/feed.jsonl` (shared checkout, same OS UID `[Verified]`).
- **Current Status in Plugin**: **Unmitigated** `[Code-reading]`.
  - `server/team-messenger.ts:51-53` appends unauthenticated JSON lines with no hash chain, MAC, signature, or `fsync`.
  - `readLedger` (`lines 68-71`) silently skips malformed/corrupted JSON lines instead of raising a tamper/corruption alert.
  - `lines 74, 98, 287-288` exhibit the exact `maxSeq` DoS and `queue-expired` retroactive override bugs above.
- **Proposed Kernel Property**: Store the authoritative WAL/ledger outside the shared Project checkout; cryptographically link entries (hash chain + keyed MAC or signature); enforce strict monotonic sequence progression and valid delivery state transitions (rejecting `delivered -> expired`); fail closed or emit an explicit integrity alert on truncation/malformed records rather than silently skipping; persist `seq` watermark separately from rotatable segments.
- **Closure Boundary**: **Kernel (authenticated/chained WAL, state-machine & corruption checks) + Requires OS isolation** on a single host (same-UID unrestricted shell can overwrite/truncate local kernel storage unless isolated by OS UID/sandbox).
- **Conformance Vector Testable**: **Yes** (tampered record hash, truncated tail/mid-file bytes, backward/duplicate `seq`, `u64::MAX` overflow guard, and illegal terminal-to-expired state transitions).
- **Multi-Device Impact**: Enables verifiable audit logs across Devices A, B, and C without trusting an intermediate device not to rewrite history silently (`ATK-018`).

---

#### `ATK-009`: Oversized, malformed, or injection-bearing frames and inputs
- **Risk**: High
- **Attacker Model(s)**: `A1`, `A2`, `A3`, `A4`, `A5` *(Future)*
- **Affected Asset(s)**: Local IPC & Transport, Delivery Path, Audit Ledger, Configuration & Storage
- **Description**: Attacker sends multi-megabyte frames, deeply nested JSON/YAML, non-UTF-8 sequences, NUL/control characters, or oversized IDs/logs to crash the parser, trigger OOM, or bypass validation.
- **Preconditions**: Ability to submit tool inputs, IPC frames, network frames, or edit YAML/JSON files read by the plugin.
- **Current Status in Plugin**: **Best effort** `[Code-reading]`.
  - `ToolInputSchema` (`server/team-messenger.ts:37`) limits `body` to `65_536` JS characters (up to ~196 KiB UTF-8), while `readLedger` (`line 57`) reads the entire `feed.jsonl` into memory with `readFile` and **no size limit**.
  - `server/team-directory.ts:68` reads non-package YAML/JSON definitions with raw `readFile` and **no size cap** (unlike `projectImportText` which caps at 512 KiB `server/project-files.ts:21`).
  - `server/team-config.ts:14-18` limits YAML aliases (`maxAliasCount: 100`) and rejects non-finite numbers (`requireFiniteNumber`).
  - `ToolInputSchema.summary` (`server/team-messenger.ts:36`) allows embedded `\n`/`\r`/ANSI control sequences.
- **Proposed Kernel Property**: Enforce strict length-prefixed maximum frame sizes **before** buffering/allocation; validate canonical UTF-8, strict JSON/binary nesting depth, bounded string byte lengths, control-character sanitization in summaries/headers, and strict bounded-record pagination on ledger reads.
- **Closure Boundary**: **Kernel-only**.
- **Conformance Vector Testable**: **Yes** (over-max frame length, truncated varint/header, invalid UTF-8, deep JSON/YAML nesting, NUL/CRLF in headers/summaries, trailing garbage bytes).
- **Multi-Device Impact**: Essential on network sockets (`A5`) where unauthenticated/pre-auth frame bounds prevent remote OOM.

---

#### `ATK-010`: Resource exhaustion, queue flooding, head-of-line starvation, & proposal spam
- **Risk**: High
- **Attacker Model(s)**: `A1`, `A2`, `A3`, `A5` *(Future)*
- **Affected Asset(s)**: Delivery Path, Audit Ledger, Configuration & Storage, Local IPC & Transport
- **Description**: A noisy or malicious member floods `team_send_message`, outbox queues, or proposal files:
  1. Floods `team_send_message` -> every call re-reads and parses the entire `feed.jsonl` (`server/team-messenger.ts:57`) and on capped providers rewrites the entire outbox JSON array (`server/provider-queue.ts:35`), creating $O(N^2)$ disk I/O.
  2. Saturates a capped provider lane (`provider-queue.ts:101-139`), causing head-of-line starvation and 30-minute timeout expiry (`DEFAULT_EXPIRY_MINUTES`) of legitimate messages from other members.
  3. Floods `.agents/paseo-agent-swarm/<teamId>/proposals/` with unlimited distinct pending spawn or model-guide proposals (`server/swarm-spawn.ts:286-294`, `server/model-guide.ts:207`).
  4. Runs an unthrottled spawn loop when `spawnPolicy.rate` is unconfigured (optional, off by default per ADR `261205-160000` and `server/generated-layer.ts:290-301`), or triggers hook-registration failure which silently disables provider concurrency caps (`server/team-messenger.ts:285, 612-615`).
- **Preconditions**: Attacker holds messaging, spawn, or proposal grants, or can open local/network IPC connections.
- **Current Status in Plugin**: **Unmitigated / Best effort** `[Code-reading]`.
- **Proposed Kernel Property**: Bounded per-connection/per-sender/per-swarm in-flight limits and token-bucket rate limits; hard max queue depth with immediate backpressure error; fair queuing (round-robin or per-sender weighted scheduling) across senders so one spammer cannot starve peers; $O(1)$ append-only log writes with indexed state rather than full-file re-reads; explicit pending proposal caps per member/swarm. (Note: real dollar/provider-token billing limits remain external to the kernel per ADR `261205-160000`.)
- **Closure Boundary**: **Kernel-only** for communication/queue/proposal resource bounds (token/dollar billing caps stay outside kernel scope).
- **Conformance Vector Testable**: **Yes** (max-queue rejection, per-sender quota exhaustion, fair interleaving under flood, bounded pending proposal rejection).
- **Multi-Device Impact**: Critical for multi-device backpressure so a flooded remote node cannot OOM Device A, B, or C.

---

#### `ATK-011`: Local IPC endpoint & file/directory permission abuse
- **Risk**: High
- **Attacker Model(s)**: `A3` (Other local OS user / process), `A1`, `A2`
- **Affected Asset(s)**: Local IPC & Transport, Credentials & Capabilities, Configuration & Storage
- **Description**: Another local OS user or unprivileged background process connects to the communication endpoint or reads swarm metadata from permissive directories/temp files.
- **Preconditions**: Multi-user OS host, or untrusted background process running on the local machine.
- **Current Status in Plugin**: **Best effort / Unmitigated on shared or same-UID host** `[Verified]`, `[Code-reading]`, `[Code-reading via P0-1]`.
  - Paseo's MCP endpoint binds loopback HTTP `http://127.0.0.1:<port>/mcp/agents` (`server/codex-startup.ts:52` `[Code-reading]`); per `kernel/docs/communication-inventory.md:15`, `auth.js:93-115` allows unauthenticated HTTP MCP access when no daemon password is configured, and shares one daemon-wide capability token across sessions `[Code-reading via P0-1]`.
  - Files written by `writeProjectFile`/`atomic` use `mode: 0o600` (`server/project-files.ts:30`, `server/research-team.ts:61`), which was confirmed (`-rw-------`) on `.agents/.runtime/paseo-agent-swarm/com-kernel.json`, `feed.jsonl`, and `PROJECT_STATE.md` `[Verified]`. However, `mkdir(..., { recursive: true })` omits `0o700` (`server/project-files.ts:28`, `server/research-team.ts:58`, `server/team-environment.ts:33`), leaving `.agents/`, `.agents/.runtime/`, `.agents/paseo-agent-swarm/`, and `.agents/swarms/` as `drwxr-xr-x` (`0o755`) `[Verified]` — exposing team IDs, workspace slugs, and file existence to other local users.
  - `server/generated-layer.ts:194` creates host approval dirs with `0o700`, but all agents run under the same UID (`xiangyu` `[Verified]`).
- **Proposed Kernel Property**: Local IPC must use a Unix domain socket inside a `0o700` directory with `0o600` socket permissions and OS peer credential verification (`SO_PEERCRED` / `getpeereid`) on Unix/macOS (or a named pipe with owner-only DACL on Windows), plus a per-session authentication token. Never listen on unauthenticated loopback TCP by default. All private runtime/state directories must be created `0o700` and files `0o600`.
- **Closure Boundary**: **Kernel (private IPC + directory modes) + Requires Paseo change (loopback HTTP MCP auth/exposure) + Requires OS isolation** (separate UIDs/sandboxes to stop same-UID processes from attaching/reading files).
- **Conformance Vector Testable**: **Partial** (handshake rejection of missing/wrong session credential is conformance-testable; OS file/socket modes and `SO_PEERCRED`/DACL enforcement require platform-specific integration tests).
- **Multi-Device Impact**: Separates the local IPC security model (OS peer credentials + `0o700` UDS/pipe) cleanly from the future network transport (`ATK-017`) so local IPC never accidentally binds `0.0.0.0`.

---

#### `ATK-012`: Path traversal, symlink escape, TOCTOU, & host-browser/export abuse
- **Risk**: High
- **Attacker Model(s)**: `A1`, `A2`, `A4`
- **Affected Asset(s)**: Configuration & Storage
- **Description**: Crafted identifiers (`teamId`, `memberId`, `roleId`), relative paths, symlinks, race conditions (TOCTOU between `lstat` and `open`), or case-insensitive filesystem collisions escape intended storage boundaries or overwrite critical files.
- **Preconditions**: Attacker controls an identifier, YAML path field, file inside the Project checkout, or `research.browse-host`/`research.load`/`research.export` RPC arguments.
- **Current Status in Plugin**: **Best effort** `[Code-reading]`.
  - `server/project-files.ts:6-35` (`projectFileInfo`, `writeProjectFile`) and `shared/research-team.ts:15-33` (`ProjectPathSchema`) enforce relative paths, block `..`, Windows drive/UNC prefixes, NUL/control chars, and ancestor symlinks via `lstat`, and write atomically via temp file + `rename`/`link`.
  - **Remaining gaps `[Code-reading]`**:
    1. `server/team-directory.ts:68` reads non-package swarm definitions via raw `readFile(join(project.root, file))` without `projectFileInfo`, so a symlink at `.agents/swarms/foo.yaml` can read arbitrary host YAML/JSON files.
    2. `server/research-team.ts:76-82` (`readPrompt`) uses `realpath`, blocking escapes *outside* the Project root, but **follows symlinks inside the Project** (allowing a Role prompt pointing to a symlink into `.env` or `.git/config` to exfiltrate local secrets into an agent's system prompt).
    3. `projectFileInfo` + `readFile`/`appendFile`/`writeFile` (`server/project-files.ts:22, 26-31`, `server/team-messenger.ts:52, 57`) has a classic TOCTOU window because Node's `open` does not use `O_NOFOLLOW` / `openat`.
    4. `browseHost` (`server/host-files.ts:13-25`), `loadResearch`, and `exportResearch` (`server/research-team.ts:490-573`) intentionally browse/read/write arbitrary host paths outside the Project and follow symlinks; `exportResearch` blocks active Project definition/runtime paths (`lines 561-565`) but does **not** block writing into `$PASEO_HOME/plugin-data/` (approvals/outbox) or overwriting host config files if `overwrite: true`.
    5. Case-insensitive filesystems (macOS/Windows) can collide `TeamA` vs `teamA` storage paths `[Assumed]`.
- **Proposed Kernel Property**: Kernel internal storage should use opaque/validated IDs or hash-addressed directories under a single private kernel root, never arbitrary user-supplied filesystem paths; enforce strict ASCII ID grammar (`^[a-z0-9][a-z0-9_-]*$`, case-folded collision checks), `O_NOFOLLOW` / capability-safe directory handles (`openat` / `cap-std`-style) for all file I/O, and zero symlink following inside kernel-managed stores.
- **Closure Boundary**: **Kernel-only** for kernel storage and protocol IDs (UI `browseHost`/`exportResearch` remains on the Paseo plugin client RPC boundary).
- **Conformance Vector Testable**: **Yes** (ID/path traversal `../`, `%2e%2e`, NUL bytes, Windows drive/UNC paths, reserved names, case-insensitive ID collisions).
- **Multi-Device Impact**: Prohibiting raw host paths in wire frames prevents Device A from probing or traversing Device C's filesystem via path strings (`ATK-018`).

---

#### `ATK-013`: Protocol, schema, or transport downgrade (including kernel-to-Paseo fallback)
- **Risk**: High
- **Attacker Model(s)**: `A1`, `A4`, `A5` *(Future)*
- **Affected Asset(s)**: Local IPC & Inter-Device Transport, Delivery Path, Configuration & Storage
- **Description**: During migration or across network peers, an attacker or stale client forces a fallback from the authenticated kernel protocol to an older schema or to Paseo's unguarded `send_agent_prompt` path, silently dropping grant enforcement, sequence numbers, or encryption.
- **Preconditions**: Coexistence of kernel and legacy Paseo paths, unpinned protocol versions, or MITM on future peer links.
- **Current Status in Plugin**: **Best effort (definitions) / Unmitigated (messaging & migration fallback)** `[Code-reading]`, `[Assumed]`.
  - `server/team-directory.ts:72` ignores `version: 1` definitions; `server/model-guide.ts:264` refuses approval of `< v3` proposals; `server/generated-providers.ts:72-96` checks minimum harness versions for OpenCode/Codex/Pi/agy (though Claude is unversioned `server/research-team.ts:423`, and OpenCode version discovery reads local unauthenticated `service.json` `server/generated-providers.ts:60-70`).
  - `StructuredFeedMessageSchema` (`shared/team-feed.ts:9-24`) carries **no schema/protocol version field**.
  - Today's prompt (`server/team-messenger.ts:138-140`) explicitly instructs configured members to fall back to `send_agent_prompt` if `team_send_message` is unavailable, and `registerConcurrencyHooks` (`lines 612-615`) silently disables queue enforcement if hook registration fails.
- **Proposed Kernel Property**: Explicit, mandatory protocol version and capability negotiation on handshake; reject unknown or below-minimum versions (fail closed); authenticate negotiated parameters on peer links (`ATK-017`) so MITM cannot strip capabilities; in plugin/client kernel-enabled mode, forbid silent downgrade to Paseo's `send_agent_prompt` or unqueued delivery.
- **Closure Boundary**: **Kernel (pinned handshake & no-downgrade negotiation) + Plugin (fail-closed switch point) + Requires Paseo change** (to completely remove `send_agent_prompt` fallback on kernel swarms).
- **Conformance Vector Testable**: **Yes** (unsupported/downgraded major version, missing required capability flags, and unversioned frame rejection vectors).
- **Multi-Device Impact**: Essential to prevent a rogue peer or MITM (`A5`/`A6`) from negotiating an unauthenticated/weak legacy mode across devices.

---

#### `ATK-014`: Stale or resumed session abuse after member reset, archive, or grant revocation
- **Risk**: **Critical**
- **Attacker Model(s)**: `A1`, `A2`, `A4`
- **Affected Asset(s)**: Identities, Credentials & Capabilities, Delivery Path
- **Description**: A previously active session continues sending/receiving or executing tools after a member has been reset, terminated, archived, had its Role/grants narrowed, or lost Orchestrator status — or Paseo unarchives an older session (`README.md:240`).
- **Preconditions**: Member reset, termination, grant update, or Orchestrator swap occurs while an old session or queued message exists, or Paseo resumes an archived session.
- **Current Status in Plugin**: **Best effort (with concrete bypass gaps)** `[Code-reading]`, `[Code-reading via P0-1]`.
  - **Concrete Default-grant liveness bypass `[Code-reading]`**: As noted in `ATK-002`, `server/team-messenger.ts:192` (`if (role?.grants || deferred)`) skips `actor.id`, `actor.workspaceId`, `!active.archivedAt`, and `TEAM_LABEL`/`MEMBER_LABEL` verification for Default-grant configured members on uncapped direct sends. A stale/archived/relabelled session still holding the open-time `createTeamSendMessageTool` closure can continue sending.
  - **Runtime binding check asymmetry `[Code-reading]`**: The uncapped `team_send_message` path (`server/team-messenger.ts:273-282`) delivers to any active session matching labels without checking `.agents/.runtime/<teamId>.json`, whereas the capped outbox (`lines 513-519`) requires exact 1:1 runtime member bindings for both sender and recipient (`kernel/docs/communication-inventory.md:8, 22, 29`).
  - **Stale native tools & labels until reload `[Code-reading]`**: After grant edits or Orchestrator changes, Paseo SDK lacks atomic idle-only reload (`README.md:65, 241, 262`), leaving `workspace-agents=orchestrator` labels (`server/research-team.ts:264`), Codex MCP allowlists, and native tool lists stale until manual **Reload agent** or **Reset**.
  - **Archived session resume `[Code-reading]`**: `README.md:240` documents Paseo can resume an archived session, including after a reset during a turn.
- **Proposed Kernel Property**: Every active member session holds an atomic `(member_id, session_id, session_epoch)` binding. Reset, termination, or archival increments/revokes the epoch immediately in the kernel; any request or delivery targeting or originating from a revoked epoch is rejected instantaneously (fail closed), regardless of whether Paseo unarchives the underlying provider process. Grant/policy version mismatches invalidate or re-authorize sessions immediately at kernel boundaries.
- **Closure Boundary**: **Kernel (monotonic session epoch + immediate revocation) + Requires Paseo / harness change** (to stop Paseo from unarchiving/injecting into superseded sessions and to support atomic tool/permission refresh on grant changes).
- **Conformance Vector Testable**: **Yes** (requests with old `session_epoch`, post-reset session credential reuse, post-revocation in-flight outbox item cancellation, and Orchestrator-swap stale-role rejection).
- **Multi-Device Impact**: Prevents a temporarily offline Device A from continuing to exercise revoked Orchestrator or spawn grants after Device C/Operator rotates membership or resets the member.

---

#### `ATK-015`: Unauthorized record, ledger, and metadata leakage (including `replyTo` oracle)
- **Risk**: High
- **Attacker Model(s)**: `A1`, `A2`, `A3`
- **Affected Asset(s)**: Audit Ledger, Configuration & Storage, Delivery Path
- **Description**: A member with narrowed `team.message` or `files.read` scopes — or an unauthorized local process — reads messages, thread titles, Role prompts, working records, or secrets belonging to pairs/swarms it is not authorized to see.
- **Preconditions**: Shared checkout access, `team_send_message` access, `research.feed` RPC access, or native activity/callback access.
- **Current Status in Plugin**: **Unmitigated** `[Code-reading]`, `[Code-reading via P0-1]`.
  - **Shared plaintext ledger & state `[Code-reading]`**: `feed.jsonl`, `PROJECT_STATE.md`, `proposals/`, `.agents/.runtime/<teamId>.json`, and every Role's prompt files reside in plaintext in the shared checkout, and every member receives `$PASEO_TEAM_STATE_DIR` and the runtime file path in its prompt (`shared/research-team.ts:151-164`, `server/team-environment.ts:90`). `research.feed` has no per-member recipient ACL (`kernel/docs/communication-inventory.md:66`).
  - **Advisory Claude denies `[Code-reading]`**: `README.md:247` records that Claude `Read`/`Edit` denies for `.agents/` are ineffective for `Grep`/`Glob` path-specific selectors and bypassed by `Bash`.
  - **Concrete `replyTo` oracle & metadata leak `[Code-reading]`**: In `server/team-messenger.ts:259-271`, any member with `team_send_message` can pass arbitrary `replyTo: "#1"`, `"#2"`, ... to probe whether a message `#N` exists or failed/expired across the **entire swarm** (not scoped to messages the sender sent/received). Worse, on an invalid/failed `replyTo`, `lines 263, 267` return `Recent IDs: #seq (threadId), ...` for the last 5 delivered messages **swarm-wide**, leaking private `threadId` slugs and sequence numbers between third-party peers.
  - **No outbound secret scan on messages `[Code-reading]`**: `looksLikeSecret` (`shared/swarm-proposal.ts:60-84`) scans spawn/guide proposals, not `team_send_message` bodies.
  - **Native activity & callback leaks `[Code-reading via P0-1]`**: `get_agent_activity` / `list_agents` and default `notifyOnFinish` callbacks expose assistant replies and activity outside Swarm ACLs (`kernel/docs/communication-inventory.md:40-41`).
- **Proposed Kernel Property**: Authorize all ledger reads, thread queries, subscriptions, and `replyTo` citations strictly to messages where the caller is `from_member_id`, `to_member_id`, or an explicitly authorized auditor (e.g., human operator / explicit `audit.read` policy); return uniform non-leaking errors on missing or unauthorized `replyTo` IDs; store kernel ledgers and runtime routing tables outside the shared Project checkout.
- **Closure Boundary**: **Kernel (participant-scoped ACLs, non-leaking errors, out-of-checkout ledger) + Requires Paseo / harness & OS isolation** (native activity tools, `notifyOnFinish`, and same-UID checkout/disk reads).
- **Conformance Vector Testable**: **Yes** (member C querying/subscribing/citing `#seq` of an A<->B thread returns uniform unauthorized/not-found error with zero thread-slug disclosure).
- **Multi-Device Impact**: When Agent A (Device A) and Agent B (Device B) communicate while the Project is on Device C, ledger sync/queries must respect member ACLs rather than replicating full swarm logs to every node indiscriminately.

---

#### `ATK-016`: Mid-delivery crash / restart inconsistency, silent steer loss, & partial cleanup
- **Risk**: Medium
- **Attacker Model(s)**: `A4` / crash & restart faults
- **Affected Asset(s)**: Delivery Path, Audit Ledger, Configuration & Storage
- **Description**: A daemon crash, plugin reload, provider crash, or concurrent write occurs mid-operation, causing torn states, silent prompt loss, duplicate/stuck deliveries, or orphaned sessions/files.
- **Preconditions**: Crash, reload, or concurrent calls during delivery, spawn, termination, or Apply.
- **Current Status in Plugin**: **Best effort** `[Code-reading]`, `[Code-reading via P0-1]`.
  - **Uncapped send tear `[Code-reading]`**: `server/team-messenger.ts:346-368` writes `pending` to `feed.jsonl`, calls `paseo.agents.ref(...).send(...)`, and then appends `delivered`. A crash after `send()` succeeds leaves `feed.jsonl` stuck in `pending`, with no reconciliation record (`kernel/docs/communication-inventory.md:23` `[Code-reading via P0-1]`).
  - **Capped outbox restart & reload stalls `[Code-reading]`**: `server/provider-queue.ts:124-138` marks `sending` + `reserved: true` before `send()`, retrying on restart (`uncertain` on conflict/unknown-outcome errors); after plugin reload, draining pauses until the next swarm activity or panel refresh (`README.md:239`).
  - **In-process-only lock `[Code-reading]`**: `exclusive()` / `withProjectWriteLock()` (`server/research-team.ts:40-49`) uses an in-memory JS `Map` — two processes (e.g., concurrent plugin instance, CLI, or future standalone kernel + plugin) have no cross-process mutex on files.
  - **Silent `steer` loss & unconfirmed consumption `[Code-reading via P0-1]`**: `kernel/docs/communication-inventory.md:38` notes native default `steer` admitted mid-turn can be lost before the model reads it, and `accepted`/`delivered` only establishes Paseo admission, not model consumption (`line 23, 30`).
  - **Partial lifecycle writes `[Code-reading]`**: `terminate()` (`server/swarm-spawn.ts:421-455`) can partially archive/remove descendants; `applyResearch` prompt writes are not rolled back on partial failure (`README.md:233`).
- **Proposed Kernel Property**: Use an `fsync`-backed WAL/transactional state machine with a single-writer OS file lock (`flock`/lockfile) and deterministic startup crash recovery; separate `queued`, `dispatched_to_driver`, `driver_acked`, `consumed_by_turn` (where supported by driver), `uncertain`, and `expired` states; make all recovery transitions idempotent.
- **Closure Boundary**: **Kernel (WAL, OS lock, deterministic crash recovery) + Requires Paseo / harness change** (durable handoff commit receipts and model-turn consumption signals while Paseo owns turn execution).
- **Conformance Vector Testable**: **Yes** (crash-injection / deterministic WAL-replay state machine tests at every state boundary).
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
- **Current Status in Plugin**: **Not applicable today / Unmitigated if naively extended** `[Code-reading]`, `[Code-reading via P0-1]`. Today's kernel protocol does not exist yet; Paseo's cross-host `send_agent_prompt` conveys no Swarm membership at the destination (`kernel/docs/communication-inventory.md:38`).
- **Proposed Kernel Property**:
  1. Mutually authenticated, forward-secret encrypted peer channel (e.g., mTLS or Noise) using per-device asymmetric identity keys enrolled and revocable explicitly by the human operator.
  2. Strict **device-to-member hosting authority**: the authoritative swarm membership state maps each `member_id` (and `session_epoch`) to an authorized `device_id`. Nodes reject any message or control frame whose `from_member_id` is not currently hosted by the authenticated peer `device_id` (except forwarded envelopes authenticated/signed by the origin device).
  3. Per-connection/per-message anti-replay protection and immediate propagation of device revocation.
- **Closure Boundary**: **Kernel-only** (for kernel-to-kernel transport, enrollment, and origin verification; assumes Paseo relay is either replaced or wrapped by kernel transport).
- **Conformance Vector Testable**: **Yes** (untrusted/revoked device key rejection, valid Device A claiming sender hosted on Device B rejection, replayed/tampered ciphertext/MAC rejection).
- **Multi-Device Impact**: Core requirement of the multi-device architecture; interfaces (`device_id`, hosting map, authenticated origin) should be reserved in the P0-4 identity and wire protocol ADRs now.

---

#### `ATK-018`: *(Future multi-device)* Cross-device split-brain, Project-host abuse, & credential leakage
- **Risk**: **Critical** *(Future multi-device)*
- **Attacker Model(s)**: `A6` (Malicious/compromised enrolled device), `A5` (Network partition)
- **Affected Asset(s)**: Configuration & Storage, Audit Ledger, Credentials & Capabilities, Identities
- **Description**: When `Agent A` (Device A), `Agent B` (Device B), and `Project` (Device C, or A/B) operate across devices:
  1. **Split-brain & ordering divergence**: Under a network partition or rogue Device A, two nodes issue conflicting sequence numbers `#N`, conflicting `spawnPolicy` counts, or stale-epoch deliveries.
  2. **Unauthorized remote Project access**: Compromised Device A requests arbitrary files (`.env`, `~/.ssh`, `$PASEO_HOME`, other swarms) from Project-hosting Device C outside its `files.read`/`files.write` scope.
  3. **Credential leakage**: A protocol sync or diagnostic RPC accidentally exports Device A/B's provider API keys, OAuth tokens, or Device C's host credentials in launch snapshots, env maps, or error messages.
- **Preconditions**: Multi-device swarm with Project separated from one or more agent devices.
- **Current Status in Plugin**: **Not applicable today / Unmitigated if naively extended** `[Code-reading]`. Today's code hard-requires `realpath(workspaceDirectory) === realpath(project.root)` (`server/team-environment.ts:60`, `server/research-team.ts:377`) and host-local runtime files (`README.md:170`).
- **Proposed Kernel Property**:
  1. Logical `(project_id, swarm_id)` addressing decoupled from local filesystem paths; single designated authoritative swarm sequencer/policy host (or explicit fencing epoch on authority handover) so partitioned/stale nodes cannot fork sequence numbers or exceed spawn rate budgets.
  2. Remote Project access (if mediated by kernel) must pass through a capability-scoped Project service on the Project host validating `files.read`/`files.write` globs, rejecting traversal/symlinks/outside-Project paths (`ATK-012`), and never exposing arbitrary host browsing to agents.
  3. Explicit wire-schema invariant: provider credentials, host environment secrets, and raw daemon home paths never leave their owning device; reject frames matching secret patterns where appropriate and keep `env` secrets out of portable launch snapshots (`LaunchSchema`).
- **Closure Boundary**: **Kernel (logical addressing, fencing/sequencing, schema secret separation) + Project host service / OS boundary** (on Device C).
- **Conformance Vector Testable**: **Partial** (stale-leader fencing, sequence-fork rejection, cross-device `files.*` scope enforcement, and forbidden credential-field rejection in wire frames are conformance-testable).
- **Multi-Device Impact**: Directly drives how P0-4 defines Project location, policy authority, and launch snapshots.

---

#### `ATK-019`: Supply-chain, dependency, and kernel binary distribution compromise
- **Risk**: High
- **Attacker Model(s)**: `A3`, `A1`, or external dependency/build compromise
- **Affected Asset(s)**: Local IPC & Transport, Credentials & Capabilities, Configuration & Storage
- **Description**:
  1. A compromised Rust crate, `build.rs` script, proc-macro, or npm dependency executes arbitrary code at build or runtime across developer/host machines.
  2. On local launch, the TypeScript plugin spawns the Rust kernel binary from a Project-local or agent-writable path (e.g., `./kernel/target/...` inside a checkout where agents have `files.write`/`shell`), allowing a compromised member to swap the binary and hijack the kernel.
  3. Cross-platform release distribution (Linux/macOS/Windows, x86_64/aarch64) without cryptographic verification allows binary tampering in transit.
- **Preconditions**: Unpinned dependencies, unvetted crates/build scripts, or launching the kernel binary from an untrusted/writable path.
- **Current Status in Plugin**: **Best effort** `[Code-reading]`, `[Assumed]`.
  - Plugin restricts runtime npm dependency to `yaml` installed via `npm ci --omit=dev --ignore-scripts` (`paseo-plugin.json:8`, `AGENTS.md`).
  - No Rust crates or kernel binary distribution exist yet (`[Verified]` `kernel/crates/` not yet created).
- **Proposed Kernel Property**: Minimal, pinned Rust dependency graph (`Cargo.lock` committed, toolchain version pinned, Lead/human approval per crate per project rules, audit for `build.rs`/proc-macros/unsafe code); distribute prebuilt binaries with reproducible builds + SHA-256 checksums / signatures verified before execution; plugin must launch the kernel binary strictly from a non-agent-writable installation location (never from the shared Project checkout).
- **Closure Boundary**: **Kernel (minimal crate surface) + Plugin (verified launcher path & checksum check) + Release/Ops process** (human-approved signing/CI).
- **Conformance Vector Testable**: **No** (enforced via dependency review, `cargo audit`/lockfile checks, checksum verification tests, and launcher path tests).
- **Multi-Device Impact**: Heterogeneous OS/arch deployments (Linux/macOS/Windows, x86_64/aarch64) increase binary-distribution surface and make signed/checksum-verified artifacts mandatory before multi-device rollout.

---

## 4. Closure Matrix: Kernel vs. Plugin vs. Paseo/Harness vs. OS Isolation

This matrix reconciles directly with P0-1's *Enforcement boundaries for the kernel* (`kernel/docs/communication-inventory.md:76-81`), explicitly flagging which entries **cannot** be closed without Paseo, harness, or OS-level changes.

| Closure Category | Entries | Why This Boundary Applies |
| --- | --- | --- |
| **Closable by Kernel alone** *(assuming authenticated IPC & non-writable kernel store)* | `ATK-009`, `ATK-010` *(excl. provider billing)*, `ATK-012` *(kernel store; plugin browser separate)*, `ATK-017` *(future peer transport)* | Pure protocol framing, quotas/fair scheduling, path/ID canonicalization, and mutual peer-transport crypto live entirely inside the Rust kernel. |
| **Closable by Kernel + Plugin** *(plus Release/Ops)* | `ATK-013` *(kernel-only mode)*, `ATK-019` | Requires both kernel handshake version pinning and plugin-side fail-closed switch logic (no silent fallback) plus verified binary distribution. |
| **Requires Paseo or Harness changes** *(cannot be closed by kernel alone)* | **`ATK-001`**, **`ATK-002`**, **`ATK-003`**, **`ATK-004`** *(native capabilities)*, **`ATK-006`** *(turn-level dedup)*, **`ATK-007`** *(turn-level ordering)*, **`ATK-011`** *(Paseo HTTP MCP)*, **`ATK-013`** *(blocking native fallback)*, **`ATK-014`** *(session unarchive / atomic tool reload)*, **`ATK-015`** *(native activity/callbacks)*, **`ATK-016`** *(handoff/consumption receipts & steer loss)* | **Paseo-owned surfaces**: (1) native `send_agent_prompt`, `create_agent`, `update_agent`, `archive_agent`, `kill_agent`, `respond_to_permission`, `list_agents`, `get_agent_activity`, finish callbacks; (2) Paseo's HTTP MCP daemon-wide token vs per-session credential binding; (3) Paseo resuming archived sessions or holding stale tool catalogs without atomic reload; (4) delivery vs model-turn consumption visibility and mid-turn `steer` loss. **Harness-owned surfaces**: LLM prompt framing isolation (`ATK-001`), native subagents, external MCP/connectors, provider file/shell enforcement. |
| **Requires OS / Host isolation on single-device deployments** | **`ATK-005`** *(same-UID policy tampering)*, **`ATK-008`** *(same-UID ledger/WAL tampering)*, **`ATK-011`** *(same-UID IPC/file snooping)*, **`ATK-015`** *(same-UID disk reads)*, **`ATK-018`** *(Device C Project host isolation)* | On a single host where all agents and the kernel run under the **same OS UID** (`xiangyu` `[Verified]`), any member with `shell` or unrestricted file access (e.g., Pi, agy, configured Claude/Codex) can read/overwrite local files and attach to local sockets/memory unless separated by OS user accounts, containers, or mandatory sandboxing. |

---

## 5. Highest-Risk Entries & Proposed Design Inputs for P0-4 ADRs

These rankings reflect today's concrete exploitable gaps (`ATK-002`, `ATK-003`, `ATK-005`, `ATK-008`, `ATK-014`) plus multi-device foundational risks (`ATK-017`, `ATK-018`). All items below are **proposals for `lead`**, not decided architecture.

### Top Immediate Critical Risks (Single-Device & Transitional)

1. **`ATK-003` (Native-tool bypass) — Critical**: Even with a Rust kernel, as long as Paseo leaves `send_agent_prompt`, `create_agent`, `update_agent`, `archive_agent`, `respond_to_permission`, or native subagents callable by members, Swarm authorization, concurrency caps, and ledger completeness can be bypassed completely.
2. **`ATK-002` + `ATK-014` (Caller/transport spoofing + Default-grant/stale-session bypass) — Critical**:
   - Paseo 0.19.3 HTTP MCP has no credential-to-member binding (`kernel/docs/communication-inventory.md:15` `[Code-reading via P0-1]`).
   - `server/team-messenger.ts:192` skips `actor.id`, `!active.archivedAt`, and label checks on uncapped direct sends when `role.grants` is omitted (`[Code-reading]`).
   - Uncapped sends skip `.agents/.runtime/` member bindings (`server/team-messenger.ts:273-282` vs `513-519` `[Code-reading]`), and Paseo can unarchive old sessions (`README.md:240` `[Code-reading]`).
3. **`ATK-005` + `ATK-008` (Shared-checkout policy & ledger tampering) — Critical**:
   - Reading live `grants`/`spawnPolicy`/`orchestratorMemberId` from mutable checkout YAML (`server/team-messenger.ts:222`, `server/swarm-spawn.ts:37`) lets any checkout writer self-escalate immediately.
   - Checkout `feed.jsonl` lacks integrity protection and contains concrete DoS/hiding bugs (`maxSeq` `Number.MAX_SAFE_INTEGER` lockup; `queue-expired` overwriting `delivered`; silent line skipping at `server/team-messenger.ts:68-98, 288` `[Code-reading]`).
4. **`ATK-017` + `ATK-018` (Multi-device MITM, rogue-device member spoofing, split-brain & secret leakage) — Critical (Future)**:
   - Baking single-device shortcuts (local paths, wall-clock sorting, trusted caller claims, unauthenticated transport, or plaintext shared storage) into v1 of the kernel wire protocol would become immediate technical debt.

### Proposed Security Inputs Mapped to P0-4 ADR Areas

| P0-4 ADR Area | Proposed Kernel Security Requirements / Questions for Lead | Related `ATK` |
| --- | --- | --- |
| **Identity & Addressing** | Propose canonical logical `(project_id, swarm_id, member_id, session_id, session_epoch)` independent of filesystem paths and Paseo `agentId`s; reserve `device_id` and a `member_id -> device_id` hosting authority mapping from day 1. | `ATK-002`, `ATK-014`, `ATK-017`, `ATK-018` |
| **Authorization & Policy** | Propose storing active Swarm policy (`grants`, `spawnPolicy`, `concurrency`, `orchestrator_member_id`) in a kernel-owned human-committed store (with `policy_version`), never reading live policy from agent-writable checkout YAML; fix `mayMessageSpawnedMember` ancestor-chain checks (`ATK-004`) and Default-grant liveness bypass (`ATK-014`). | `ATK-004`, `ATK-005`, `ATK-014` |
| **Transport & Local IPC** | Propose UDS (`0o700` dir, `0o600` socket, `SO_PEERCRED`/`getpeereid`) on Unix/macOS and owner-DACL named pipe on Windows + per-session token handshake (no unauthenticated loopback HTTP MCP); reserve mTLS/Noise peer transport trait for multi-device. | `ATK-002`, `ATK-011`, `ATK-017` |
| **Wire Protocol** | Propose explicit version negotiation with no silent downgrade; length-prefixed UTF-8/byte bounds before allocation; typed envelope separating authenticated sender/thread/`seq`/`reply_to` from opaque payload; caller `idempotency_key`; zero secret fields in wire schema. | `ATK-001`, `ATK-006`, `ATK-009`, `ATK-013`, `ATK-018` |
| **Delivery & Ordering** | Propose kernel-assigned monotonic per-swarm and per-thread sequence numbers (independent of wall clocks); same-thread `reply_to` enforcement; bounded queues with fair per-sender scheduling; explicit states distinguishing `accepted_by_kernel`, `queued`, `handed_off_to_driver`, `uncertain`, `expired`, and (when driver supports it) `consumed`. | `ATK-006`, `ATK-007`, `ATK-010`, `ATK-016` |
| **Persistence & Audit Ledger** | Propose `fsync`-backed WAL + tamper-evident hash-chained ledger outside the shared checkout; strict state transitions (`delivered` cannot transition to `expired`); explicit corruption errors; participant-scoped read/query/cite ACLs with non-leaking errors (`ATK-015`). | `ATK-008`, `ATK-012`, `ATK-015`, `ATK-016` |
| **Session Driver & Paseo Boundary** | Question for Lead/Human: during Phase 1/2 coexistence with Paseo, how will Paseo enforce per-session credentials on MCP, suppress `send_agent_prompt` / native lifecycle tools, and prevent unarchiving stale epochs (`ATK-003`, `ATK-014`) until the kernel owns session driving? | `ATK-002`, `ATK-003`, `ATK-014`, `ATK-016` |
| **Project Location** | Propose never putting local `realpath(project.root)` in wire messages or receipts; design a capability-scoped Project-access interface for `Device C` vs `Device A/B` so `files.*` scopes can be enforced remotely later. | `ATK-012`, `ATK-018` |
| **Operations & Distribution** | Propose strict launcher verification (checksum/signature, non-checkout binary path) and Crate approval policy (`ATK-019`); single-UID OS isolation guidance in docs (`ATK-005`, `ATK-008`, `ATK-011`). | `ATK-011`, `ATK-019` |
| **Migration** | Propose an explicit fail-closed mode switch (per-swarm or daemon flag) so once kernel mode is enabled for a swarm, neither plugin nor peer falls back silently to native `send_agent_prompt` or unversioned `feed.jsonl` (`ATK-013`). | `ATK-013`, `ATK-016` |

---

## 6. Reconciliation with P0-1 (`kernel/docs/communication-inventory.md`)

Every communication path, hook, provider matrix caveat, and boundary recorded in `kernel/docs/communication-inventory.md` (P0-1) has been cross-checked against this catalogue:

| P0-1 Section (`communication-inventory.md`) | Mapped Threat Entries |
| --- | --- |
| *Who a Swarm member is* (labels, `.agents/.runtime/`, generated receipts, Role policy) | `ATK-002`, `ATK-004`, `ATK-005`, `ATK-012`, `ATK-014`, `ATK-015` |
| *Tool registration and lifecycle hooks* (`agent.open.before`, HTTP MCP `auth.js`/`bootstrap.js`, `agent.turn.after`/`archive.after`) | `ATK-002`, `ATK-010`, `ATK-011`, `ATK-014`, `ATK-016` |
| *Structured messaging and delivery* (direct vs capped outbox, Default-grant bypass, retry/expiry, `message-receipts`) | `ATK-001`, `ATK-002`, `ATK-006`, `ATK-007`, `ATK-008`, `ATK-009`, `ATK-010`, `ATK-014`, `ATK-015`, `ATK-016` |
| *Paseo-native communication and management* (`send_agent_prompt`, human/API, `create_agent` + `notifyOnFinish`, discovery reads, lifecycle/permission mutations, optional MCP/subagents) | `ATK-001`, `ATK-002`, `ATK-003`, `ATK-013`, `ATK-015`, `ATK-016`, `ATK-017` |
| *Provider differences* (Claude, Codex, antigravity-cli/built-in, Pi, OpenCode) | `ATK-003`, `ATK-004`, `ATK-011`, `ATK-013`, `ATK-014`, `ATK-015` |
| *Spawn, termination and model-guide review* (`swarm_spawn_member`, `swarm_terminate_member`, Stop All, `models.yaml` & guide tools) | `ATK-004`, `ATK-005`, `ATK-008`, `ATK-010`, `ATK-014`, `ATK-016` |
| *Feed, history and shared files* (`feed.jsonl`, `research.feed`, timeline fusion/parseTeamEnvelope, `PASEO_TEAM_*`, `PROJECT_STATE.md`) | `ATK-001`, `ATK-005`, `ATK-006`, `ATK-007`, `ATK-008`, `ATK-009`, `ATK-012`, `ATK-015` |
| *Enforcement boundaries for the kernel* (Kernel-owned vs Paseo/harness/host isolation) | Section 4 (Closure Matrix) & Section 5 |

### Open `[Unknown]` Items Requiring Future Live Verification
Consistent with P0-1 (`kernel/docs/communication-inventory.md:15, 30, 53-54, 74`), the following remain `[Unknown]` and were **not** tested live on a daemon during P0-2:
1. Active daemon password/MCP settings (`daemon.mcp.injectIntoAgents`, `auth.js` configuration) and effective live tool catalogs across deployed Claude, Codex, OpenCode, Pi, and `antigravity-cli` sessions.
2. Live cross-restart replay behaviour of Paseo's `message-receipts` store and provider observation of prompts during mid-turn `steer` or timeout/conflict errors.
3. Exact behaviour of Paseo's `update_agent` / `respond_to_permission` tools when exposed to a member session.
