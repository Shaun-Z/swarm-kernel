# Coupling audit: Paseo and plugin assumptions in swarm-kernel (AUDIT-1)

Status: analysis for the Lead (TASK AUDIT-1, 2026-12-21). Read-only. Nothing here changes code, protocol or docs, and no fix is designed. This document is input for the harness-neutral roadmap ADR.

Basis: `swarm-kernel` `main` at `93594e1` (tree `bfaa0ad5`). Line numbers refer to that commit. Statements come from reading the code and specification unless marked **Verified**, which means seen in a run. The plugin-side view from `integration-dev` is in §6. That section stays open until they answer.

## 0. Classification

| Class | Meaning |
|---|---|
| **core-ok** | Harness-neutral already. It may name the plugin as provenance but does not depend on it |
| **driver** | Belongs in a driver or adapter for one harness or orchestrator. It is not a core concept |
| **plugin** | Belongs in the plugin, or in a Paseo-migration extension owned by the plugin. It is not part of the general kernel protocol |
| **protocol** | Fixing it needs a wire-protocol or schema change |

Flags: **[W]** touches the wire protocol (schema, method semantics or vectors). **[I]** touches identity, authentication or authorization.

## 1. Summary of the top findings

1. **Only one harness binding is possible.** `driver_binding` is `{kind: const "paseo", agent_id}` (`protocol/schema/common.json:107-121`). `DriverKind` has the single variant `Paseo` (`crates/proto/src/wire.rs:66-78`), and 12 vector files use it. Every session, lease recipient, archive and cleanup intent and hand-back record carries it. No other harness can bind a session without a schema change. [W][I] → protocol.
2. **Each kernel-authority Swarm allows one attached Driver connection** (SPEC §14.2, `SPEC.md:865-876`; `crates/core/src/authority.rs:1-4`). All attached-only methods (`session.bind`, `message.send`, `driver.lease`, `member.spawn`, `capability.check`, …) work only on that connection. A swarm whose members run in Claude Code, Codex and OpenCode, each through its own adapter, therefore cannot run kernel-primary: the second adapter's attach revokes the first. The assumption is that one orchestrator, the plugin worker, carries every member. [W][I] → protocol.
3. **Agents cannot talk to the kernel themselves.** The `session` role is reserved and `auth` refuses it (`SPEC.md:95,135,168,722`). Delegated credentials are reserved (`SPEC.md:138`, `unsupported_credential`). The principal kinds are only operator, driver and observer (`SPEC.md:445`, `crates/kernel/src/cli.rs:168-182`). Every send and read by an agent is attested by a driver (`SPEC.md:183`, §14.11 "no other proof of a member viewer"). [W][I] → protocol.
4. **The full feature set is reachable only by switching from Paseo.** New Swarms start with `authority: native`, which means "Paseo decides" (`SPEC.md:843,851`; `crates/core/src/authority.rs:14`). Lineage, spawn, intents, availability, `capability.check` and `swarm.status` work only on `kernel` Swarms (§14.2, `SPEC.md:878,1173,1245`). Reaching `kernel` takes `swarm.mode.begin to:kernel`. Its params describe a Paseo host being fenced: a native old-path manifest, `host.barrier`, `import` of generated members, `parentless_generated`, `confirmed_differences` from Paseo-vs-kernel shadow codes, and `last_native_seq` (`SPEC.md:1079-1082`). No Swarm can be born `kernel`-authority. [W] → protocol.
5. **The per-provider concurrency cap is copied from the plugin outbox.** The `driver.lease` concurrency rule follows `server/provider-queue.ts` and the plugin's `running`/`reserved` flags so that shadow comparisons line up (`SPEC.md:257-261`; `crates/server/src/service.rs:178`; `crates/server/src/shadow/compare.rs:34,225`). Policy members require a `provider` (`policy.json:102,108`), and `ProviderId` is "the plugin's concurrency policy keys" (`crates/core/src/ids.rs:187`). "Provider" mixes up the harness (Claude Code), the account or quota pool and the model vendor. Rate limits belong to an account or quota pool, not to a harness name. [W] → protocol (rename or redefine as a neutral pool key). The rule itself is core-ok.
6. **The grant vocabulary and the authorization rules mirror plugin features.** The capability `paseo.read` is scoped to Paseo MCP tool names `list_providers|list_models|inspect_provider` (`policy.json:58-61`; `crates/core/src/policy.rs:18-36,57,77`; `crates/core/src/authz.rs:306-343`; `crates/proto/src/authority.rs:723`). The guide rules (`GuideRead`, `GuidePropose`, the `capability.check` `purpose` `model_guide.*`) encode the plugin's model guide. `authz.rs:1-11` states that it mirrors `shared/swarm-grants.ts`, `server/swarm-spawn.ts` and `server/model-guide.ts`. [W][I] → protocol (generic capability namespace) plus plugin (guide semantics).
7. **The policy has exactly one mandatory Orchestrator with special powers.** `orchestrator_member_id` is required (`policy.json:115,144`). The Orchestrator may terminate any generated member without `swarm.spawn` (`authz.rs:200`), receives the rule-4 topology exception (`authz.rs:136-139`), owns the default guide access (`authz.rs:158,167`), and ends the chain of parentless generated members (`authz.rs:7-11`). This assumes one orchestrator member per swarm. [W][I] → protocol (decide whether "Orchestrator" stays a core role or becomes an ordinary grant).
8. **Operator functions have no kernel CLI or client.** The CLI covers `serve`, `status`, `version`, `principal`, `operator passphrase|approve` and the offline `swarm downgrade|adopt|show|receipt` (`SPEC.md:466-486`; `cli.rs:100-129`). `swarm.register`, `policy.commit`, `swarm.list`, `swarm.status`, `message.list` (the Feed), `delivery.resolve`, `intent.resolve`, `member.approve|reject|reset|release`, `lineage.get` and the switch exist only as wire methods. The plugin's TypeScript client is their only non-test caller. This conflicts with mission item 4 (operator functions through protocol **or CLI**, without the plugin UI). → core gap (CLI); no wire change needed.
9. **Lifecycle intents describe Paseo objects.** `publish` writes "the Project configuration and prompt files" and `workspace` creates "the native Workspace a Restore needs". Placement is `{project_ref, workspace_ref}`, and registration refs are "opaque Paseo Project and Workspace references" (`SPEC.md:857,1009,1050-1051,1066`; `common.json:168-181`). `member.spawn.request_digest` is the digest of "the plugin's full spawn request: prompt, Role display data, launch snapshot" (`SPEC.md:949`). `member.approve` assumes "per-provider acknowledgements (Codex, Pi, agy) remain a plugin step" (`SPEC.md:974`). [W] → driver (intent kinds as driver-defined effects) plus protocol (neutral names).
10. **Shadow comparison is a Paseo-migration tool inside the core protocol.** SPEC §13 (`SPEC.md:714-815`), `stage-flow.md`, `schema/shadow.json` (3,550 lines), `crates/core/src/shadow.rs`, `crates/server/src/shadow/` and `crates/store/src/shadow.rs` compare the plugin's native decisions with the kernel's. Stage operations are plugin features (`agent_open`, `model_guide`, `apply`, `reconnect`, `restore`, `feed`, `status`; `SPEC.md:748`). Fields include `paseo_attempted`/`paseo_accepted` (`shadow.json:468-482`; `crates/proto/src/shadow.rs:860-868`). Expected-difference codes describe Paseo behaviour (`SPEC.md:768-772`). The observer principal exists only for this. [W] → plugin (Paseo-migration extension, an optional capability, not core).

## 2. Findings in the protocol (`protocol/`)

| # | Location | Assumption | Class | Flags |
|---|---|---|---|---|
| P1 | `SPEC.md:40`; `crates/core/src/ids.rs:126` | `member_id` is "the plugin's `TEAM_ID_PATTERN`". The pattern itself is neutral; only the provenance text names the plugin | core-ok (reword) | W |
| P2 | `SPEC.md:46`; `common.json:107-121`; `wire.rs:66-78`; `crates/proto/src/text.rs:157` (`NativeAgentId`) | Driver binding: only `kind: "paseo"` and a Paseo `agent_id`. The principle "native IDs only in the binding" is right, but the shape is closed to one harness | protocol | W, I |
| P3 | `SPEC.md:61-70` | Field limits derived as 3 × plugin JS code-unit limits; "the plugin's tool schema stays the agent-facing limit" | core-ok (limits fine; drop the plugin as the agent-facing reference) | W |
| P4 | `SPEC.md:95,135,722`; `handshake.json` role enum | `session` role reserved, so agents cannot authenticate | protocol | W, I |
| P5 | `SPEC.md:138` | Delegated credential reserved, so a driver cannot mint a per-agent credential | protocol | W, I |
| P6 | `SPEC.md:166,192`; `policy.json:210-219`; `common.json:78-79` | `swarm.register` natural key `(node, locator, team_id)`. `locator` is opaque and is interpreted by "the adapter on the Project's node". `team_id` comes from the plugin team definition | core-ok (opaque). Note: Swarm identity is derived from a Project location, which fits Project-on-device-C only if the locator stays opaque | W |
| P7 | `SPEC.md:213` | Normative text cites `shared/swarm-grants.ts:21` | core-ok (reword) | — |
| P8 | `SPEC.md:257-261`; `policy.json:102,131-139,156` | Concurrency per `provider`, following `provider-queue.ts`/`team-messenger.ts`; members require `provider` | protocol (neutral pool key) | W |
| P9 | `SPEC.md:266` | The lease-time re-check is defined against the plugin's rebinding expiry ("intended difference … in shadow comparisons") | core-ok (rule neutral; drop the comparison text) | — |
| P10 | `SPEC.md:344` | Retention default justified by `feed.jsonl` | core-ok | — |
| P11 | `SPEC.md:401` | Only the `unix` endpoint exists; `named_pipe` reserved; "TypeScript clients reach only the local kernel" | core-ok (platform gap, see §5) | W |
| P12 | `SPEC.md:499,553` | Grant model: "the plugin writes the exact kernel request … into a request file" | core-ok (any client can do it; reword "plugin" → "client") | — |
| P13 | `SPEC.md:559,624-629` | Offline downgrade and consumption describe the plugin's native mirror and Stop All alignment | plugin (part of the Paseo switch) | W |
| P14 | `SPEC.md:714-815`; `stage-flow.md`; `schema/shadow.json` | Shadow comparison of Paseo vs kernel (finding 10) | plugin | W |
| P15 | `SPEC.md:843-853`; `common.json:184-185` | `authority: native` = "Paseo decides"; `native_mode` = the plugin's `off`/`shadow`; managed native Swarms | protocol (generalize to "external authority", or move the native/kernel switch to a Paseo extension) | W, I |
| P16 | `SPEC.md:857` | Registration refs = "opaque Paseo Project and Workspace references" plus `team_title` | protocol (neutral names; Workspace is a Paseo term) | W |
| P17 | `SPEC.md:859-861` | `swarm.list` as "bootstrap view for a host that lost both local control records"; `swarm.reconcile.installation_ref` = "the plugin installation and daemon home" | plugin (recovery of a Paseo host); the CAS mechanism is core-ok | W |
| P18 | `SPEC.md:865-876` | One attached Driver connection per `kernel` Swarm (finding 2) | protocol | W, I |
| P19 | `SPEC.md:870` | `worker_generation` derived from the plugin's host-local worker counter; the target is "workers lingering after a plugin reload" | core-ok as a fencing token; the text is plugin-specific | W |
| P20 | `SPEC.md:878,1173,1245` | Kernel-only features (lineage, spawn, intents, availability, status, capability.check) need `authority: kernel`, reached only by a switch (finding 4) | protocol | W |
| P21 | `policy.json:115,144`; `SPEC.md:210,982,1171` | Mandatory single Orchestrator with special rights (finding 7) | protocol | W, I |
| P22 | `policy.json:58-61`; `SPEC.md:1169-1171` | `paseo.read` capability with Paseo tool names; `swarm.propose` and guide rules from the plugin's model guide (finding 6) | protocol + plugin | W, I |
| P23 | `policy.json` capability enum (`shell`, `web.search`, `files.*`, `web.fetch`, `swarm.*`, `team.message`) | A closed enum of plugin grant names. Harness permissions differ (Codex sandbox, Claude Code tool permissions); the kernel cannot enforce `shell`/`files.*` anyway (§14.11 (d)) | protocol (decide which capabilities the kernel enforces vs records) | W, I |
| P24 | `SPEC.md:926-941` | `spawn_policy.allowed_providers`; spawn rate "as in the plugin" | protocol (pool key as P8) | W |
| P25 | `SPEC.md:945-974` | `member.spawn` digests of "the plugin's full spawn request", Role display data and launch snapshot; per-provider acknowledgements (Codex, Pi, agy) as a plugin step; proposals mirror the plugin's retired proposal flow | driver (launch content is the driver's; digest opaque is fine); acknowledgements → driver | W |
| P26 | `SPEC.md:987,1105`; `crates/server/src/methods/downgrade.rs:424-427`; `crates/core/src/authority.rs:211` | The policy carries the plugin's definition `digest`, which the downgrade commit compares; Stop All keeps "the plugin digest" | plugin (Paseo switch) — `digest` is opaque provenance, but a commit check depends on it | W |
| P27 | `SPEC.md:1007-1011,1048-1062` | Intent kinds `publish` (Project config and prompt files), `workspace` (native Workspace); plan `publication`/`workspace`; Restore as defined by the plugin | driver (kinds of native effect) + protocol (naming) | W |
| P28 | `SPEC.md:1066` | `placement` = `{project_ref, workspace_ref}` | protocol (neutral placement; also the multi-device seam: Project on device C) | W |
| P29 | `SPEC.md:1070-1136` | Switch: host barrier, native manifest item kinds (`spawn_proposal`, `spawn_reservation`, `archive_batch`, `session_reservation`) are plugin outbox items; `confirmed_differences` from §13 codes; `parentless_generated` as the plugin's declaration; `last_native_seq` for the plugin's `#N` | plugin (Paseo migration). The generic idea "import an existing swarm into kernel authority" may stay core | W, I |
| P30 | `SPEC.md:1101` | Settlement kinds list plugin outbox objects | plugin | W |
| P31 | `SPEC.md:1166` | `capability.check.purpose` = `model_guide.read|propose|other` | plugin (purpose should be opaque or generic) | W |
| P32 | `SPEC.md:1177` | `swarm.status` per-provider rows; "the plugin's Feed and status UI never substitute the legacy outbox" | core-ok mechanism; provider key as P8 | W |
| P33 | `SPEC.md:1207` | "`handed_off` means Paseo accepted the prompt" | core-ok (reword: "the harness accepted"); each driver must define its own evidence (see the ACP spike) | — |
| P34 | `SPEC.md:1208` | Native bypass residual is Paseo's `send_agent_prompt` | core-ok as a residual; in general, any harness-native channel bypasses the kernel | I |
| P35 | `SPEC.md:1243-1328` (§14.15) | Availability reasons (`usage_limit`, `signed_out`, …) | core-ok (neutral) | — |
| P36 | `wire.rs:83-88` `Tag` enum | Message tags `task|question|update|report|blocker|decision` copied from `team_send_message` | core-ok (neutral, but a closed enum fixed by one client) | W |
| P37 | `SPEC.md:4,497,716,819` | Stale paths `kernel/AGENTS.md`, `kernel/docs/…` from before the repository split | core-ok (doc fix) | — |
| P38 | `SPEC.md:5`; kernel `AGENTS.md:3` | The normative ADRs for the kernel protocol live in the plugin repository's `.forge/adr/` | core-ok (process: the kernel's normative sources sit in a client's repo) | — |

## 3. Findings in the code (`crates/`)

| # | Location | Assumption | Class | Flags |
|---|---|---|---|---|
| C1 | `crates/proto/src/wire.rs:66-78`; `crates/proto/src/text.rs:157-190` | `DriverKind::Paseo` is the only variant; `NativeAgentId` | protocol | W, I |
| C2 | `crates/core/src/traits.rs:424`; `crates/core/src/lineage.rs:387`; `crates/store/src/schema.rs:137,526` | Core and store treat the binding as opaque canonical bytes | core-ok (good: storage is already neutral) | — |
| C3 | `crates/core/src/policy.rs:18-36,57,66,77` | `Grant::PaseoRead`, `PaseoReadTool`, `Capability::PaseoRead` in the core domain types | protocol + plugin | W, I |
| C4 | `crates/core/src/authz.rs:1-11,136-139,158,167,200,251-256,306-343` | Authorization "mirrors" the plugin's rules: Orchestrator exceptions, guide read/propose, `paseo.read` tools | core-ok as a policy engine; the guide/paseo rules → plugin; the Orchestrator → decision (P21) | I |
| C5 | `crates/core/src/policy.rs:135,152,194,231` | `Policy` requires an orchestrator | protocol (P21) | W, I |
| C6 | `crates/core/src/ids.rs:187` | `ProviderId` = "the plugin's concurrency policy keys" | protocol (P8) | W |
| C7 | `crates/server/src/service.rs:178`; `crates/server/src/methods/driver.rs:683` | Lease concurrency mirrors the plugin's `running` test and `reserved` flag | core-ok (rule), text → neutral | — |
| C8 | `crates/core/src/authority.rs:14,211` | `Authority::Native` documented as "Paseo decides"; plugin definition digest stored at begin | protocol (P15, P26) | W |
| C9 | `crates/core/src/shadow.rs`; `crates/server/src/shadow/*`; `crates/server/src/methods/shadow.rs`; `crates/store/src/shadow.rs`; `crates/proto/src/shadow.rs` (2,715 lines; `:147,153,279,860-868,1394`) | Shadow comparison against the plugin. It is in core, server and store, not behind a feature or crate boundary | plugin (move behind an optional module or crate) | W |
| C10 | `crates/server/src/methods/switch.rs`, `downgrade.rs`, `crates/kernel/src/downgrade.rs:168` | Switch and downgrade logic built around the plugin's host (barrier, manifest, native mirror) | plugin (Paseo migration) | W, I |
| C11 | `crates/server/src/methods/lifecycle.rs:850,1079` | Terminate rule 3 (Orchestrator); Stop All = "the plugin's Stop All behaviour" | protocol (P21) / core-ok | I |
| C12 | `crates/server/src/methods/status.rs:113,129` | `capability.check` rules (a)–(c) keep the plugin's guide rules | plugin | I |
| C13 | `crates/transport/src/lib.rs:18,21` | Transport is `#[cfg(unix)]` only | core-ok (platform gap; §5) | — |
| C14 | No `SessionDriver` trait in any crate (the `pub trait` list: `Clock`, `RandomSource`, stores, `TokenVerifier`, `Terminal`, `Log`) | Drivers exist only as external wire clients. ADR 034152 named a SessionDriver, but nothing in Rust implements one. The Paseo plugin (TypeScript) is the only driver | gap (§5) | — |
| C15 | `crates/core/src/lineage.rs:464,846` | Spawn reasons "follow the plugin order and limits" | core-ok (provenance) | — |
| C16 | Test fixtures, e.g. `crates/proto/src/handback.rs:502-504,662`, `crates/server/src/methods/page.rs:259`, `crates/server/src/shadow/compare.rs:886,1073,1200` | Fixtures use `provider: "claude"`, `binding kind "paseo"`, Paseo field names | core-ok (test data; changes with C1/P8) | — |

## 4. Findings in the CLI, tests, docs and repository rules

| # | Location | Assumption | Class |
|---|---|---|---|
| D1 | `crates/kernel/src/cli.rs:100-129`; `SPEC.md:466-486` | The CLI has no operator flows for registration, policy, Feed, status, resolution, member control or switch (finding 8) | core gap (CLI) |
| D2 | `crates/kernel/tests/e2e.rs`, `crates/testkit/*`, `crates/server/tests/*`, `crates/store/tests/*` | **Good:** every kernel test runs without Paseo (Rust harness, fakes, real binary, conformance vectors). No test starts node, npm or Paseo (only `Command::new(BIN)`, `kill` and the test executable itself). **Gap:** no test exercises a real harness driver. Drivers are simulated by the testkit, so "delivery to a real agent" is tested only through the plugin. **Verified** 2026-12-21: `cargo test --workspace --locked` passed 783 tests, 0 failed, at tree `bfaa0ad5` on x86_64-unknown-linux-gnu, toolchain 1.100.1, with no Paseo on the path to the kernel | core-ok / gap |
| D3 | `protocol/vectors/` (12 files with `"kind": "paseo"`; `vectors/shadow/*`; `vectors/authority/switch-*`) | Conformance vectors encode the Paseo binding, the shadow comparator and the Paseo switch | changes with P2, P14, P29 |
| D4 | `README.md:5,9` | "The Paseo Agent Swarm plugin is its first client … A Swarm in the plugin uses Paseo's native messaging path unless the operator switches it" | doc (reword around the harness-neutral mission) |
| D5 | `AGENTS.md:9` | "Paseo's native messaging path stays the plugin default …" is a plugin rule inside the kernel contract | doc / Lead |
| D6 | `AGENTS.md` "Shared host limits", "Second build host", platform table rows `:62-66` | The Raspberry Pi agent host, the 2-job cap and the x86_64 remote host as the second host; rows about "the release binary that the plugin pins" | doc / Lead (host contract outdated as of 2026-12-21) |
| D7 | `docs/communication-inventory.md`, `migration-seams.md`, `phase2-shadow-design.md`, `phase3-*.md`, `macos-directory-fd-probe.md` (a plugin probe), `threat-model.md` (plugin-centric: ATK entries about Paseo native tools, `team_send_message`, labels), `context-terms-proposal.md` | Design docs of the Paseo migration. The threat model has no actor of the kind "an agent in an arbitrary harness" or "a second driver", and treats Paseo labels and agent IDs as the identity source | plugin history (move or mark as such); threat model needs a harness-neutral section |
| D8 | `docs/spikes/acp-driver.md` | The only harness-neutral driver evidence (OpenCode ACP via a standalone Node process). Conclusion: "Phase 3 keeps the Paseo plugin as the driver" | input for the roadmap |
| D9 | `docs/verification/*` | Verification records of plugin-coupled phases | history (core-ok) |

## 5. What is missing for an agent in an arbitrary harness to use the kernel directly

This lists gaps only. It designs nothing.

1. **No agent-facing identity.** No `session` role, no per-agent or delegated credential, no principal kind for a member (P4, P5). An agent can act only through a driver that attests it.
2. **No harness-neutral binding.** `driver_binding` admits only Paseo (P2). No registry of binding kinds and no rule for how a driver proves that a native handle belongs to the member.
3. **No multi-driver Swarm.** One attached connection per `kernel` Swarm (P18). Members in different harnesses, each with its own adapter, cannot share a kernel-authority Swarm. On `native` Swarms several drivers can bind sessions (0.1 rules), but those Swarms lack lineage, intents and availability.
4. **No way to start kernel-authority without Paseo.** No Swarm is born `kernel` (P20), and the switch params assume a Paseo host (P29).
5. **No agent-side tool surface.** No MCP server, no tool schema for send, inbox or read, no CLI an agent can call (`swarm-kernel send …`). Agents receive messages only as prompts injected by a driver. They send only through a driver-owned tool, which today is the plugin's `team_send_message`.
6. **No pull or inbox model.** Delivery is push through `driver.lease` → harness handoff. An agent cannot fetch its own messages. `consumed` is reserved, so the kernel never knows that an agent read a message.
7. **No harness-neutral member registration.** Members exist only through an Operator `policy.commit` (a policy the plugin derives from its team definition) or a driver-attested `member.spawn` with plugin launch digests. There is no command or method to load a team definition file and no member self-registration. Launch content (provider, model, prompt) is opaque to the kernel, so a neutral launcher would need its own contract.
8. **No Rust driver or adapter and no `SessionDriver` trait** (C14). No reference driver for any harness (Claude Code, Codex, OpenCode ACP, Pi RPC, Antigravity). The ACP spike was Node-based and disposable.
9. **No standalone operator client** (D1). Without the plugin, nobody can register a Swarm, commit policy, read the Feed or resolve deliveries except through hand-written wire code.
10. **Local transport only, Unix only.** No Windows `named_pipe` (`serve` refuses on Windows, `SPEC.md:492`) and no network transport (reserved). The socket accepts only the same OS user (`SPEC.md:431`), and discovery requires owner-only files. Unknown: whether sandboxed harnesses (for example a Codex sandbox or a container) can reach `$XDG_RUNTIME_DIR` and the kernel home. Nothing has tested this.
11. **The capability model fits one harness family.** A closed grant enum (P23) and `paseo.read`. No way to express harness-specific permissions, and no statement of which capabilities the kernel enforces and which a driver must enforce.
12. **Native bypass is unbounded per harness.** Each harness has its own direct channels (Paseo `send_agent_prompt`, Claude Code subagents, shared files). The protocol names only the Paseo one (P34).

## 6. Plugin-side view (integration-dev)

Source: `integration-dev`, 2026-12-21 (thread `coupling-audit`, #5). Plugin paths are relative to `paseo-agent-swarm`. Items marked (*) were spot-checked by `integration-dev`; the rest comes from their reading of the code. `kernel-dev` checked the `swarm.reconcile` row against the kernel source.

**What the Paseo driver does that the kernel cannot check (driver claims only):**

- **Agent ID ↔ member.** Switch bindings take `members[].agentId` from the plugin runtime file (`server/primary/native-outbox.ts:94-98`, `switch-run.ts:206,222-225`). Only the `workspaceId` is checked; no label or liveness check runs at commit. Labels (`paseo-agent-team.team/.member/.config`) are checked again before each send and archive (`server/primary/paseo-adapter.ts:221-236,268`). The kernel cannot verify that an `agent_id` belongs to the member.
- **Occupancy** comes from the Paseo agent's `status` and `attentionReason` (`server/team-messenger.ts:630-633`). An idle agent with unheld plugin-outbox items counts as `running` (`paseo-adapter.ts:240-248`).
- **`handed_off`** means that `agents.ref(id).send(…, {activeTurnBehavior:"queue", messageId})` returned, or that the delivery ID later appears in the Paseo queue or timeline (`paseo-adapter.ts:72-89,135-148`). That is Paseo-queued, not read by the model.
- **`worker_generation`** comes from host-local counter files (`server/primary/generation.ts:11-13,76-110`).
- **Intents (\*):** the Paseo adapter executes only `archive` and `cleanup`. `create`, `reset`, `rebind`, `publish` and `workspace` are refused as `not_supported` (`paseo-adapter.ts:160-161`), so `session.bind` is never reached in production. `member.reset` throws `reset_not_wired` (`index.server.ts:63`, `runtime.ts:593`). **Implication:** half of SPEC §14.7–§14.8 (create/reset/rebind/publish/workspace, plan, placement) has no real driver. It exists only in the kernel and its tests.
- **Capabilities (\*):** the plugin declares only `lifecycle` and `availability` (`runtime.ts:1377`), not `ack` or `idempotent_deliver`. Every requeue or retry therefore needs `accept_duplicate: true`.

**Operator flows by caller:**

| Method | Callers |
|---|---|
| `swarm.register` | Plugin shadow operator (no `registration` refs sent); tests |
| `policy.commit` | Plugin; never sends `plan`, `publication` or `workspace` |
| `swarm.mode.begin`, `settle`, `commit`, `abort`; `member.terminate`; `swarm.status` | Plugin only |
| `member.release`, `delivery.resolve`, `intent.resolve`, `message.list` (held view), `member.reset` (unwired) | Plugin; tests |
| `member.approve`, `member.reject`, `member.proposals`, `swarm.list`, `capability.check`, `member.spawn`, `placement.change` | No production caller. Rust testkit or plugin e2e tests only. SPEC:1166 says the plugin uses `capability.check`, but it does not (\*) |
| `swarm.reconcile` | **Specified (SPEC §14.2, `schema/authority.json`) but not implemented:** no match in `crates/` (checked by `kernel-dev`). `installation_ref` exists only in the TS wire types |

Neither the kernel CLI nor `scripts/kernel.ts` makes RPC calls. Apart from offline downgrade and `swarm receipt consume`, no operator flow has a non-test client outside the plugin (confirms D1).

**Paseo concepts on the wire (plugin values):**

- `locator` = digest(installation + projectId), and `team_id` = random UUID. Both are opaque (core-ok).
- `placement` = Paseo `projectId`/`workspaceId`. The values are opaque, but the kernel assumes the two-level Project/Workspace shape and compares it with intent placement (`crates/server/src/methods/intents.rs:573-599`). This adds code evidence to P28.
- `provider` = `launchSnapshot.provider`. The kernel treats it as an opaque key (`crates/server/src/methods/driver.rs:120-134`, `crates/core/src/lineage.rs:483`). No provider names appear in non-test kernel code. This supports P8: the key is neutral; only its meaning is not.
- `team_title` and the launch, prompt and request digests are never sent.
- `integration-dev` also names `Grant::PaseoRead` with its closed tool enum as probably the strongest coupling in the kernel's policy model (agrees with C3, P22).

**Native bypass and acknowledgements.** The plugin reconstructs native sends from timelines (`shared/team-feed.ts:400`), guards its own native writers on fenced Swarms (`server/shadow/native-guard.ts:48-73`) and tells agents not to fall back (`server/kernel-messages.ts:13-19`). The Codex, Pi and agy acknowledgements and idle checks are host-side only (`server/generated-members.ts`, `server/generated-layer.ts`). The kernel assumes none of this. SPEC:974's sentence about acknowledgements describes the plugin, not a kernel dependency.

**Summary: what the kernel cannot see at all.**

- whether an `agent_id` belongs to the member;
- whether occupancy is true;
- whether a handed-off message reached the model;
- whether native sends happened.

All four are unverifiable driver claims, so each future harness driver must state its own evidence for them (compare `docs/spikes/acp-driver.md`).

## 7. Dependencies of the gaps on the top findings

For each gap in §5, this lists the top findings of §1 that block it. "None" means that the gap can be closed without resolving any of the top findings. This is input for the roadmap ADR; it does not fix an order or a design.

| §5 gap | Depends on §1 findings | Note |
|---|---|---|
| 1. No agent-facing identity | 3, 1 | A member credential has to name its session, and a session today is a Paseo binding |
| 2. No harness-neutral binding | 1 | A schema change only; storage is already opaque (C2) |
| 3. No multi-driver Swarm | 2, 4 | On a `native` Swarm several drivers can bind already, but that Swarm has none of the kernel-only features |
| 4. No kernel authority without Paseo | 4, 10 | The switch params use the Paseo host manifest and the shadow difference codes |
| 5. No agent-side tool surface | 3, 8 | An agent tool needs an agent identity or a client that is not the plugin |
| 6. No pull or inbox model | 3, 1 | Reading as a member needs a member viewer that no driver attests; push goes through the binding |
| 7. No harness-neutral member registration | 7, 5, 9, 8, 4 | Policy needs an Orchestrator and a `provider` per member; spawn uses the plugin's digests and is kernel-only; no CLI commits a policy |
| 8. No Rust driver or `SessionDriver` trait | 1, 2, 9 | A second driver needs its own binding kind, its own attachment, and intent kinds that are not Paseo objects |
| 9. No standalone operator client | 8 | None of the others: the wire methods exist |
| 10. Local Unix transport only | None | Platform work (named pipe, later network); independent of Paseo |
| 11. Capability model fits one harness family | 6, 7 | Grant vocabulary and the Orchestrator's built-in rights |
| 12. Native bypass unbounded per harness | None | A residual for each driver to state; it gets narrower once agents can use the kernel themselves (gap 5) |

Findings that block the most gaps: 1 (4 gaps); 3, 4 and 8 (3 each); 2, 7 and 9 (2 each). Finding 10 (shadow) blocks only gap 4. It can move to a Paseo extension without blocking other work.
