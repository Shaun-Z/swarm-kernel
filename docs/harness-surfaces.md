# Harness surfaces for a cross-harness swarm kernel: prior art

Research date: 2026-12-21. Researcher: subagent for the roadmap ADR. No files in any repository were modified.

Labels:
- **[Doc]**: documented, with a URL. The fetch date is 2026-12-21 unless noted.
- **[Obs]**: observed in local command output or binary strings on this machine.
- **[Asm]**: assumed or inferred, not verified.

"Binary string" means a literal found with `grep -a` in the installed executable. It shows that the code exists in that build, not that it behaves the way its text suggests.

Artifacts in this directory: `codex-schema/` is the Codex app-server JSON Schema, generated locally with `codex app-server generate-json-schema --experimental`. This command is free and starts no session.

---

## 0. Local versions (Q7) [Obs]

```
claude --version   -> 2.1.353 (Claude Code)
codex --version    -> codex-cli 0.179.0
opencode --version -> opencode v2.6.6
pi --version       -> 1.10.0   (@earendil-works/pi-coding-agent; CHANGELOG "## [1.10.0] - 2026-12-11")
agy --version      -> 1.6.1
```

All five are installed. Only `--help` and `--version` were run, plus `codex app-server generate-json-schema`, which is offline. No session, daemon or model call was started.

---

## 1. Claude Code (2.1.353)

### MCP client
- **Transports: stdio, HTTP (streamable), SSE (deprecated) and WebSocket.** [Doc] https://code.claude.com/docs/en/mcp
- **Per-launch injection.** `--mcp-config <configs...>` accepts JSON files or JSON strings. `--strict-mcp-config` ignores every other MCP source. [Obs] in `claude --help`. In `-p` and SDK runs, project `.mcp.json` servers load without asking. [Doc] mcp page.
- **Per-server environment for stdio.** Set with `env` or `-e`. `${VAR}` and `${VAR:-default}` expansion works in command, args, env, url and headers. [Doc] mcp page.
- **Dynamic headers.** `headersHelper` runs at connect time and on reconnect. It receives `CLAUDE_CODE_MCP_SERVER_NAME` and `CLAUDE_CODE_MCP_SERVER_URL`, but no session ID. [Doc] mcp page.
- **Session identity:**
  - The kernel can give each launched session its own credential by passing a distinct `--mcp-config` JSON string, with a token in `env` for stdio or in `headers` for HTTP. [Doc]/[Asm]
  - `CLAUDE_CODE_SESSION_ID` appears as a string in the binary. [Obs] Whether it is exported to MCP stdio server processes is not documented. [Asm: unknown]
  - Bash commands and hooks receive `CLAUDE_CODE_MESSAGING_SOCKET` and `CLAUDE_CODE_MESSAGING_TOKEN`, a per-session token. [Doc] https://code.claude.com/docs/en/cross-session-messaging
- **Elicitation is supported** in form and URL modes. [Doc] mcp page.
- **`list_changed` is followed.** In `-p` and SDK runs, Claude Code refreshes only the tool list. [Doc] mcp page.
- **Protocol 2026-07-28 is supported.** [Doc] mcp page, "mcp-client-runtimes".

### Session control
- **Agent SDK and `claude -p --input-format stream-json --output-format stream-json`:** [Doc] https://code.claude.com/docs/en/agent-sdk/streaming-vs-single-mode
  - The SDK can start, resume or fork a session and keep it open with streaming input.
  - "A message you send during tool calls reaches Claude after those tool calls finish… If the turn ends first, Claude starts a new turn for it." The SDK queues the message; it is not rejected.
  - A `priority` field sets when Claude reads a message pushed mid-response.
  - Calling `interrupt()` ends the response as `error_during_execution`. Unread messages sent earlier are still delivered.
- **Flags:** `--resume <id>`, `--session-id <uuid>`, `--bg` for background sessions, `claude agents --json`, `attach`, `stop` and `--replay-user-messages` to acknowledge stdin input. [Obs] help.
- **Turn completion:** the `result` message has a subtype and `user_message_uuids`. [Doc] The `Stop` hook also fires. [Doc] hooks.
- **Injecting into any running local session, including interactive, `-p` and `--bg` sessions:** use the cross-session messaging inbox socket. [Doc] https://code.claude.com/docs/en/cross-session-messaging
  - It requires v2.1.224 or later on Linux and macOS.
  - It is a per-session Unix domain socket. Its path is exported to Bash and hooks as `CLAUDE_CODE_MESSAGING_SOCKET`.
  - "When the receiving session is idle, Claude Code starts a new turn with the message." During an active turn, Claude reads it between tool calls.
  - Inbound controls (`crossSessionInbound` set to accept, hold or refuse) and a permission-class default can hold a message. In `-p`, a held message expires after `dialogExpiry`, 5 minutes by default.
  - "To let a `-p` worker take messages unattended, start it with `crossSessionInbound` set to `accept` in its `--settings`."
  - `verifiedPeerPid` is taken from the socket peer credentials. The sender name is forgeable.
  - A 50-message queue cap and loop throttling apply.
  - Bare mode binds no socket.
  - **The wire format for a non-Claude sender is not documented beyond the auth line** (`{"type":"auth","token":…}`). A third-party bridge, open-agent-bridge, uses it from an MCP adapter. [Doc, third-party] https://lobehub.com/mcp/ds0chic-open-agent-bridge-omp

### ACP
- No native support. Use Zed's `claude-agent-acp` adapter. [Doc] https://agentclientprotocol.com/overview/agents

### Push from MCP (Q4)
- **Channels (research preview).** [Doc] https://code.claude.com/docs/en/channels-reference and https://code.claude.com/docs/en/channels
  - **How it works:** the server declares `capabilities.experimental['claude/channel']` and emits `notifications/claude/channel {content, meta}`. The event arrives as a `<channel>` tag, and Claude starts acting even if it was idle.
  - **Busy sessions:** events queue and are "delivered together on the next turn".
  - **No acknowledgement:** "Claude Code doesn't acknowledge notifications… drops the events silently" when the server isn't registered as a channel.
  - **Account and opt-in requirements:**
    - It needs a claude.ai login or a Console API key. It is not available on Bedrock, Vertex or Foundry.
    - Every session must opt in with `--channels`.
    - Custom servers need `--dangerously-load-development-channels`, which shows an interactive confirmation.
    - "If you pass it in non-interactive mode with `-p` or through the Agent SDK, Claude Code ignores the flag."
    - Team and Enterprise organizations need `channelsEnabled`.
  - **Transport:** stdio only. Channels also fail to register on protocol 2026-07-28.
  - Binary strings `--channels` and `notifications/claude/channel` are present. [Obs]
- **MCP Events (public beta, v2.1.345 or later).** [Doc] https://code.claude.com/docs/en/mcp#mcp-events
  - "Claude can subscribe to one and start working when it arrives."
  - It requires all of the following:
    - `CLAUDE_CODE_EXPERIMENTAL_MCP_EVENTS=1`
    - a claude.ai Pro, Max or Ultra login
    - a local interactive session with Code Mode off
    - a model that supports auto mode
    - a server on protocol 2026-07-28 with the Events extension
  - It is not available in `bypassPermissions` or `dontAsk` mode. The user approves each subscription. Claude stops responding after 20 event-driven responses without a user message.

---

## 2. OpenAI Codex CLI (0.179.0)

### MCP client
- **Transports:** stdio and streamable HTTP. [Doc] https://learn.chatgpt.com/docs/extend/mcp?surface=cli (redirected from developers.openai.com/codex/mcp)
- **Config keys:**
  - stdio: `command`, `args`, `env`, `env_vars`, `cwd`
  - HTTP: `url`, `bearer_token_env_var`, `http_headers`, `env_http_headers`, `http_headers_helper`
  - common: `required`, `enabled_tools`
- **Config locations:** `~/.codex/config.toml`, or a trusted project's `.codex/config.toml`. [Doc]
- **CLI:** `codex mcp add --env K=V` (stdio) and `--bearer-token-env-var` (HTTP). [Obs] help.
- **Per-launch injection:** `-c key=value` (deprecated but still present), `-p` for a profile overlay, or `CODEX_HOME`. [Obs] help. The app-server `thread/start` takes a `config` object, `dynamicTools` and `isolatedDynamicTools`. [Obs] `codex-schema/v2/ThreadStartParams.json`.
- **Session identity:**
  - **Dynamic tools (experimental).** The client supplies tools at `thread/start`. Codex calls back with the server→client request `item/tool/call`, whose params carry `threadId`, `turnId`, `callId`, `tool` and `arguments`. [Obs] `codex-schema/DynamicToolCallParams.json`. [Doc] dynamicTools are experimental and need `capabilities.experimentalApi`; https://learn.chatgpt.com/docs/app-server
    - This is the strongest identity binding found: the driver owns the connection, so no credential reaches the model.
  - **Session environment variables.** `CODEX_THREAD_ID` and `CODEX_SESSION_ID` appear as strings in the binary. [Obs] Whether they are exported to shell or MCP processes is not documented. [Asm]
- **Push features:** the MCP docs mention none of elicitation, sampling, subscriptions or server-initiated turns. [Doc: absence] The app-server can relay `mcpServer/elicitation/request` to the client. [Obs] schema.

### Session control
- **app-server JSON-RPC.** [Doc] https://learn.chatgpt.com/docs/app-server; [Obs] schema
  - **Transports:** stdio (JSONL), unix socket, or experimental WebSocket with capability or bearer token auth.
  - **Thread and turn methods:**
    - `thread/start`, `thread/resume` and `thread/fork`
    - `turn/start`
    - `turn/steer`, which "append[s] user input to the currently in-flight turn" and fails if no turn is active
    - `turn/interrupt`
    - `thread/inject_items`, which appends model-visible items "without starting a user turn"
  - **Queue:** `thread/queue/{add,list,update,delete,reorder,start}`, with a `thread/queue/changed` notification. [Obs] schema; there is no prose documentation.
  - **`turn/start` during an active turn:** the `TurnStartParams.parentTurnId` description says it is "Ignored when this request adds input to an active turn". [Obs] This implies that `turn/start` while busy steers rather than errors. [Asm]
  - Review and manual compact turns reject steering. [Obs] schema description.
- **CLI:**
  - `codex queue --thread <id|name> --message <text> [--resume]`: "Queue a message for an existing session… After queueing, try to resume the thread on the local daemon." [Obs] help
  - `codex exec resume <id> [prompt]` and `codex app-server daemon start`. [Obs]
  - `--remote ws://|unix://` attaches the TUI to a shared app-server. [Obs]
- **Turn completion:** the `turn/completed` notification carries a status (completed or interrupted). `thread/status/changed` reports notLoaded, idle, active or systemError. [Doc]

### ACP
- No native support. Use the `codex-acp` adapter. [Doc] https://agentclientprotocol.com/overview/agents

### Push from MCP
- No documented mechanism. The schema has `mcpServer/event/stream/{start,stop}` and the `mcpServer/event/stream/notification` notification. [Obs] This looks like Events-extension plumbing toward the app-server client. Nothing shows that it starts turns. [Asm]

---

## 3. OpenCode (v2.6.6)

### MCP client
- **Config:** `type: local` uses `command` and `environment`. `type: remote` uses `url`, `headers` and `oauth`. Substitution uses `{env:NAME}`; `$NAME` is not expanded. [Doc] https://opencode.ai/docs/mcp-servers/
- **Elicitation:** "Servers can ask for input during a call through MCP elicitation." [Doc]
- **Resources:** available through the built-in `list_mcp_resources` and `read_mcp_resource` tools. [Doc] Sampling and notifications are not mentioned.
- **Per-launch config:** the binary contains `OPENCODE_CONFIG`, `OPENCODE_CONFIG_CONTENT` and `OPENCODE_CONFIG_DIR`. [Obs] They are not covered on the MCP page.
- **Runtime MCP management:** `PUT /api/experimental/mcp/{server}`, plus connect and disconnect. [Doc] https://opencode.ai/docs/server/ This is server-wide, not per session. [Asm]
- **Per-session MCP:** ACP `session/new` takes `mcpServers`. Verified by the earlier local spike, not repeated here.
- **Session identity:** the binary string "The current session ID is available in the OPENCODE_SESSION_ID environment variable." [Obs] This looks like the bash tool description. It is also on a sanitized-env list.

### Session control (v2 API, `opencode serve` or the background `opencode service`)
- **Endpoints:** [Doc] https://opencode.ai/docs/server/ (214 operations, OpenAPI 3.1)
  - `POST /api/session` creates a session.
  - `POST /api/session/{id}/prompt` "Returns once the message is queued, not when the agent finishes".
  - `POST /api/session/{id}/interrupt`
  - `POST /api/experimental/session/{id}/wait`
  - `GET /api/session/active`
  - `GET /api/event` is an SSE stream. It is "Volatile by contract… events during disconnection are missed".
- **Event types** include `session.execution.{started,succeeded,failed,interrupted}`, `session.idle` and `session.inbox.{enqueued,delivered,cancelled,delivery.changed}`. [Doc]
- **Inbox delivery modes:** [Obs] binary schema strings
  - `Session.Inbox.Delivery` is `"steer"` or `"queue"`. "steer delivers before the agent's next model call, even mid-work. queue waits until the agent finishes its current work".
  - The prompt field `resume: false` "adds the message to the inbox without starting the agent".
  - `PATCH …/inbox/{id}`: "Steering wakes session execution."
  - This means OpenCode has an **early 'message inserted' receipt** (`session.inbox.delivered`), which ACP lacks.
- **Auth:** pairing codes or a session token, and a server password. Only fragments are documented. [Doc]
- **CLI:** `opencode run --session <id>`, `opencode api <operationId>`, `opencode session list`. [Obs] help.
- **Turn completion:** `session.execution.*` events, `session.idle`, or the `wait` endpoint. [Doc]

### ACP
- Native: `opencode acp`. [Doc] ACP agents page; [Obs] help.

### Push from MCP
- No documented mechanism. The binary contains the `io.modelcontextprotocol/events` constant, probably in its MCP client library. [Obs] It is unknown whether this starts turns. [Asm] The binary also contains `channelsEnabled` description text identical to Claude Code's. [Obs] This is probably a settings-import schema, not support. [Asm]

---

## 4. Pi coding agent (1.10.0, now `earendil-works/pi`, formerly badlogic/pi-mono)

Docs were read from the installed package: `~/.nvm/.../@earendil-works/pi-coding-agent/docs/`. The GitHub path https://github.com/badlogic/pi-mono/blob/main/packages/coding-agent/docs/rpc.md now serves earendil-works/pi.

### MCP client
- **Built in since about 0.99**; earlier versions needed adapters. [Doc] https://pi.dev/docs/latest/mcp; local `docs/mcp.md`
- **Transports:** stdio and streamable HTTP; legacy SSE is not supported.
- **Config:** `~/.pi/agent/mcp.json` and trusted `.pi/mcp.json`. `env` and `headers` support `${VAR}` and `!command`. [Doc] local `docs/mcp.md`
- **Per-launch:** `--agent-dir`, `--no-mcp`, `-e <extension>`. [Obs] help.
- **2026-07-28 behaviour:** "With `2026-07-28` servers, pi answers their requests for the workspace roots, and fails tool calls that ask for other input (elicitation or sampling), which pi does not support. Pi follows their tool list changes on a `subscriptions/listen` stream." [Doc] local `docs/mcp.md`
- **Session identity:** the bash tool receives `PI_SESSION_ID` and `PI_SESSION_FILE`. [Doc] local `docs/environment-variables.md` Passing env to MCP servers is not documented. [Asm]

### Session control
- **RPC mode:** `pi --mode rpc` uses JSONL over stdio. [Doc] local `docs/rpc.md`, `docs/rpc-commands.md`
  - `prompt` while streaming "returns an error" unless `streamingBehavior` is `"steer"` or `"followUp"`.
  - The response's `data.disposition` is `started`, `queued` or `handled`; this works as an acceptance receipt.
  - Separate `steer`, `follow_up`, `abort` and `clear_queue` commands exist, with `set_steering_mode` and `set_follow_up_mode`.
  - Turn completion: `agent_end`, then `agent_settled` ("Wait for `agent_settled` when the client needs to know Pi will not continue automatically").
- **Session flags:** `--session <id>`, `--session-id`, `--continue`, `--fork`. [Obs] help.
- **In-process extensions can wake the agent:** `pi.sendMessage(msg, {deliverAs: "steer"|"followUp"|"nextTurn", triggerTurn: true})`. "If agent is idle, trigger an LLM response immediately." `pi.sendUserMessage()` "starts or queues a turn". [Doc] local `docs/extensions.md`
  - A Pi extension that listens on a kernel socket is therefore a fully supported push driver inside an interactive TUI session.

### ACP
- No native support; the docs do not mention ACP. Use the third-party `pi-acp` adapter. [Doc] https://agentclientprotocol.com/overview/agents

### Push from MCP
- None through MCP: elicitation and sampling are unsupported, and only list changes are followed. [Doc] The extension API is the push path.

---

## 5. Google Antigravity CLI `agy` (1.6.1)

### MCP client
- **Transports:** stdio (`command`, `args`, `env`, `cwd`) and streamable HTTP (`serverUrl`/`url`, `headers`). Legacy SSE is unsupported. [Doc] https://antigravity.google/docs/cli/mcp
- **Config files:**
  - `~/.gemini/config/mcp_config.json` for all projects
  - `<workspace>/.agents/mcp_config.json` per workspace
  - a plugin's `mcp_config.json`
- **CLI:** `agy mcp add -e KEY=v | -H "K: V"`. [Obs] help.
- **Environment substitution:** not documented. Community reports say it does not work. [Doc, community] https://dev.to/gde/configuring-mcp-servers-and-skills-for-antigravity-cli-and-ide-2bh0
- **Per-launch:** `--settings <json|file>` holds "Settings for this session only, never saved". [Obs] help. Whether it can carry MCP servers is unknown. [Asm]
- **Per ACP session:** "editor-configured `stdio` and Streamable HTTP MCP servers" are session-scoped and don't modify `mcp_config.json`. [Doc] https://antigravity.google/docs/ide/extensions/acp/
- **Session identity:** the binary contains `ANTIGRAVITY_CONVERSATION_ID` and `ANTIGRAVITY_ROOT_CONVERSATION_ID`. [Obs] They are not documented.
- **Push features:** notifications, sampling and elicitation are not documented. [Doc: absence]

### Session control
- **ACP:** `agy acp`, ACP protocol v1 over stdio. [Doc] ide/extensions/acp
  - Supports session load, resume, list, fork and close, plus `session/set_model`, `set_mode` and `set_config_option`. `--process-per-session` is available.
  - **"Sending a prompt while a turn runs steers that turn instead of starting a new one."**
  - Resume does not replay history. Sessions from other surfaces are not listed (error -32002).
- **Headless mode:** `agy -p --input-format stream-json --output-format stream-json`. Each NDJSON user line runs a full turn and emits a `result` event; the docs advise waiting for `result` before writing the next line. `--conversation <id>` resumes. [Doc] https://antigravity.google/docs/cli/headless/
- **Shared server:** `agy server start|run` is a shared local CLI server, and `agy agentview` exists. [Obs] help. No documented API lets a third party inject into a conversation that the server owns.
  - One third-party bridge uses an internal language-server call, `SendUserCascadeMessage`, after a one-time `attach`. This is undocumented and fragile. [Doc, third-party] lobehub open-agent-bridge
- **Turn completion:** the ACP `session/prompt` response (ACP standard, [Asm]), or the headless `result` event with status SUCCESS, ERROR or INTERRUPTED. [Doc]

### ACP
- Native `agy acp`. It is not listed on agentclientprotocol.com's agent page, but Zed's registry lists "antigravity-acp". [Doc] https://zed.dev/acp/agent/antigravity-acp

---

## 6. Q4: Can an MCP server make an idle agent start a turn?

### What the MCP spec allows
Sources: https://modelcontextprotocol.io/specification/2026-07-28/changelog and https://modelcontextprotocol.io/extensions/events/overview

- **Core MCP has no "start a turn" primitive.**
  - **Notifications** (`list_changed`, resource updates, progress, logging) are informational. In 2026-07-28 they move to an opt-in `subscriptions/listen` stream, which replaces `resources/subscribe` and the HTTP GET stream.
  - **Sampling** asks the client for one LLM completion. It does not inject into the agent's conversation, and it is **deprecated in 2026-07-28** (SEP-2577).
  - **Elicitation** asks the *user* for input. In 2026-07-28, server-initiated requests are replaced by Multi Round-Trip Requests (`input_required` results), so they only occur *inside* a client-initiated request.
  - 2026-07-28 also removes protocol sessions (`Mcp-Session-Id`). Servers that need per-caller state must mint handles and pass them as tool arguments. **This matters for identity: transport-level session binding is gone.** Bind identity with per-process env for stdio or per-config headers for HTTP.
- **Events extension `io.modelcontextprotocol/events` (SEP-3415).** Status: "Beta, destination not yet stated".
  - Servers advertise event types. Clients subscribe by poll, push (`events/stream`) or webhook.
  - "The client SDK chooses the mode and runs the loop. The model sees only the events that arrive."
  - Whether an event starts a turn is **host policy**, not protocol.

### What each client actually does

| Harness | Push into an idle session via MCP | Non-MCP wake path |
|---|---|---|
| Claude Code | **Yes**, through the `claude/channel` experimental capability (research preview: interactive only, dev flag for custom servers, ignored in `-p` and SDK, stdio only). **Yes**, through MCP Events (public beta, v2.1.345 or later, interactive, Pro/Max/Ultra, env flag, user-approved subscription, 20-response cap). [Doc] | Cross-session inbox socket: starts a turn when idle, works in `-p` and `--bg`, subject to `crossSessionInbound`. [Doc] SDK streaming input. [Doc] |
| Codex | No evidence. `mcpServer/event/stream/*` exists in the app-server schema. [Obs] | app-server `turn/start`, `turn/steer` and `thread/queue/*`; `codex queue --resume`. [Doc]/[Obs] |
| OpenCode | No evidence. The events constant is in the binary. [Obs] | v2 HTTP `session.prompt` with `delivery: steer|queue`, and ACP. [Doc]/[Obs] |
| Pi | No: elicitation and sampling are unsupported, and only list changes are followed. [Doc] | RPC `prompt/steer/follow_up`; extension `pi.sendMessage({triggerTurn:true})`. [Doc] |
| Antigravity | No evidence. [Doc: absence] | ACP (a prompt while busy steers); headless stream-json. [Doc] |

**Conclusion.** Agents can portably send and pull through MCP, but waking an idle agent needs a harness-specific path. Only Claude Code wakes from MCP, and only in interactive sessions behind preview gates.

---

## 7. Q5: Google A2A

Source: https://a2a-protocol.org/latest/specification/ (latest released 1.0.0; A2A joined the Agentic AI Foundation per a blog post dated 2026-08-27)

- **Model:**
  - An Agent Card declares identity, skills, endpoint and `securitySchemes` (API key, HTTP, OAuth2, OIDC, mTLS).
  - A Task has states: submitted, working, input-required, auth-required, completed, failed, canceled, rejected.
  - Messages are made of Parts, outputs are Artifacts, and `contextId` groups related tasks.
- **Bindings and delivery:** JSON-RPC, gRPC and HTTP+JSON. Streaming uses SSE. Push notifications are server→client HTTP POSTs to a webhook the client registers, with token or auth info.
- **Design intent:** "independent, potentially opaque" agents that collaborate without sharing internal state. No local or IPC transport is described. [Doc]
- **Verdict:** **not a fit for the agent-facing surface.** None of the five harnesses was found to act as an A2A client from inside a session. [Asm: no evidence found]
  - A2A addresses an *agent service* endpoint, not a session inside a coding harness. Its push notifications go to a client webhook, not into a model's context.
  - It is a reasonable candidate for a later **kernel↔kernel or cross-device federation** transport. Its task and `contextId` model maps to kernel conversations, and Agent Cards map to member/capability advertisement.

---

## 8. Q6: Prior art (shared mailbox or bus across harnesses)

| System | Identity | Push/pull | Weaknesses (stated or evident) |
|---|---|---|---|
| **MCP Agent Mail** (Python, deprecated) → **mcp_agent_mail_rust** https://github.com/Dicklesworthstone/mcp_agent_mail, https://github.com/Dicklesworthstone/mcp_agent_mail_rust | Memorable names (GreenCastle) per `project_key` (an absolute path). Per-agent registration tokens. Optional `MESSAGING_SESSION_IDENTITY` binds the identity to the MCP session (in memory, 24 h idle). Server auth uses a bearer token or JWT. | **Pull.** Agents call `fetch_inbox` or `am check-inbox`; durable event cursors exist for monitors. No wake. | "This does not authenticate the model, provider or OS process". Leases are advisory. One server per mailbox. Sessions are lost on restart. It depends on agents remembering to poll. |
| **open-agent-bridge** (fork of kevinArgueta96's) https://lobehub.com/mcp/ds0chic-open-agent-bridge-omp | A namespace (`--identity`) acts as a hard wall. No authentication. The registry is in memory. | **Push per harness:**<br>• Claude Code: inbox socket (≥2.1.224)<br>• Codex: app-server `turn/start` to the live thread (≥0.162)<br>• OpenCode 2.x: plugin plus host socket<br>• OMP: extension<br>• agy: undocumented `SendUserCascadeMessage`<br>Fallback: a pull `channel_inbox` tool. | Local only, no auth. `displayed_to_client` ≠ read by the model. Codex push only reaches the newest TUI. Labelled "Unvalidated". |
| **agent-comms** (ExaDev) https://cdn.jsdelivr.net/gh/ExaDev/agent-comms@main/README.md | ECDSA P-256 key per harness/directory slot; peer ID is the SHA-256 of the public key. Trust per device, principal or machine. | **Push:** pi (`deliverAs`).<br>**Hybrid:** Claude Code (pending file drained by hooks; a Stop hook with `asyncRewake` wakes idle sessions).<br>**Drain:** MCP, Codex, OpenCode (messages piggyback on tool responses).<br>Receipts: delivered, read, refused, dropped, expired. | The Claude Code wake depends on version: it stops after 8 consecutive wakes (≥2.1.333). Plain HTTP on the LAN. Proofs cannot be revoked. Mesh state is in memory. v1 and v2 identities are incompatible. |
| **harness-summit**, **Agent Intercom** (search snippets only, unverified) | Files under `~/.harness-summit`. | Per-harness wake: signal file for Claude, pi and OMP; `codex queue` for Codex; `opencode api session.prompt` for OpenCode. Intercom: "plain Codex MCP sessions do not receive … unsolicited visible turns". | Not reviewed in depth. |
| **Claude Flow / Ruflo** https://github.com/ruvnet/ruflo | MCP server; shared memory (SQLite/vector) and a router or swarm abstraction. | Coordination through shared memory and tools. No documented agent-to-agent message protocol was found. | Centred on Claude Code; Codex works through an adapter package. Not a mailbox. |

**Common lessons:**
1. Every working cross-harness system splits the job into **send and pull over MCP** plus a **per-harness wake adapter**.
2. Identity is the weak point everywhere. Names are sender-asserted, and at best a token is per agent. None binds identity to the harness's own session evidence, except Claude Code's `verifiedPeerPid`, which identifies only the process.
3. Wake receipts mean "handed to the runtime", not "read by the model". The best early signals are OpenCode's `session.inbox.delivered`, Pi's `disposition`, Codex's `thread/queue/changed` and `turn/started`, and Claude's `--replay-user-messages` or `user_message_uuids`.

---

## 9. Gaps: where no evidence was found
- Whether Claude Code exports `CLAUDE_CODE_SESSION_ID` or `CLAUDE_CODE_MESSAGING_SOCKET` to **MCP stdio server** processes. The docs say only Bash and hooks receive them.
- The wire format for posting to Claude Code's inbox socket from a non-Claude process (only the auth line is documented). If the kernel adopts it, a local spike is needed.
- Codex `thread/queue/*` semantics, including whether queued items start automatically after the turn ends. The methods exist only in the schema.
- Whether `CODEX_THREAD_ID` reaches MCP servers or shell tools.
- OpenCode server auth details, and whether the `OPENCODE_CONFIG_CONTENT` MCP override is per process.
- Antigravity: environment substitution in `mcp_config.json`, whether `--settings` can define MCP servers, and any supported API for injecting into a conversation owned by `agy server`.
- A2A client support inside any of the five harnesses.
