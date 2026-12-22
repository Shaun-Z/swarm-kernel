# P3-1 disposable ACP SessionDriver spike

**Verified:** A standalone client delivered a prompt through OpenCode ACP,
woke an idle session, handled a permission request, cancelled a turn, and
loaded the saved session from a fresh process. It also supplied a working
MCP tool. Paseo dev listed the external session as an **import candidate**
without adding it to the agent list. This supports a future OpenCode driver
prototype. Phase 3 keeps the Paseo plugin as the driver.
[SessionDriver ADR](https://github.com/Shaun-Z/paseo-agent-swarm/blob/main/.forge/adr/261208-034152-kernel-session-driver-project-and-operations.md)

**Evidence labels.** Verified means observed on this host. Assumed means a
mapping inferred from the protocol, upstream documentation or installed
source. Unknown means the spike did not verify the behavior.

## 1. Standalone delivery and capability mapping

**Verified** on Linux aarch64, Node v26.14.0 and OpenCode 2.4.6. A disposable
Node process spawned `opencode acp` and exchanged newline-delimited JSON-RPC
over stdio. It selected `deepseek/deepseek-flash`, the cheaper option in
the host's authenticated DeepSeek model list. OpenCode reused its existing
provider login. The driver used a temporary working directory with no Swarm
configuration, no Paseo SDK and no daemon connection. Five
`session/prompt` requests were sent in total, including one rejected while
busy and one cancelled shortly after submission.
[DeepSeek pricing](https://api-docs.deepseek.com/quick_start/pricing/)

| SessionDriver surface | ACP 1 evidence and proposed mapping |
| --- | --- |
| `handed_off` | **Verified:** The first `session/prompt` streamed an attributable `agent_message_chunk` and completed with `end_turn`. **Assumed mapping:** report handoff on positive evidence tied to the one outstanding turn. A plain stdin write gives no evidence of acceptance, and a broken connection after that write can leave delivery `uncertain`. |
| `ack` | **Verified:** the prompt response arrived at turn completion. **Assumed mapping:** it confirms a successfully completed turn after the fact. ACP 1 provides no separate early insertion receipt. A long turn or permission wait can outlive a kernel lease before the driver gets that response. |
| `consumed` | **Unknown:** no per-envelope read receipt. A turn response and later history replay do not establish a general model-read guarantee. Leave this capability off. |
| Occupancy | **Verified signals:** `session/new` and `session/load` have correlated results. Prompt progress, an unanswered foreground `session/request_permission`, and the final `stopReason` were visible. **Assumed mapping:** initializing until setup completes, active prompt as running, blocked foreground permission as awaiting permission, and idle after the turn ends. Connection loss makes occupancy unknown until reconciled. |
| Lifecycle | **Verified:** `session/new`, `session/load` with replay, completed turns, and `session/delete`. **Assumed mapping:** record open/turn/end from those correlated events. A kernel reset, archive or replacement still needs durable intent identity, a fenced binding and recovery rules. The advertised `session/close` capability was not exercised. |
| `idempotent_deliver` | **Unknown for the adapter, absent from the ACP 1 prompt contract:** the JSON-RPC ID correlates the response on a connection. It supplies no durable duplicate protection across retries. History replay did not carry a kernel `delivery_id`. Leave this capability off and avoid blind retries after an ambiguous send. |
| `withdraw` | **Verified:** the `session/cancel` notification caused the active prompt to complete with `cancelled`. **Assumed mapping:** expose this as a foreground interrupt. Leave message withdrawal off because it neither targets one `delivery_id` nor guarantees removal of an inserted message. An unsent entry held by the kernel can still be removed there. |

[ACP 1 prompt turn](https://agentclientprotocol.com/protocol/v1/prompt-turn) ·
[Kernel wire and lease rules](../../protocol/SPEC.md#7-methods-01)

**Assumed from ACP 2 documentation:** ACP 2 separates insertion (successful
`session/prompt` response with `messageId`) from foreground state and
completion (`state_update`). It also defines an optional prompt
`idempotencyKey` with a retention boundary. It is a better candidate for
a prompt acceptance receipt and replay control. **Unknown:** support for
those semantics on the adapters and versions installed here. Both tested
adapters negotiated ACP 1. A future driver still needs to test
duplicate suppression across app and host restarts before advertising a
kernel guarantee.
[ACP 2 migration](https://agentclientprotocol.com/protocol/v2/migration#the-new-prompt-lifecycle)

## 2. Idle wake and concurrent prompt

**Verified:** After the first turn ended, a second prompt to the **same**
session immediately produced model and tool progress. It reached a permission
wait and was intentionally denied. A third prompt sent while that permission
was pending returned JSON-RPC `-32603` with a busy-class message in about
2 ms. The code is a generic internal-error code, so only the adapter-specific
busy condition is evidence of refusal. A fourth prompt was cancelled via
ACP. The fifth used a fresh process to `session/load` the same handle,
observed replay of the first turn, then completed with the MCP fixture
result.

**Assumed design implication:** keep one active prompt per tested OpenCode
session and let the kernel hold the waiting deliveries. The present lease
rule assumes Paseo can queue a delivery to a running recipient. A driver
with this ACP 1 behavior needs a way to declare the recipient ineligible
until idle or a durable driver queue explicitly integrated with lease
reconciliation. Do not turn busy into lease churn, and do not report
accepted solely because the driver has written to stdio. **Unknown:**
overlap behavior outside the tested permission-held OpenCode turn and
other adapters.

Redacted trace from the five requests (session handles and tool inputs
omitted):

```text
session/new                                  → session ready
session/prompt #1  → agent_message_chunk ACP_ONE → end_turn
session/prompt #2  → tool_call → session/request_permission
session/prompt #3 while #2 waits             → -32603, busy
request_permission response: reject_once    → #2 cancelled
session/prompt #4 → session/cancel           → #4 cancelled
new process: session/load                    → prior user and agent updates
session/prompt #5 → fixture MCP tools/call   → ACP_FIXTURE → end_turn
```

## 3. Permissions

**Verified:** OpenCode sent an agent-to-client JSON-RPC
`session/request_permission` on the same stdio connection, with an RPC
ID and options `allow_once`, `allow_always`, and `reject_once`. The
driver could leave it pending and still receive a response to the busy
probe. It returned a selected `reject_once` option against that request
ID. The tool did not execute and the turn ended with `cancelled`.

**Assumed driver contract:** the driver relays the session, tool preview
and available options to the authorized Operator or applies an explicitly
approved deterministic permission policy. It owns request correlation,
timeout, disconnect and cancellation handling. ACP transports the
decision. Kernel delivery authorization and MCP member grants do not
answer native tool permissions.

## 4. Paseo visibility

**Verified read-only** on Paseo 0.19.3, `~/.paseo-dev`,
`127.0.0.1:6768`. `paseo ls --all` returned 26 agents with no fixture
match. `DaemonClient.fetchRecentProviderSessions({ cwd, providers:
["opencode"], limit: 10 })` returned one candidate with the exact external
handle and no provider errors. After standalone `session/delete`, the
same query returned zero candidates and the agent list remained at 26.
This verifies the provider import data path. The app itself was not
opened.

**Verified interface and assumed import behavior:** the installed CLI
advertises `paseo import <id> --provider opencode --cwd <dir>` (with
`--home ~/.paseo-dev` to target dev). The installed
`@getpaseo/client/dist/daemon-client-core.d.ts` exports
`importAgent({providerId, providerHandleId, cwd, workspaceId?})`. In the
installed server, `agent/import-sessions.js` provisions or selects a
Workspace and imports a managed agent. OpenCode's
`agent/providers/opencode/v2/agent.js` looks up the provider handle and
resumes against its configured store. The CLI command `attach` instead
takes a Paseo agent ID and follows that agent's stream.

**Unknown:** successful import from a different provider data namespace
and effects of importing while the external driver still owns the
session. The read-only constraint precluded executing `importAgent` or
the CLI import. Discovery proves visibility in the import path with the
tested store. It does not attach the raw stdio process to Paseo.

**Assumed UI requirement:** keep existing import for explicit takeover
after the old owner has stopped, where the provider supports it.
Continuous visibility while the kernel driver stays in charge needs
a Paseo external-session registration or view keyed by provider handle
and driver binding, a replay/live event source, and permission and
cancellation requests routed back to the owning driver. A UI-only
registration must preserve one command owner and must not open a second
writer to the same provider session. A storage-isolated driver also needs
an explicit locator or a driver-fed projection.

## 5. Installed providers and tool injection

The installed `acp-agent.js` is Paseo's ACP **client** implementation.
It forwards session MCP descriptors through `session/new` and resume
paths when provider capabilities allow. Plugin aliases for `claude-acp`,
`codex-acp` and `pi-acp` are present in
[provider-icons.ts](../../../shared/provider-icons.ts). A label in that map
does not establish adapter installation. The standalone inventory below
covers the Swarm providers on this host.

| Provider | Standalone ACP on this host | Session MCP evidence |
| --- | --- | --- |
| OpenCode | **Verified:** built-in `opencode acp`, v2.4.6, ACP 1. | **Verified:** a stdio MCP descriptor on `session/new` and `session/load` produced `initialize` and `tools/list`. The model called the injected tool after load. Initialize advertises HTTP support and no SSE. **Assumed isolation:** OpenCode documents registration at the working-directory level for the life of the ACP process, so use a dedicated process for distinct grants or prove isolation before sharing one. |
| Antigravity CLI | **Verified:** `agy acp --disable-telemetry`, v1.5.27, ACP 1 init only. Advertised load/resume/close/list and HTTP MCP. | **Unknown:** whether an injected server is actually reachable by model tool calls and isolated between sessions. No agy session was created. |
| Claude Code | **Verified inventory:** native `claude` exists. Neither `claude-agent-acp` nor `claude-acp` was found on PATH, in the checked npm cache or in Paseo's installed bundle. | **Assumed from upstream:** `claude-agent-acp` supports client MCP, subject to managed settings. **Unknown** on this host. |
| Codex | **Verified inventory:** native `codex` exists, using a separate Codex App Server interface. No standalone `codex-acp` located in the checked paths. | **Assumed from upstream:** the separate adapter can pass client MCP via stdio, HTTP or ACP. **Unknown** on this host. |
| Pi | **Verified inventory:** native `pi` exists and offers its own `--mode rpc`. No `pi-acp` located in the checked paths. | **Unknown** for any prospective selected adapter. Different upstream Pi adapters document forwarding, accepting without wiring, or refusing MCP descriptors. Pin a specific adapter before testing injection. |

[OpenCode ACP](https://opencode.ai/docs/cli/acp/#mcp-servers) ·
[Claude adapter](https://github.com/agentclientprotocol/claude-agent-acp) ·
[Codex adapter](https://github.com/agentclientprotocol/codex-acp) ·
[Pi forwarding example](https://github.com/openma-ai/pi-acp) ·
[Pi refusal example](https://github.com/regadas/pi-acp)

## Recommendation and cost

**Assumed:** prototype a later driver behind the existing SessionDriver
boundary for a single pinned adapter. Delivery without Paseo is feasible.
The work beyond this spike is process supervision, persistent session
identity and fencing, one-owner reconnect/replay, honest lease receipts,
idle-aware queue scheduling, permission UI/policy, and scoped member MCP
credentials. Fail closed when the adapter cannot provide a required
tool or isolation boundary. Test crash/reconnect and long permission
waits against the kernel before switching any production Swarm. For
Paseo UI continuity, test explicit import as a takeover flow and add a
driver-backed external-session view for ongoing kernel ownership.

## Reproduction and cleanup

The disposable scripts and redacted JSONL remain under
`/tmp/p3-1-acp-gIbbT8ZB` (0700) for inspection. The driver and MCP fixture
use Node built-ins. The later visibility check used the repository's
already-installed client SDK and made no mutations.

```sh
# From the scratch directory, recreate work/opencode.json with {"permission":{"bash":"ask"}}.
env -u PASEO_HOME -u PASEO_HOST -u PASEO_AGENT_ID node probe.mjs run opencode acp
env -u PASEO_HOME -u PASEO_HOST -u PASEO_AGENT_ID node probe.mjs resume opencode acp
node probe.mjs init agy acp --disable-telemetry
node visibility.mjs                          # read-only, validates the dev endpoint
node probe.mjs delete opencode acp
node visibility.mjs                          # provider candidate count is now zero
```

**Verified cleanup:** ACP `session/delete` succeeded for the sole fixture
session, the dev import query confirmed its disappearance, the adapter
and MCP child exited, and the disposable working directory and local
handle file were removed. No Paseo agent, Workspace or Project was
created, no packages were installed, and the production daemon was
untouched.

## Lead disposition (2026-12-09)

Accepted as phase-3 ADR input. The Paseo plugin remains the phase-3 driver. An ACP driver stays a later step behind SessionDriver, for one pinned adapter. Before it can replace Paseo delivery for any Swarm, it needs:
- honest lease receipts, because ACP 1 has no early insertion receipt and no durable idempotency;
- idle-aware scheduling, because a busy session refuses an overlapping prompt;
- permission routing;
- isolation per grant boundary;
- a Paseo-side external-session view, or explicit import used as a takeover.
`consumed`, `idempotent_deliver` and per-envelope `withdraw` stay undeclared for ACP 1 adapters.
