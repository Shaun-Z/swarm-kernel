# Proposed domain terms for `.forge/CONTEXT.md`

Status: accepted by the human on 2026-12-09 and added to `.forge/CONTEXT.md` in Korean (section "통신 커널"). This English text is the source the Korean entries were written from; `.forge/CONTEXT.md` is authoritative. Existing terms (Project, Workspace, Role, Orchestrator, Role session, Swarm definition, Swarm member) are not redefined.

The definitions follow ADRs 261208-034149 to 261208-034153 and `kernel/protocol/SPEC.md`.

**Kernel**:
The swarm communication kernel: one per-user daemon per kernel home that owns identity, authorization, routing, delivery state and the ledger for swarm messages. It runs without Paseo.
_Avoid_: broker, bus, server (alone), daemon (alone, because Paseo also has one)

**Kernel home**:
The owner-only directory that holds one kernel instance's database, discovery file, keys and socket. One kernel home means one kernel instance; the development and production Paseo daemons use different kernel homes.
_Avoid_: data dir, state dir (these already mean the swarm's `PASEO_TEAM_STATE_DIR`)

**Node**:
One device running one kernel, identified by a `node_id`. Agents and the Project may be on different nodes.
_Avoid_: host (Paseo uses it for an agent host), machine, peer

**Address**:
The logical location of a message endpoint: `{swarm_id, member_id}`. It never contains a path, a hostname or a native agent ID.
_Avoid_: agent ID, endpoint (used for the kernel's IPC endpoint)

**Session (kernel)**:
A swarm member's bound Role session as the kernel knows it: a `session_id` with an epoch. Binding a member again raises the epoch and revokes the previous one. Messages are addressed to members, not sessions.
_Avoid_: agent, connection

**Driver**:
The component that hands a leased delivery to an agent harness and reports the outcome to the kernel. In phases 1 to 3 the Paseo plugin is the driver; later drivers may use MCP or ACP.
_Avoid_: adapter, transport (the transport carries kernel protocol frames, not messages to agents)

**Operator**:
The human who operates a swarm, as a kernel principal. Only the operator commits policy, registers swarms and resolves uncertain deliveries.
_Avoid_: admin, user (alone), Orchestrator (a member, not a human)

**Policy snapshot**:
The versioned copy of a swarm's members, Roles, grants and concurrency limits that the kernel holds and enforces. It changes only when the operator commits it (Apply); the Swarm definition file in the checkout is its source, not its authority.
_Avoid_: config, roster

**Ledger**:
The kernel's durable, append-only record of admitted messages and their delivery events. It replaces `feed.jsonl` as the source of truth once a swarm is kernel-primary.
_Avoid_: feed (the feed is the UI projection), log

**Delivery**:
One message's passage to its recipient, with a stable `delivery_id` and a state (`admitted`, `queued`, `dispatching`, `handed_off`, `uncertain`, `failed`, `expired`). `handed_off` means the harness accepted the message, not that the model read it.
_Avoid_: send (the request), receipt

**Lease**:
The kernel's time-limited grant of one delivery to one driver, identified by `(delivery_id, lease_epoch)`. Reports for an old or closed lease are refused.
_Avoid_: lock, claim

**Mode (kernel)**:
How much of a swarm's communication the kernel owns: `off` (Paseo's native path, the default), `shadow`, `kernel-primary`, `kernel-only`. Only the human changes it, per swarm.
_Avoid_: feature flag, toggle
