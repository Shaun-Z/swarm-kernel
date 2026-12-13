# P3-16 D2-4 verification plan — messages, Feed, status, and Stage 1 refusals

Status: **plan only** (2026-12-13, updated `#3032`), written from the specification
before reading `/tmp/d24.patch`, against `kernel/docs/phase3-activation.md` §2, §4
(`D2-4`, "Sessions opened before the switch"), and §8; `ADR 261212-193000` §1;
`ADR 261209-140000` §1, §6.5, §8; `SPEC.md` §7, §14.11, and §14.12; and Lead's
rulings in `#3026` and `#3032`.

## 0. Scope & security invariants

Covers `server/team-messenger.ts`, `server/team-environment.ts`,
`server/swarm-spawn.ts` (refusals), `server/research-team.ts` (Feed & status
reads), `server/model-guide.ts`, `shared/messages.ts`, and tool registration in
`index.server.ts`. No Swarm may be switched while `primaryActivationEnabled` is
`false`; when a Swarm is governed by the kernel (`kernel_primary` / primary
fence):

1. **Bound session proof (`#3026`).** `team_send_message` admits a message ONLY
   when the caller's session is the **currently bound** session for that member
   in the kernel/runtime scope. Unbound sessions, stale sessions superseded by a
   Reset/handoff, or forged Paseo labels (`TEAM_LABEL`, `MEMBER_LABEL`,
   `GENERATED_LABEL`) are refused before submitting to the kernel.
2. **Lost-answer rule (`#3026`, `#3032`, SPEC §7.1).** If the reply to
   `message.send` is lost (timeout, socket drop, client transport failure after
   dispatch, or `internal` ambiguity), the tool **never** answers `"not sent"`
   or `"was not delivered"`, **never** falls back to Paseo, and **never**
   resends with a new `idempotency_key`. Moreover, because the kernel checks
   session, grants, and an open switch before looking up `idempotency_key`, any
   **refusal arriving after a lost answer** (`forbidden`, `not_live`,
   `not_found`, `conflict/transition_in_progress`, etc.) MUST still map to `"may
   have it"` (`outcome_unknown`), never `"not sent"`. Only explicit refusals with
   no prior unanswered request for that message may say `"not sent"`.
3. **Zero Paseo fallback (`#3026`).** Kernel unavailability, `primary_unavailable`,
   protocol errors, timeouts, or refusals **never** fall back to `agents.ref.send`,
   new writes to `feed.jsonl`, or native `provider-queue` delivery.
4. **No agent Feed tool (`#3026`, SPEC §14.11).** No agent-callable tool
   registered by the plugin returns the Feed or exposes Operator `message.list`.
5. **Feed & status through kernel; explicit outage (`#3026`, `#3032`, SPEC §14.11).**
   - Operator `research.feed` reads the pre-switch native ledger (`feed.jsonl`)
     as history, followed by the kernel's messages via Operator `message.list`
     (token-only, no `viewer`, paginated across `next_cursor`). Reading the Feed
     of a switched Swarm **must not**: (a) let a native row stand in for a
     missing kernel answer, (b) wake the native outbox queue (`wakeTeamQueue`),
     (c) append new rows to `feed.jsonl` while the kernel is in charge, or (d)
     hide a kernel outage (keeps last confirmed kernel messages of this process
     with `kernel: { state: "unavailable" }`, while native history remains
     readable).
   - `research.read` concurrency/status reads `swarm.status` and **never** falls
     back to the native `provider-queue` outbox; during an outage it explicitly
     reports `kernel: { state: "unavailable" }` and `concurrencyStatus.available: false`.
6. **Pre-switch closures, open hook, and Stage 1 refusals (`#3032`).** Authority
   is checked on **every tool call**, never cached at session open. At open on a
   protected Swarm, `teamMessengerPrompt` drops the `send_agent_prompt` fallback
   sentence, omits `SPAWN_GUIDANCE` and the `swarm_propose_model_guide` reminder,
   and appends `KERNEL_MESSAGING_PROMPT` without changing `memberPrompt` or the
   config fingerprint. Stage 1 un-migrated actions (`swarm_spawn_member`,
   model guide tools & review RPC, Apply, Reset, concurrency settings, Restore,
   Reconnect) refuse with `HAND_BACK_FIRST` (`"To do this, hand the swarm back
   to Paseo first."`).

## 1. Test cases

### 1.1 `team_send_message` on a switched Swarm (`team-messenger.ts`)

1. **Happy path through kernel:** valid bound sender calls `team_send_message`
   with `toMemberId`, `threadId`, optional `threadTitle` / `replyTo` / `tag`,
   `summary`, `body` → plugin calls kernel `message.send` with a fresh
   `idempotency_key`, returns accepted text with kernel `seq` / `message_id`,
   never calls Paseo `agents.ref(id).send(...)`, and never appends to
   `feed.jsonl` or `provider-queue`.
2. **First-attempt kernel admission denials (no prior lost answer):**
   - ungranted recipient → kernel `forbidden` → tool error (`isError: true`,
     states `"not sent"`), no Paseo fallback;
   - unknown `toMemberId` or un-visible `replyTo` (`#N`) → `not_found`;
     self-target → `invalid_params` (visibility enforced by kernel, never
     `feed.jsonl`);
   - queue limit reached (`busy` with `retry_after_ms`) → tool error without
     falling back to Paseo.
3. **Critical — lost answer & subsequent refusal after dispatch (`#3026`, `#3032`):**
   - `message.send` is dispatched, then the answer is lost (`socket closed`, RPC
     timeout, post-send transport error, or `internal`), and retries on the
     same `idempotency_key` fail or time out before confirmation:
     - returned tool text (`isError: true`) does **not** match `/not sent/i` or
       `/was not delivered/i` and does **not** falsely claim confirmed delivery;
     - `agents.ref.send` and `feed.jsonl` are **not** called;
     - retries use the **same** `idempotency_key`, never a fresh key.
   - **Refusal after a lost answer (`#3032`):** `message.send` loses its answer
     first, and the retry on the same `idempotency_key` receives `forbidden`
     (`not_live` or grant denial), `not_found`, or
     `conflict/transition_in_progress` → tool **must** report `"may have it"`
     (`outcome_unknown`, never `"not sent"`). Compare with the same refusal when
     **no** prior attempt lost its answer (reports `"not sent"`).
4. **Pre-dispatch unavailability:** kernel connection cannot be opened or fails
   before `message.send` is dispatched (`primary_unavailable` /
   `kernel_unavailable`) → refused cleanly without calling Paseo `send` or
   appending `feed.jsonl`.
5. **Critical — bound session check (`#3026`):**
   - Session with matching `TEAM_LABEL`, `MEMBER_LABEL`, and `GENERATED_LABEL`,
     but **not** in the current kernel/runtime binding set → refused (`isError`),
     `message.send` is **never** called.
   - Stale session replaced by Reset / handoff (old `agentId` still present with
     stale labels) → refused (`isError`), `message.send` is **never** called.
   - Caller session bound to Member A attempts to invoke Member B's tool closure
     (or wrong Workspace/Project) → refused (`isError`), `message.send` is
     **never** called.
6. **Role / grant edits & closures opened before the switch (`#3032`):**
   - Capture `team_send_message` tool closure while Swarm is `native`, then switch
     the Swarm to `kernel_primary` (with primary fence) and invoke that closure:
     it checks authority on the call, does **not** call Paseo `send` or append
     `feed.jsonl`, and routes through the kernel (or refuses cleanly if unbound /
     kernel denied / unavailable).
   - Same closure test for pre-switch `swarm_spawn_member`, `swarm_model_guide`,
     and `swarm_propose_model_guide` closures → after switch, each refuses with
     `HAND_BACK_FIRST` without spawning or reading/writing `models.yaml`.

### 1.2 Open hook & prompt invariance (`team-environment.ts`)

7. **Protected open hook wording & fingerprint stability (`#3032`):** when the
   Swarm is protected (`primary_fence` / `control_unavailable`),
   `teamSessionEnvironment`:
   - omits the `Fall back to send_agent_prompt...` sentence;
   - omits `SPAWN_GUIDANCE` **and** omits the `"Use swarm_propose_model_guide
     to propose sourced Project model guide additions..."` prompt reminder even
     if the Role has `swarm.spawn` / `swarm.propose`;
   - appends `KERNEL_MESSAGING_PROMPT`;
   - leaves `memberPrompt` and the config fingerprint (`CONFIG_LABEL`) unchanged
     so Apply detects no spurious prompt drift.
8. **Hand-back & activation-off behaviour (`#3032`):**
   - After hand-back removes protection, the open hook restores normal native
     instructions (`Fall back to send_agent_prompt...`) and drops
     `KERNEL_MESSAGING_PROMPT`.
   - With `primaryActivationEnabled === false`: Swarms that are **not**
     protected behave identically to today; a **protected** Swarm already refuses
     native sends today and also receives the `KERNEL_MESSAGING_PROMPT` /
     no-fallback text at session open.

### 1.3 Feed, status, and zero agent Feed tool (`research-team.ts`, `index.server.ts`)

9. **Operator Feed (`research.feed`) through kernel + native history (`#3032`):**
   - Reads pre-switch native history (`feed.jsonl`) followed by the kernel's
     messages via Operator `message.list` (token-only, **never** passes
     `viewer`, paginates across `next_cursor`) in ascending `seq` order.
   - While switched: does **not** wake `wakeTeamQueue`, writes **zero** new
     entries to `feed.jsonl`, emits zero shadow observations, and does **not**
     allow a native row to substitute for a missing kernel message.
10. **Status (`research.read`) through kernel:**
    - Calls `swarm.status` and maps `kernel: { state: "connected", confirmedAt }`
      plus provider occupancy/queue counts without reading `provider-queue`
      outbox on disk.
11. **Critical — Feed and status during kernel outage (`#3026`, `#3032`):**
    - When the kernel is stopped / unreachable / returns `primary_unavailable`
      or transport error:
      - `research.feed` still includes readable pre-switch native history, keeps
        the last confirmed kernel messages cached by this plugin process, and
        explicitly signals `kernel: { state: "unavailable", confirmedAt? }`
        without waking the native queue;
      - `research.read` status explicitly signals
        `kernel: { state: "unavailable" }` and
        `concurrencyStatus: { available: false, providers: [] }` (never reads
        `provider-queue` outbox counts).
12. **Critical — no agent tool returns the Feed (`#3026`):**
    - Enumerate every tool returned by `teamSessionEnvironment` (configured
      member, Orchestrator, generated member, Steward) and server agent-tool
      registrations across both `native` and `kernel_primary` modes: assert zero
      agent tools return Feed rows or call `readTeamFeed` / `message.list`.

### 1.4 Stage 1 refusals & translations (`model-guide.ts`, `swarm-spawn.ts`, `shared/messages.ts`)

13. **Model guide & spawn Stage 1 refusals (`#3032`):** on a protected Swarm,
    `swarm_model_guide`, `swarm_propose_model_guide`, `swarm_spawn_member`,
    Apply, Reset, concurrency set, Restore, and Reconnect all refuse with a
    message containing `HAND_BACK_FIRST` (`"To do this, hand the swarm back to
    Paseo first."`) and make zero native writes (`models.yaml`, session
    creation, or Paseo calls).
14. **Translation parity (`messages.test.ts`):** all new `concurrency.*`
    outage/failed keys in `shared/messages.ts` exist in `en`, `ko`, `ja`, and
    `zh`.

### 1.5 Real-kernel integration (`SWARM_KERNEL_BIN`, `/dev/shm` root)

15. **Full switched messaging, Feed, status, and outage:** switch a throwaway
    Swarm to `kernel` → send a message via `SwitchedSwarm.send` / Driver loop →
    verify kernel `feed()` delivers `seq` / `replyToSeq` / `deliveryStatus` →
    verify unbound session (`sender_changed`) refuses → stop the kernel daemon
    and verify `feed()` returns `{ live: false }` without losing last confirmed
    messages, then restart kernel and confirm recovery to `{ live: true }`.

## 2. Planned mutations

| Mutation | Intent | Detector |
| --- | --- | --- |
| `d24_refusal_after_lost_answer` | Report error/unsent instead of `outcome_unknown` when a refusal follows a lost `message.send` answer | Refusal-after-lost-answer case 3 |
| `d24_fallback_to_paseo` | Fall back to native `agents.ref.send` or `feed.jsonl` when `fenced && !swarm` | Cases 2, 3, 4 |
| `d24_accept_unbound_session` | Accept any session with matching Paseo labels without verifying kernel binding (`sender.binding?.agentId`) | Unbound / stale session case 5 |
| `d24_skip_closure_recheck` | Cache authority at tool creation instead of checking `nativeFence`/`kernelSide` on each call | Pre-switch closure case 6 |
| `d24_feed_wake_or_hide_outage` | Wake native outbox during switched `readTeamFeed` or return `kernel.state: "connected"` during outage | Feed & outage cases 9, 11 |
| `d24_status_outbox_or_hide_outage` | Read `provider-queue` outbox on kernel Swarm or return `kernel.state: "connected"` when `swarm.status` fails | Status & outage cases 10, 11 |
| `d24_keep_native_fallback_or_guide_prompt` | Keep `send_agent_prompt` fallback or `swarm_propose_model_guide` reminder when protected | Open hook case 7 |
| `d24_managed_missing_handback_hint` | Skip `guideFence` on `model-guide.ts` or omit `HAND_BACK_FIRST` on protected tools | Stage 1 refusal cases 6, 13 |

## 3. Acceptance

- All 15 cases (unit + real-kernel) pass (`npx vitest run`, `npm run typecheck`,
  `npm test` with `primaryActivationEnabled: false` default parity).
- All 8 planned mutations are `CAUGHT`.
- Zero agent tools return the Feed; existing non-protected Swarms behave identically.
