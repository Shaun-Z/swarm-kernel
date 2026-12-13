# P3-16 D2-1 verification plan — Paseo adapters for messages, `archive` and `cleanup`

Status: **plan only** (2026-12-12), written before seeing code, per Lead #2851,
Lead #2850, and `kernel/docs/phase3-activation.md` §3–§4 (`e99b9c7`). Covers
`server/primary/paseo-adapter.ts` and its fake-Paseo unit tests. Nothing in
production calls the adapters in D2-1; `primaryActivationEnabled` remains
`false`.

## 0. Scope & invariants

D2-1 implements the Paseo-facing boundary for Stage 1 of kernel-primary:

- **Message adapter (`NativeMessageAdapter`):** `verify(command)` and
  `send(command)` (`server/primary/message-executor.ts:21`), backed by Paseo
  `agents.ref(id)` (`refresh`, `queue.list`, `timeline.refetch`, `send`).
- **Intent adapter (`NativeIntentAdapter`):** `verify(command)`,
  `execute(command)`, and `lookup(requestKey)` (`server/primary/intent-executor.ts:54`)
  for **`archive`** and **`cleanup`** only; all other intent kinds (`create`,
  `reset`, `rebind`, `publish`, `workspace`) refuse without side effects.
- **Target, occupancy & Feed evidence reads:** `target(intent)` reading the
  **current** policy revision; occupancy snapshot mapping (`running`,
  `awaiting_permission`, `initializing`, `idle`) for `driver.occupancy`; and
  read-only Feed/queue/timeline evidence lookup for `delivery_id`.
- **Hard invariants:**
  1. `handed_off` / `done` only with affirmative proof; **every throw counts as
     unknown until a read proves otherwise**; error strings are never trusted;
     an uncertain message is **never** sent again.
  2. `verify` runs directly before `send` and rejects archived sessions, wrong
     labels/workspace, wrong provider, and full queues (`>= 100`,
     `MAX_AGENT_QUEUE_DEPTH`) so nothing is sent.
  3. `archive` and `cleanup` **never** archive a session bound to any current
     member session.
  4. `idempotent_deliver` and `idempotent_lifecycle` remain **undeclared**.
  5. Server code never imports `@getpaseo/client` (even `import type`); no new
     npm packages; `requirements.paseo` unchanged; no production caller yet.

## 1. Fake Paseo API test matrix (independent cases)

All unit tests inject a deterministic fake Paseo API (`agents.ref(id)` with
programmable `refresh`, `send`, `queue.list`, `timeline.refetch`, `archive`,
and fake binding/workspace state), fake clocks/timers where needed (no fixed
`sleep`), and no real kernel or daemon. Matching Check A's daemon behaviour,
the fake `queue.list()` rejects on archived or unknown sessions rather than
returning `{ items: [] }`, and `timeline.refetch()` rejects on unknown ones.

### 1.1 `NativeMessageAdapter` (`verify` & `send`)

1. **Happy path (`verify` true → `send` resolves):** `verify` observes live,
   unarchived session with matching `TEAM_LABEL`, `MEMBER_LABEL`,
   `workspaceId`, expected binding/agent ID, matching `provider`, and queue
   length `< 100` (`99` allowed); `send` calls `ref.send(envelope,
   { sourceAgentId, activeTurnBehavior: "queue", messageId: delivery_id })`
   once and returns `{ kind: "handed_off", evidence }`.
2. **Precondition rejections in `verify` (nothing sent):** assert `verify`
   returns `false` (and `send` is never called) for each case independently:
   - session missing (`refresh()` returns `null`) or `archivedAt !== null`
     (refused as `session_archived` / `verify` false, never looping back to
     the kernel when `queue.list()` rejects on an archived session);
   - **session bound to someone else:** `labels[MEMBER_LABEL]` names a
     different member ID, or `labels[TEAM_LABEL]` / `workspaceId` differs, or
     the agent ID does not match the member's current runtime/expected binding;
   - wrong `provider` (`agent.provider !== recipient.provider`);
   - full queue (`queue.list().items.length === 100`, boundary at `99` vs `100`).
   Also verify that if `refresh()` or `queue.list()` throws for a transient
   daemon error in `verify`, the adapter does not silently return `true`
   (propagates or fails closed so `MessageExecutor` keeps `invoked = false` and
   reports `not_attempted`).
3. **Throw after Paseo took the message — queue proof:** `send` rejects (e.g.
   socket drop / arbitrary error string `"ECONNRESET"`), and `queue.list()`
   contains an entry with `id === command.delivery_id` → adapter returns
   `{ kind: "handed_off", evidence }` without calling `send` a second time.
4. **Throw after Paseo took the message — timeline proof:** `send` rejects,
   `queue.list()` does not contain `delivery_id`, and `timeline.refetch` shows
   `command.delivery_id` (e.g. already dequeued and submitted before the throw)
   → adapter returns `{ kind: "handed_off", evidence }` without resending.
5. **Throw with no proof (neither queue nor timeline shows it):** `send`
   rejects (even with an error message claiming `"not_sent"` or
   `"agent_request_outcome_unknown"` or `"agent_request_key_conflict"`), and
   both `queue.list()` and `timeline.refetch` lack `delivery_id` (including
   providers that drop the ID) → adapter returns `{ kind: "unknown" }`.
   Error text is never treated as proof either way.
6. **Throw where follow-up read also fails or hangs:** `send` rejects and
   `queue.list()` / `timeline.refetch` throws → adapter returns
   `{ kind: "unknown" }` (never throws unhandled or returns `handed_off`).
7. **An answer that never comes:** `send` fails via timeout / aborted promise /
   never-settling transport replaced by an abort/timeout error (using fake timer
   / promise rejection, no real sleep):
   - if `queue.list()` or `timeline.refetch` shows `delivery_id` →
     `handed_off`;
   - if neither shows `delivery_id` (or reads fail/time out) →
     `{ kind: "unknown" }`. `send` is invoked at most once.
8. **Same `delivery_id` twice:**
   - Calling `send` twice with the same `delivery_id` against a fake Paseo
     API that deduplicates by `messageId`: second call either resolves
     (yielding `handed_off` with only 1 queued/delivered item in fake Paseo) or
     rejects with a key-conflict/duplicate error; if the item is in queue or
     timeline, proof returns `handed_off`; if not readable, `{ kind: "unknown" }`
     (and never produces two delivered messages).
   - Verify `MessageExecutor` + adapter never retries `send` when the first
     call returned `unknown` (`outcome_unknown`).
9. **Session archived between `verify` and `send` (residual race):**
   - `verify` returns `true` on a live session; a hook/callback immediately
     sets `archivedAt` on the fake session before `send` executes.
   - Subcase A: `send` resolves (modeling Paseo reopening the archived session)
     → returns `handed_off` (cannot prevent Paseo reopen because plugin API
     lacks `unarchive: false`).
   - Subcase B: `send` throws after archiving (archive cleared the queue, so
     neither `queue.list()` nor `timeline.refetch` has `delivery_id`) →
     returns `{ kind: "unknown" }` (never `refused`).
10. **Envelope & sender identity:** `send` passes `sourceAgentId` of the sender
    and the formatted envelope carrying `delivery_id` / thread / summary / body
    matching `team-messenger.ts`.

### 1.2 `NativeIntentAdapter` (`archive`, `cleanup`, unsupported kinds, `target`)

11. **`archive` happy path & already-archived:**
    - Unarchived, non-current session → `verify` `true`, `execute` calls
      `ref.archive()` once and returns `{ kind: "done", evidence }`.
    - Session already has `archivedAt` set → `execute` returns
      `{ kind: "done", evidence }` (harmless repeat / nothing left).
    - Session no longer exists (`refresh()` returns `null`) → nothing left to
      archive, returns `{ kind: "done", evidence }`.
12. **`archive` throw + fresh read recovery vs unknown:**
    - `archive()` throws, then fresh `refresh()` shows `archivedAt !== null`
      → `{ kind: "done", evidence }`.
    - `archive()` throws and `refresh()` shows `archivedAt === null` (still
      live) → `{ kind: "refused", retryable: true, ... }` (cannot tell /
      recoverable retry) or `{ kind: "unknown" }` if ambiguity prevents retry;
      assert exact contract matches §3 / Lead #2850: when `refresh()` itself
      throws (no readable session after throw), returns `{ kind: "unknown" }`,
      whereas a pre-call or read failure where no archive ran returns
      `{ kind: "refused", retryable: true, ... }`.
13. **Never archive a currently bound session (critical safety rule):**
    - **`archive`** targeting an `agent_id` currently bound to any live/current
      member in the Swarm (same member after rebind/reuse, or **bound to
      someone else**) → final refusal (`verify` returns `false` / `execute`
      returns `{ kind: "refused", retryable: false, ... }`), and
      `ref.archive()` is **never** called.
    - **`cleanup`** finding an object bound to a current session → nothing is
      left to remove, so it reports `{ kind: "done", evidence }` (SPEC §14.7),
      and `ref.archive()` is **never** called.
    - Also test permanent non-archivable refusal (`retryable: false`) for
      `archive` when a precondition guarantees the target can never be archived.
14. **`cleanup` target resolution & rules (D2-1 uses completion receipts only;
    derived agent IDs come in slice 8a):**
    - Completion receipt for `replayKey` names an `agentId` (unarchived, not
      currently bound) → archives it and returns `{ kind: "done", evidence }`.
    - Completion receipt names an `agentId` whose session is already gone
      (`refresh()` returns `null`) or already archived (`archivedAt !== null`)
      → nothing left to remove, returns `{ kind: "done", evidence }`.
    - No completion receipt names a session (pre-rule or unrecorded attempt) →
      the Driver cannot tell, so it returns
      `{ kind: "refused", retryable: true, ... }` and archives nothing (never
      touches unreceipted/unrelated workspace sessions).
15. **`lookup(requestKey)` for `archive` / `cleanup`:**
    - When `outcome_unknown` is set on a prior `archive`/`cleanup`, `lookup`
      never calls `archive()`; returns `completed` (`done`) only with positive
      `archivedAt` proof, or `unknown` when ambiguous (never `not_attempted`
      unless durably proved never dispatched).
16. **Unsupported intent kinds in Stage 1:**
    - `create`, `reset`, `rebind`, `publish`, `workspace` passed to `execute`
      return `{ kind: "refused", retryable: false, ... }` and make **zero**
      mutating Paseo calls (`create`, `archive`, `setOptions`, `reload`, file
      writes); `verify` may return `true` (if `execute` refuses) or `false`.
17. **Changed `policy_revision` in `target(intent)`:**
    - Start with `policy_revision = 1`. Advance current policy revision to
      `2` (modeling Stop All during a hand-back drain). Call `target(intent)`
      again and assert `target.policyRevision === 2` (it reads the live/current
      policy revision, never a stale snapshot cached at drain start).
    - Pair with `IntentExecutor` (`revalidate`): confirm an `archive` intent
      issued by Stop All (`as_of.policy_revision === 2`) passes `isCurrent` and
      `revalidate` with the updated `target`, whereas a stale revision `1`
      would fail with `intent_stale`.

### 1.3 Occupancy & Feed evidence reads

18. **Occupancy read:**
    - Maps active Swarm member sessions cleanly to `driver.occupancy` items:
      `status: "running"` → `"running"`, `attentionReason: "permission"` →
      `"awaiting_permission"`, `status: "initializing"` → `"initializing"`,
      otherwise `"idle"`.
    - Reports an **archived (`archivedAt !== null`) or missing
      (`refresh()` returns `null`)** session of a bound member as `"idle"`
      (because the kernel keeps the last reported occupancy of omitted sessions,
      which would otherwise hold a provider slot forever).
    - Excludes non-Swarm sessions and unbound sessions; only emits sessions
      with valid `{ session_id, epoch }` bindings.
    - When a session **cannot be read** (e.g. `refresh()` throws / daemon
      read error), does **not** report that session as `"idle"` (never frees a
      provider slot on a read failure).
19. **Feed evidence read (`findDelivery`):**
    - Reads `queue.list()` and `timeline.refetch(...)` without mutating state.
    - Confirms `delivery_id` presence in queue vs timeline; ignores unrelated
      IDs or malformed timeline entries; throws `delivery_unreadable` when
      Paseo fails to answer (never silently treating an unreadable queue/read
      as "not found"). The only exceptions are an archived session, whose queue
      the archive cleared and whose timeline still has to be read, and a session
      that is gone.

### 1.4 Static & isolation checks

20. **No production caller & no boundary violations:**
    - Grep/static check: nothing outside `tests/` imports `paseo-adapter.ts` in
      D2-1; `primaryActivationEnabled` remains `false`.
    - No `@getpaseo/client` import in `server/` (`paseo-adapter.ts` uses
      `PluginHandlerContext["paseo"]` types only).
    - No new dependencies in `package.json`; `paseo-plugin.json`
      `requirements.paseo` unchanged.
    - `idempotent_deliver` and `idempotent_lifecycle` are not added anywhere.
    - Existing plugin suite passes with zero behaviour change for Paseo Swarms.

## 2. Plugin mutations (to add once D2-1 lands)

| Mutation | Intent | Detector |
| --- | --- | --- |
| `d21_trust_error_text` | Treat a specific error string on `send` throw as `refused` without reading queue/timeline | `tests/primary/paseo-adapter.test.ts` (throw-without-proof case) |
| `d21_skip_queue_proof` | Skip `queue.list()` check after `send` throw | `tests/primary/paseo-adapter.test.ts` (throw-after-enqueue case) |
| `d21_skip_timeline_proof` | Skip `timeline.refetch` check after `send` throw | `tests/primary/paseo-adapter.test.ts` (throw-after-dequeue case) |
| `d21_skip_verify_bound` | Skip label / bound-member check in `verify` | `tests/primary/paseo-adapter.test.ts` (session bound to someone else) |
| `d21_archive_current` | Allow `archive` / `cleanup` on a session bound to a current member | `tests/primary/paseo-adapter.test.ts` (current-binding refusal case) |
| `d21_stale_policy_rev` | Cache initial `policyRevision` instead of reading current revision in `target` | `tests/primary/paseo-adapter.test.ts` (Stop All policy revision bump case) |

## 3. Deferred to development daemon Check A (human consent required)

The fake Paseo API tests prove adapter logic against our model of Paseo
0.19.0–0.21.0, not live daemon behaviour. Only Check A on `~/.paseo-dev` (with
human consent) can prove:

1. Which real providers retain `messageId` in `timeline.refetch` after dequeue;
2. `queue.list()` and receipt deduplication across a real daemon restart with a
   queued message (`idempotent_deliver` stays undeclared until proven);
3. Real behaviour of `send` racing `archive()` (whether Paseo reopens or
   rejects, and whether the queue clears);
4. `archive()` idempotency and error behaviour on real provider sessions.

## 4. Acceptance

- All 20 fake-API / static cases pass under `npx vitest run tests/primary/paseo-adapter.test.ts`.
- `npm run typecheck` and `npm test` pass with no production behaviour change.
- Zero `@getpaseo/client` imports in `server/`, zero new npm dependencies,
  `requirements.paseo` untouched, `idempotent_deliver` / `idempotent_lifecycle`
  undeclared, and Check A gap list delivered.
