# Swarm Kernel Protocol — Specification

- Version: **0.1-draft** (`MAJOR.MINOR` = `0.1`); §13 drafts **0.2** (shadow comparison). Not yet stable: any change before 1.0 may break compatibility, but every change bumps MINOR and updates the vectors.
- Owner: Kernel Lead. Changes go through a QUESTION or CHALLENGE to the Lead first (see `kernel/AGENTS.md`, "Protocol and interfaces").
- Normative sources: ADR 261208-034149 (identity and authorization), 261208-034150 (transport and wire), 261208-034151 (delivery and ledger), 261208-034152 (driver and operations). If this file and an ADR disagree, the ADR wins; report the conflict to the Lead.
- Layout: `SPEC.md` (this file), `schema/` (JSON Schema 2020-12, one file per message family), `vectors/` (conformance vectors; see §10).

The keywords MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119. Sections marked **TBD (owner)** are to be filled by the named owner through a reviewed change. Until then, implementations MUST treat the behaviour as unsupported and reject it.

## 1. Scope of 0.1

Version 0.1 covers a single node with local IPC. It defines:

- framing;
- the handshake and authentication;
- the error model;
- operator policy commit;
- message admission and query;
- the driver lease cycle;
- events.

It reserves, without defining:

- network transport;
- delegated credentials;
- the `consumed` state;
- multi-node identifiers in use;
- Project file services.

## 2. Identifiers

All identifiers are strings on the wire.

| Name | Format | Notes |
|------|--------|-------|
| `node_id` | `node_` + 26 chars Crockford base32 of 128 random bits | Stable across key rotation |
| `project_id`, `swarm_id` | `proj_` / `swarm_` + 26 chars base32 (UUID bits) | Kernel-assigned |
| `member_id` | Team definition member ID, `^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`, case-sensitive. This is the plugin's `TEAM_ID_PATTERN` (`shared/team-storage.ts`, used by `ResearchIdSchema` in `shared/research-team.ts`) plus a 64-character cap; the plugin trims whitespace before matching, the kernel does not trim. `role_id`, `team_id` and `thread_id` use the same pattern | Unique within a swarm |
| `session_id` | `sess_` + base32 | Paired with an integer `epoch` |
| `message_id` | object `{swarm_id, origin_node, origin_seq}` | `origin_seq` is an unsigned integer ≥ 1, at most 2^53−1 so that it is exact in JSON and JavaScript |
| `delivery_id` | `dlv_` + base32 | Stable across lease epochs |
| `idempotency_key` | 1–128 printable ASCII chars | Scoped to (swarm, sender member) |

Addresses are logical `{swarm_id, member_id}`. Paths, hostnames and native agent IDs MUST NOT appear in identifiers. Native IDs MAY appear only in driver-binding fields explicitly marked as such.

## 3. Framing

1. Each frame is a 4-byte unsigned big-endian length `L`, followed by `L` bytes of UTF-8 JSON (I-JSON, RFC 7493).
2. `L = 0` is a protocol error.
3. Before authentication, `L` MUST be ≤ 16384. After authentication, `L` MUST be ≤ the negotiated `max_frame` (default and maximum: 1048576). The receiver MUST reject an oversized `L` before allocating the payload, then close the connection.
4. The kernel MUST reject payloads with:
   - duplicate object keys;
   - invalid UTF-8 or lone surrogates (including escaped `\ud800`);
   - nesting deeper than 32 levels (the top-level object is level 1; every nested object or array adds one level, so depth 32 is accepted and 33 rejected);
   - a non-object top level.
   Clients are not required to detect these (ADR 034150 §4).
5. Size limits on fields are measured in decoded UTF-8 bytes.

   | Field | Limit (UTF-8 bytes) | Plugin limit today | Other rules |
   |-------|---------------------|--------------------|-------------|
   | `body` | 1 – 196,608 | 65,536 JS code units | No U+0000 |
   | `summary` | 1 – 480 | 160 JS code units | No C0/C1 controls (U+0000–U+001F, U+007F–U+009F), so no line breaks |
   | `thread_title` | 1 – 240 | 80 JS code units | As `summary` |
   | `reason` (driver outcomes) | 1 – 256 | — | As `summary` |

   Each limit is 3 × the plugin's code-unit limit. A UTF-16 code unit encodes to at most 3 UTF-8 bytes (a surrogate pair is 2 units and 4 bytes), so every value the plugin accepts today fits. The kernel may accept longer pure-ASCII values than the plugin; the plugin's tool schema stays the agent-facing limit. No string field anywhere may contain U+0000. Trimming is the client's job; the kernel compares bytes as sent.

   The frame limit applies on top of field limits. JSON escaping can expand a control character to 6 bytes, so a `body` within its byte limit can still exceed `max_frame` when encoded. A client MUST check the encoded frame length before sending and fail locally; the kernel treats an oversized `L` as in rule 3. A body within the plugin's 65,536-unit limit encodes to at most 393,216 bytes and always fits.
6. When a frame violates rules 2–4, or its envelope carries no valid request `id`, the kernel closes the connection without writing a response, because no `id` exists to answer. A client treats such a close as `protocol_error` locally.

## 4. Envelope

The envelope is shaped like JSON-RPC 2.0, but the `jsonrpc` member is omitted.

- Request: `{"id": <uint>, "method": <string>, "params": <object>}`
- Response: `{"id": <uint>, "result": <object>}` or `{"id": <uint>, "error": {"code": <string>, "message": <string>, "data"?: <object>}}`
- Event, sent kernel → client only: `{"event": <string>, "params": <object>}`

Rules:

- `id` is unique per connection among the requests in flight.
- `params` and `result` MUST NOT contain credentials, except in `auth` params.
- Unknown members in `params` MUST be rejected (`invalid_params`) in 0.1, except before authentication (§5).
- Envelope violations with a valid `id` (for example a `jsonrpc` member, both or neither of `result` and `error`) get `protocol_error`, then the connection closes.
- A request whose `method` is not defined for the negotiated version is an envelope violation: `protocol_error`, then close. Versions are negotiated, so a conforming client never sends such a method; there is no separate "method not found" code. A defined method that the authenticated role may not call (§7) is an authorization denial: `forbidden`, and the connection stays open.

## 5. Handshake and authentication

The order is mandatory (ADR 034150 §2). The client MUST NOT send any credential before step 3.

1. Client → `hello` with params:
   - `versions`: array of `"MAJOR.MINOR"`;
   - `role`: one of `operator`, `driver`, `session` or `observer`;
   - `capabilities`: array;
   - `client_nonce`: 32 random bytes, base64url.
2. Kernel → result:
   - `version`: the selected version;
   - `kernel_instance_id`;
   - `node_id`;
   - `server_nonce`;
   - `capabilities`;
   - `max_frame`: chosen by the kernel alone, within 16384–1048576. In 0.1 the client cannot request a value; a client that cannot accept the chosen value closes the connection. This is the downward negotiation of ADR 034150 §4;
   - `proof` = base64url(HMAC-SHA256(discovery_secret, transcript)).

   Transcript encoding. Let `F(x)` be `u32be(len(x)) ‖ x` and `L(list)` be `u32be(count) ‖ F(item₁) ‖ … ‖ F(itemₙ)`. Then:

   ```
   transcript = F("swarm-kernel/hello-proof/1")
              ‖ F(client_nonce) ‖ F(server_nonce)
              ‖ F(version) ‖ F(kernel_instance_id) ‖ F(node_id) ‖ F(role)
              ‖ L(client versions) ‖ L(client capabilities) ‖ L(kernel capabilities)
              ‖ u32be(max_frame)
   ```

   - Nonces are their 32 decoded bytes. All other items are the ASCII bytes of the strings exactly as sent on the wire, and lists keep their wire order.
   - The kernel MUST send its `capabilities` sorted bytewise ascending and without duplicates.
   - `discovery_secret` is 32 random bytes, generated at each kernel start and written base64url into the discovery file next to `kernel_instance_id`. The HMAC key is the 32 decoded bytes.
   - base64url everywhere is RFC 4648 §5 without padding, canonical: decoders MUST reject padding, characters outside the alphabet and non-zero trailing bits.
   - Field names in this section are normative; ADR 034150 §2 calls `version` `chosen_version`.
   - The client verifies, in order, before sending anything else:
     1. `kernel_instance_id` equals the one in the discovery file it read;
     2. `version` is in its own `versions`;
     3. `proof` equals its own HMAC, compared in constant time.

   If no common version exists, the kernel returns the error `unsupported_version` with `data.supported`.
3. The client verifies `proof`. If verification fails, the client MUST close the connection without sending anything else. If it succeeds, the client sends `auth` with params `{"token": <base64url 32 bytes>}`.
4. The kernel replies with the result `{principal, scopes}` or the error `unauthenticated`, then closes on error.

Additional rules:

- The handshake MUST complete within a deadline: by default 5,000 ms from accepting the connection to sending the `auth` result. On expiry the kernel closes the connection without a response.
- The kernel caps concurrent unauthenticated connections, by default at 16. It closes connections beyond the cap immediately without reading from them.
- Roles `session` and `observer` are reserved in 0.1: the kernel answers their `auth` with `unauthenticated`. Version 0.2 defines `observer` (§13.2).
- A `driver` declares its driver capabilities (ADR 034152 §1) in `hello.capabilities` as `ack`, `consumed`, `withdraw`, `occupancy`, `lifecycle` and `idempotent_deliver`. The kernel echoes the subset it accepts; `consumed` and `withdraw` are not accepted in 0.1. Unknown capability names are ignored, not echoed.
- Any method other than `hello` or `auth` before authentication completes is a protocol error.
- The `Delegated` credential form is `auth` params `{"delegated": <string>}` (schema `auth.params`). In 0.1 the kernel rejects it with `unsupported_credential`.
- Every error before authentication completes is followed by closing the connection. Schema violations in `hello` or `auth` params, including credential fields inside `hello`, get `protocol_error` rather than `invalid_params`.

## 6. Error codes

| Code | Meaning |
|------|---------|
| `protocol_error` | Framing or envelope violation; the connection is closed |
| `unsupported_version` | No common version; `data.supported` lists the versions the kernel supports |
| `unauthenticated` | Bad or missing credential |
| `unsupported_credential` | A reserved credential form was used |
| `forbidden` | Authorization denied; the message MUST NOT reveal whether the resource exists. Member IDs of the caller's own swarm are not confidential: every member receives the member directory, so `message.send` may answer `not_found` for an unknown `to` and `forbidden` for a member the sender may not message. Grants, other swarms, sessions and messages stay indistinguishable |
| `not_found` | The resource does not exist or is not visible to the caller (indistinguishable) |
| `invalid_params` | Schema violation |
| `conflict` | Idempotency key reused with a different request fingerprint, or a stale expected revision or epoch |
| `busy` | Backpressure; `data.retry_after_ms` |
| `stale_lease` | A driver report for a non-current `lease_epoch` |
| `corrupt_store` | Integrity failure detected; the operation is refused |
| `internal` | Unexpected kernel failure; no details are leaked |

## 7. Methods (0.1)

Each method lists the principals allowed to call it. Full schemas are in `schema/`: `<method>.params` and `<method>.result` in the family file named in §7.1, which also gives each method's rules.

| Method | Caller | Purpose |
|--------|--------|---------|
| `policy.commit` | operator | Commit a reviewed policy snapshot. Params: `swarm_id`, `expected_revision`, `digest`, `policy`, `operation_id`. Result: `revision`, or a `conflict` error |
| `policy.get` | operator | Read the current snapshot and its revision |
| `swarm.register` | operator | Create or look up `project_id` and `swarm_id`, and record the Project location (node plus opaque locator) |
| `session.bind` | driver | Register a member session: `swarm_id`, `member_id`, the driver binding, and the resulting `session_id` and `epoch`. Revokes the previous epoch |
| `message.send` | driver (attesting a session), session (reserved) | Admit a message. Params: `swarm_id`, `from`, `to`, `thread_id`, `thread_title?`, `reply_to?`, `summary`, `tag?`, `body`, `idempotency_key`. Result: `message_id`, `state: "admitted"` |
| `message.get` / `message.list` | operator, session (via attesting driver) | Read the messages visible to the caller (ADR 034151 §7); paginated by cursor |
| `driver.lease` | driver | Claim deliverable work. Result: a list of `{delivery_id, lease_epoch, message, recipient}`, where `recipient` is `{member_id, session, binding}` |
| `driver.report` | driver | Report `{delivery_id, lease_epoch, outcome}`, where `outcome` is `handed_off`, `refused{retryable}` or `uncertain`; a report for an old epoch gets `stale_lease` |
| `driver.reconcile` | driver | After reconnecting, report per-delivery evidence plus session epochs and occupancy |
| `driver.occupancy` | driver | Report per-session occupancy: `running`, `awaiting_permission`, `initializing` or `idle` |
| `delivery.resolve` | operator | Move an `uncertain` delivery to `failed` (abandon) or `queued` (requeue), as §8 requires |

### 7.1 Per-method rules

These rules apply to every method:

- A request from a principal not listed for the method gets `forbidden`.
- An operator or driver acts only on swarms in its scopes; other swarms get `not_found`. Scopes belong to the principal and are persisted with it; the kernel evaluates them per request, so the `auth` result is a snapshot at authentication time.
- `swarm.register` is exempt from the scope check. A natural-key hit on a swarm outside the caller's scopes gets `not_found`. A newly created swarm is added to the registering operator's scopes in the same transaction, and the change applies to the caller's current connection.
- A driver may name a session in `from` or `viewer` only if that session was bound through the same driver principal. Any other session gets `not_found`, as if unknown (ADR 034151 §7: a driver credential never replaces the viewer's identity).
- Methods that take `operation_id` are idempotent per (principal, method, `operation_id`). A retry with identical params returns the original result. The same `operation_id` with different params gets `conflict`.
- A session reference (`from`, `viewer`, `session`) must name a session bound in that swarm. An unknown session gets `not_found`. A known session whose epoch is not current gets `conflict`.
- Results are sent only after the change they report is durably committed.
- A response never exceeds the negotiated `max_frame`. `message.list` and `driver.lease` return fewer items than asked when the encoded result would not fit, but at least one, and `message.list` then carries `next_cursor`. So that every admitted message can be returned, `message.send` rejects with `invalid_params` a message whose encoding as the single item of a `driver.lease` result would exceed `max_frame`. A stored message can then fail to fit only if `max_frame` was lowered by configuration after its admission: `message.get` answers `internal` for it, `message.list` and `driver.lease` skip it (the delivery stays `queued` and expires at its deadline), and the connection stays open. A skipped item does not count against `max` or `limit`. The FIFO rule is unchanged: while the skipped delivery is `queued`, later messages of the same (sender, recipient) pair stay behind it until it expires; other pairs and recipients are unaffected.

| Method | Schema family | Rules |
|--------|---------------|-------|
| `hello`, `auth` | `handshake.json` | §5 |
| `swarm.register` | `policy.json` | The natural key is (this node, `locator`, `team_id`): the same key returns the existing IDs with `created: false`. `locator` is opaque and never interpreted by the core |
| `policy.commit` | `policy.json` | See the policy rules after this table |
| `policy.get` | `policy.json` | Returns the current snapshot; `not_found` if none has been committed |
| `session.bind` | `session.json` | See the session rules after this table |
| `message.send` | `message.json` | See the message rules after this table |
| `message.get`, `message.list` | `message.json` | See the read rules after this table |
| `driver.lease` | `driver.json` | See the lease rules after this table |
| `driver.report` | `driver.json` | See the report rules after this table |
| `driver.reconcile` | `driver.json` | See the reconcile rules after this table |
| `driver.occupancy` | `driver.json` | Updates the occupancy of current-epoch sessions. Entries for stale or unknown sessions are ignored. The result is `{}` |
| `delivery.resolve` | `delivery.json` | See the resolve rules after this table |

**`policy.commit`**

- The call succeeds only if `expected_revision` equals the current revision (0 when none). Otherwise it gets `conflict`.
- The kernel validates the policy and rejects it with `invalid_params` when any of these hold:
  - `member_id` or `role_id` values are not unique;
  - a member references an unknown role;
  - `orchestrator_member_id` is not a member;
  - a `parent_member_id` is unknown, or the parent links form a cycle.
- `parent_member_id` is present only for generated members that have a recorded parent; the kernel narrows such a member's grants along its ancestor chain (ADR 034149). A member without `parent_member_id`, including a generated member whose parent was never recorded (for example one approved through the retired proposal flow), is bounded only by its own Role grants, which the human reviewed at Apply.
- A `team.message` scope entry that names no current member is kept, not rejected. It matches nothing until a member with that ID exists, because scopes may name members that are spawned later. The plugin does not check scopes against members either (`shared/swarm-grants.ts:21`).
- `grants` absent and `grants: []` are different (ADR 034149 §3 rule 1).
- `digest` is recorded as provenance and is not recomputed.
- `policy_digest` = `"sha256:"` + hex(SHA-256(JCS(policy))), where JCS is RFC 8785. Both runtimes can compute it, so shadow mode can compare.
- The result `revision` is the previous revision + 1.

**`session.bind`**

- `member_id` must be a member of the current policy; otherwise `not_found`.
- The bind issues a new `session_id`, with an `epoch` one higher than the member's previous epoch (1 for the first bind), and revokes the previous epoch.
- Revocation does not change existing deliveries: `queued` deliveries are bound to the recipient member and resolve its current session at lease time; `dispatching` deliveries keep their lease rules.

**`message.send`**

The kernel checks the request in this order and admits it in one transaction:

1. The `from` session is current; its member is the sender.
2. `to` is a member of the current policy (`not_found`) and is not the sender (`invalid_params`).
3. The sender may message `to` under the current policy (ADR 034149 §3): otherwise `forbidden`.
4. `reply_to`, if present, names a message that already exists and is visible to the sender (§7 read rules): otherwise `not_found`, whatever the reason.
5. Idempotency: the key is (swarm, sender member, `idempotency_key`) within the window in §8.
   - A retry with the same request fingerprint returns the original result with `duplicate: true`, even if the `from` epoch has since changed.
   - A different fingerprint gets `conflict`.
   - The fingerprint is SHA-256 over the canonical form of `to`, `thread_id`, `thread_title`, `reply_to`, `summary`, `tag` and `body`. It is internal and never on the wire.
6. Queue limits: otherwise `busy` with `retry_after_ms`. Limits count non-terminal deliveries (`queued`, `dispatching`, `uncertain`). Defaults, configurable per kernel: 256 per sender member, 256 per recipient member, 4,096 per swarm, 16,384 per kernel; `retry_after_ms` 1,000.

Admission allocates `origin_seq` and `delivery_id`, sets `expires_at` = admit time + the policy's `expiry_minutes`, and creates the delivery in `admitted`, then moves it to `queued` in the same transaction.

**`message.get`, `message.list`**

- An operator reads every message of its swarms and MUST NOT send `viewer`. A driver MUST send `viewer` (ADR 034151 §7).
- A viewer sees exactly the messages its member sent or received. A `reply_to` ID inside a visible message is shown even if the referenced message is not visible.
- `message.get` of any other message gets `not_found`.
- `message.list` returns visible messages in ascending (`origin_node`, `origin_seq`) order, optionally filtered by `thread_id`.
  - `limit` defaults to 50; the maximum is 200.
  - `next_cursor` is present only when more messages exist.
  - A cursor is opaque and valid only for the same params.

**`driver.lease`**

- Returns up to `max` deliveries (default 16) that are all of the following:
  - `queued`;
  - the head of their (sender member, recipient member) FIFO;
  - addressed to a recipient member with a current session bound through this driver;
  - within the recipient provider's concurrency cap, given the reported occupancy.
- Concurrency follows `server/provider-queue.ts` so shadow comparisons line up. A provider absent from `per_provider` is uncapped. A provider's occupied count is the number of its current sessions that are reported `running`, `awaiting_permission` or `initializing`, or that hold a `dispatching` delivery. A delivery to a recipient whose current session the driver last reported `running` or `awaiting_permission` needs no extra slot, because the harness queues it into that run (the plugin's `running` test, `server/team-messenger.ts` `sessionActivity`). Any other recipient needs its provider's occupied count to be below the cap, and counts itself in that count if it is occupied. That includes a recipient that is `initializing`, or occupied only by a `dispatching` hold or by the `running` a `handed_off` report sets (the plugin's `reserved` flag), as well as an `idle` one. (Ruling P2-8: before this, any occupied recipient bypassed the cap, which diverged from the native queue.)
  - A session that holds a `dispatching` delivery is occupied whatever occupancy the driver reports for it: an `idle` report does not free the slot while the outcome of the handoff is open.
  - A `handed_off` report sets the recipient session's occupancy to `running` until the driver's next occupancy report for that session, so the slot stays taken between the handoff and the first report of the run (the plugin's `reserved` flag). After reporting `handed_off`, a driver MUST NOT report that session `idle` from an observation made before the handoff.
  - Any other exit from `dispatching` (refusal, lapse, reconcile) releases the delivery's hold; the reported occupancy applies again.
- Fairness: within one recipient, heads of different sender FIFOs are leased round-robin across senders, so one sender cannot starve the others. Precisely: among the eligible sender heads for one recipient, the kernel picks the sender it leased to that recipient least recently (a sender never leased to counts as least recent), breaking ties by the head that is earliest in local admission order. The service order is kept per (recipient member) and survives restarts.
- Local admission order is the order in which this kernel committed admissions: a total order across swarms that equals `origin_seq` order within one (swarm, origin node). The store persists it.
- Selection order: the kernel selects one delivery at a time until `max` is reached or nothing is eligible. Each recipient's candidate is its round-robin choice; among the candidates of all recipients, the earliest in local admission order is selected (the plugin drains its outbox oldest first). A recipient whose candidate is blocked by the concurrency cap is skipped and does not block others. Eligibility, occupancy and the round-robin order are re-evaluated after each selection. The result lists deliveries in selection order.
- Sender bounds in 0.1 are the per-sender queue limit (§7.1 `message.send` rule 6) plus this fairness rule. There is no admission rate limit, matching the plugin today; ledger growth is bounded by retention (P1-7). The kernel holds no proposal or spawn-intent rows in 0.1. Any later intent table MUST define its own caps in the same SPEC change that introduces it.
- At lease time the kernel re-checks that the sender may still message the recipient under the current policy. The check is at member level: sender and recipient are members of the current policy, the sender's grants allow the recipient, and a generated sender's ancestor chain is still active (ADR 034149 §3). It does not require the admitting session epoch to be current, or the sender to have a current session: identity and FIFO are scoped to members so that a session reset does not drop admitted messages (ADR 034151 §2). The plugin today expires queued messages when either member was rebound to a different agent; this is an intended difference, to be listed as expected in shadow comparisons. A denial applies authorization loss (§8): `expired`, or `uncertain` when `outcome_unknown` is set.
- Each returned delivery moves to `dispatching` with `lease_epoch` one higher than before, in the same transaction, before the response is sent.
- The kernel records the leasing driver and whether it had declared `idempotent_deliver` with each lease. That recorded capability governs every later transition of that lease: the lapse rule, the restart grace rule, and whether a retryable refusal clears `outcome_unknown`. A driver that reconnects with different capabilities does not change the rules for leases it already holds.
- `lease_ttl_ms` defaults to 120,000 (monotonic, in-process). A lease that lapses without a report is handled like an unknown outcome:
  - if the driver declared `idempotent_deliver`, the delivery returns to `queued` with `outcome_unknown = true` and the same `delivery_id`;
  - otherwise it becomes `uncertain`.
- A `delivery.available` event tells drivers when to call `driver.lease`; drivers MUST NOT poll faster than once per second without an event.

**`driver.report`**

- Accepted only from the driver that holds or last held the lease, for the delivery's current `lease_epoch`, while the delivery is `dispatching` or is `uncertain` because that lease lapsed. A report for any other epoch, or for a delivery that has returned to `queued`, gets `stale_lease`. A report for a delivery never leased to the caller gets `not_found`. Checks apply in this order: `not_found`, then `stale_lease`, then the terminal rule.
- A lease closes when the delivery enters `queued` from any state (from `dispatching`, or by an Operator requeue from `uncertain`), or when a new lease is issued. A `queued` delivery never has an open lease. A report for a closed lease gets `stale_lease`, even if the delivery has since become `uncertain` through `queued` (deadline or lost authorization). Only a direct `dispatching` → `uncertain` lapse keeps the lease open for late reports; after an Operator requeue, the Operator has already accepted a possible duplicate (ADR 034151 §3), so a late report on the old lease is not applied.
- Terminal rule: a report whose outcome matches the current terminal state (`handed_off` for `handed_off`; `refused` with `retryable: false` for `failed`) returns that state unchanged, whatever produced the state (report, reconcile or operator). Outcomes are compared by kind and `retryable`; `reason` is free text and is not compared. Any other report on a terminal delivery gets `conflict`, and the kernel writes an audit event recording it (for example a `handed_off` report after an operator abandon is evidence of a possible delivery).
- Outcomes from `dispatching`:
  - `handed_off` → `handed_off`;
  - `refused` with `retryable: true` → `queued`. `outcome_unknown` is cleared only if the reporting driver declared `idempotent_deliver`: then the harness deduplicates by `delivery_id`, so a definite refusal also shows that no earlier attempt was accepted. Otherwise an earlier lease may already have been handed off, and the flag keeps its value;
  - `refused` with `retryable: false` → `failed`;
  - `uncertain` → the lapse rule of `driver.lease`.
- Outcomes from `uncertain` (late report for the lapsed lease): `handed_off` → `handed_off`; `refused` with `retryable: false` → `failed`; anything else leaves it `uncertain`.
- The result is the new state. A late report after a kernel restart is accepted under the same rule (ADR 034151 §5).

**`driver.reconcile`**

Sent after (re)connecting. For each delivery whose `lease_epoch` is current and whose lease is open (§7.1 lease rules); entries for a closed lease are ignored, like entries for an older epoch:

| Evidence | From `dispatching` | From `uncertain` |
|----------|--------------------|------------------|
| `handed_off` | `handed_off` | `handed_off` |
| `refused` | `failed` | `failed` |
| `not_attempted` | `queued`, `outcome_unknown` unchanged (the evidence covers only the current lease) | Stays `uncertain` (§8 allows only `handed_off` or `failed`) |
| `unknown` | No change; the grace rule in §8 continues | No change |

`refused` is allowed only when the driver holds a durable record that the harness definitely and non-retryably refused this lease's handoff. `not_attempted` is allowed only when the driver holds a durable record, written before any handoff call for this lease, showing that it never called the harness. The harness merely lacking the delivery is **not** `not_attempted`: an absent native queue row after a handoff is inconclusive, because the harness may already have consumed and dropped it. The driver MUST report `unknown` in that case. Other entries are ignored. Session entries update occupancy. Reported sessions whose epoch is not current are returned in `stale_sessions`.

**`delivery.resolve`**

- Only for a delivery in `uncertain`; any other state gets `conflict`.
- `abandon` → `failed`.
- `requeue` → `queued`, with `outcome_unknown` kept `true`. When the last driver that leased the delivery did not declare `idempotent_deliver`, the request MUST carry `accept_duplicate: true`, or it gets `conflict`.
- Both actions write an audit event naming the operator.

**Events**

- `delivery.available` goes to every authenticated driver whose swarms gained leasable work. At most one is sent per driver per 100 ms.
- `message.state` goes to operator connections scoped to the swarm and to the driver that attested the sender. It is emitted after every committed state change, on a best-effort basis (§9).

## 8. Delivery state machine

The states and allowed transitions are exactly those in ADR 034151 §3. Any other transition MUST be refused, and recorded as an internal error if the kernel itself attempted it.

Each delivery carries a persisted `outcome_unknown` flag.

- **Set:** when the delivery leaves `dispatching` without `handed_off` and without a definite refusal.
- **Cleared:** only by a definite `refused{retryable}` report from a driver that declared `idempotent_deliver` (§7.1 `driver.report`). Nothing else clears it.
- **Effect:** a `queued` delivery with `outcome_unknown = true` that passes its deadline, or loses authorization, MUST become `uncertain`, never `expired`.

Leaving `uncertain` is allowed only in these ways:

- driver reconcile evidence, or a late `driver.report` for the lapsed lease (§7.1), → `handed_off` or `failed`;
- operator abandon → `failed`;
- operator requeue → `queued`. When the driver lacks `idempotent_deliver`, the request MUST carry an explicit `accept_duplicate: true`, and the kernel MUST write an audit event. `consumed` is not reachable in 0.1. Lease, grace-period and reconcile rules are in ADR 034151 §5.

Defaults (configurable per kernel home):

| Setting | Default | Rule |
|---------|---------|------|
| Restart grace period | 60,000 ms, monotonic, from kernel start | When it ends, every delivery still `dispatching` from before the restart follows the lapse rule in §7.1 `driver.lease` |
| Idempotency window | 7 days | MUST be at least the longest `expiry_minutes` a policy may set (10,080 minutes, the schema maximum). A key is remembered for the window, measured from admission in wall-clock time |
| Lease TTL | 120,000 ms | See §7.1 `driver.lease` |
| Handshake deadline | 5,000 ms | See §5 |
| Unauthenticated connection cap | 16 | See §5 |
| In-flight requests per connection | 64 | A request that would exceed it gets `busy` with `retry_after_ms`; the connection stays open |
| Authenticated connection cap | 64 | A connection that would exceed it is closed right after its `auth` succeeds, with `busy` as the `auth` error |
| Kernel request queue | 1,024 | Requests accepted from all connections and not yet executed. A request that would exceed it gets `busy` with `retry_after_ms`; the connection stays open. An unauthenticated connection may have one request queued or executing at a time; a second one closes it |
| Outbound queue per connection | 4 MiB of encoded frames | An event that would exceed it is dropped (events are best-effort, §9). A response that would exceed it closes the connection: the client is not reading. Never less than 2 × `max_frame` |
| Drain deadline at shutdown | 5,000 ms | See §12.1 |
| Ledger retention | Unlimited (no pruning) | Matches `feed.jsonl` today, which keeps every message. When set to N days, see the retention rules below |

Retention rules, when a retention period is configured:

- A message is pruned, together with its delivery row and its idempotency row, only when both hold: its delivery reached a terminal state more than N days ago, and it was admitted longer ago than the idempotency window. The effective retention is therefore never shorter than the idempotency window, and a duplicate retry never returns the IDs of a pruned message. A message with a non-terminal delivery is never pruned.
- Sequence counters and local admission order are never pruned: a pruned `origin_seq` is never reused.
- A pruned message is indistinguishable from one that never existed or is not visible: `message.get` and a `reply_to` naming it get `not_found`.
- The audit log is append-only. Retention never deletes or rewrites audit events, including those about pruned messages; audit events hold identifiers, states, principals and times, never message content. Each pruning pass that removes at least one message adds one audit event with the count and the `origin_seq` range per (swarm, origin node); a pass that removes nothing writes nothing.
- A pruning pass is bounded (default at most 1,000 messages per pass) so that it cannot stall timers; the remainder is pruned by later passes.

## 9. Events

| Event | Recipient | Params |
|-------|-----------|--------|
| `delivery.available` | driver | Hint that `driver.lease` has work; carries no message data |
| `message.state` | operator, the sender's driver | `{message_id, delivery_id, state, outcome_unknown}` (all required; schema `events.json`) |

Events are hints, not a reliable channel. The kernel emits them only after the change is committed, never before, but an event can be lost: the connection may drop, or the kernel may fail between the commit and the send. 0.1 has no event replay. The ledger is the source of truth: a client that needs the current state reads it (`message.get`, `message.list`, `driver.lease`, `driver.reconcile`), and MUST do so after (re)connecting. A driver MUST also poll `driver.lease` periodically instead of relying on `delivery.available`.

## 10. Conformance vectors

Each vector is one JSON file under `vectors/<area>/`. It contains:

- `id`;
- `spec_section`;
- `applies_to`: `kernel`, `client` or `both`;
- `description`;
- `input`: a frame byte sequence as hex, or a sequence of frames, or a sequence of operations;
- `expected`: frames, error codes and the final state.

Vectors are owned by the verifier and derived from this specification and the threat model's V1-SEC criteria. Implementations MUST NOT edit vectors to make them pass.

## 11. Discovery file

The discovery file is node-local operational data, not part of the wire protocol: it tells a local client where the kernel of one kernel home listens and holds the secret for the hello proof (§5). Paths may appear here because the file never leaves the node. Schema: `schema/discovery.json`.

- Location: `<kernel home>/discovery.json`.
- Permissions: owner-only (Unix 0600 in a 0700 kernel home; on Windows an ACL granting only the owner SID). A client MUST refuse a file that grants group or other access or is owned by another user, and MUST refuse a file larger than 4096 bytes.
- Client checks on Unix (Lead ruling on verifier QUESTION-10), all before reading the contents; any failure is "kernel unavailable":
  1. `lstat` the kernel home: it MUST be a directory (not a symlink), owned by the effective UID, with `mode & 0o077 == 0`. Ancestors of the kernel home are not checked.
  2. Open `discovery.json` with `O_NOFOLLOW` (a symlink is refused), then `fstat` the opened descriptor: a regular file, owned by the effective UID, `mode & 0o077 == 0`, size at most 4096 bytes. Read at most 4097 bytes from that descriptor, so a file that grows after `fstat` is still refused.
  The kernel applies the same ownership and mode rules to its kernel home at start-up and refuses to start otherwise (ADR 034150 §2).
- Lifecycle: the kernel writes it atomically (temporary file in the same directory, then rename) after it is listening, and removes it on clean shutdown. `discovery_secret` and `kernel_instance_id` change at every start.
- Contents:

  ```json
  {
    "format": 1,
    "versions": ["0.1"],
    "endpoint": { "transport": "unix", "path": "/run/user/1000/swarm-kernel-3f9c2a1b.sock" },
    "kernel_instance_id": "inst_…",
    "pid": 4242,
    "discovery_secret": "<base64url, 32 bytes>"
  }
  ```

  - `format` is the file format version, independent of the protocol version. A client MUST treat an unknown `format` or any unknown member as "kernel unavailable" and connect to nothing.
  - `endpoint` is a tagged union. `unix` carries an absolute `path`. `named_pipe` (Windows, reserved until the platform crate exists) carries `name`, a pipe name of the form `\\.\pipe\…`. Neither may contain C0 or C1 control characters, including NUL (QUESTION-11). Network transports never appear here: TypeScript clients reach only the local kernel (ADR 034150 §3).
  - `pid` is informational only (diagnostics and stale-file hints). Liveness and identity come from connecting and verifying the hello proof, never from the PID, because PIDs are reused.
- A missing file, a refused connection or a missing endpoint is "kernel unavailable" (ADR 034152 §3). A proof that does not verify means the file is stale or foreign: the client sends nothing further (§5).
- Clients MUST NOT log `discovery_secret`.

## 12. Local administration and the `swarm-kernel` binary

This section is node-local and not part of the wire protocol. It defines how principals and tokens come to exist, and the command-line contract that tests and the plugin rely on. Authority for every command here is OS access to the kernel home: whoever can write the kernel home is the kernel's owner (ADR 034149, ruling R1).

"Without following a symlink" below means: the final path component is never a symlink that the kernel follows. An implementation may use `O_NOFOLLOW`, or check the path with `lstat`, open it, and verify that the opened descriptor and the path refer to the same device and inode. Either way a symlink is refused.

### 12.1 Kernel home and files

- The kernel home is chosen by `--home`, else `SWARM_KERNEL_HOME`, else the per-user data directory (`$XDG_DATA_HOME/swarm-kernel` or `~/.local/share/swarm-kernel` on Linux; `~/Library/Application Support/swarm-kernel` on macOS). An empty `SWARM_KERNEL_HOME` counts as unset. The value must be an absolute path: a relative or empty value, or one starting with `~`, is an error (no tilde expansion). `serve` and the token-creating commands create the home 0700 when absent; every command refuses a home that fails the §11 checks.
- Contents: `ledger.sqlite3` (plus SQLite's `-wal` and `-shm` files), `lock`, `discovery.json`, `config.json` (optional), `logs/`, and `run/` when the socket falls back to it. Every file and directory is owner-only.
- `config.json` is I-JSON with `"format": 1`. Unknown members or an unknown format make the kernel refuse to start. It holds only the configurable defaults named in §7.1 and §8. Configuration lives in the kernel home, not in a shared per-user directory, so that two kernel homes never share settings.
- `node_id` is generated once and persisted in the store. `kernel_instance_id` and `discovery_secret` are generated at every start.

**Instance lock**

- `serve` opens `lock` without following a symlink, as a regular owner-only file (created 0600 when absent), and holds an exclusive lock on it for its lifetime. After acquiring the lock it verifies that the path still names the file it locked (same device and inode); otherwise it exits. The lock file is never unlinked.
- Exactly one process holds the lock per kernel home. A second `serve` exits non-zero without touching any file.
- Only a process that holds the lock may remove a stale socket or discovery file, migrate the schema, or write `discovery.json`.

**Socket**

- The socket is a Unix domain socket named `swarm-kernel-<16 hex chars of SHA-256(kernel home path)>.sock`. Its directory is `$XDG_RUNTIME_DIR` on Linux when that variable is set, `$TMPDIR` on macOS when set, else `<kernel home>/run/` (created 0700).
- The chosen directory must be an absolute path to a real directory (not a symlink), owned by the user and not writable by group or other. If a set variable names a directory that fails these checks, the kernel refuses to start; it does not fall back silently.
- The full socket path must be at most 103 bytes (the portable limit: `sun_path` is 104 bytes including the terminator on macOS). Otherwise the kernel refuses to start with a message naming the limit.
- Before binding, a path that already exists is handled while holding the lock: if something accepts a connection on it, it is a live listener of another home (a name collision) or a foreign process, and the kernel refuses to start without removing it; if nothing accepts, it is stale and is removed. The kernel never removes a socket it cannot prove stale.
- The socket is 0600. The kernel accepts a connection only when the peer's user ID equals the owner of the kernel home. The peer PID is recorded for audit only.

**Start-up and shutdown order**

- Start: check the home, take the lock, open and migrate the store, clean stale files, bind and listen, then write `discovery.json` atomically (§11). A failure after the lock is acquired removes only files this process created.
- Shutdown on SIGINT or SIGTERM: remove `discovery.json` first, stop accepting, let requests already accepted finish for up to the drain deadline (§8), answer requests still queued at the deadline with `internal`, close connections, remove the socket if it is still the one this process created, close the store, release the lock last. Exit status 0 if everything drained, non-zero otherwise. A second signal exits immediately with a non-zero status; the next start treats the leftovers as stale.

**Logs**

- Logs go to stderr and to `logs/kernel.log`, rotated by size (default 8 MiB per file, 4 files kept), owner-only.
- Logs never contain tokens, token hashes, the discovery secret, `auth` params, or any message `body`, `summary` or `thread_title`. They contain identifiers, method names, error codes, lengths and timings.

### 12.2 Principals and tokens

- A principal is a persisted record: `principal_id` (`op_…` or `drv_…`), kind, the operator it was created under (drivers only), scopes, credential epoch, a revoked flag and the SHA-256 hash of its current token. Tokens are 32 random bytes, shown once at creation and never stored or logged in clear.
- Principals are created, rotated and revoked only through the commands in §12.3. No wire method manages principals in 0.1.
- A driver principal is created under exactly one operator principal, which must not be revoked, and starts with that operator's current scopes. When an operator registers a swarm (§7.1), the swarm is added to the scopes of the operator and of every non-revoked driver created under it, in the same transaction.
- Rotation keeps the kind, the operator link and the scopes, and replaces the token hash and raises the credential epoch in one transaction. The old token stops working at once. A revoked principal cannot be rotated.
- Revocation invalidates the token, raises the credential epoch and empties the scopes, in one transaction. Revoking an operator revokes every driver created under it in the same transaction. Revocation is idempotent: revoking a revoked principal succeeds and changes nothing. An unknown `principal_id` is an error.
- Every create, rotate and revoke writes an audit event in the same transaction: the `principal_id`, kind, action and time, never the token or its hash.
- The kernel re-validates the principal's credential epoch on every request. A request already executing may finish; every later request on a connection whose principal was rotated or revoked gets `unauthenticated`, and the connection closes.

**Token delivery**

- With `--token-file <path>`: the command creates the file exclusively (it fails if the path exists, including as a symlink), owner-only, writes the token and syncs it, and only then commits the principal or the new epoch. If the commit fails, it removes the file. If the file cannot be created or written, nothing is committed. A crash between the two leaves at most a file holding a token that was never valid. The command prints `{"principal_id", "token_file"}` with the absolute path: the argument as given when it is absolute, otherwise joined to the current directory. Symlinks in parent directories are not resolved, so the printed path is textually the one the caller chose.
- Without `--token-file`: the command commits, then prints the token on stdout. If writing stdout fails, `principal create` revokes the principal it just created and exits non-zero. `principal rotate` exits non-zero; the old token is already invalid, and the recovery is to rotate again. A token is never printed on an error path. Automation should use `--token-file`.

### 12.3 Commands

The form is `swarm-kernel [--home <absolute path>] <command> [<subcommand>] [options]`: `--home` is a global option and comes before the command; command options come after it. Each option takes its value as the next argument (`--home /path`, not `--home=/path`). An unknown option, a repeated option or a missing value is an error. Output is one JSON object on stdout; diagnostics go to stderr; the exit status is 0 on success and non-zero otherwise. No command prints a token except those that create one.

| Command | Effect |
|---------|--------|
| `swarm-kernel serve` | Runs the kernel in the foreground until SIGINT or SIGTERM, then shuts down as in §12.1. Exits non-zero if another instance holds the lock |
| `swarm-kernel principal create --kind operator` | Creates an operator. Prints `{"principal_id", "token"}` |
| `swarm-kernel principal create --kind driver --operator <op_id>` | Creates a driver under that operator, with the operator's current scopes. Prints `{"principal_id", "token"}` |
| `swarm-kernel principal rotate --id <principal_id>` | Prints `{"principal_id", "token"}` |
| `swarm-kernel principal revoke --id <principal_id>` | Prints `{"principal_id", "revoked": true}` |
| `swarm-kernel principal list` | Prints `{"principals": [{"principal_id", "kind", "operator"?, "scopes", "revoked"}]}` in creation order; never tokens or hashes |
| `swarm-kernel status` | Prints `{"running": <bool>, "versions", "kernel_instance_id"?, "pid"?}`; see below |
| `swarm-kernel version` | Prints `{"version", "protocol_versions"}` |

- The `principal` commands work whether or not `serve` is running: they write through the store's own transactions. They never migrate the schema while another process holds the lock. If the store has an older schema, the command takes the lock, migrates and proceeds; if `serve` holds the lock, the command fails and says the kernel must be stopped to upgrade.
- `status` creates nothing. `running` is true exactly when another process holds the instance lock, tested with a non-blocking lock attempt on an existing `lock` file; an absent home or lock file means `running: false`. `versions` comes from the binary. `kernel_instance_id` and `pid` are printed only when `running` is true and `discovery.json` passes the §11 checks. An invalid home exits non-zero. `status` connects to nothing and never prints the secret.
- Windows: `serve` exits with an "unsupported platform" error until the platform crate provides named pipes and ACL checks. The other commands work.

## 13. Shadow comparison (version 0.2, draft)

Status: draft for phase 2 (ADR 261208-034153). Sources: the plugin-side design `kernel/docs/phase2-shadow-design.md` (P2-1) and the Lead rulings recorded with it. Schemas for this section go in `schema/shadow.json` (to be written with the implementation and reviewed by the Lead).

### 13.1 Version 0.2

- Version 0.2 is 0.1 plus this section. Every 0.1 rule and method applies unchanged in a 0.2 session.
- A kernel that implements this section offers `["0.1", "0.2"]` in its discovery file and selects the highest common version (§5). In a session negotiated at 0.1, the role `observer` stays reserved (`unauthenticated`) and the methods of this section are unknown methods (§4).
- In 0.2 the role `observer` is defined. `session` stays reserved.
- A client that needs shadow MUST offer only versions that include it (`["0.2"]`) and treat any other outcome as "shadow unavailable". It never infers 0.2 from the discovery file alone; the negotiated, proof-bound version decides.

### 13.2 Observer principals

- A new principal kind with identifier prefix `obs_`. It is created only under an operator, like a driver (§12.2): `swarm-kernel principal create --kind observer --operator <op_id>`; rotate, revoke and list work as for drivers, and revoking the operator revokes its observers.
- It starts with its operator's scopes, and `swarm.register` by its operator adds the new swarm to it in the same transaction, as for drivers.
- The `auth` result for an observer is `{principal: {kind: "observer", id, operator}, scopes}`. `operator` is the `op_…` it was created under. Clients verify the parent link from this result.
- An observer may call only `shadow.submit` and `shadow.gap`. Every other method gets `forbidden`. An observer principal may hold at most 4 authenticated connections at a time; further ones are closed after `auth` with `busy`.
- §12.2 and §12.3 apply to observers as to drivers: `principal create --kind observer --operator <op_id>`, rotate, revoke and list; `principal list` shows `kind: "observer"` and its `operator`. It never admits a message, binds a session, leases, reports, reconciles, commits policy or reads messages, comparisons or reports.

### 13.3 Comparison windows

- A comparison window is the interval in which observations for one swarm are accepted. Only an operator opens and closes it.
- `shadow.window.open` (operator). Params: `swarm_id`, `observer` (the `obs_…` principal allowed to submit to this window; it must be created under this operator and not revoked), `operation_id`, `policy_revision` (the committed revision the window compares against; it must be current, else `conflict`), `control_revision` and `mode_revision` (unsigned integers recorded as given; the plugin's host control record), `trust` (the closed object defined in `schema/shadow.json`: enumerated host-trust values and booleans only, no free text; recorded as given). Optional `scope` (`{project_ref, workspace_ref}`, opaque references): the Project and Workspace placement the window protects, supplied by the operator with the same trust as the policy baseline; it is the kernel's own reference for the `feed` and `status` evaluators and is returned in the window record. Optional `observed_from` (UTC ms, at most 600,000 ms before the open): observations captured from that instant are accepted, so the Apply that produced the window's baseline can be paired. Recorded and audited with the window. Result: `window_id` (`win_` + base32 of 128 random bits), `opened_at`. At most one window per swarm is open; opening another closes the previous one in the same transaction.
- `shadow.window.close` (operator). Params: `window_id`, `operation_id`, `reason` (as §3 rule 5 `reason`). Result: `closed_at`.
- A policy commit while a window is open does not close it. Observations name the revision they were evaluated against; a revision other than the window's is classified as snapshot drift (§13.5).
- `shadow.window.discard` (operator). Params: `window_id`, `operation_id`. Deletes the stored observations and comparisons of a closed window (for example after a flood) and keeps an audit event with the counts. A discarded window stays listed in reports as `discarded`; any evidence period that contains one is incomplete and never counts as gate evidence, so a history cannot be improved by discarding selected windows. An open window must be closed first (`conflict`).
- All three are idempotent per `operation_id` (§7.1). Opening, closing and discarding a window write an audit event (swarm, operator, window, revisions); observations do not.
- The kernel derives `baseline_trusted` for a window: true only if its `policy_revision` was committed by the operator principal that opens the window and the window's `control_revision` is not lower than that of the swarm's previous window. A lower `control_revision` marks the window `control_rollback`. `trust` is recorded as given; judging the host is outside the kernel (see the human's evidence rule in ADR 261208-034153).

### 13.4 Submitting observations

- `shadow.submit` (observer). Params: `window_id`, `observations` (1 to 256 items; the encoded request must fit `max_frame`, so the client batches by size). An unknown window, one whose swarm is outside the observer's scopes, or one bound to a different observer gets `not_found`. A known window that is closed answers normally, with every item `refused` / `window_closed`, so the plugin can count what it lost.
- Each observation: `observation_id` (as `idempotency_key`), `observed_at` (UTC ms, the plugin's clock; it must lie between the window's `observed_from` (or `opened_at`) minus the clock skew and the kernel's receive time plus the clock skew, default skew 60,000 ms, otherwise the item is `refused` / `observed_at_out_of_range`; the kernel stores both `observed_at` and its own `recorded_at`), `capture` (`{run_id, ordinal}`: the plugin's capture-run identifier as `idempotency_key` and a per-run monotone unsigned ordinal, used for ordering and restart tails), `kind` (`fact` or `stage`), and:
  - for `fact`: `fact` (`session_bound`, `session_epoch`, `turn`, `archive`, `occupancy`, `snapshot`) and `data`;
  - for `stage`: `attempt_id` (as `idempotency_key`), `operation` (one of the critical classes of the P2-1 design: `direct_send`, `capped_send`, `drain`, `expiry`, `agent_open`, `agent_turn`, `agent_archive`, `spawn`, `spawn_approval`, `terminate`, `model_guide`, `apply`, `reset`, `reconnect`, `restore`, `feed`, `status`), `stage` (`submit`, `enqueue`, `drain`, `handoff`, `expiry`, `outcome`), `policy_revision`, `native` (`{outcome, cause?}` with `outcome` one of `allow`, `deny`, `queued`, `expired`, `uncertain`, `handed_off`, `error`, and `cause` a code as `reason`), and `data`.
  - `data` is an object holding the comparator inputs for that fact or stage, defined per kind in `schema/shadow.json`. It carries identifiers, member IDs, counts, digests and lengths. It MUST NOT carry message `body`, `summary`, `thread_title` or any credential; "members" here means JSON object members: a `data` member the schema does not define makes the whole call `invalid_params` (the schema is closed; this is the first check of the order below). Swarm member IDs inside `data` that the referenced policy does not know are not a protocol error: the observation is recorded and its comparison shows the difference (for example `mismatch`, or `incomplete` with `member_missing`), because that disagreement is evidence. Encoded size of one observation: at most 16 KiB.
- Check order: schema validity of the whole request first (`invalid_params` for the call, before the window is looked up), then the window (`not_found`, or `window_closed` per item). Then per observation: `too_large`, then `observed_at_out_of_range`, then idempotency (an `observation_id` already recorded in the window is `duplicate` or `observation_conflict`), then the limits of §13.7 (`dropped`; a duplicate consumes no rate or store capacity), then `unknown_revision`, then the §13.8 table (`stage_not_allowed`, `attempt_closed`). Idempotency precedes the table so that a retried stage is answered `duplicate`, never refused.
- Result: `{results: [{observation_id, status, reason?}]}` in input order. `status` is one of:
  - `recorded`: stored. The observer is never told the classification; it is only in the operator's reports (§13.6), so an observer cannot probe the comparator;
  - `duplicate`: the same `observation_id` with the same encoded content was already recorded in this window by this observer. The same `observation_id` with different content is `refused` with `observation_conflict`. Idempotency and `attempt_id` grouping are scoped to the window: a new window starts fresh;
  - `dropped`: a limit (§13.7) was reached; counted as a gap, nothing stored;
  - `refused` with a `reason`, counted as a gap: `unknown_revision` (the `policy_revision` was never committed for the swarm), `attempt_closed` (a stage after the attempt's `outcome`), `stage_not_allowed` (the (operation, stage) pair is not in the §13.8 table), `observation_conflict`, `too_large` (over 16 KiB), `window_closed` (see below), `observed_at_out_of_range`. Everything else, including out-of-order and late observations, is recorded.
- A submission never waits: the kernel either records or drops each observation before answering. It never answers `busy` to `shadow.submit`; the observer treats `dropped` as final.
- `shadow.gap` (observer). Params: `window_id`, `gap_id` (as `idempotency_key`), `reason` (`queue_overflow`, `restart`, `unreachable`, `mapping_missing`, `baseline_missing`, `other`), `count` (unsigned, may be 0 when unknown), `from` and `to` (UTC ms). Records gaps the plugin saw before submission. The same window checks as `shadow.submit` apply, and it counts against the same rate. It is idempotent per (window, `gap_id`): a repeat with the same content returns the same result, different content gets `conflict`. Result: `{status: "recorded" | "duplicate"}`. Reports list observer-declared gaps separately from gaps the kernel counted itself.

### 13.5 Comparison

- Ordering: within one capture run, the kernel orders observations by `capture.ordinal`, not by arrival. Stage flow (§13.8) is applied in that order, and a stage is evaluated only against facts with a lower ordinal in the same run, or with an earlier `observed_at` in other runs. A predecessor that arrives after its attempt's terminal stage is recorded and classified `incomplete` / `out_of_order`, never re-evaluated with facts captured later.
- Facts only describe; they never imply an authoritative session bind, policy commit or placement. Fact kinds include, besides those in §13.4, `definition_drift` and `placement_retired` for native changes outside the instrumented operations (Load, Git import, promotion, migration, Destroy). A window restarted after a gap begins from a provenance-labelled `snapshot` fact; stages that need data the snapshot lacks are `incomplete`.
- Trust boundary: the kernel's decision is computed independently of the plugin's decision logic, but every input (facts, stages, native outcomes, gaps, `observed_at`) comes from the observer. A compromised observer or plugin host can fabricate or suppress them, and no protocol check can detect that. Comparisons are evidence about agreement between two implementations under the observer's account of events, not a tamper-proof record. Reports therefore always show the window's `trust`, `baseline_trusted`, observer and capture provenance, and whether a window may count as gate evidence is decided by the human's evidence rule.
- The kernel evaluates each stage when it records it, independently of the native decision, using the core rules (authorization, FIFO eligibility, expiry, concurrency, round-robin) against the referenced policy revision and the facts recorded for the window up to that observation. It stores both decisions, the references used and `comparator_version` (a string identifying the evaluation code, 1 to 64 characters from `A–Z a–z 0–9 . _ : / + -`, for example `kernel-0.2.0/1`), so a later comparator can re-classify without new input.
- Simulated decisions use a separate, simulated sequence namespace: per window and (swarm, origin node), starting at 1 (in 0.2 every observation is from the kernel's own node, so the origin is that node's `node_id`; multi-device adds an origin field later), assigned to send stages the kernel decides `allow`. The comparator checks that the native aliases (`#N`) of a window are unique and increasing, and reports `mismatch` with `alias_reused` or `alias_not_monotone` otherwise. A shadow observation never creates a message, delivery, lease, session or idempotency row, never consumes an `origin_seq`, and never shares a transaction with delivery state.
- `classification` is one of:
  - `match`: both decisions agree;
  - `expected_difference` with a `code` from the registered list. Each code applies only in its stated direction and reason; any other difference is a `mismatch`:
    - `member_level_lease_authorization`: `drain`, native denies or expires and the kernel allows, and the native reason is a rebinding or liveness check that the kernel does not make (§7.1);
    - `label_routing_recovery`: `direct_send`, native allows through label routing in the documented binding-recovery state and the kernel denies for the missing binding;
    - `manual_approval_pending`: `spawn`, native leaves the spawn pending for human approval (`queued`) and the kernel, which has no approval workflow, allows it;
    - `round_robin_order` and `native_provider_block`: `drain` ordering and provider-cap differences measured against the same captured state;
  - `mismatch` with a `code`;
  - `incomplete` with the missing inputs (for example `baseline_missing`, `facts_missing`, `snapshot_drift`, `evaluator_unavailable`);
  - `recorded_only`: a stage the kernel cannot evaluate independently because it only reports a native effect (for example the `outcome` of a send, or whether Paseo accepted a handoff). It is stored and counted, but never paired, so it is excluded from the paired denominator and from match counts.
- A window with `baseline_trusted` false or `control_rollback` is reported separately and never counted as gate evidence; its comparisons are kept.
- Evaluators in 0.2: sends, drain, expiry, spawn, spawn approval, terminate, model guide and agent events are evaluated with the core rules. For every operation, the kernel evaluates the decision stages (the stages where the native path decides: `submit`, `enqueue`, `drain`, `expiry`); stages that only report a native effect (`handoff`, `outcome`, including the outcome of agent open, turn and archive) are `recorded_only`. An `expiry` stage carries a required `trigger`: `deadline` (the native deadline passed) is evaluated with the expiry rule; `authorization` (the native path withdrew the item because its authorization, liveness or placement no longer holds) is `recorded_only`: a drain's failed re-check is paired at that drain stage, where `member_level_lease_authorization` applies, and a whole-placement withdrawal is described by its placement facts (P2-9 live finding #642). The exception is an effect stage the kernel can check against its own state: the `outcome` of `apply` is evaluated by comparing the reported policy digest with the digest the kernel committed, so it is paired. `apply` compares candidate validation and the committed policy digest. `reset`, `reconnect` and `restore` check that the target member exists in the referenced policy and that the placement change is consistent with the recorded facts. `feed` and `status` outcomes are evaluated, an exception to the effect-stage rule like `apply`, because the kernel holds its own reference (the window `scope` and the policy):
  - Both: a window without `scope` gives `incomplete` / `scope_baseline_missing`; a missing `project_ref` or `workspace_ref` gives `incomplete` naming it; a `reconnect` or `restore` with Workspace scope recorded earlier in capture order gives `incomplete` / `scope_changed` (the plugin opens a new window to rebaseline). Otherwise the kernel allows exactly when both references equal the window `scope`, else denies with `scope_mismatch`. A `member_id` that is not a policy member is denied with `unknown_member`. `rows`, `source`, wake and the plugin's own `placement` report are observed effects, never compared.
  - `status`, when the scope decision is allow and `provider_counts` is present: the provider set must equal the policy's `per_provider` keys together with the providers of policy members whose latest `session_bound` fact before the stage is live (the native set counts only live Swarm sessions) (`provider_set_differs`); a reported provider outside that set is accepted only when `running` is 0, `queued` is above 0 and no `cap` is given, because native waiting items name their provider even after its sessions ended (P2-9 live finding #632), and its row takes no further part in the comparison; if a live `session_bound` fact names a member that is not in the window's policy, the stage is `incomplete` / `policy_stale` (the plugin opens a new window to rebaseline); each `cap` must equal the policy cap (`cap_differs`); `running` per provider must equal the policy members of that provider whose latest occupancy fact before the stage is `running` or `awaiting_permission` (not `initializing`: the native `running` count) and whose latest `session_bound` fact matches (`running_differs`). If any live-bound member of a provider has no occupancy fact, the stage is `incomplete` / `facts_missing`, never a partial pairing. When native allows and the kernel denies `feed` or `status`, the classification code is the kernel cause (`scope_mismatch`, `unknown_member`). `queued` is an observed effect. Without `provider_counts`, only the scope is paired and the stage is `incomplete` naming `provider_counts`.
  - Both evaluators are required before any window can support a phase-3 switch.
- `spawn_approval` sees a pending proposal only if its spawn was captured earlier (same run: lower ordinal; otherwise earlier `observed_at`); otherwise `incomplete` / `proposal_missing`.
- Generated lineage (P2-13 finding #718). The policy a window compares against may contain generated members with `parent_member_id` (§7.2); the plugin's baseline projection includes the generated members that are live and verified at Apply. Within a window the kernel keeps a simulated lineage overlay, never written to the committed policy: when it decided a `spawn_approval` (or an automatic `spawn`) `allow` and a later `session_bound` fact binds that attempt's `new_member_id`, the overlay gains that member with its parent, its depth and the requested grants narrowed by the parent's effective grants; a terminate `outcome` that the kernel allowed removes the target and its recorded descendants. Authorization of later stages in the window uses the policy together with the overlay, including the ancestor-chain check. An actor, sender, recipient, parent or target that is in neither but has a live `session_bound` fact makes the stage `incomplete` / `lineage_unknown`, never a deny or a mismatch.
- Stage `data` carries what an independent evaluation needs, not only the native outcome: for sends and drains the endpoint binding state (`matched`, `missing`, `foreign`, `mismatch`, `unchecked`) and occupancy and reservation facts; for a drain, `running` and `reserved` partition the native occupied count, and `prior_state` (`queued` or `sending`) says whether the item already holds a slot: a `sending` retry is evaluated as allow after authorization, with no cap or FIFO check (§7: a dispatching lease keeps its hold). `prior_state` is required: protocol 0.2 is a draft with no released producer, so a drain stage without it is invalid (`invalid_params`); for spawn the normalized requested and delegable grant lists (at most 32 each); for reconnect and restore a list of 0 to 64 placement changes; for handoff whether Paseo was called; for terminate the cascade targets (at most 64, with a truncation flag). Fields the plugin could not determine are omitted and listed in an `unavailable` array; the comparison is then `incomplete` with those names. Exact shapes are in `schema/shadow.json`.

### 13.6 Reports

- `shadow.report` (operator). Params: `swarm_id`, `window_id?`. Result: per (`operation`, `stage`): counts per classification and per `code`, plus `missing`, `late`, `expired` and `dropped` counts with reasons, the window's revisions and `trust`, and the gap list. Zero eligible pairs for a class is reported as `no_evidence`, never as zero mismatches. Every (operation, stage) pair of the §13.8 table is listed in every report, with `no_evidence` where nothing was classified, so an operation that was never observed stays visible instead of vanishing.
  - `late`: `recorded_at − observed_at` above the late threshold (default 60,000 ms).
  - `missing`: a stage implied by earlier stages of the same attempt that has not arrived by the attempt's native deadline plus the late threshold, or, for stages without a native deadline, by the stage horizon (default 300,000 ms) plus the late threshold.
  - `expired`: an observation whose `observed_at` was older than the stage horizon when it arrived; it is stored but not paired.
- `shadow.windows` (operator). Params: `swarm_id`, `cursor?`, `limit?`. Result: windows newest first with `window_id`, state (`open`, `closed`, `discarded`), `observer`, revisions, `trust`, `baseline_trusted`, `control_rollback`, the open/close/discard `operation_id`s and times. Lets the plugin recover receipts after a lost reply.
- `shadow.stages` (operator). Params: `swarm_id`, `window_id?`, filters (`operation`, `stage`, `classification`), `cursor?`, `limit?` (as `message.list`). Optional filters also include `attempt_id` (all stages of one attempt) and `code` (rows whose classification code or missing list contains it). Result: stage records with both decisions and their references; stage `data` is not returned.
- Both are bounded by §7 response-size rules. Each report row counts `recorded_only` stages separately. A window's capture summary (`captures`) counts distinct ordinals per run: `ordinal_gaps` = (`max_ordinal` − `min_ordinal` + 1) − distinct ordinals, and `ordinal_duplicates` counts observations that reuse an ordinal already recorded in that run (a capture anomaly that is shown, never used to fill a gap). The kernel maintains per-window aggregates as observations are recorded, so `shadow.report` costs no more than the number of rows and codes it returns. `shadow.report` lists at most 256 gaps and 256 codes per row, with `gaps_truncated` / `codes_truncated` flags; details are in `shadow.stages`.

### 13.7 Limits and retention

Defaults, configurable per kernel home:

| Setting | Default |
|---------|---------|
| Observations per `shadow.submit` | 256 |
| Stored observations per window | 1,000,000; beyond that `dropped` |
| Stored shadow observations per kernel | 5,000,000; beyond that `dropped` |
| Observations accepted per observer principal (all its connections together) | 2,000 per second; beyond that `dropped` |
| Shadow share of the kernel request queue (§8) | 256 of the 1,024 slots, served only when no operator or driver request is waiting (operator and driver requests are always executed first); a `shadow.submit` or `shadow.gap` that would exceed it is answered at once with every item `dropped` (for `shadow.gap`: `busy`), so operator and driver requests always find room |
| Observer connections per principal | 4 |
| Clock skew for `observed_at` | 60,000 ms |
| Late threshold | 60,000 ms |
| Stage horizon | 300,000 ms |
| Shadow retention | 30 days, bounded passes as §8; shadow rows write no audit events |

### 13.8 Stage flow

The normative stage-flow table and its rules are in `stage-flow.md` beside this file. It defines, per operation: the allowed stages, the first stage, the next stage or `closed` for each (last stage, `native.outcome`), the deadline source of each implied stage, and how the kernel derives `stage_not_allowed`, `attempt_closed` and `missing`. In particular, every stage the table implies for an attempt is tracked on its own, including interior stages and stages before the first recorded row; each is `missing` after its own deadline plus the late threshold, and no later or terminal row suppresses it.
