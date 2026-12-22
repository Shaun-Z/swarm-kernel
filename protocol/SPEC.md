# Swarm Kernel Protocol — Specification

- Version: **0.1-draft** (`MAJOR.MINOR` = `0.1`); §15 drafts **0.4** (harness-neutral core, ADR 261221-232657), which replaces 0.1–0.3 when it lands (§15.1); §13 drafts **0.2** (shadow comparison); §12.4–§12.5 and §14 draft **0.3** (kernel-primary, ADR 261209-140000). Not yet stable: any change before 1.0 may break compatibility, but every change bumps MINOR and updates the vectors. One exception: §12.4–§12.6 and §14 are an open draft of 0.3 until the first real Swarm is switched to the kernel, and change within 0.3 until then (Lead ruling #3536). After that the rule holds for them too.
- Owner: Kernel Lead. Changes go through a QUESTION or CHALLENGE to the Lead first (see `AGENTS.md`, "Protocol and interfaces").
- Normative sources (ADRs live in `.forge/adr/` of the plugin repository Shaun-Z/paseo-agent-swarm): ADR 261208-034149 (identity and authorization), 261208-034150 (transport and wire), 261208-034151 (delivery and ledger), 261208-034152 (driver and operations); for 0.3 also 261208-201500 (Operator authentication) and 261209-140000 (phase 3, kernel-primary). If this file and an ADR disagree, the ADR wins; report the conflict to the Lead.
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

Version 0.2 adds shadow comparison (§13). Version 0.3 adds the kernel-primary authority: Operator passphrase grants (§12.4–§12.5), the per-Swarm authority record and switch fence, kernel-owned member lifecycle, lifecycle intents and the authoritative reads (§14). Each version is the previous one plus its sections; §14.1 gives the negotiation rules. Version 0.4 (§15) is the exception: it is a new baseline, 0.3 with the Paseo-specific parts moved into the Paseo migration extension (§15.12) and the changes of §15 applied, and a 0.4 kernel offers no earlier version.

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
   - `max_frame`: chosen by the kernel alone, within 16384–1048576. In 0.1 the client cannot request a value; a client that cannot accept the chosen value closes the connection. This is the downward negotiation of ADR 034150 §4. `shadow.report` has no pages: an empty window's report takes less than 10 KB and the largest possible one less than 800 KB, so a kernel with a smaller `max_frame` may answer it `internal` (§7.1);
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
- Methods that take `operation_id` are idempotent per (principal, method, `operation_id`). A retry with identical params returns the original result. The same `operation_id` with different params gets `conflict` / `operation_conflict`, for every such method (Lead #327); a session below 0.3 gets `conflict` without a reason.
- A session reference (`from`, `viewer`, `session`) must name a session bound in that swarm. An unknown session gets `not_found`. A known session whose epoch is not current gets `conflict`.
- Results are sent only after the change they report is durably committed.
- A response never exceeds the negotiated `max_frame`. `message.list` and `driver.lease` return fewer items than asked when the encoded result would not fit, but at least one, and `message.list` then carries `next_cursor`. So that every admitted message can be returned, `message.send` rejects with `invalid_params` a message whose encoding as the single item of a `driver.lease` result would exceed `max_frame`. A stored message can then fail to fit only if `max_frame` was lowered by configuration after its admission: `message.get` answers `internal` for it, `message.list` and `driver.lease` skip it (the delivery stays `queued` and expires at its deadline), and the connection stays open. A skipped item does not count against `max` or `limit`. The FIFO rule is unchanged: while the skipped delivery is `queued`, later messages of the same (sender, recipient) pair stay behind it until it expires; other pairs and recipients are unaffected. The same rule covers the policy (Lead ruling #1441): `policy.commit` rejects with `invalid_params` a policy whose `policy.get` result, encoded as it would be served, plus 512 bytes reserved for the response envelope, would exceed `max_frame` (the reserve `message.list` and `driver.lease` use). A stored policy can then fail to fit only after `max_frame` was lowered by configuration: `policy.get` and `swarm.handback.get` with `part: policy` answer `internal` with an operational note, the connection stays open, and every other read, including the other hand-back parts, is unaffected. `swarm.list`, `member.proposals`, `intent.list` and `shadow.windows` follow the same rule as `message.list`: fewer items when the encoded result would not fit, but at least one, and then `next_cursor`. Any other response that would exceed `max_frame` is answered `internal` with an operational note, and the connection stays open. For a method that changes state, `internal` does not mean that nothing was committed: a retry with the same `operation_id` never applies the change twice and returns the stored result once it fits. Until then `operation.lookup` also answers `internal`, never `absent`.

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
6. Queue limits: otherwise `busy` with `retry_after_ms`. Limits count non-terminal deliveries (`queued`, `dispatching`, `uncertain`). Defaults, configurable per kernel: 256 per sender member, 256 per recipient member, 4,096 per swarm, 16,384 per kernel; `retry_after_ms` 1,000. The per-swarm limit may be lowered but not raised above 4,096: a configuration above it is refused at start, because the hand-back delivery cap (§14.10) rests on it.

Admission allocates `origin_seq` and `delivery_id`, sets `expires_at_ms` = admit time + the policy's `expiry_minutes`, and creates the delivery in `admitted`, then moves it to `queued` in the same transaction.

**`message.get`, `message.list`**

- An operator reads every message of its swarms and MUST NOT send `viewer`. A driver MUST send `viewer` (ADR 034151 §7).
- A viewer sees exactly the messages its member sent or received. A `reply_to` ID inside a visible message is shown even if the referenced message is not visible.
- `message.get` of any other message gets `not_found`.
- `message.list` returns visible messages in ascending (`origin_node`, `origin_seq`) order, optionally filtered by `thread_id`.
  - `limit` defaults to 50; the maximum is 200.
  - `next_cursor` is present only when more messages exist.
  - A cursor is opaque and valid only for the same params and the same principal. Every paged read follows this rule at every version (0.1–0.3): `message.list`, `swarm.list`, `intent.list`, `member.proposals`, `shadow.windows`, `shadow.stages`, `swarm.handback.get`, `swarm.mode.manifest` and the `swarm.status` member cursor. A cursor issued for other params or to another principal, including one with the same scopes, gets `invalid_params`, the existing invalid-cursor error. (Correction, Lead ruling #1693 D1: earlier text bound cursors to params only. A client that holds a cursor across a kernel upgrade gets `invalid_params` once and restarts the listing from the first page.) The binding is an unkeyed hash over a per-method label, the principal and the params, not a MAC, and it does not cover the position, so a client can construct a cursor with any position for its own principal and params (Lead ruling #1877). The kernel treats the position as untrusted input: a malformed one gets `invalid_params`, and scope, visibility and the per-page limits are applied to every row, so a constructed position only moves that caller's own page start or ends its listing early. Clients still treat cursors as opaque.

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
- A `queued` delivery whose deadline has been reached (now ≥ `expires_at_ms`, with the time of the request) is not eligible, in every protocol version and for `native` and `kernel` Swarms. This comes before the check of its authorization: the lease leaves such a delivery as it is, and the next timer pass settles it by its deadline (§8). Until then it stays the head of its sender's FIFO, so later messages of that pair wait; other senders are not affected. The kernel MUST start a timer pass no later than 1 second after the end of the previous one, or directly after the request it is working on when that ends later. A pass handles every delivery that is due, so a lease finds a delivery in this condition only when its deadline was reached, or it came back to the queue, after the last pass began. Only a failed write makes the wait longer: the next pass tries again. A delivery in `dispatching` is not affected; its deadline is handled as before.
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
- The report speaks about the handoff only. A turn that fails after `handed_off` changes no delivery; the Driver reports it with `driver.availability` (§14.15).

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
- `message.state` goes to operator connections scoped to the swarm and to the driver that attested the sender. A message sent with a session credential (§15.3) has no such driver: its events go to operators only, at every state change, never to the driver that owns the sender's session, the issuer or the recipient's driver. It is emitted after every committed state change, on a best-effort basis (§9).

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
| `message.state` | operator, the driver that attested the sender (none for a message sent with a session credential, §7.1) | `{message_id, delivery_id, state, outcome_unknown}` (all required; schema `events.json`) |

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
- Rotation keeps the kind, the operator link and the scopes, and replaces the token hash and raises the credential epoch in one transaction. The old token stops working at once. A revoked principal cannot be rotated. Rotating an operator does not rotate the drivers and observers created under it, and it deletes the operator's passphrase and grants (§12.4).
- Revocation invalidates the token, raises the credential epoch and empties the scopes, in one transaction. Revoking an operator revokes every driver created under it in the same transaction. Revoking a driver or an operator also ends the sessions it owns, in every Swarm (§15.4): a driver's own sessions, an operator's pull-only sessions and, through its drivers, theirs. Revocation is idempotent: revoking a revoked principal succeeds and changes nothing. An unknown `principal_id` is an error.
- **At any time at most one live operator has a Swarm in its scopes.** An operator gets a Swarm only by registering it as new (§7.1) or by adopting it when no live operator has it (§12.6). The drivers and observers created under that operator share it.
- **Revoking an operator orphans its Swarms.** After `principal revoke`, every Swarm that operator had in its scopes has no operator. Until another operator adopts it offline (§12.6), nothing can change its policy, switch it, close an open transition or downgrade it. Revocation still always succeeds.
- **A leaked token or a lost passphrase:** rotate, do not revoke. Rotate the operator, set a passphrase again if it had one (§12.4), then rotate each driver and observer under it whose token may also have leaked. Revoke an operator only when none of its Swarms is needed any more.
- Every create, rotate and revoke writes an audit event in the same transaction: the `principal_id`, kind, action and time, never the token or its hash.
- The kernel re-validates the principal's credential epoch on every request: every later request on a connection whose principal was rotated or revoked gets `unauthenticated`, and the connection closes. A request already executing may still complete reads (any write it completed before the revocation or rotation committed stands, and the revocation sees it, §12.3), but no write it would make after that commit takes effect: every write made for that request re-checks the principal inside its transaction and is refused as `unauthenticated`, and the connection closes. Timer, tick and offline maintenance writes are made for no request principal and are not checked this way. So no Swarm is registered (`swarm.register`) or created (`swarm.create`, §15.5 step 0) for an operator after its revocation or rotation committed; after a revocation it would have no operator and be missing from what the revocation reported. A caller inside the kernel's own process, which authenticated with no credential, is refused only when its principal is stored and revoked.
- **Connections that send nothing.** The kernel checks the epoch before it sends an event, and sends none to a connection whose principal was rotated or revoked. Its timer also closes every such connection that has no request in flight, which frees the connection's slot and ends its Driver attachments (§14.2). This applies to operators, drivers and observers. A client can therefore find the connection closed instead of getting `unauthenticated` for its next request. Connecting again with the old token gets `unauthenticated` in the handshake.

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
| `swarm-kernel principal revoke --id <principal_id>` | Prints `{"principal_id", "revoked": true, "orphaned_swarm_count", "orphaned_swarms"}`; see below |
| `swarm-kernel principal list` | Prints `{"principals": [{"principal_id", "kind", "operator"?, "scopes", "revoked", "credential_epoch"}]}` in creation order; never tokens or hashes |
| `swarm-kernel status` | Prints `{"running": <bool>, "versions", "kernel_instance_id"?, "pid"?}`; see below |
| `swarm-kernel version` | Prints `{"version", "protocol_versions"}` |
| `swarm-kernel operator passphrase set --id <op_id>` | 0.3 (§12.4). Only when the operator has no passphrase. Reads the new passphrase twice, shows a new recovery code once on the terminal, writes both hashes and an audit event. Prints `{"principal_id", "passphrase_set": true}` |
| `swarm-kernel operator passphrase change --id <op_id> [--new-recovery-code]` | 0.3. Reads the current passphrase (subject to backoff), then the new one twice. Keeps the recovery code unless `--new-recovery-code`. Audited |
| `swarm-kernel operator passphrase recover --id <op_id>` | 0.3. Reads the recovery code (subject to backoff), then a new passphrase twice; replaces both hashes, shows a new recovery code, deletes the operator's unconsumed grants. Audited as `recovered` |
| `swarm-kernel operator passphrase status --id <op_id>` | 0.3. Prints `{"principal_id", "passphrase_set", "failures", "set_at_ms"?, "changed_at_ms"?, "next_attempt_at_ms"?}`; never a hash. `set_at_ms` and `changed_at_ms` are present only while a passphrase is set: `change` and `recover` move only `changed_at_ms`, and a `set` after a rotation starts both again |
| `swarm-kernel operator approve --request <path> [--receipt <path>] [--ttl-seconds <n>]` | 0.3. Issues one grant for the request (§12.4). Needs a running kernel. Prints `{"grant_id", "expires_at_ms"}` |
| `swarm-kernel swarm downgrade prepare --swarm <swarm_id> --native-mode <off\|shadow> --operation-id <op> --out <path>` | 0.3. Writes the request file for `swarm downgrade` with the current revisions (§12.5). Needs the kernel stopped. Changes nothing in the ledger and asks for no passphrase. Prints a summary |
| `swarm-kernel swarm downgrade --request <path> --receipt <path>` | 0.3. Offline downgrade (§12.5). Needs the kernel stopped. Prints the hand-back record (§14.10) |
| `swarm-kernel swarm adopt --operator <op_id> --swarm <swarm_id>` | 0.3. Gives a Swarm without a live operator to this operator (§12.6). Needs the kernel stopped. Prints the adoption record |
| `swarm-kernel swarm show --swarm <swarm_id>` | 0.3. Prints the current authority state and policy of a Swarm from the ledger (§12.5). Needs the kernel stopped. Changes nothing |
| `swarm-kernel swarm receipt show --receipt-id <id>` | 0.3. Prints a hand-back record (§14.10) and its consumption state without consuming it. Changes nothing (§12.5) |
| `swarm-kernel swarm receipt consume --receipt-id <id> --swarm <swarm_id> --operation-id <op> --digest <d> --consumer-operation-id <c>` | 0.3. Consumes a hand-back record once per consumer operation and prints it (§12.5) |

- The `principal` commands work whether or not `serve` is running: they write through the store's own transactions. They never migrate the schema while another process holds the lock. If the store has an older schema, the command takes the lock, migrates and proceeds; if `serve` holds the lock, the command fails and says the kernel must be stopped to upgrade.
- `principal revoke` on an operator reports the Swarms it leaves without a live operator (§12.2), read in the same transaction as the revocation: `orphaned_swarm_count` is their number and `orphaned_swarms` the first 100 of their IDs in order. For a driver, an observer or an operator that was already revoked they are 0 and `[]`. When the number is above 0, the command also names `swarm adopt` (§12.6) on stderr as the way to give such a Swarm to another operator. The command never prompts. If the result cannot be written to stdout, the revocation has still been committed: the command says so on stderr and exits 0. `principal create` and `principal rotate` exit non-zero in that case, because the new token is lost (§12.2).
- `credential_epoch` starts at 1 and rises by one with every rotation and with the revocation. An epoch or a `set_at_ms` that the human cannot account for is a sign that someone else rotated the operator; §12.4 "Evidence after a rotation" then applies.
- `status` creates nothing. `running` is true exactly when another process holds the instance lock, tested with a non-blocking lock attempt on an existing `lock` file; an absent home or lock file means `running: false`. `versions` comes from the binary. `kernel_instance_id` and `pid` are printed only when `running` is true and `discovery.json` passes the §11 checks. An invalid home exits non-zero. `status` connects to nothing and never prints the secret.
- Windows: `serve` exits with an "unsupported platform" error until the platform crate provides named pipes and ACL checks. The other commands work.
- The `operator passphrase`, `operator approve`, `swarm downgrade`, `swarm downgrade prepare` and `swarm adopt` commands are Unix-only and fail closed elsewhere (§12.4). `swarm show`, `swarm receipt show` and `swarm receipt consume` read no secret and work on every platform (Lead ruling #1387). No `operator` command removes a passphrase, or replaces one without the current passphrase or the recovery code. When both are lost, use `principal rotate`, which deletes the passphrase, the recovery code and the grants, and then `operator passphrase set`. Both are audited and need only access to the kernel home. The operator keeps its `principal_id` and its Swarms; §12.4 "Evidence after a rotation" says which phase-3 evidence still counts. `principal revoke` and `principal create` is not a replacement: the new operator gets the old one's Swarms only by adopting them one by one with the kernel stopped (§12.6).

### 12.4 Operator passphrase and grants (version 0.3, draft)

Sources: `docs/phase3-operator-passphrase.md` (16c3ef1, revision 16fa6b7) with the Lead rulings in its §7 and §9, ruling #761, and ADR 261209-140000 §2. ADR 261208-201500 calls the grant an "operator session"; there is no session, only single-request grants.

**Model.** The plugin writes the exact kernel request it will send into a request file. The human runs `operator approve` (§12.3) in a host terminal. The CLI verifies the passphrase and writes a **grant** bound to that request. The plugin then sends the unchanged request; the kernel matches the grant by digest and consumes it before executing. No secret crosses plugin RPC or the socket, and no wire method creates, reads or removes a passphrase or a grant.

**Stored records** (in `ledger.sqlite3`; never returned by any method or command, never logged):

- Per operator: the Argon2id PHC string of the passphrase, the Argon2id PHC string of the recovery code, a record `format` (1), and set/changed times.
- One kernel-wide attempt counter: consecutive `failures` and `next_attempt_at_ms` (wall-clock ms). One counter covers every operator.
- Grants: `grant_id` (`grt_` + 64 hex chars of 256 random bits; not a bearer secret, nothing presents it), `principal_id`, `node_id`, `kernel_instance_id`, `kind` (`operation` or `read`), `method` (`operation`) or the read method set (`read`), `swarm_id`, `operation_id` and `request_digest` (`operation` only), `issued_at_ms`, `expires_at_ms`, `consumed_at_ms`.
- Revoking or rotating an operator deletes its passphrase record and all of its grants in the same transaction; a rotated operator must set a passphrase again.

**Argon2id.** Parameters m = 131,072 KiB, t = 3, p = 1, a 16-byte random salt, constant-time verification. A stored hash whose parameters are below the floor (m ≥ 65,536 KiB, t ≥ 2) is treated as corrupt and never verifies. Verification runs only in the CLI process, never in `serve`.

**Passphrase input.**

- Read only from the controlling terminal with echo off, never from stdin, arguments or the environment; without a terminal the command fails with `no_terminal`. This is a guard against accidental scripting, not a security boundary.
- Unix only. On other platforms every command that reads a passphrase or recovery code fails closed with `unsupported_platform`.
- 12 to 1,024 bytes of UTF-8, not normalized; one trailing `\n` or `\r\n` is stripped. Buffers are zeroed after use (best effort).
- On Linux the process marks itself non-dumpable before reading a secret.
- Recovery code: 20 random bytes, base32 in groups, shown once on the terminal (never on stdout) when the passphrase is set, stored only as an Argon2id hash. The human keeps it off the host.

**Backoff** (applies to `approve`, `change`, `recover`, `swarm downgrade` and `swarm adopt`):

- The first 3 consecutive failures have no delay. After failure n > 3, `next_attempt_at_ms` = now + min(2^(n−3) s, 60 s). An attempt before then fails with `backoff` and the remaining time, without reading a secret. There is no permanent lockout; a success resets the counter.
- A wrong passphrase, a wrong recovery code and a missing or corrupt hash produce the same message and the same audit event. One invocation is one attempt; the CLI never retries.

**Request digest.** `request_digest` = `"sha256:"` + hex(SHA-256(C({"method": m, "params": p}))), where C is the canonical JSON of RFC 8785 restricted to I-JSON integers (the protocol has no floating-point values): object members sorted by UTF-16 code units, no insignificant whitespace, strings in the RFC 8785 escaping. `params` are exactly the params the plugin will send.

**Grant rules.**

- **Lifetime:** `--ttl-seconds` defaults to 300 and is at most 900. The kernel denies a grant when its clock is before `issued_at_ms` (issued in the future) or when `expires_at_ms − issued_at_ms` exceeds 900 s, whatever wrote the row. Expiry uses the kernel's wall clock; a backward clock step can extend a grant by the size of the step (documented under R1).
- **Consume first:** an `operation` grant is consumed in its own committed transaction before the operation executes, and stays consumed whatever the outcome (including `invalid_params` and `conflict`). A failed operation needs a new approval. A retry of an `operation_id` whose operation already committed returns the stored result (§7.1) and needs no grant.
- **Read grants** are multi-use until expiry (at most 900 s) and cover a closed method set for one Swarm: `shadow.report`, `shadow.windows`, `shadow.stages` (ruling #761). A read grant never authorizes a write or any other method.
- **Message reads are not gated** (Lead ruling #953). The Operator's `message.get` and `message.list` are token-only on every Swarm: the Feed is a continuously used view, and gating reads gives no confidentiality under R1, because a same-user process can read `ledger.sqlite3` directly. Member-level filtering (ATK-015) stays, through the Driver-attested `viewer` rule (§7.1, §14.11). Residual: any holder of the operator token reads every message of its Swarms.
- **Binding:** a grant is valid only for its principal, on its `node_id`, under the current `kernel_instance_id`. `serve` deletes every grant of earlier instances at start, with one audit event carrying the count, so a restart always needs a fresh approval.
- **Uniform deny:** a missing, mismatched, expired, consumed, future-issued, over-long or foreign-instance grant gets the same error: `forbidden` with `data.reason: "approval_required"` (0.3 sessions; bare `forbidden` in lower sessions). It never says which check failed.

**When a request needs a grant** (the gated methods):

| Swarm authority (§14.2) | Gated methods | Applies to |
|---|---|---|
| Any | `swarm.mode.begin` (both directions), `swarm.reconcile` | Every operator |
| `kernel` | `policy.commit`, `member.approve`, `placement.change`, `delivery.resolve`, `intent.resolve` | Every operator, with or without a passphrase. An operator without a passphrase cannot perform them |
| Managed `native` (`mode_revision` > 0, §14.2) | `policy.commit`, `delivery.resolve`, `intent.resolve`; the shadow methods as for never-switched `native` | Every operator, as for `kernel` |
| Never-switched `native` | `swarm.register`, `policy.commit`, `delivery.resolve`, `shadow.window.open`, `shadow.window.close`, `shadow.window.discard`; reads `shadow.report`, `shadow.windows`, `shadow.stages` | Only operators that have a passphrase. Operators without one behave exactly as in 0.1 and 0.2 |

`member.reject`, `swarm.mode.settle`, `swarm.mode.commit`, `swarm.mode.abort` (bound to a gated `swarm.mode.begin`, §14.9), `swarm.handback.consume` (bound by digest to a committed downgrade, §14.10), `member.reset` (Lead ruling #953: it only re-creates a session from an approved launch digest; token-only and audited, a same-user reset is a DoS residual under R1), `member.terminate` with scope `remove` or `stop_all` (ADR 261212-193000 §3: it only takes authority away, and a stop must not wait for a passphrase; residual in §14.6), `driver.attach`, the Operator's `message.get` and `message.list` (below) and the reads `swarm.mode.get`, `swarm.list`, `operation.lookup`, `swarm.handback.get`, `lineage.get`, `member.proposals`, `intent.list`, `capability.check` and `swarm.status` are not gated.

**Check order** for a gated request: role authorization (§7.1), then the grant lookup and consumption, then resource checks. A missing grant reveals nothing about the resource.

**Recording.** Every gated operation records `auth_method` (`token` or `token+passphrase`) and `grant_id` on the committed record (policy revision, window, transition, approval, resolution) and in its audit event. Only `token+passphrase` counts as phase-3 evidence. An operator's `member.terminate` is not gated but records `auth_method: "token"` in the same two places. Window records and the phase-3 evidence views return `auth_method`.

**Evidence after a rotation.** Rotating an operator deletes its passphrase, recovery code and grants but keeps its principal, and `baseline_trusted` (§13) compares principals, not credential epochs. The kernel therefore keeps trusting the baselines and windows from before the rotation. The human reviewing the evidence applies this rule: if the rotation replaced a lost or exposed passphrase, or the human cannot say why the operator was rotated, commit a new baseline, open a new window and do not count earlier windows as phase-3 evidence. After a planned rotation where the old passphrase was never lost or exposed, earlier evidence stands. The kernel does not enforce this rule. Anyone with access to the kernel home can rotate an operator and set a new passphrase (R1); both steps are audited, but no command prints those audit events today. The traces a command does show are `credential_epoch` in `principal list` and `set_at_ms` in `operator passphrase status` (§12.3).

**Audit events** (identifiers only; never passphrases, recovery codes, hashes or salts): `operator.passphrase.set`, `.changed`, `.recovered` (with `recovery_code_rotated`); `operator.passphrase.failed` (`command`, `failures`); `operator.grant.issued` (`grant_id`, `principal_id`, `node_id`, `kind`, `method`, `swarm_id`, `operation_id`, `request_digest`, `expires_at_ms`); `operator.grant.consumed` (`grant_id`, outcome); `operator.grant.purged` (new `kernel_instance_id`, count).

**Request file** (read by `operator approve`): opened without following a symlink, owner-only, at most 64 KiB of I-JSON: `{"format": 1, "operator": <op_id>, "kind": "operation" | "read", "method": <string>, "params": <object>, "receipt": <absolute path>?}`. Unknown members are rejected. `method` must be a gated method of the kind. For `operation`, `params` must carry `operation_id`. For `read`, `method` is one method of the read set and `params` is `{"swarm_id"}`; the grant covers the read set for that Swarm and nothing else. The summary shown to the human is derived by the CLI from `method` and `params` only: operator, method, Swarm, operation ID, expected revisions, digests and, for `swarm.mode.begin`, the target authority, the import list and the confirmed expected-difference codes.

**`operator approve` steps.** (1) Read and validate the request file. (2) Require a running kernel (`status` logic and discovery); otherwise fail with `kernel_not_running`; record its `node_id` and `kernel_instance_id`. (3) Show the summary. (4) Apply backoff, read and verify the passphrase. (5) In one transaction: check the operator is not revoked and its credential epoch is unchanged, insert the grant, reset the counter, append `operator.grant.issued`. (6) Write the receipt exclusively and owner-only: `{"operationId", "digest", "grantId"}` (the phase-2 receipt plus `grantId`); if that fails, delete the grant in a second transaction and exit non-zero. (7) Print `{"grant_id", "expires_at_ms"}`.

### 12.5 Offline downgrade (version 0.3, draft)

ADR 261209-140000 §6.7 item 2 and §10 Q2-A. When the kernel cannot answer, the human stops `serve` and runs `swarm downgrade` (§12.3). The kernel-home lock proves only that `serve` is stopped, not that the Driver stopped, so the plugin must already have stopped and drained its own Driver path for the Swarm before using the receipt.

**Transaction.** The command:

1. Takes the instance lock (§12.1). If `serve` holds it, it fails with `kernel_running`: an online downgrade uses `swarm.mode.begin` instead.
2. Reads the request file (as in §12.4, `kind: "operation"`, `method: "swarm.downgrade"`, params as below; `--receipt` is required and a `receipt` in the file must name the same path). It then looks up an earlier run of the same `operation_id` (below) and runs the compare-and-set of step 3 as a pre-check, so a stale request fails with `conflict` before any passphrase attempt (the revisions are readable to the home's owner anyway, R1). Only then does it show the summary, apply backoff and verify the passphrase of `operator` directly against the store. This is the offline counterpart of `operator approve`; no grant row is written, and the audit records `auth_method: "token+passphrase"` with `offline: true`. A wrong passphrase writes `operator.passphrase.failed` with `command: "swarm downgrade"`. The operator must not be revoked (an unknown or revoked operator gets `forbidden`) and must have the Swarm in its stored scopes (else `not_found`). (The token is not needed: the request is not sent over a socket, and the passphrase is the stronger credential.)
3. In one store transaction:
   - compares and swaps: the Swarm's `authority` must be `kernel`, and `mode_revision`, `policy_revision`, `lineage_revision`, `placement_revision` and `driver_epoch` must equal the request's expected values; otherwise nothing changes. A Swarm that is already `native`, including one with an open `fencing_in` transition, gets `conflict` / `already_in_mode`; a differing revision or epoch gets `conflict` / `revision_mismatch`. The operator is checked again in the same transaction: not revoked, credential epoch unchanged since the passphrase was read;
   - closes an open `draining_out` transition (an online downgrade that could not finish) as `aborted` with reason `offline_downgrade`, audited as `swarm.mode.abort`; its manifest stays as it was;
   - closes admission and leasing for the Swarm, revokes the attachment and advances `driver_epoch` (§14.2); every lease and report of the earlier epoch is invalid when `serve` restarts;
   - settles every non-terminal delivery of the Swarm by the §8 authorization-loss rule, reason `downgraded`: `queued` → `expired` (`uncertain` when `outcome_unknown`); `dispatching` → `uncertain`; `uncertain` stays. A kernel-made settlement never takes `queued` to `failed`. No delivery is handed to the native path;
   - settles every non-terminal lifecycle intent (§14.7): `pending` → `failed` `downgraded`; `dispatching` → `uncertain`; `uncertain` stays;
   - closes pending spawn proposals as `superseded`;
   - ends every availability record of the Swarm (§14.15);
   - sets `authority: native` with the requested `native_mode` (`off` or `shadow`) and raises `mode_revision`; resets the passphrase attempt counter;
   - writes the audit events and the **hand-back record** of §14.10 (`offline: true`), whose `handback_id` is the receipt ID. Its `deliveries` and `intents` are every item that was non-terminal at the downgrade, with that state as `before`; `settled` counts the deliveries and intents it settled; `last_origin_seq` is read in this transaction, as online. The audit event is the online commit's `swarm.mode.commit`, with `offline: true`, `auth_method: "token+passphrase"` and no `grant_id` (Lead ruling #1504 item 7).
4. Writes the receipt file exclusively (never following or replacing an existing path), owner-only: `{"format": 1, "receipt_id", "swarm_id", "operation_id", "handback_digest"}`. If writing fails, the command exits non-zero naming the receipt ID; the committed downgrade stands, and a re-run of the same request or `swarm receipt show` recovers it.

**Caps.** The §14.10 caps hold for the offline record by construction. The configuration refuses a per-Swarm queue limit above 4,096 (§7.1 `message.send` rule 6), and admission counts every non-terminal delivery (`queued`, `dispatching`, `uncertain`) against it, so the record holds at most 4,096 deliveries. It holds only open intents, at most 1,791, and at most 1,791 lineage records (§14.10). If a damaged store exceeds a cap, or a lineage record the hand-back carries has grants above 8,192 bytes, the command refuses with `invalid_params` giving the counts (or naming the member and generation) before the passphrase, and nothing changes. `handback_digest` is streamed over the stored items, as online.

**Request params** (`swarm.downgrade`, `schema/authority.json` `downgrade_request`; not a wire method, and `operator approve` refuses it): `swarm_id`, `operation_id`, `native_mode` (`off` | `shadow`), `expected_mode_revision`, `expected_policy_revision`, `expected_lineage_revision`, `expected_placement_revision`, `expected_driver_epoch`. Unknown members are rejected. A run is keyed by (`operator`, `swarm.downgrade`, `operation_id`). The same `operation_id` with the same request digest re-run after a commit prints the stored record without asking for the passphrase, writes the receipt file only when its path is free, and changes nothing else; with another request digest it fails with `conflict` / `operation_conflict`.

**Preparing the request** (P3-37). The compare-and-set needs five exact values, and `driver_epoch` rises with every Driver connection. Nobody outside the store can know them after a crash. `swarm downgrade prepare` reads them and writes the request file, so that a human whose kernel cannot start always has a valid request. It decides nothing: `swarm downgrade` repeats every check, asks for the passphrase and compares the same five values.

The command:

1. Checks the home and takes the instance lock exactly as `swarm downgrade` does, and keeps the lock until it exits. If `serve` holds it, the command fails with `kernel_running`.
2. Opens the ledger on a read-only connection and runs the integrity check. It creates no ledger, upgrades no schema and repairs nothing (see **What stays unchanged**).
3. Finds the operator: the one live operator that has the Swarm in its scopes (§12.2). The caller does not name it.
4. Builds the request from the current `mode_revision`, `policy_revision`, `lineage_revision`, `placement_revision` and `driver_epoch` and the given `native_mode` and `operation_id`. It then runs on this request every check that `swarm downgrade` runs before the passphrase: `config.json`, the re-run lookup, the operator, the compare-and-set and the caps. A request that the command writes is therefore refused later only if something has changed in between.
5. Writes the file of §12.4 (`format`, `operator`, `kind`, `method`, `params`; no `receipt`) as a token file is written (§12.2): created exclusively, so an existing path or a symlink is refused, owner-only and synced. A failed write removes the file. After a crash during the write an incomplete file can remain; `swarm downgrade` refuses it as invalid.
6. Prints the summary.

It reads no secret, needs no terminal and writes no audit event, grant or operation record. The file gives no authority: it holds only values that the owner of the home can read anyway (R1).

**What stays unchanged.** `ledger.sqlite3` and `ledger.sqlite3-wal` keep their exact bytes.

- **After a crash** the newest transactions may exist only in `ledger.sqlite3-wal`. The command reads them, ignores an unfinished transaction at the end, and does not move anything into the ledger file. The next command that opens the ledger for writing does that. A kernel must not read the ledger file alone here: it would find an old `driver_epoch`.
- **Index file.** SQLite may create or rewrite `ledger.sqlite3-shm`, and create an empty `ledger.sqlite3-wal` when there was none. Both hold no ledger data of their own, are owner-only and may remain.
- **Older schema:** the command refuses and names the way on. With the kernel stopped, `swarm-kernel principal list` upgrades the ledger (§12.3); then run `prepare` again. A newer schema needs the newer binary.
- **Not writable:** a home that its owner cannot write is refused by the home check, as by every command. A `ledger.sqlite3`, `-wal` or `-shm` that its owner cannot write is refused too. The downgrade could not commit there, and SQLite would create the index files with the same mode.
- **Damaged ledger:** refused with `corrupt_store`. A home without a ledger is refused, and none is created.

**Summary.** On stdout one object: `{"format": 1, "request", "operator", "passphrase_set", "swarm_id", "operation_id", "native_mode", "request_digest", "authority", "mode_revision", "policy_revision", "lineage_revision", "placement_revision", "driver_epoch", "open_transition"?: {"transition_id", "to", "phase", "operation_id"}, "open_deliveries", "open_intents"}`. `request` is the absolute path of the file, as for a token file. `open_transition` is present only when a switch is open; the downgrade will abort it. `open_deliveries` and `open_intents` count the non-terminal items, which the downgrade settles and reports in its hand-back record. `request_digest` is the one that `swarm downgrade` shows before the passphrase. On stderr the same facts follow as text with the team title (JSON-encoded, as in §12.6), then the next command with its `--home` and `--request`; the human chooses the `--receipt` path. When the operator has no passphrase, the text names `operator passphrase set` as the step before. Nothing printed contains a secret, a hash of one or any text of a message. If stdout cannot be written, the file stands: the command says so on stderr and exits 0.

**Refusals,** checked in this order. Every refusal exits non-zero and writes no file.

| Case | Answer |
|---|---|
| Not a Unix platform | `unsupported_platform`, before the home is touched |
| `serve` is running | `kernel_running` |
| No ledger, an older or a newer schema, a damaged ledger | As above |
| Invalid `config.json` | The message names the member, as `serve` does |
| Unknown Swarm | `not_found` |
| No live operator has the Swarm | `forbidden`; the message names `swarm adopt` (§12.6) |
| Two live operators have the Swarm | `corrupt_store` (the invariant of §12.2 is broken) |
| This operator already committed a downgrade with this `operation_id` | `conflict` / `operation_conflict`; the message gives the `handback_id` for `swarm receipt show` |
| The Swarm is `native`, also with an open `fencing_in` transition | `conflict` / `already_in_mode` |
| A cap of §14.10 is exceeded | `invalid_params` with the counts, as `swarm downgrade` |
| `--out` exists or cannot be written | The message names the path |

**A stale request.** While the command holds the lock, the five values cannot change: only `serve` and `swarm downgrade` change them, and both need the lock. Afterwards they can, for example when `serve` ran again and a Driver connected. `swarm downgrade` then answers `conflict` / `revision_mismatch` before the passphrase, and the human runs `prepare` again with another `--out`. For this refusal `swarm downgrade` adds one line on stderr that names the `prepare` command; the error line, the exit status and stdout stay as they are. The same `operation_id` may be used again as long as no downgrade has committed under it.

**Output.** `swarm downgrade`, `swarm receipt show` and `swarm receipt consume` print one object, `handback_record` in `schema/authority.json`: `{"format": 1, "handback": {header, policy, lineage, intents, deliveries}, "handback_digest", "consumed": null | {consumed_at_ms, consumer_operation_id}}`. The items are exactly the `swarm.handback.get` part items. Before printing, the CLI recomputes `handback_digest` from the stored rows; a mismatch fails with `corrupt_store`.

**Consumption.** The plugin never trusts the receipt file alone. The pinned CLI needs no secret for these steps, and they accept the record of any downgrade, online or offline:

- `swarm receipt show --receipt-id <id>` prints the whole hand-back record (§14.10) and its consumption state. It changes nothing (see **Reading without a kernel** below) and works with `serve` stopped or running. It has no `--swarm`: it prints the record of any Swarm in the ledger, so the caller compares `header.swarm_id`.
- `swarm receipt consume --receipt-id <id> --swarm <swarm_id> --operation-id <downgrade op> --digest <handback_digest> --consumer-operation-id <c>` runs the `swarm.handback.consume` transaction (§14.10) under the store's lock. `--operation-id` names the downgrade: the offline `operation_id`, or for an online record the `operation_id` of the `swarm.mode.begin` that opened its transition (Lead ruling #1504 item 9). The first consume records `c`; a retry with the same `c` prints the same result again and writes no second row or audit event, so a reply lost after the commit is recovered by retrying the same consume. Another `c` fails with `conflict` / `already_consumed`; an unknown ID or another Swarm with `not_found`; another operation with `conflict` / `operation_conflict`; another digest with `conflict` / `digest_differs`. Each failure exits non-zero and changes nothing. It works with `serve` stopped or running (beside `serve` the store is opened without migrating).
- The CLI records the reserved consumer `local:cli` in the consumption and in the `swarm.handback.consumed` audit event. It can never parse as a principal ID. Idempotency is keyed on `consumer_operation_id` alone, across the CLI and the wire: a CLI consume with the `c` of an earlier wire consume returns that consumption, and the reverse (Lead ruling #1504 item 10).
- The plugin aligns its policy, lineage, pending archives and Stop All policy with the record before it re-enables any native path, so that a stale saved configuration cannot revive retired members. The offline transaction never starts a Driver effect.

**Reading without a kernel** (P3-39). A program that finishes an offline downgrade while the kernel cannot run needs more than the record: the record says what the downgrade wrote, not what holds now. `swarm show` gives the current state.

- **Output of `swarm show`.** One object, `swarm_show_record` in `schema/authority.json` (not a wire result): `{"format": 1, "mode", "policy"}`. `mode` is a `swarm.mode.get` result and `policy` a `policy.get` result, both exactly as a running kernel would answer (§14.2, §7.1). `policy` is `null` when the Swarm has none. All of it is read in one read transaction. On a managed native Swarm `mode.last_handback` names the record for `swarm receipt show`, so nobody needs the receipt file to find it.
- **Access.** Neither command asks for a token or passphrase, and neither prints one, a hash of one, or any text of a message. They show what the owner of the home can read anyway (R1). `swarm show` is not limited to the Swarms of one operator. It does not read `config.json`, because an invalid one may be the reason why the kernel does not start.
- **What stays unchanged.** Both commands open the ledger as `swarm downgrade prepare` does: `ledger.sqlite3` and `ledger.sqlite3-wal` keep their exact bytes, also after a crash, and no ledger is created, upgraded or repaired. SQLite may write `ledger.sqlite3-shm` and create an empty `ledger.sqlite3-wal`, and taking the instance lock may create `lock`.
- **Lock.** `swarm show` takes the instance lock and keeps it until it exits; beside `serve` it fails with `kernel_running`, because there the wire methods answer. `swarm receipt show` takes the lock when it is free and reads beside `serve` otherwise. A `serve` that starts while one of them holds the lock exits non-zero, so a caller does not start both at the same time.
- **Size.** The output of `swarm show` is at most 1,114,112 bytes (1 MiB and 64 KiB): a committed policy fits a frame (§7.1), and `mode` is small. The output of `swarm receipt show` and `swarm receipt consume` is at most 25,165,824 bytes (24 MiB): the items of §14.10, one policy and the envelope. A reader may refuse more.

**Refusals of the two reading commands.** They print nothing on stdout, exit with status 1 and write one line on stderr: `swarm-kernel: <code>: <text>`. The code is stable and is one of this table; the text is for humans and may change. A program reads the code up to the second colon and treats anything else (another status, another code, no line) as an unknown failure. They are checked in this order:

| Code | Case | Way on |
|---|---|---|
| `invalid_params` | The ID has a wrong form | |
| `home_unusable` | The home is missing, not a real directory, open to others, owned by another user or not writable, or its `lock` file is not usable | |
| `kernel_running` | `swarm show` only: `serve` or another command holds the lock | Use the wire methods, or try again |
| `ledger_missing` | There is no ledger, or its file is empty. None is created | |
| `ledger_unusable` | A ledger file is a symlink, open to others or not writable by its owner, or SQLite cannot open it | |
| `ledger_older` | The schema is older than the binary's | With the kernel stopped: `swarm-kernel principal list`, then again. The text names it with its `--home` |
| `ledger_newer` | The schema is newer than the binary's | Use the newer binary |
| `corrupt_store` | The integrity check fails, or the stored rows contradict each other | |
| `not_found` | The ledger has no such Swarm or record | |
| `conflict` | `swarm receipt show` only: an earlier kernel wrote the record without `last_origin_seq` (§14.10) | |
| `output_failed` | stdout cannot be written. Part of the object may have arrived | Run it again |

A wrong invocation exits with status 2, and its line has no code. An older binary without `swarm show` answers like that too.

`principal list` upgrades the ledger under the instance lock (§12.3). It needs no terminal, token or passphrase and prints no secret. It cannot be undone: an older binary refuses the ledger afterwards. Reading therefore never does it unasked. `swarm receipt consume` and `swarm downgrade` still upgrade an older ledger themselves. `swarm receipt consume` keeps its messages; a refusal by the record starts with `not_found`, `conflict` or `corrupt_store` in the same form.

**Order for a program.** With the kernel stopped and its own Driver path drained:

1. `swarm show`: `mode.record.authority` is `native`, no transition is open, and `mode.last_handback` gives the ID and the digest.
2. `swarm receipt show` with this ID: `handback_digest` is the same, `header.swarm_id` is the Swarm, and `revisions.mode_revision.after` is the `mode_revision` of step 1.
3. `swarm receipt consume` with this digest.
4. `swarm show` again: `mode` and `policy` equal step 1. Only then may the program act on the record.

The second look is needed because each command releases the lock when it exits. In between somebody can start `serve` and switch the Swarm back to `kernel` or commit another policy. The consume does not notice that: it is bound to the immutable record, not to the current state. Consuming changes neither `mode` nor `policy`, so any difference in step 4 means that someone else changed the Swarm; the program then starts again with step 1, and a repeated consume with the same `consumer_operation_id` is harmless. The second look narrows this gap and does not close it: a change after step 4 is found only by the program's own checks when it next talks to a kernel.

**After restart.** `serve` honours the committed authority record: the Swarm is `native`, every kernel-primary method for it is refused (§14.2), and nothing settled by the downgrade is replayed. A store whose integrity cannot be verified makes the command fail (`corrupt_store`) and changes nothing. Tampering with the store by a same-user process is the R1 residual.

### 12.6 Offline adoption (version 0.3, draft)

ADR 261212-104500 §2. For a Swarm whose operator is revoked. A lost token or passphrase is not a reason to adopt: rotate the operator instead (§12.2).

The command:

1. Takes the instance lock (§12.1) and keeps it until it exits. If `serve` holds it, the command fails with `kernel_running`.
2. Reads the current state and runs every check of step 4. A run that cannot succeed therefore costs no passphrase attempt. If the named operator already has the Swarm, the command says so, changes nothing and exits 0 without asking for a passphrase.
3. Shows on the terminal: the Swarm and its team title, the adopter and the earlier operator if known, the authority, `mode_revision`, `policy_revision`, `lineage_revision`, `placement_revision` and `driver_epoch`, the open transition that will be aborted, and the drivers and observers that will get the Swarm. It then applies the backoff and verifies the adopter's passphrase against the store. A wrong passphrase writes `operator.passphrase.failed` with `command: "swarm adopt"`.
4. In one store transaction:
   - checks the adopter: not revoked, and its credential epoch unchanged since the passphrase was read;
   - checks that no live operator has the Swarm in its scopes;
   - compares the authority, the revisions, `driver_epoch` and the open transition (or its absence) with the values it showed;
   - adds the Swarm to the scopes of the adopter and of every live driver and observer created under it, as `swarm.register` does (§12.2);
   - closes an open transition, `fencing_in` or `draining_out`, as `aborted` with reason `operator_adopted`, audited as `swarm.mode.abort`. The effect is that of `swarm.mode.abort` (§14.9): the authority stays, and a `draining_out` Swarm admits again once a Driver attaches;
   - resets the passphrase attempt counter and writes the audit event `swarm.adopted`.
5. Prints the adoption record.

The command takes no expected values from the caller. It reads, shows and compares the current ones itself, so it needs no `prepare` step.

It changes no authority, revision, `driver_epoch`, policy, lineage, session, delivery, intent or registration, and no revoked principal. It writes no grant row and no operation record. The `principal` commands need no lock, so another terminal can revoke or rotate the adopter, or create a driver under it, while the prompt is open; step 4 sees the result.

**After a crash or a lost reply,** the state is the answer: run the same command again. Either nothing was committed and it asks again, or the operator already has the Swarm.

**Sessions.** Sessions stay bound to the Driver that bound them (§7.1). In version 0.3, when that Driver was revoked with its operator, no other Driver can attest or lease for them. **Version 0.4 replaces this:** revoking a driver principal ends every session it owns in every Swarm, in the revocation's transaction (§15.4 "Revoking a driver principal"), so no session stays bound to a revoked driver, and the stale-reset rule of §15.4 "A session ends" applies. The rest of this paragraph describes 0.3; in 0.4 a member whose session ended this way is reached again through a `create` intent (§15.8) or through a hand-back and a new switch. On a `native` Swarm the new Driver binds again. On a `kernel` Swarm, a member becomes reachable again only through a lifecycle intent that the new Driver completes, or through a hand-back and a new switch, whose commit binds the sessions to the new Driver. The recommended recovery is the ordinary online hand-back (§14.9): start `serve`, attach the new Driver, and let the new operator begin and commit the transition to `native`. It needs nothing from the revoked Driver: what is still queued for its sessions keeps the drain open until the deadline, and the commit then settles it. The offline downgrade (§12.5) is for a kernel that cannot run.

**Output.** One object, `adopt_record` in `schema/authority.json` (not a wire result): `{"format": 1, "adopted": true, "swarm_id", "operator", "previous_operator"?, "granted": [<driver or observer ID>], "authority", "mode_revision", "policy_revision", "lineage_revision", "placement_revision", "driver_epoch", "closed_transition"?: {"transition_id", "to", "phase", "operation_id"}, "adopted_at_ms"}`. `closed_transition` is present only if a transition was open; its `operation_id` is the one of the begin. When the operator already has the Swarm, the record has `adopted: false` and the current state, without `previous_operator`, `granted`, `closed_transition` and `adopted_at_ms`. The audit event `swarm.adopted` keeps the same facts, plus `offline: true` and `auth_method: "token+passphrase"`. If stdout cannot be written after the commit, the adoption stands: the command says so on stderr and exits 0, as `principal revoke`.

`previous_operator` is the operator in the last `swarm.adopted` audit event of the Swarm, otherwise the principal of the stored `swarm.register` operation that created it. It is information only and never part of a check. If neither can be read, the record and the event leave it out.

**Refusals,** checked in this order. Every refusal exits non-zero and changes nothing, except that a wrong passphrase writes its audit event and counts for the backoff.

| Case | Answer |
|---|---|
| `serve` is running | `kernel_running` |
| The adopter is unknown or revoked, or was rotated since the passphrase was read | `forbidden` |
| Unknown Swarm | `not_found` |
| Another live operator has the Swarm | `conflict` / `operator_live` |
| The adopter has no passphrase, a wrong passphrase, backoff, no terminal | As in §12.5 |
| The store no longer has the state that was shown | `conflict` / `revision_mismatch` |
| Damaged store | `corrupt_store`, at any step |

If a damaged store has a Swarm in the scopes of two live operators, the invariant of §12.2 is already broken and nobody can adopt it: `operator_live`, also for either of the two.

## 13. Shadow comparison (version 0.2, draft)

Status: draft for phase 2 (ADR 261208-034153). Sources: the plugin-side design `docs/phase2-shadow-design.md` (P2-1) and the Lead rulings recorded with it. Schemas for this section go in `schema/shadow.json` (to be written with the implementation and reviewed by the Lead).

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
- The kernel derives `baseline_trusted` for a window: true only if its `policy_revision` was committed by the operator principal that opens the window (a `stop_all` revision counts as committed by the committer it kept, §14.6) and the window's `control_revision` is not lower than that of the swarm's previous window. A lower `control_revision` marks the window `control_rollback`. `trust` is recorded as given; judging the host is outside the kernel (see the human's evidence rule in ADR 261208-034153).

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
    - `manual_approval_pending`: `spawn`, native leaves the spawn pending for human approval (`queued`) and the kernel allows it. Only when the window's policy has `out_of_policy: propose` (§14.5);
    - `round_robin_order` and `native_provider_block`: `drain` ordering and provider-cap differences measured against the same captured state;
  - `mismatch` with a `code`;
  - `incomplete` with the missing inputs (for example `baseline_missing`, `facts_missing`, `snapshot_drift`, `evaluator_unavailable`);
  - `recorded_only`: a stage the kernel cannot evaluate independently because it only reports a native effect (for example the `outcome` of a send, or whether Paseo accepted a handoff). It is stored and counted, but never paired, so it is excluded from the paired denominator and from match counts.
- A window with `baseline_trusted` false or `control_rollback` is reported separately and never counted as gate evidence; its comparisons are kept.
- Evaluators in 0.2: sends, drain, expiry, spawn, spawn approval, terminate, model guide and agent events are evaluated with the core rules. For every operation, the kernel evaluates the decision stages (the stages where the native path decides: `submit`, `enqueue`, `drain`, `expiry`); stages that only report a native effect (`handoff`, `outcome`, including the outcome of agent open, turn and archive) are `recorded_only`. An `expiry` stage carries a required `trigger`: `deadline` (the native deadline passed) is evaluated with the expiry rule; `authorization` (the native path withdrew the item because its authorization, liveness or placement no longer holds) is `recorded_only`: a drain's failed re-check is paired at that drain stage, where `member_level_lease_authorization` applies, and a whole-placement withdrawal is described by its placement facts (P2-9 live finding #642). The exception is an effect stage the kernel can check against its own state: the `outcome` of `apply` is evaluated by comparing the reported policy digest with the digest the kernel committed, so it is paired. `apply` compares candidate validation and the committed policy digest. `reset`, `reconnect` and `restore` check that the target member exists in the referenced policy and that the placement change is consistent with the recorded facts. `feed` and `status` outcomes are evaluated, an exception to the effect-stage rule like `apply`, because the kernel holds its own reference (the window `scope` and the policy):
  - Both: a window without `scope` gives `incomplete` / `scope_baseline_missing`; a missing `project_ref` or `workspace_ref` gives `incomplete` naming it; a `reconnect` or `restore` with Workspace scope recorded earlier in capture order gives `incomplete` / `scope_changed` (the plugin opens a new window to rebaseline). Otherwise the kernel allows exactly when both references equal the window `scope`, else denies with `scope_mismatch`. A `member_id` that is not a policy member is denied with `unknown_member`. `rows`, `source`, wake and the plugin's own `placement` report are observed effects, never compared.
  - `status`, when the scope decision is allow and `provider_counts` is present: the provider set must equal the policy's `per_provider` keys together with the providers of policy members whose latest `session_bound` fact before the stage is live (the native set counts only live Swarm sessions) (`provider_set_differs`); a reported provider outside that set is accepted only when `running` is 0, `queued` is above 0 and no `cap` is given, because native waiting items name their provider even after its sessions ended (P2-9 live finding #632), and its row takes no further part in the comparison; if a live `session_bound` fact names a member that is not in the window's policy, the stage is `incomplete` / `policy_stale` (the plugin opens a new window to rebaseline); each `cap` must equal the policy cap (`cap_differs`); `running` per provider must equal the policy members of that provider whose latest occupancy fact before the stage is `running` or `awaiting_permission` (not `initializing`: the native `running` count) and whose latest `session_bound` fact matches (`running_differs`). If any live-bound member of a provider has no occupancy fact, the stage is `incomplete` / `facts_missing`, never a partial pairing. When native allows and the kernel denies `feed` or `status`, the classification code is the kernel cause (`scope_mismatch`, `unknown_member`). `queued` is an observed effect. Without `provider_counts`, only the scope is paired and the stage is `incomplete` naming `provider_counts`.
  - Both evaluators are required before any window can support a phase-3 switch.
- `spawn` applies `spawn_policy` (§14.5) after authorization, whose denial is final (ADR 261212-104500, Lead ruling #2622). With `out_of_policy: propose` an authorized spawn is `allow`, as before. With `refuse` any reason is `deny` with the first reason as cause, otherwise `allow`. The provider is the stage's; the depth and the number of generated members come from the window's policy together with the simulated lineage, never from the stage's `depth`, and a member counts until it is terminated; the rate uses `spawned_in_window`. When an input is missing, the decision stays `allow`, so the simulated lineage keeps following the native member, and the comparison is `incomplete` naming it: `spawn_policy_missing` (the window's policy has none), `provider`, `spawned_in_window` (only with a `rate`), or `spawn_request_unknown` (`new_member_id` is already a generated child of the same parent: native re-opens it for an identical request and refuses any other, and the stage does not say which it was).
- `spawn_approval` sees a pending proposal only if its spawn was captured earlier (same run: lower ordinal; otherwise earlier `observed_at`); otherwise `incomplete` / `proposal_missing`.
- Generated lineage (P2-13 finding #718). The policy a window compares against may contain generated members with `parent_member_id` (§7.2); the plugin's baseline projection includes the generated members that are live and verified at Apply. Within a window the kernel keeps a simulated lineage overlay, never written to the committed policy: when it decided a `spawn_approval` (or an automatic `spawn`) `allow` and a later `session_bound` fact binds that attempt's `new_member_id`, the overlay gains that member with its parent, its depth and the requested grants narrowed by the parent's effective grants; a terminate `outcome` that the kernel allowed removes the target and its recorded descendants. Authorization of later stages in the window uses the policy together with the overlay, including the ancestor-chain check. An actor, sender, recipient, parent or target that is in neither but has a live `session_bound` fact makes the stage `incomplete` / `lineage_unknown`, never a deny or a mismatch.
- Stage `data` carries what an independent evaluation needs, not only the native outcome: for sends and drains the endpoint binding state (`matched`, `missing`, `foreign`, `mismatch`, `unchecked`) and occupancy and reservation facts; for a drain, `running` and `reserved` partition the native occupied count, and `prior_state` (`queued` or `sending`) says whether the item already holds a slot: a `sending` retry is evaluated as allow after authorization, with no cap or FIFO check (§7: a dispatching lease keeps its hold). `prior_state` is required: protocol 0.2 is a draft with no released producer, so a drain stage without it is invalid (`invalid_params`); for spawn the normalized requested and delegable grant lists (at most 32 each); for reconnect and restore a list of 0 to 64 placement changes; for handoff whether Paseo was called; for terminate the cascade targets (at most 64, with a truncation flag). Fields the plugin could not determine are omitted and listed in an `unavailable` array; the comparison is then `incomplete` with those names. Exact shapes are in `schema/shadow.json`.

### 13.6 Reports

- `shadow.report` (operator). Params: `swarm_id`, `window_id?`. Result: per (`operation`, `stage`): counts per classification and per `code`, plus `missing`, `late`, `expired` and `dropped` counts with reasons, the window's revisions and `trust`, and the gap list. Zero eligible pairs for a class is reported as `no_evidence`, never as zero mismatches. Every (operation, stage) pair of the §13.8 table is listed in every report, with `no_evidence` where nothing was classified, so an operation that was never observed stays visible instead of vanishing.
  - `late`: `recorded_at − observed_at` above the late threshold (default 60,000 ms).
  - `missing`: a stage implied by earlier stages of the same attempt that has not arrived by the attempt's native deadline plus the late threshold, or, for stages without a native deadline, by the stage horizon (default 300,000 ms) plus the late threshold.
  - `expired`: an observation whose `observed_at` was older than the stage horizon when it arrived; it is stored but not paired.
- `shadow.windows` (operator). Params: `swarm_id`, `cursor?`, `limit?`. Result: windows newest first with `window_id`, state (`open`, `closed`, `discarded`), `observer`, revisions, `trust`, `baseline_trusted`, `control_rollback`, the open/close/discard `operation_id`s and times. Lets the plugin recover receipts after a lost reply. In 0.3 sessions each window record, here and in `shadow.report`, also carries `auth_method` (`token` or `token+passphrase`), the method recorded for its `shadow.window.open` operation (§14.11); it is absent in lower sessions, where the record is otherwise byte-identical. Cursors of both methods are bound to the params and the principal (§7.1).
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

## 14. Kernel-primary (version 0.3, draft)

Status: draft for phase 3 (ADR 261209-140000, accepted ee08764; human decisions Q1–Q4 all A). Sources: the passphrase design (16c3ef1, 16fa6b7), the member-lifecycle design `docs/phase3-member-lifecycle.md` (a0a7113, rulings in its §8), the switch inventory `docs/phase3-switch-inventory.md` and threat-model entries ATK-019 to ATK-042. Schemas: `schema/authority.json` (§14.2, §14.9, §14.11), `schema/lifecycle.json` (§14.4–§14.8), `schema/availability.json` (§14.15), and additions marked `x-since: "0.3"` in `common.json`, `policy.json` (`spawn_policy`, `plan`), `session.json` (`intent_id`), `driver.json` (reconcile `intents`), `events.json` (`lifecycle.available`), `message.json` (`as_of`) and `error.json` (`error_v0_3`). Gating is not expressed in schemas.

In a `kernel`-authority Swarm the kernel decides and records; the plugin, as the authenticated Driver, performs the native effects (delivering prompts, creating and archiving sessions) only on kernel decisions. Where the two diverge, the kernel record wins and the divergence stays visible.

### 14.1 Version 0.3

- Version 0.3 is 0.2 plus §12.4, §12.5 and this section. A kernel that implements it offers `["0.1", "0.2", "0.3"]` and selects the highest common version (§5).
- In a session negotiated at 0.1 or 0.2:
  - the methods of this section are unknown methods (§4: `protocol_error`, then close);
  - every request that names a Swarm whose authority is `kernel` gets `forbidden` (no `data`), whatever the method: a lower client cannot follow the 0.3 rules (intents, attachment, member state). This includes drivers and observers;
  - no event about a `kernel` Swarm is sent: `message.state` for its messages and a `delivery.available` that covers only `kernel` work reach 0.3 sessions only. Events about `native` Swarms are unchanged, so a lower driver that also serves a `native` Swarm still receives the hints for that work (`delivery.available` stays at most one per driver per interval, §7.1). The kernel decides this when it emits the event, from the Swarm's authority; the transport compares it with the negotiated version only;
  - Swarms whose authority is `native` behave exactly as in 0.1 and 0.2, except that operators that have a passphrase need grants for the methods in §12.4.
- In a 0.3 session, every 0.1 and 0.2 rule applies unchanged to `native`-authority Swarms. For `kernel`-authority Swarms, the rules below replace or extend them where they say so.
- A client that needs kernel-primary MUST offer only `["0.3"]` and treat any other outcome as "kernel-primary unavailable" for those Swarms.
- The driver capability `lifecycle` (§5) is accepted in 0.3; `idempotent_lifecycle` is new in 0.3 (§14.7). `consumed` and `withdraw` stay unaccepted.
- The capability `availability` (§14.15) is accepted in 0.3 sessions from the roles `driver` and `operator`. It is the only capability an operator can declare. In a 0.3 session in which the kernel did not echo it, the two methods of §14.15 get `forbidden` (no `data`) and no result carries a field that §14.15 adds: its shape is that of a kernel without this section. Values can still differ, because the state is the same for everyone: `expires_at_ms` of a held message is later, and `delivery.available` is not sent for messages that wait for an unavailable member. An older kernel does not know the methods and closes the connection (§4), so a client sends them only after the echo.
- **Error data.** In 0.3 sessions, `forbidden`, `conflict` and `invalid_params` MAY carry `data: {"reason": <string>}`. Errors produced by the rules of this section MUST carry a reason from the closed enums of §14.13. Errors produced by 0.1/0.2 rules may omit it. Lower sessions never receive `data` on these codes. Schema: `error.json#/$defs/error_v0_3` for 0.3 sessions; the root of `error.json` stays the 0.1/0.2 error object.

### 14.2 Swarm authority record, lookup and Driver attachment

Each registered Swarm has one persisted authority record:

| Field | Meaning |
|---|---|
| `authority` | `native` (Paseo decides; the plugin's `off` or `shadow`) or `kernel` (`kernel_primary`) |
| `native_mode` | `off` or `shadow`, as last recorded by a switch; informational. The kernel does not track off↔shadow changes |
| `mode_revision` | Unsigned; 0 for a Swarm that was never switched; +1 per committed switch or downgrade. A revision above 0 marks a **managed** Swarm (ADR §6.7 item 3) |
| `transition` | Absent, or the open switch (§14.9) |
| `driver_epoch` | Unsigned; advanced by every accepted `driver.attach`, every switch commit and every downgrade (online or offline) |
| `worker_generation` | The highest `worker_generation` accepted by `driver.attach` for this Swarm |
| `placement_revision`, `placement` | §14.8 |

Newly registered Swarms start `native`, `off`, revision 0. Rows of Swarms registered before 0.3 are created on migration with the same values.

**Managed native Swarms** (`authority: native`, `mode_revision` > 0, that is, after a downgrade): the native path decides, and the kernel refuses every Driver admission, binding, lease and report method for the Swarm (`session.bind`, `message.send`, `message.get` and `message.list` with `viewer` (P3-11b, §14.11), `driver.lease`, `driver.report`, `driver.intents`, `driver.intent_report`, `driver.reconcile` and `driver.occupancy` entries, `driver.availability`, `member.*`) from every protocol version that knows the method: `forbidden` in lower sessions, `conflict` / `not_kernel_primary` in 0.3. A retained Driver credential therefore cannot open a parallel kernel path after a rollback. Operator reads stay available (message reads token-only, shadow reads as §12.4), and so does `delivery.resolve` for work the downgrade left `uncertain`. `intent.resolve` gets `conflict` / `not_kernel_primary`: the native host owns the sessions its open intents name, and the next switch to `kernel` ends those intents (§14.9, Lead ruling #2594). Never-switched Swarms (revision 0) keep the full 0.1/0.2 behaviour.

**`swarm.mode.get`** (operator, driver). Params: `swarm_id`. Result: the record, plus `policy_revision`, `lineage_revision` and the last committed transition (`transition_id`, `operation_id`, `from`, `to`, `committed_at_ms`, `auth_method`): the one that began at the highest `mode_revision`, whatever the wall clock did since. An offline downgrade is not a transition (§12.5), so it leaves this field unchanged. On a managed native Swarm the result also has `last_handback` `{handback_id, handback_digest}`: the hand-back record (§14.10) that made the Swarm `native`, online or offline. It is the one whose `mode_revision.after` is the Swarm's `mode_revision`; a managed native Swarm without it is a damaged store (`corrupt_store`). It is absent on a `kernel` Swarm and on one that was never switched. Reading and consuming the record stay operator methods. Not gated; no message content.

**Registration refs** (0.3). `swarm.register` takes an optional `registration`: `{project_ref, workspace_ref, team_title}` (opaque Paseo Project and Workspace references and the human-readable team title, 1–240 bytes as `thread_title`; no paths). They are recorded with the Swarm and never interpreted. Swarms registered without them, including every Swarm registered before 0.3, simply lack them. A natural-key hit does not change recorded refs.

**`swarm.list`** (operator; read-only, never creates). Params: `team_id?`, `cursor?`, `limit?` (default 50, at most 200). Lists the Swarms in the caller's scopes, oldest first: `{swarm_id, project_id, team_id, registration?, registration_revision, registered_at_ms, authority, native_mode, mode_revision, policy_revision, lineage_revision}`. It is the bootstrap view for a host that lost both local control records (ADR §6.7 item 3). The kernel never matches a host to a Swarm: neither a single result nor a matching title is proof, and `swarm.register` is never used for recovery. The human chooses, through `swarm.reconcile`.

**`swarm.reconcile`** (operator; gated on every Swarm, whatever its authority). Params: `swarm_id`, `node_id` (must equal this kernel's node, else `conflict` / `revision_mismatch`), `installation_ref` (an opaque reference to the plugin installation and daemon home making the claim; recorded), `expected_registration_revision`, `expected_mode_revision`, `host_scope` (`{project_ref, workspace_ref, team_title?}`, the local Project and Workspace scope the plugin presents), `operation_id`. Being gated, the grant binds all of these canonical params to the human's choice. Records `host_scope` as the Swarm's `registration` and raises `registration_revision`, with an audit event naming the operator, the old and new refs and `auth_method`. It changes no authority, mode, policy, lineage, delivery or intent state. A stale expected revision gets `conflict` / `revision_mismatch`. The reconciliation is persisted as an audit record and its result is recoverable by `operation.lookup` with the original `operation_id`. Result: `{registration_revision, reconciled_at_ms}`. Registration refs that were never recorded are returned as absent by `swarm.list` and must be shown as unknown, never inferred from the checkout. The plugin re-reads `swarm.mode.get` after reconciling and keeps the Swarm blocked until its own control records are restored from that state.

**`operation.lookup`** (operator, driver). Params: `method`, `operation_id`. Result: `{"status": "committed", "params_digest", "result"}` or `{"status": "absent"}`, for the caller's own principal (§7.1 scope). `params_digest` is the request digest of §12.4 over the committed params. A host that lost a reply learns whether its original operation committed without re-sending it. Not gated; the stored result carries no message content beyond what the original result carried.

**Driver attachment: the execution permit** (ADR §6.7 item 1; Lead rulings #953 and #969, which replace the shared/exclusive permits of #945). Each `kernel` Swarm has at most one attached Driver connection, and only that connection may perform or report native effects for it. The plugin serializes effects within its worker; the single attachment excludes other workers.

- **`driver.attach`** (driver). Params: `swarm_id`, `worker_generation` (unsigned, at most 2^53−1), `expected_mode_revision`, `operation_id`. Result: `{driver_epoch, mode_revision}`.
  - Accepted for a `kernel` Swarm with no open transition, and also during a `draining_out` transition (§14.9) under the unchanged `worker_generation` rules below. During `fencing_in` it gets `conflict` / `transition_in_progress`; on a `native` Swarm `conflict` / `not_kernel_primary`. A different `mode_revision` gets `conflict` / `revision_mismatch`.
  - During `draining_out`, the frozen manifest belongs to the transition and is kept across attachments: an attachment accepted then, like the one it supersedes, may lease only manifest items (§14.9).
  - **Worker generation.** The kernel persists the highest `worker_generation` it has accepted for the Swarm. A lower one gets `conflict` / `stale_worker` and an audit event. An equal one reattaches the same worker after a reconnect; a higher one is a new worker and is recorded as the new highest. The plugin derives it from a host-local counter it increments at every worker start (P3-4). A same-user process can forge a higher generation (R1); the target is workers lingering after a plugin reload.
  - Each accepted attach advances `driver_epoch` and makes the calling connection the Swarm's only attached connection, revoking the previous one.
  - `driver.attach` is never answered from a stored result: every call, including a repeat of an `operation_id` with the same params, is evaluated afresh, so a success always means the calling connection is attached at the returned `driver_epoch`; the same `operation_id` with different params gets `conflict` / `operation_conflict`, and `operation.lookup` returns the latest committed attach for it.
- **Attached-only methods.** For a `kernel` Swarm, these are accepted only on the attached connection at the current `driver_epoch`: `session.bind`, `message.send`, `message.get` and `message.list` with `viewer`, `driver.lease`, `driver.intents`, `member.spawn`, `member.terminate` scope `one`, `capability.check`, `driver.availability`, and the per-claim reports `driver.report` and `driver.intent_report`. On any other connection they get `conflict` / `not_attached`, or `attachment_revoked` when this connection's attachment was superseded. Entries of `driver.reconcile` and `driver.occupancy` for a `kernel` Swarm from any other connection are ignored (reconcile lists them in `stale_sessions`).
- **Revocation.** When the attached connection closes, or its attachment is superseded (a new attach, a switch commit, a downgrade), every delivery and intent lease issued to it is treated as lapsed at once: a may-have-run effect becomes `uncertain`, or returns to `queued`/`pending` with `outcome_unknown`, according to the lease's recorded capability (§7.1 lapse rule, §14.7). Nothing is re-issued without that flag. A reconnect never revives a lease.
- **Old epochs.** A report for a delivery lease issued under an older `driver_epoch` gets `conflict` / `epoch_advanced`; the claim stays `uncertain` (or `queued`/`pending` with `outcome_unknown`) for the late evidence of `driver.reconcile` from the attached connection, or for `delivery.resolve` / `intent.resolve`. For an intent the lapse at the revocation comes first: it is no longer `dispatching`, so `driver.intent_report` gets `stale_lease` and a bind that names it `conflict` / `intent_stale` (§14.3).
- A wedged but connected attached worker keeps its leases until the lease TTL or until a switch commit revokes it; it cannot block a switch, because commit revokes the attachment and lapses its leases.

**Admission gate.** While `authority` is `native`, the methods of §14.6–§14.8 and `driver.attach` get `conflict` / `not_kernel_primary`. While a transition is open (§14.9), new admissions get `conflict` / `transition_in_progress`: `message.send`, `member.spawn`, `member.approve`, `policy.commit`, `member.reset`, `placement.change`.

### 14.3 Effective membership and member state

For a `kernel`-authority Swarm:

- **Effective membership** is the committed policy together with the non-terminated lineage members (§14.4). Authorization (ADR 034149 §3) uses it as one snapshot: a lineage member is `MemberOrigin::Generated { parent, grants }`; its own grants are its stored `grants` (the default rules when absent), narrowed along its ancestor chain at each check (a configured link through its Role's grants, a generated link through its own grants). The committed policy never gains synthetic Roles.
- **Member state comes only from** the kernel's policy, its lineage and `session.bind` by the attached Driver (§14.2). `driver.occupancy` and `driver.reconcile` occupancy are concurrency inputs only, and `driver.availability` (§14.15) decides only when the member's messages are leased and when they expire; neither is ever member state. Shadow facts and observations are never read (§14.12).
- **Recipients and targets.** A `message.send` recipient must be a policy member or an `active` lineage member; an `admitted` or `terminated` lineage member, or an unknown ID, gets `not_found`. A recipient with no current session is queued as in 0.1 and waits for a lease. The same rule applies to the lease-time re-check (§7.1): a recipient or sender that is now `terminated` follows the authorization-loss rule of §8, with reason `member_terminated`.
- **Senders.** The `from` session must be current and belong to a policy member or an `active` lineage member.

**`session.bind` (0.3, `kernel` Swarms).** Replaces §7.1 rule 1:

- `intent_id` is required: the bind must complete a `dispatching` `create`, `reset` or `rebind` intent leased to the attached connection at the current `driver_epoch` for that member and generation (§14.2, §14.7). Otherwise `conflict` / `intent_required` or `intent_stale`. A plain bind, a hook or a label never registers an epoch. (The switch imports existing sessions through `swarm.mode.commit` bindings instead, §14.9.)
- The member must be a policy member or a non-terminated lineage member of the generation the intent names; otherwise `not_found`.
- The first bind of an `admitted` member makes it `active` and raises `lineage_revision`, in the same transaction as the new epoch and the intent's `done`.
- Binds and terminations are serialized by the store's single writer; each transaction re-reads the member state. A bind after a termination gets `not_found`; a termination after a bind revokes the new epoch.

### 14.4 Lineage

A lineage member is a generated member that is not in the committed policy. Fields: `member_id`, `generation` (1 for the first lineage record of that `member_id` in the Swarm, +1 for each reuse after termination), `parent_member_id`, `provider`, `grants` (at most 32, policy grant format; optional: absent means the default rules, which only a switch import of a Role without `grants` produces, §14.9), `depth` (1 + the parent's depth; configured members have depth 0; derived, never taken from the wire), `state`, `origin_node` (this node in 0.3; reserved for multi-device), `admitted_at_ms`, `activated_at_ms`, `terminated_at_ms`, `terminated_reason`, `terminated_by`.

States: `admitted` → `active` → `terminated`; `admitted` → `terminated`. `terminated` is final.

- `admitted`: allowed by an automatic spawn or an approval. Counts toward caps. It cannot send or receive until `active`.
- `active`: its first `session.bind` succeeded.
- `terminated`: frees its cap slot; binds, sends and leases for it fail. A later spawn may reuse the `member_id` as a new generation.
- **Admission deadline:** an `admitted` member not bound within 15 minutes of `admitted_at_ms` (kernel wall clock) is terminated by the kernel tick with reason `never_bound`, an audit event and its open intents settled (§14.7). The tick resumes after a restart. A backward clock step can delay it (R1).

**One state of the live chain.** A decision that depends on the live chain (the member and each of its ancestors has a current session) and the write that decision allows use the same state of the chain: when one of those sessions ends before the write commits, the write does not happen, and no idempotency key or `operation_id` is recorded. `member.spawn`, `member.approve` and `member.terminate` then answer `forbidden` / `not_live`. The other methods answer as their own check does:

- `message.send`: `forbidden`.
- `session.credential.issue` with a `ceiling`: `forbidden` / `ceiling_exceeds` (§15.3).
- `driver.lease`: the delivery is left out and stays as it was, `queued` and without a new lease epoch; the other deliveries are leased. The kernel signals `delivery.available` again, and the next lease settles the delivery (§7.1).
- `capability.check`: `allowed: false`, in the result and in the audit row (§14.11).

**`lineage_revision`** is per (Swarm, `origin_node`), separate from `policy_revision`, and raised by every transaction that changes lineage state (admit, activate, terminate, expire, import). Automatic spawns never change the policy revision. Audit events carry both revisions.

**Caps** (constants; SPEC §7.1 intent-table rule):

| Limit | Value | Over the limit |
|---|---|---|
| Lineage depth (hard, approvals included; the schema maximum of `max_depth`) | 16 | `conflict` / `depth_exceeded` |
| Grants of one lineage member: entries / bytes of their canonical JSON (§12.4 `C`) | 32 / 8,192 | `invalid_params` at `member.spawn`, `member.approve` and the import of `swarm.mode.begin` with `to: kernel`. The byte cap keeps every hand-back lineage item within one page at the minimum `max_frame` of 16,384 (§14.10; Lead ruling #1438) |
| Non-terminated lineage members per Swarm | 256 | `busy` |
| Policy members + non-terminated lineage members per Swarm | 512 | `busy` |
| Pending proposals per Swarm / per parent member | 64 / 8 | `busy` |
| Proposal lifetime | 24 h | `expired` by the tick |
| Admission deadline | 15 min | `never_bound` by the tick |
| Spawn history | pruned when older than 1,440 min | — |

Terminated lineage records and decided proposals are retained 30 days, then pruned in bounded passes (§8). Audit events are never pruned.

### 14.5 `spawn_policy`

`policy.spawn_policy` is optional in every version's schema; the kernel enforces it only for `kernel`-authority Swarms. It is part of the policy digest and changes only through the gated `policy.commit`, or through the `stop_all` rule in §14.6, which can only turn `auto_approve` off. Turning it on again needs `policy.commit`.

| Member | Type | Meaning |
|---|---|---|
| `auto_approve` | boolean | `false` gives every authorized spawn the reason `disabled` |
| `max_generated_members` | integer 0–256 | Non-terminated lineage members; reaching it gives reason `count` |
| `max_depth` | integer 0–16 | A child depth above it gives reason `depth` |
| `allowed_providers` | array of providers, 0–64, unique | A provider outside it gives reason `provider` |
| `rate` | optional `{window_minutes 1–1440, max_spawns 0–1000}` | Automatic admissions in the sliding window; reaching `max_spawns` gives reason `rate`. An admission leaves the window when it is exactly `window_minutes` old |
| `out_of_policy` | optional, `refuse` \| `propose` | What an authorized spawn with at least one reason leads to. `refuse`, also when absent: `member.spawn` is refused with every reason. `propose`: a proposal (§14.6) |

- Absent `spawn_policy` means `auto_approve: false`, 6, 2, `[]`, no rate and `refuse`: every spawn is refused with `disabled` and `provider`.
- With `out_of_policy: refuse` any reason refuses the spawn (ADR 261212-104500 §1). With `propose`, reasons only route between automatic admission and a proposal, and an approval overrides them. The §14.4 hard caps refuse even approvals.
- The kernel never writes a default into a policy: a policy without `out_of_policy` keeps its bytes and its digest.
- Counts, depth and rate come from kernel state and the kernel clock: non-terminated lineage members, the chain, and a persisted spawn history of automatic admissions only (manual approvals do not count, as in the plugin).
- On a `kernel`-authority Swarm, `policy.commit` rejects a policy whose members carry `parent_member_id` (`invalid_params` / `generated_member_in_policy`): generated members live only in the lineage.

### 14.6 Member methods

All are 0.3 methods, refused on `native` Swarms (§14.2). Mutations take `operation_id` with §7.1 idempotency. `parent`/`actor` are `session_ref`s attested by the calling Driver (§7.1 `from` rule). Views: the **lineage member view** carries every §14.4 field except `terminated_*` (`terminated_at_ms` and `terminated_reason` appear only in terminate results); the **proposal view** carries every proposal field. Neither carries prompt text or launch details, only digests.

**Proposals.** Fields: `proposal_id` (`prop_` + base32 of 128 random bits, kernel-assigned), `parent_member_id`, `member_id`, `provider`, `grants`, `depth`, `request_digest`, `launch_digest`, `prompt_digest`, `replay_key`, `reasons` (non-empty subset of `disabled`, `count`, `depth`, `provider`, `rate`), `proposal_digest`, `state` (`pending` → `approved` | `rejected` | `expired` | `superseded`), `created_at_ms`, `expires_at_ms`, `decided_at_ms?`, `decided_by?`, `decision_auth_method?`. `proposal_digest` = `"sha256:"` + hex(SHA-256(C(o))) with C as in §12.4 and o the object of `swarm_id` and every field above from `proposal_id` to `reasons`. A proposal is `superseded` when its `member_id` is admitted another way, its parent is terminated, a switch closes it, or a `policy.commit` makes the policy refuse: when the committed policy has `out_of_policy: refuse` (or no such member), every pending proposal of the Swarm becomes `superseded` in the same transaction.

**`member.spawn`** (driver). Params: `swarm_id`, `parent`, `member_id`, `provider`, `grants` (0–32), `request_digest` (SHA-256 of the plugin's full spawn request: prompt, Role display data, launch snapshot; never interpreted), `launch_digest`, `prompt_digest`, `replay_key`, `operation_id`. Checks, in one transaction and in this order:

1. `parent` is current (§7.1) and belongs to a policy member or an `active` lineage member: otherwise `forbidden` / `not_live`.
2. `member_id` is neither a policy member nor a non-terminated lineage member: otherwise `conflict` / `member_exists`.
3. Authorization: every link of the parent's chain is live and grants `swarm.spawn`, and every requested grant is within every link's effective grants: otherwise `forbidden` / `not_granted`, `delegation_exceeds` or `invalid_chain`.

Then, with `out_of_policy: refuse`, the reasons of §14.5: if there is any, the call gets `forbidden` / `spawn_refused` and the checks below do not run. Otherwise, and with `propose`:

4. A pending proposal with the same parent, `member_id`, `provider`, grants and digests is returned unchanged (`outcome: "pending"`, no new row). A pending proposal for the same `member_id` with any other content gets `conflict` / `proposal_exists`.
5. Hard caps (§14.4): `busy`.
6. Routing by §14.5. No reason: the member is admitted (`admitted`, generation n), a spawn-history row and a `create` intent (§14.7) are written; result `{"outcome": "admitted", "member", "intent_id", "lineage_revision"}`. Otherwise (`propose`) a proposal is stored, subject to the proposal caps (`busy`); result `{"outcome": "pending", "proposal"}`.

**A refused spawn** carries `data: {"reason": "spawn_refused", "reasons", "next_available_at_ms"?}`. `reasons` holds every reason, in the order `disabled`, `count`, `depth`, `provider`, `rate`. `next_available_at_ms` is present only with the reason `rate` and `max_spawns` above 0: the first time at which the window has room again. The refusal creates no proposal, member, intent or spawn-history row and does not count toward the rate; its audit event (with `policy_revision`) commits before the error is sent. It stores no operation: the same `operation_id` is evaluated again against the current policy. A transport MUST NOT deliver a request twice, because a late duplicate of a refused spawn could be admitted after the policy has changed. The reasons come before the hard caps, so the caller sees all of them; `max_generated_members` and `max_depth` never exceed the caps of 256 and 16.

Every outcome, `refused` included, writes an audit event (parent, `member_id`, outcome, reasons, `lineage_revision`).

**`member.approve`** (operator; gated on every call, §12.4 and ADR §10 Q1-A). Params: `swarm_id`, `proposal_id`, `proposal_digest`, `operation_id`. Checks in order:

1. The proposal exists in the Swarm (`not_found`) and is `pending` (`conflict` / `proposal_closed`).
2. `proposal_digest` equals the stored digest: otherwise `conflict` / `digest_differs`.
3. Re-authorization against current state: the parent is a policy member or an `active` lineage member with a live chain, and the stored grants are still delegable: otherwise `forbidden` with the reasons of `member.spawn` rule 3, or `not_live`.
4. `member_id` is still free: otherwise the proposal becomes `superseded` and the call gets `conflict` / `member_exists`.
5. Hard caps: `busy`. `spawn_policy` reasons do not apply.
6. The member is admitted and a `create` intent written with the proposal's pinned digests and `replay_key`; the proposal becomes `approved` with `decided_by`, `auth_method` and `grant_id`. No spawn-history row (manual approvals do not count toward the rate). Result: `{"member", "intent_id", "lineage_revision"}`.

Per-provider acknowledgements (Codex, Pi, agy) remain a plugin step before the approval request.

**`member.reject`** (operator; not gated). Params: `swarm_id`, `proposal_id`, `operation_id`. `pending` → `rejected`; a closed proposal gets `conflict` / `proposal_closed`. Result: `{"proposal"}`. Audited.

**`member.terminate`.** Params: `swarm_id`, `scope` (`one`, `remove`, `stop_all`), `actor` (scope `one` only, required), `target_member_id` (absent only for `stop_all`), `operation_id`. Scope `one` is a driver call attesting `actor`; `remove` and `stop_all` are operator calls that need only the Operator token (§12.4): a grant for such a call is neither looked up nor consumed, and `operator approve` refuses the method. A driver calling `remove`/`stop_all` or an operator calling `one` gets `forbidden`. Checks in order:

1. Scope `one`: `actor` is current: otherwise `forbidden` / `not_live`.
2. The target is a non-terminated lineage member. A configured member gets `forbidden` / `configured_target`; an unknown or terminated ID gets `not_found`; `actor`'s own member gets `invalid_params` / `self_target`.
3. Scope `one`: the actor is the Orchestrator, or is an ancestor of the target whose chain grants `swarm.spawn`: otherwise `forbidden` / `not_granted` or `not_ancestor`.
4. In one transaction:
   - terminate the target and every non-terminated lineage descendant (`stop_all`: every non-terminated lineage member), with reason `terminated`, `removed` or `stop_all`, and `ancestor_terminated` for descendants; revoke their session epochs;
   - settle deliveries (below) and intents (§14.7): archive intents for current sessions, cleanup intents for every `create`, `reset` and `rebind` that may have run;
   - supersede pending proposals whose parent is terminated;
   - `stop_all` only: if `spawn_policy.auto_approve` is true, commit a new policy revision identical except `auto_approve: false` (the plugin's Stop All behaviour, ADR §6.4; `out_of_policy` stays, so later spawns are refused with `disabled` or become proposals), recorded with the call's `auth_method`. This kernel-made revision keeps the committer of the revision it replaces, so a token-only call never makes an untrusted baseline trusted (§13); the call's audit event names the caller. It also keeps the previous revision's plugin `digest`, which then no longer describes the content: plugins read `spawn_policy` from `policy.get` and never infer it from digest equality;
   - one audit event per terminated member, with counts of changed deliveries per state, and one for the call, with the caller and, for an operator, `auth_method`.

Result: `{"terminated": [{member_id, generation, reason}], "intents": [intent_id], "lineage_revision", "policy_revision"}`, deepest member first; at most 256 entries, never truncated.

**Residual of the token-only scopes.** Whoever holds the Operator token can end every generated member, which expires their queued messages; this cannot be undone (ATK-036, ATK-039). A call that changes nothing is still committed and writes one operation and one audit event, without a limit on the number of such calls.

**Deliveries of a terminated member** (sender or recipient), in the termination's transaction, follow the §8 authorization-loss rule with reason `member_terminated` (recorded in each delivery's audit event and the per-member summary counts): `queued` → `expired`, or `uncertain` when `outcome_unknown` is set (a kernel-made settlement never takes `queued` to `failed`); `dispatching` → `uncertain` (§8; a later report follows the terminal rule, the Operator settles it with `delivery.resolve`); `uncertain` and terminal states unchanged. Queue-limit counts are released accordingly.

The plugin archives native sessions only by leasing the archive intents. An archive failure does not undo the termination: the kernel has already revoked the epochs, so a surviving native session can neither bind nor exchange kernel messages. Native `send_agent_prompt` remains a bypass (§14.12, ATK-035).

**Reads** (operator and driver; not gated; no message content):

- `lineage.get`: params `swarm_id`. Result: `{policy_revision, lineage_revision, members}` with the non-terminated lineage members (at most 256).
- `member.proposals`: params `swarm_id`, `state?`, `cursor?`, `limit?` (default 50, at most 200). Result: proposals newest first, with `next_cursor` as for `message.list`.

### 14.7 Lifecycle intents

`member.*`, `policy.commit`, `member.reset` and `placement.change` decide; they never touch native sessions. Every native lifecycle effect on a `kernel` Swarm is a kernel-issued **intent** that the attached Driver leases, executes idempotently and settles (ADR §6.4, ATK-034).

**Fields.** `intent_id` (`int_` + base32 of 128 random bits), `swarm_id`, `kind`, `member_id` (absent for `publish` and `workspace`), `generation` (lineage members; absent for configured members), `origin` (`spawn`, `approve`, `apply`, `restore`, `reset`, `placement`, `terminate`, `remove`, `stop_all`, `parent_removed`, `never_bound`, `superseded`), `expected_session` (the `session_ref` a `reset`, `archive` or `rebind` acts on), `binding` (`archive` and `cleanup`: the native handle to archive), `launch_digest` and `prompt_digest` (`create`, `reset`: what the Driver may launch), `placement` (`rebind`; `workspace`: the Project reference to create in), `publication_digest` (`publish`), `depends_on` (0–2 `intent_id`s of the same plan), `replay_key`, `state`, `lease_epoch`, `outcome_unknown`, `issued_at_ms`, `expires_at_ms`, `settled_at_ms`, `reason`.

**Kinds.** `create` (a new session for a policy member or an `admitted` lineage member), `reset` (replace `expected_session`), `rebind` (move a session's placement, §14.8), `archive` (archive `expected_session`'s native session), `cleanup` (archive whatever native object the Driver created under `replay_key` for a superseded intent), `publish` (write the Project configuration and prompt files whose canonical manifest has `publication_digest`; the Driver reads the authorized content from its own reviewed draft and refuses if the digest differs), `workspace` (create, replay-keyed, the native Workspace a Restore needs; its `done` report carries the resulting `placement`).

**Dependencies.** An intent whose `depends_on` names unfinished intents is not leasable. When a dependency ends `failed` or `cancelled`, its dependents become `cancelled` with reason `dependency_failed`. A `workspace` intent's `done` sets the Swarm's `placement` and raises `placement_revision` in the same transaction; dependents then carry that placement.

**`replay_key`.** 1–128 printable ASCII characters, unique among the Swarm's non-terminal intents (`conflict` / `replay_key_in_use`), supplied by the issuing request (the plugin's reserved native create key) and stable across leases. Before acting on an intent with `outcome_unknown`, the Driver MUST look up the native object by `replay_key` and act only on what it finds.

**`idempotent_lifecycle`.** A Driver MUST NOT declare this capability unless both of these hold. First, repeating an intent under its `replay_key` continues the earlier attempt and never creates a second native object, even while that attempt may still be running. Second, it reports a `create`, `reset` or `rebind` as `refused` only when its look-up shows that no earlier attempt has left a native object or still can. The kernel relies on the first when it offers a lapsed intent again without the operator, and on the second when a retryable refusal clears `outcome_unknown`, after which an expiry issues no `cleanup`.

**States.** `pending` → `dispatching` → `done` | `failed` | `uncertain`; `pending` → `cancelled`; `uncertain` → `done` | `failed` (evidence or operator) or → `pending` (operator retry); any open state → `failed` when the Swarm returns to `kernel` (§14.9). `done`, `failed` and `cancelled` are terminal.

- `create`, `reset` and `rebind` become `done` only through the `session.bind` that names them (§14.3); the bind and the intent's completion are one transaction. `archive`, `cleanup`, `publish` and `workspace` become `done` through `driver.intent_report`, and the first three also through the evidence of `driver.reconcile`.
- **One rule.** When a `create`, `reset` or `rebind` that may have run can no longer be bound, the kernel ends it as `failed` and issues a `cleanup` with the same `replay_key` in the same transaction; a later bind or `intent.resolve` naming it gets `conflict` / `intent_stale` or `intent_closed`. "May have run" means `dispatching`, `uncertain`, or `pending` with `outcome_unknown`. One that never ran leaves nothing behind and gets no `cleanup`. A final refusal (`refused` with `retryable: false`, or `refused` evidence) speaks only for the lease it names, so it counts as "can no longer be bound" when an earlier lease may have run: from `dispatching` when `outcome_unknown` is set, and from `uncertain`, where the lapse has set that flag for every intent, when `lease_epoch` is above 1; whether the refusing lease declared `idempotent_lifecycle` makes no difference. The intent then ends as `failed` without a `reason`, like every refused one, and the `cleanup` has `origin` `superseded`; it may find nothing. A refusal of the only lease gets no `cleanup`. The operator's `abandon` (below) is the one exception: it ends the intent without a `cleanup` (Lead ruling #2548).
- **Driver rule for `cleanup` and `archive`.** A Driver MUST NOT archive a native object that a current session of the Swarm is bound to. If the object it finds under the `replay_key` of a `cleanup` is bound to a current session, or if it finds none, nothing is left to remove, and it reports `done`. If it cannot tell, it reports `refused` with `retryable: true` and archives nothing. The kernel cannot check this: it never learned which native object, if any, the unfinished attempt created. An object that can never be archived is reported as `refused` with `retryable: false`; otherwise its intent stays open for up to 30 days and the member stays `member_busy` for an Apply plan (Lead ruling #2563).
- **Revocation.** When the member is terminated or removed from the policy, its generation changes, or `expected_session` stops being current, its open `create`, `reset` and `rebind` intents for the old state can no longer be bound: those that may have run become `failed` / `superseded` by the rule above, the others `cancelled` / `superseded`. When the member ends as `never_bound`, its `pending` `create` becomes `failed` / `expired` instead, by the same rule. An open `archive` or `cleanup` continues, because nothing else ends the native session it names. The one exception is a bind onto the same native object (an equal `binding`): a `pending` `archive` of the replaced session then becomes `cancelled` / `superseded`, since it would archive the new session.
- **Expiry.** A `pending` intent past `expires_at_ms` becomes `failed` / `expired`, by the rule above when it may have run (the `cleanup` then has `origin` `superseded`). `archive` and `cleanup` intents expire 30 days after issue, so that they outlive a Driver that stays away; `create` intents of lineage members expire with the member's admission deadline, and expiring one terminates the member as `never_bound` (§14.4); every other intent, including the `create` of a configured member, expires 15 minutes after issue and terminates nothing.
- **Per member order.** At most one intent per member is `dispatching`; later ones wait. Caps: 8 non-terminal intents per member and 1,024 per Swarm, else `busy` for the request that would issue them. `archive` intents issued by a termination, and every `cleanup`, are exempt from the caps so that terminations, binds and expiry always complete. While 512 or more exempt intents of the Swarm are non-terminal, every operation that adds a member or issues a counted intent answers `busy`: `member.spawn`, `member.approve`, `member.reset`, `placement.change` and a `policy.commit` whose plan issues intents (Lead rulings #1510, #1516). A switch to `kernel` is not refused for it: its commit ends every open intent before it imports (§14.9, Lead ruling #2594). Terminations, binds, reports, resolutions and the drain are never refused for it. This bounds the non-terminal intents of a Swarm plus its live lineage members at 1,024 + 511 + 256 = 1,791 (the derivation is next to `MAX_HANDBACK_INTENTS` in the kernel source).

**`driver.intents`** (driver; requires the `lifecycle` capability, else `forbidden`). Params: `swarm_id`, `max` (default 16, at most 64). Returns `pending` intents in issue order, subject to the per-member rule, each moved to `dispatching` with `lease_epoch` + 1 in the same transaction. The leasing attachment, the current `driver_epoch` and whether the connection declared `idempotent_lifecycle` are recorded with the lease. During a `draining_out` transition only intents in its frozen manifest are leased. A `lifecycle.available` event (like `delivery.available`, at most one per 100 ms) hints at new intents.

**`driver.intent_report`** (driver; attached, §14.2). Params: `intent_id`, `lease_epoch`, `outcome`: `{"kind": "done", "placement"?}` (only `archive`, `cleanup`, `publish` and `workspace`, which requires `placement`; for the others `conflict` / `bind_required`), `{"kind": "refused", "retryable": bool, "reason"}` or `{"kind": "uncertain"}`. `not_found`, `stale_lease` and the terminal rule apply as for `driver.report` (§7.1). `refused` non-retryable → `failed`, with a `cleanup` where the one rule above asks for it; `refused` retryable → `pending` (clears `outcome_unknown` only when the lease declared `idempotent_lifecycle`); `uncertain` and a lapsed lease (lease TTL as §8, or the attachment revoked) → `pending` with `outcome_unknown` when the lease declared `idempotent_lifecycle`, else `uncertain`. Result: the new state.

**`driver.reconcile` (0.3).** Gains `intents`: evidence `{intent_id, lease_epoch, evidence}` per intent lease, with the durability requirements of §7.1:

| Evidence | From `dispatching`, leased at the current `driver_epoch` | From `uncertain`, when the Driver declared `lifecycle` |
|----------|----------------------------------------------------------|--------------------------------------------------------|
| `done` for an `archive`, `cleanup` or `publish` | `done` | `done` |
| `done` for any other kind (the bind, or the report with `placement`, is missing) | Ignored, audited | Ignored, audited |
| `refused` | `failed`, with a `cleanup` where the one rule above asks for it | The same |
| `not_attempted` | `pending`, `outcome_unknown` unchanged | Stays `uncertain` |
| `unknown` | The lapse rule of `driver.intent_report` | No change |

An entry counts only from the attached connection and with the intent's current `lease_epoch`. Entries for any other state, `pending` with `outcome_unknown` included, are ignored. Of several entries for one intent, the first with its current `lease_epoch` decides, also when it changes nothing. A lost connection has already lapsed its leases when the Driver is attached again (§14.2), so for `uncertain` the `driver_epoch` of the lease does not matter. Unlike a delivery, an `uncertain` intent may have been leased by another Driver: the attached Driver settles what it inherits. It needs the `lifecycle` capability, because only such a Driver can lease intents. The same holds during `draining_out` (§14.9).

**`intent.resolve`** (operator; gated on `kernel` Swarms). Params: `intent_id`, `action` (`abandon` → `failed`; `retry` → `pending` with `outcome_unknown` kept and `expires_at_ms` renewed to now plus the lifetime of the kind, except that the `create` of a lineage member keeps its admission deadline), `accept_duplicate?`, `operation_id`. Only for `uncertain` intents, else `conflict` / `intent_closed`. `retry` of an intent whose last lease did not declare `idempotent_lifecycle` requires `accept_duplicate: true`, else `conflict` / `accept_duplicate_required`. Audited.

**Reads.** `swarm.status` (§14.11) returns intent counts per state; `intent.list` (operator, driver; params `swarm_id`, `state?`, `member_id?`, `cursor?`, `limit?`) returns intent records (identifiers, digests, states and reasons; never prompt text or launch details), newest first, paginated as `message.list`.

### 14.8 Apply plan, reset and placement

**`policy.commit` with a plan** (0.3; required on `kernel` Swarms, where it is gated). Adds `plan`, an array of 0–512 entries, one per member at most: `{"action": "create" | "reset" | "archive", "member_id", "expected_session"?, "launch_digest"?, "prompt_digest"?, "replay_key"}`, and optionally:

- `publication`: `{publication_digest, replay_key}`. Apply's write of the Project configuration and prompt files becomes a `publish` intent; every `create` and `reset` of the plan depends on it, so no session reads files that were not published under the approved digest. The digest is over the canonical manifest of `{path, sha256}` pairs the plugin will write (paths stay inside the plugin; the kernel sees only the digest).
- `workspace`: `{project_ref, replay_key}` (Restore only). Creates a `workspace` intent; every member intent of the plan and the `publish` intent depend on it. The plan's intents then carry `origin: restore`, and such a plan may not contain `archive` or `reset` entries (`invalid_params` / `plan_invalid`).


- `create`: the member is in the new policy and has no current session and no non-terminal intent; needs both digests.
- `reset`: the member is in the new policy and `expected_session` is its current session; needs both digests.
- `archive`: `expected_session` is the member's current session.
- Every member that the new policy removes and that has a current session needs an `archive` entry (`invalid_params` / `plan_incomplete`). Lineage descendants of a removed configured member are terminated with reason `parent_removed`, and their archive and cleanup intents are issued by the kernel.
- Any other inconsistency: `invalid_params` / `plan_invalid`; a member with a non-terminal intent: `conflict` / `member_busy`.
- The policy revision, the terminations and every intent commit in one transaction; the result adds `intents` (`[{member_id, intent_id}]`: every new intent that names a member, in issue order, the kernel-issued archive and cleanup intents of terminated descendants and removed members included) and `lineage_revision`. The `workspace` and `publish` intents name no member and are not listed: a Driver learns them only through `driver.intents` (and an operator through `intent.list`), like every other intent it executes (P3-9b review follow-up 1). There is no prepared state: a crash leaves either the whole plan or nothing (ADR §6.7 item 6).
- On a `kernel` Swarm, a policy whose `out_of_policy` is `refuse` or absent also closes every pending proposal as `superseded`, in the same transaction (§14.6).
- On `native` Swarms `plan` is refused (`invalid_params`), so 0.1 and 0.2 behaviour is unchanged.
- Restore of a `kernel` Swarm is a `policy.commit` whose plan carries `workspace`, `publication` and `create` entries; a Restore the plugin cannot express this way is unavailable on a `kernel` Swarm. Load and Git import write only drafts and publish nothing until such a commit.

**`member.reset`** (operator; not gated: token-only and audited, ruling #953). Params: `swarm_id`, `member_id`, `expected_session`, `replay_key`, `operation_id`. Issues one `reset` intent pinned to the member's **approved launch**: the `launch_digest` and `prompt_digest` of the last `create` or `reset` intent that completed for that member (and generation), persisted with the member when its bind completed. The request cannot supply digests, so a token-only reset cannot introduce a new launch; a member with no approved launch (for example a session imported by the switch) gets `conflict` / `launch_unknown`, and a reset with new or changed digests is a `reset` entry of a gated `policy.commit` plan. The member must be a policy member or an `active` lineage member whose current session is `expected_session` (`conflict` / `revision_mismatch` otherwise). Result: `{"intent_id"}`. Deliveries keep their 0.1 behaviour: `queued` ones wait for the new epoch.

**Placement.** The authority record holds `placement` (`{project_ref, workspace_ref}`, opaque references as in §13.3 `scope`) and `placement_revision`, first set by the switch commit (§14.9). **`placement.change`** (operator; gated). Params: `swarm_id`, `expected_placement_revision`, `placement`, `rebind` (0–512 `{member_id, expected_session, replay_key}`), `operation_id`. Commits the new placement and revision and one `rebind` intent per entry; each completes through `session.bind` with a new epoch. Work leased to the old epochs follows §7.1; nothing is resent into the new placement by the kernel. Result: `{placement_revision, intents}`.

### 14.9 Switch (online)

The switch moves one Swarm between `native` and `kernel` authority. Every switch is a human decision, gated by a `token+passphrase` grant on `swarm.mode.begin` (both directions, ATK-036). One transition per Swarm may be open. The plugin's host-side steps (closing native admission, quiescing workers, the old-path drain and its journal; ADR §6.1, §6.7 item 1) are in the P3-4 integration contract; this section defines the kernel side.

**Settlement manifest.** The set of old-path items to settle is frozen when the transition begins and is bound by digest:

- `to: kernel`: the host's manifest of native old-path items (`{item_ref, kind}` entries, ADR §6.3), supplied at begin as `manifest_digest` and `manifest_count`. `manifest_digest` = `"sha256:"` + hex(SHA-256(C(list))) with C as in §12.4 and `list` the entries sorted by `item_ref` bytewise.
- `to: native`: the kernel freezes, at begin, the Swarm's non-terminal deliveries (`admitted`, `queued`, `dispatching`, `uncertain`; entry `{item_ref: delivery_id, kind: message}`) and intents (`pending`, `dispatching`, `uncertain`; `{item_ref: intent_id, kind: intent}`), each with its state then; that set is the manifest, and its digest (as above) and count are returned by begin. Only items in it can be leased during the drain (`driver.lease`, `driver.intents`), and `session.bind` completes only a manifest intent (else `conflict` / `transition_in_progress`). `member.terminate` and Stop All stay allowed: their archive and cleanup intents are outside the manifest, are never leased, and settle at commit (ruling #1387 Q5).

**`swarm.mode.begin`** (operator; gated). Params:

- `swarm_id`, `operation_id`, `to` (`kernel` | `native`), `native_mode` (with `to: native`), `expected_mode_revision`, `expected_policy_revision`, `expected_lineage_revision`, `expected_placement_revision`, `expected_driver_epoch`, `drain_timeout_ms` (1,000–3,600,000; the plugin's default is 60,000);
- `host`: `{control_revision, worker_ref, barrier}`, recorded as given: the plugin's control-record revision, an opaque reference to the worker performing the switch, and the barrier evidence `{closed_at_ms, last_admission_ms?, workers_quiesced}` (`workers_quiesced` a boolean; the kernel records but cannot verify it);
- with `to: kernel` also: `manifest_digest`, `manifest_count` (0–16,384); `placement`; `import` (the `member_id`s of every policy member with `parent_member_id`; it must equal that set exactly, else `conflict` / `import_mismatch`); `parentless_generated` (the plugin's declaration of live generated members without a recorded parent; it must be empty, else `conflict` / `parentless_member`; the policy cannot express this, so the check rests on the plugin's declaration, R1/A4); `resulting_policy_digest` (the digest of the current policy with the imported members removed; recomputed by the kernel, `conflict` / `digest_differs`); `confirmed_differences` (0–5 distinct codes from the closed set of §13.5 expected-difference codes: `member_level_lease_authorization`, `label_routing_recovery`, `manual_approval_pending`, `round_robin_order`, `native_provider_block`; a duplicate or any other code gets `invalid_params`, because a confirmation the kernel cannot name is not a confirmation; adding a code needs a SPEC change. The human confirmed each as a behaviour change; recorded and audited, never compared with shadow data); `drivers` (0–16 distinct `driver_id`s, at least one when `import` is non-empty, else `invalid_params`: the Drivers that may own the sessions the commit binds; each must be a live, non-revoked Driver created under the beginning operator, else `invalid_params`, Lead ruling #1393 A); `last_native_seq` (integer, 0 to 2^40: the highest number the host assigned to a message of the Swarm on its native path, 0 when there is none; see **Message numbers** below);
- the grant digest covers all of these, so the human's approval binds the manifest, revisions, barrier evidence, import, confirmations and `last_native_seq`.

Checks, in order: no open transition (`conflict` / `transition_in_progress`), every expected revision equal (`conflict` / `revision_mismatch`), direction valid (`conflict` / `already_in_mode`); then, with `to: kernel`, the `drivers` (`invalid_params`), `digest_differs` when the Swarm has no committed policy, `import_mismatch`, `parentless_member`, an imported chain deeper than the §14.4 cap (`conflict` / `depth_exceeded`), the §14.4 caps on the membership the commit would create (`busy`: more than 256 imported members, or more than 512 kept policy members plus imported members; every earlier generation is retired, so the imports are the only live lineage members), and `digest_differs` on the recomputed resulting policy (Lead ruling #1393 E). `drain_timeout_ms` is recorded only with `to: kernel`. Effects, in one transaction:

- `to: kernel`: phase `fencing_in`. The kernel changes nothing else; a `native` Swarm has no attachment.
- `to: native`: phase `draining_out`. Admission closes (§14.2 gate), pending proposals become `superseded`, the manifest is frozen, and the attached Driver keeps leasing and settling manifest items until they are settled or `drain_deadline_ms` passes (ADR §10 Q4-A).

Result: `{transition_id, phase, drain_deadline_ms, manifest_digest, manifest_count, driver_epoch}`, `transition_id` = `trn_` + base32 of 128 random bits.

**Message numbers** (P3-36). A host shows messages by number (`#N`), and on one node `origin_seq` is that number, so it must stay unique in the Swarm across a switch and back.

- The host gives `last_native_seq` at begin. It must have closed its native admission first, so that its highest number no longer changes. The kernel assigns no number either while the transition is open: `message.send` is an admission, which the §14.2 gate refuses at every protocol version.
- The commit toward `kernel` sets the counter of (Swarm, this kernel's own node) to the higher of its own value and `last_native_seq`, in the commit's transaction. The next admitted message gets that number plus 1. The counter never goes down, so numbers of an earlier kernel period are not used again either.
- No other step of a switch changes the counter: not begin, an abort (the one of `swarm adopt`, §12.6, included), a refused or failed commit, or a repeated commit with the same `operation_id`. The audit event of the commit names both the given number (`last_native_seq`) and the counter after it (`message_counter`).
- **Scope.** Counters stay separate per (Swarm, origin node). `last_native_seq` belongs to the host that gives up its native ledger and goes only to the counter of the node of the kernel it switches to. It is not a number for the whole Swarm, and no other node's counter is read or changed. Uniqueness of `#N` across several nodes is a question for the multi-device stage; `message_id` is unique there already.
- A transition that an earlier kernel began has no `last_native_seq`. Its commit gets `conflict` without a `data.reason` and leaves it open; the operator aborts it and begins again. It is never treated as 0.

Only the operator that began a transition may settle, commit or abort it: any other operator gets `forbidden`; an unknown transition, or one of a Swarm outside the caller's scopes, gets `not_found` (Lead ruling #1387). The offline commands are the only exceptions: `swarm downgrade` closes an open `draining_out` transition (§12.5), and `swarm adopt` closes an open transition in either phase when no live operator has the Swarm (§12.6). Both close it as `aborted`, never as committed.

**`swarm.mode.settle`** (operator; the principal that began the transition; not gated; `fencing_in` only). Params: `transition_id`, `operation_id`, `items` (1–256): `{item_ref, kind, disposition}` with `item_ref` an opaque reference, `kind` (`message`, `spawn_proposal`, `spawn_reservation`, `archive_batch`, `session_reservation`, `other`, `intent`) and `disposition` (`delivered`, `abandoned`, `left_native`, `uncertain`, `superseded`, `cleaned`). Records the host's settlement of old-path items (ADR §6.3; human decision Q4-A: deliver before cutover, abandon visibly what cannot be delivered by the deadline; only provably unattempted work may be retired, in-flight outcomes stay `uncertain`). Idempotent per (transition, `item_ref`): the same content is a duplicate, other content `conflict` / `operation_conflict`. At most 16,384 items per transition (`busy` beyond). Result: `{recorded, duplicates, total}`. Nothing recorded here is ever replayed by the kernel.

**`swarm.mode.commit`** (operator; the principal that began; not gated). Params: `transition_id`, `operation_id`, and with `to: kernel` `bindings` (0–512 `{member_id, driver_id, binding}`: the verified live native sessions to import; `driver_id` names one of begin's `drivers`, which owns the new session, and must still be a live Driver under the operator that began, else `invalid_params` (a Driver revoked since begin never receives sessions: the kernel refuses whenever identity is uncertain, Lead ruling #1398); a member bound twice is `invalid_params`). In one transaction:

- re-check that `mode_revision`, `policy_revision`, `lineage_revision` and `placement_revision` are unchanged since begin (`conflict` / `revision_mismatch`; the transition stays open). With `to: native`, `mode_revision`, `placement_revision` and the committed policy's plugin definition digest (`digest`, recorded at begin) are compared, and `policy_revision` and `lineage_revision` may advance: changes made during a drain only narrow authority (`member.terminate`, Stop All, `never_bound`), and termination must always complete. Stop All raises `policy_revision` but keeps the plugin digest, so a changed digest means a policy change slipped past the admission gate: a defect, refused with `conflict` / `revision_mismatch` while the transition stays open (Lead ruling #1434). The hand-back records all four revisions before and after;
- `to: kernel`:
  - the recorded settlement must match the manifest: the digest over the recorded `{item_ref, kind}` entries equals `manifest_digest` and every entry has a disposition; otherwise `conflict` / `settlement_incomplete`;
  - commit a new policy revision without the imported members; its digest must equal `resulting_policy_digest`; it records the begin grant's `auth_method` and `grant_id`;
  - retire every non-terminated lineage generation recorded before the switch, earlier generations of imported members included: state `terminated`, reason `switch_retired`. Retirement writes lineage records only and issues no archive or cleanup intent: the sessions of an earlier kernel period were handed to the native host at the downgrade, which owns their cleanup, and an intent the kernel issued for them could act on a session it no longer controls (Lead ruling #1393 C). Open deliveries of a retired member that is neither kept nor imported settle by the §8 authorization-loss rule with `member_terminated`. A stale session never becomes live again;
  - end every intent still open, whatever its kind and state, as `failed` / `switch_abandoned`, with `outcome_unknown` kept and without a `cleanup`: every one is of an earlier kernel period, its hand-back record gave it to the native host, and no Driver may act on it again. Its `replay_key` is free, a later `intent.resolve` gets `conflict` / `intent_closed`, and `settled` and the audit event count it (Lead ruling #2594, which replaces #1393 for intents; `uncertain` deliveries stay as they are). An abort changes no intent;
  - import each imported member into the lineage as the next generation: `grants` = its Role's grants, `depth` from its chain, `provider` from the policy, `parent_member_id` as recorded. A Role without `grants` imports as a lineage member without `grants` (stored as absent, omitted on the wire): it keeps the default rules and every authorization answer it had under the policy; the kernel never expands default rules into a list (Lead ruling #1393 B). Spawned members always carry an explicit list;
  - bind every `bindings` entry as a new session. An imported member with a binding is `active`, with its session owned by the binding's `driver_id`; one without is `admitted` with its admission deadline counted from the commit. A binding for a member outside the new policy and the import gets `invalid_params` / `binding_unknown`;
  - close any open shadow window of the Swarm (reason `switched`);
  - raise the message counter of the kernel's own node to `last_native_seq` when it is lower (**Message numbers**);
- `to: native`:
  - before `drain_deadline_ms`, `conflict` / `drain_pending` while any manifest item is `queued`, `pending` or `dispatching`, except a `queued` delivery whose recipient is `unavailable` (§14.15): it cannot be delivered now, so the commit does not wait for it and settles it as below (`expired`, or `uncertain` when `outcome_unknown`). The state stored at the commit decides: `probing` is no exception, with or without an open probe, and a wait whose end has come is `unavailable` until the timer pass has changed it. Before the human approves the switch, the host SHOULD show how many messages this can end: `swarm.status` has the number per member (`availability.held`), for `unavailable` and `probing` members. `drain_deadline_ms` is persisted kernel wall-clock time and survives restarts; a backward wall-clock jump can only extend the drain, never shorten it below the granted `drain_timeout_ms`;
  - otherwise, deliveries by the §8 authorization-loss rule with reason `switch_abandoned`: `queued` → `expired` (`uncertain` when `outcome_unknown`), never `failed`; `dispatching` → `uncertain`; intents `pending` → `failed` / `switch_abandoned`, `dispatching` → `uncertain` (`outcome_unknown`, reason `switch_abandoned`); `uncertain` items stay as they are; nothing is handed to the native path. This covers the manifest and the termination intents issued during the drain;
  - end every availability record of the Swarm (§14.15);
  - lineage is not terminated and sessions stay recorded (dead on a `native` Swarm, §14.2); a later switch to `kernel` retires them (`switch_retired`);
  - write the hand-back record (§14.10);
- set `authority` and `native_mode`, raise `mode_revision`, set `placement` (`to: kernel`; `placement_revision` + 1), revoke any attachment and advance `driver_epoch` (§14.2), close the transition, and write the audit events (mode, revisions, `transition_id`, manifest digest, barrier evidence, `confirmed_differences`, settlement counts, `auth_method`, and the message numbers: `last_native_seq` and `message_counter` with `to: kernel`, `last_origin_seq` with `to: native`).

Result: `{mode_revision, policy_revision, lineage_revision, driver_epoch, sessions: [{member_id, session}], settled: [{kind, state, reason, count}], handback_digest?}` (`handback_digest` with `to: native`).

**`swarm.mode.abort`** (operator; the principal that began; not gated). Params: `transition_id`, `operation_id`, `reason`. Closes an open transition without changing authority; `draining_out` reopens admission. Audited. A committed or aborted transition gets `conflict` / `transition_closed`.

**`swarm.mode.manifest`** (operator with the Swarm in its scopes, not only the one that began; not gated; no message content; 0.3 only). Reads the frozen settlement manifest of an open transition, so a host can follow the drain and prove it saw the whole manifest. Drivers get `forbidden` (`driver.lease`, `driver.intents` and `driver.reconcile` already cover them). Params: `swarm_id`, `transition_id`, `cursor?`, `limit?` (1–256, default 256). Result: `transition_id`, `to`, `phase`, `manifest_digest` and `manifest_count` (begin's values, from the stored begin result, never recomputed), `recorded?`, `items`, `next_cursor?`, `as_of` (§14.11):

- `to: native`: `items` are manifest entries `{item_ref, kind (message | intent), state_at_begin, outcome_unknown_at_begin, state, outcome_unknown, reason?}`. `state_at_begin` and `outcome_unknown_at_begin` are the frozen values; `state` and `outcome_unknown` are the delivery's or intent's current values, read in the page's transaction. `kind: message` carries delivery states, `kind: intent` intent states. `reason` is an intent's settlement reason when it has one; message entries carry none.
- `to: kernel`: the kernel never saw the host's list, so `items` are the settlements recorded so far with `swarm.mode.settle`, `{item_ref, kind, disposition, recorded_at_ms}`, and `recorded` is the number of settlement rows. The read shows every row and filters nothing, including a row for an item outside begin's manifest, so `recorded` can exceed `manifest_count`. Such a transition cannot commit: the commit requires the settled `{item_ref, kind}` set to have begin's count and digest, else `conflict` / `settlement_incomplete`. A settle that repeats an item with different content gets `conflict` / `operation_conflict` and the read keeps the first row. The host compares `recorded` and the rows with `manifest_count` and its own journal.
- **Order and paging.** Items are ordered by `item_ref` ascending, bytewise. At most `limit` per page, fewer when the encoded result would exceed `max_frame` (at least one); `next_cursor` is present only when more items remain. The cursor is bound to (`swarm_id`, `transition_id`, principal) and not to `limit`, as in §7.1; a cursor whose binding does not match this method, transition, Swarm and principal, or whose position is malformed, gets `invalid_params`. A caller can construct its own position (§7.1); that only moves its own page start. A cursor whose position is at or after the last item gets an empty page with no `next_cursor`, never `invalid_params`. `to: kernel` pages are not a snapshot: a row settled after a cursor was issued appears on later pages only if its `item_ref` sorts after the cursor's position, and a page can end with a `next_cursor` whose next page is empty; a host that needs every row re-reads from the first page.
- **Completeness proof** (`to: native`). The frozen rows never change while the transition is open, so the pages, in order, are exactly the frozen set sorted by `item_ref`, whatever the states do between pages. A client that takes from every page's items exactly the objects `{item_ref, kind}`, with every other page field excluded, sorts the list bytewise by `item_ref`, and computes `"sha256:"` + hex(SHA-256(C(list))) with C as in §12.4 gets begin's `manifest_digest`, proving it saw the whole manifest with nothing missing or added. Pages are separate transactions: a client that needs one consistent view of current states re-reads after the last page, as for every paged read.
- **Errors.** A Swarm outside the caller's scopes, an unknown transition or one of another Swarm: `not_found`. A committed or aborted transition: `conflict` / `transition_closed`, with no items (after a downgrade the hand-back record is the record; after an abort the items are ordinary kernel state again). `limit` outside 1–256, or a cursor with a non-matching binding or a malformed position: `invalid_params`. The method is not kernel-only: a `to: kernel` transition is open while the Swarm is still `native`.
- **Work bound.** Per page: one point read of the transition and one of its stored begin result, one range read of at most 256 manifest or settlement rows on the existing primary key (`transition_id`, `item_ref`), and for `to: native` one point read per item of its delivery or intent. So a `to: native` page reads at most 2 + 2 × page size rows (514), a `to: kernel` page at most 2 + page size (258) plus one count of the transition's settlement rows (an aggregate over at most 16,384 keys of the primary key, for `recorded`). A revoked or unauthenticated caller is refused by the session layer (`unauthenticated`) before the method runs. The largest manifests read fully in 23 pages (5,887 items, `to: native`) or 64 pages (16,384, `to: kernel`).

**Recovery.** Every step is one transaction and idempotent per `operation_id`; `operation.lookup` (§14.2) tells a host whether a step committed. A transition stays open until committed or aborted: the kernel never times it out or completes it on its own (the offline commands above are human decisions with a passphrase), so a crash between the host fence and the kernel commit leaves admission closed until the host reconciles with the original `operation_id` (`swarm.mode.get` returns the open transition). The kernel never imports shadow tables, observations or simulated lineage.

### 14.10 Downgrade and the hand-back record

A downgrade is `swarm.mode.begin` with `to: native` followed by `swarm.mode.commit` when the kernel answers, or the offline transaction of §12.5 when it does not. Both settle kernel work without replay, advance `driver_epoch` and leave the lineage recorded. Kernel-primary evidence ends at the downgrade's `mode_revision`. The Swarm becomes a managed native Swarm (§14.2).

**Hand-back record.** Each downgrade commits one immutable record the plugin uses to align its native mirror before it re-enables any native path (ADR §6.7 item 2). It carries no message content and no prompt text:

- identity: `handback_id` (`hbk_` + base32 of 128 random bits), `node_id`, `kernel_version`, `swarm_id`, `transition_id` (online) or the offline `operation_id`, `offline` (boolean), the time;
- revisions: `mode_revision`, `policy_revision`, `lineage_revision`, `placement_revision` and `driver_epoch`, before and after;
- `policy`: the complete committed policy (including `concurrency` and `spawn_policy`, hence Stop All's auto-admission state) and its `policy_digest`;
- `lineage`: every non-terminated lineage member, plus every generation that an `intents` entry references (with its state, so retired generations are explicit);
- `intents`: every intent that was non-terminal when the downgrade began, and every intent issued during the drain (termination `archive`, and `cleanup`) that was still non-terminal at the commit, in issue order, with `intent_id`, `kind`, `member_id`, `generation?`, `expected_session?`, `binding?`, `replay_key`, the state before and after, `reason` and `outcome_unknown` (at most 2,815, below);
- `deliveries`: every delivery that was non-terminal when the downgrade began, with `delivery_id`, `message_id`, `from_member_id`, `to_member_id`, the state before and after, `reason` and `outcome_unknown` (at most 4,096: the per-Swarm queue limit);
- `settled`: counts per (kind, state, reason);
- `last_origin_seq`: the highest number of the kernel's own node in this Swarm, whether it admitted a message under it or took it over from the host at a switch (§14.9 message numbers), 0 when there is none. It is exact in the transaction that writes the record, online and offline. The host continues its native numbers after it. It says nothing about other nodes' counters;
- `handback_digest` = `"sha256:"` + hex(SHA-256(C(r))) over every field above (C as in §12.4), where `r` = `{header, policy, lineage, intents, deliveries}` and `header` is the `handback_header` without `handback_digest` and `consumed`. Consumption fields are not part of it. The kernel stores the record once, as one row per item (the header, the policy and each `lineage`, `intents` and `deliveries` entry, each in its canonical form), and serves every page from those rows. It computes `handback_digest` by streaming over the items in `C` member order, which hashes exactly the bytes of C(r) without building it whole, and verifies it again from the rows when the record is consumed (Lead ruling #1438). A begin toward `native` refuses with `invalid_params`, naming the member and generation, when the grants of a lineage record the hand-back can carry exceed the 8,192-byte cap (possible only in stores written before the cap); nothing is frozen. Those records are the non-terminated ones and the terminated generations that an open intent names; other terminated generations are never handed back and are not checked (P3-10b3, Lead ruling #1550).
- `state.before` of a manifest item is its state when the transition began; of an intent issued during the drain, its state just before the commit settled it. A delivery's `reason` is present only when the commit settled it. `intents` holds at most 2,815 entries: the intents frozen at begin and the archives issued during the drain together number at most 1,791 (open intents plus live lineage members at begin), and each of at most 1,024 frozen counted intents may add one `cleanup` that replaces it (that intent then appears twice: failed, and its cleanup). An intent is replaced at most once, so the cap holds however many such intents one member has (Lead ruling #1527). `lineage` holds at most 1,791. An offline record holds only open intents, at most 1,791. These hold by construction (§14.7); a begin toward `native` whose open deliveries exceed 4,096, or whose open intents plus live lineage members exceed 1,791, refuses with `invalid_params` giving the counts and freezes nothing, and a commit that would exceed a cap refuses the same way; neither is reachable without a damaged store (Lead rulings #1516, #1519). The largest record is at most 20,157,763 bytes of canonical items (about 19.2 MiB), mostly lineage grants.

**Reading and consuming.**

- **`swarm.handback.get`** (operator with the Swarm in its scopes, not only the one that began; not gated). Params: `swarm_id`, `handback_id`, `part` (`header`, `policy`, `lineage`, `intents`, `deliveries`), `cursor?`. Each page carries `handback_digest` and exactly the property named by `part`, and no other part (a `oneOf` per part in `schema/authority.json`). `header` and `policy` are single-page and never return `next_cursor`. `lineage`, `intents` and `deliveries` are always arrays, empty when there is nothing, paginated within `max_frame` like `message.list`, with `next_cursor` present only when more remains. A cursor is bound to (`swarm_id`, `handback_id`, `part`, principal) as in §7.1; a cursor whose binding does not match, or whose position is malformed, gets `invalid_params`. A client treats a page whose part differs from the request as `protocol_error`. The offline CLI prints the same record (§12.5).
- **`swarm.handback.consume`** (operator with the Swarm in its scopes; not gated; audited with the consuming principal). Params: `swarm_id`, `handback_id`, `handback_digest`, `consumer_operation_id`. In one transaction: if the record is unconsumed, mark it consumed by `consumer_operation_id`; if it was consumed by the same `consumer_operation_id`, return the same result again (a lost reply is recovered by retrying the same consume); if it was consumed by another, `conflict` / `already_consumed`; a different digest gets `conflict` / `digest_differs`. Result: `{handback_id, handback_digest, consumed_at_ms, consumer_operation_id}`. The CLI's `swarm receipt consume` has the same semantics.
- A record that an earlier kernel wrote has no `last_origin_seq`. Its `header` part, `swarm receipt show`, a re-run of the `swarm downgrade` that wrote it and a first consume get `conflict` without a `data.reason` and change nothing, because a host that took the missing number for 0 would reuse numbers; the other parts stay readable, and `swarm.mode.get` still names the record in `last_handback`. The next switch to `kernel` does not depend on it.
- A later switch back to `kernel` is a new gated transition. The lineage is not re-imported automatically: the plugin re-projects the hand-back lineage into the policy it submits, and the switch imports from the policy (§14.9).

### 14.11 Capability checks, status, provenance and the Feed view proof

**Provenance (`as_of`).** In 0.3 sessions, results of `message.get`, `message.list`, `swarm.status`, `lineage.get`, `intent.list`, `capability.check` and `swarm.mode.manifest` for a Swarm carry `as_of`: `{mode_revision, policy_revision, lineage_revision, placement_revision, driver_epoch, read_at_ms}`, all read in the same transaction as the result. Each page carries its own `as_of`; a client that caches pages keeps them per `as_of`. `as_of` is absent in lower sessions.

**`capability.check`** (driver). Params: `swarm_id`, `actor` (`session_ref`), `capability` (a grant capability, `schema/policy.json`), `scope?` (one string, 1–1,024 bytes as `string_scope` items), `purpose` (`model_guide.read`, `model_guide.propose`, `other`; recorded only). The actor must be current and belong to a policy member or an `active` lineage member (`forbidden` / `not_live`). The kernel evaluates the actor's effective grants (§14.3) for the capability and scope under the current revisions. Result: `{allowed, actor_epoch, as_of}`; `allowed: false` carries no reason on the wire (the reason is recorded only in the audit event). Read-only apart from one audit event per evaluated call (actor, capability, purpose, SHA-256 of `scope`, outcome). The plugin uses it for model-guide reads and proposals (ADR §6.5) and repeats it immediately before each effect it gates, comparing `as_of`; the human's guide review stays host-local (ADR §6.7 item 5).

- **Evaluation** (Lead rulings #1720, #1722). The invariant: `capability.check` never answers `allowed: true` where the operation it describes would be refused, and, for `team.message`, never answers `false` where `message.send` would admit. Rules (a)–(c) run over the actor's live chain (the actor and, for a generated member, each ancestor), and every link must pass:
  - (a) `swarm.propose`: the plugin's guide-proposal rule (the Orchestrator by default, otherwise an explicit `swarm.propose` grant). It takes no `scope`; a `scope` gets `invalid_params`.
  - (b) `paseo.read` without `scope`: the plugin's guide-read rule (the Orchestrator by default, otherwise an explicit `paseo.read` or `swarm.propose` grant).
  - (c) `team.message` with `scope`: the scope is the recipient's `member_id`, and the answer is `message.send`'s own decision (§7.1 steps 2–3), computed by the same kernel function: the recipient is a policy member or an `active` lineage member and not the actor, and the policy allows the pair, including the rule-4 topology exception (a generated member may message its direct parent and the Orchestrator while its chain is live, given at least one explicit `team.message` grant of its own). A scope that is not a member ID, an unreachable recipient or the actor itself is `allowed: false` (`message.send` answers `invalid_params`, `not_found` or `invalid_params` there). `team.message` without `scope` and every other capability: omitted grants allow every capability except `swarm.spawn`. With explicit grants, a grant of that capability must exist; a question without `scope` is allowed by any such grant; with `scope`, by an unscoped grant or one whose scope list contains the string exactly. `paseo.read` scopes name the wire tools `list_providers`, `list_models` and `inspect_provider`.
  - (d) Scope strings are compared byte for byte. The kernel has no glob, prefix, host or path interpreter: a grant `files.read ["/repo/*"]` does not cover `/repo/a.md` (`allowed: false`), while an unscoped grant covers any scope. For `files.read`, `files.write` and `web.fetch` the check is therefore a conservative pre-check that may answer `false` where the harness would allow; the harness stays authoritative for those effects. The error direction is always deny.
- **Kernel only.** `capability.check` and `swarm.status` answer `conflict` / `not_kernel_primary` on a Swarm whose authority is not `kernel` (§14.12). A `capability.check` must arrive on the attached Driver connection (`conflict` / `not_attached`).
- **Order and audit.** Scope, authority and attachment are checked first, then the shape (`swarm.propose` with `scope`), then the budget below, then the actor (`not_found` for a session the caller never bound; `conflict` for a non-current epoch; `forbidden` / `not_live` for a member in neither the policy nor the lineage). Only a call that reaches evaluation writes its audit event, `capability.checked`: the principal, the actor session and epoch, member, capability, purpose, the SHA-256 of `scope` (or `-`), `allowed` and the deny reason. The scope itself is never stored. Its detail is at most 360 bytes (the measured worst case, a 64-byte member ID, a 53-bit epoch and the longest reason, is 334 bytes).
- **Budget** (Lead rulings #1693 D2, #1699, #1709). Each (principal, Swarm) pair has a token bucket: `capability_check_burst` calls (default 60, 1–10,000) refilled at `capability_check_per_minute` calls per minute (default 10, 1–6,000). The kernel refuses to start with a value outside these bounds. A call over budget gets `busy` with `retry_after_ms` (the time until one call is available, at least 1), writes no audit event and allows nothing. Buckets live in memory: closing a connection or reconnecting never refills one; only a full bucket is dropped, and a restart starts every pair full (a recorded residual). Ledger growth per pair is at most burst + per_minute × 1,440 rows a day, 14,460 at the defaults. Measured on the SQLite `audit` table with a 334-byte detail, a row takes about 459 bytes with its index, so at most about 6.6 MB per pair per day. The total scales with the number of (principal, Swarm) pairs in use.

**`swarm.status`** (operator, driver; not gated; kernel only; no message content). Params: `swarm_id`, `member_cursor?`. Result: the authority record and revisions; per provider `{provider, cap?, occupied, dispatching, queued, uncertain}`, computed as for `driver.lease` from the kernel's queue and the Driver occupancy reports; per member (at most 512) `{member_id, origin (configured | generated), state, generation?, session?, occupancy?, queued_in, queued_out}`, where `queued_in` and `queued_out` count the member's non-terminal deliveries (`queued`, `dispatching`, `uncertain`) as recipient and as sender, the same counting as the §7.1 `message.send` rule 6 limits; intent counts per state; whether a Driver is attached, with `driver_epoch` and `worker_generation`; `as_of`. The plugin's Feed and status UI never substitute the legacy outbox for it.

- **Availability.** In a session with the capability `availability`, the row of a member that is not `available` also has `availability` (§14.15). It counts for the page size as every other part of the row: a page then holds fewer members, and one member always fits at the smallest `max_frame`.
- **Member paging** (Lead ruling #1693 D3). Members are the policy members and every live (non-terminated) lineage member, ordered by `member_id`, at most 512 per page and fewer when the encoded result would exceed `max_frame` (at least one). `members_next_cursor` is present only when more members remain; the next page passes it as `member_cursor`. The cursor is bound to the params and the principal (§7.1). Every other part of the result (provider and intent counts, attachment, `as_of`) always covers the whole Swarm, on every page.
- **Providers.** One row per provider that has a configured cap, a non-terminal delivery or a reported occupied session; at most 64 rows. A Swarm that would need more is answered `internal` with an operational note.
- **Bounded reads.** The result is computed in one transaction from point and index reads, the same reads as the `driver.lease` view (P3-10b3): the policy and the live lineage (at most the §14.4 lineage cap, 1,791), the Swarm's non-terminal deliveries (at most the per-Swarm queue limit, 4,096), one lineage point read per distinct recipient that is no longer a member, its open intents (at most 1,024), the current sessions of pending recipients and of reported busy sessions, and one current-session point read per member on the page (at most 512). It never reads message bodies, terminal deliveries or retired lineage generations.

**Feed view proof** (ADR §6.7 item 4; ATK-015). On a `kernel` Swarm and on a managed `native` Swarm:

- An operator's `message.get` and `message.list` are token-only (§12.4, ruling #953) and return every message of the Swarm; this is the Operator Feed. In 0.3 sessions both results carry `as_of`; at 0.2 they are byte-identical to before. A cursor carries no authority and is valid only for the same params and the same principal. The plugin must not show this unfiltered view to a member; a member-scoped view uses the viewer proof below.
- A driver reads with `viewer` (§7.1), which must be the current session of a policy member or an `active` lineage member of a `kernel` Swarm; the viewer sees exactly its own member's messages. On a managed `native` Swarm drivers cannot read: a `message.get` or `message.list` with `viewer` is refused like a driver write (`conflict` / `not_kernel_primary` in 0.3 sessions, `forbidden` below, §14.2). On a `kernel` Swarm a read with `viewer` is accepted only on the attached connection (§14.2); a request with `viewer` from an operator is refused there (`conflict` / `not_attached`) before the shape check.
- No other proof of a member viewer is accepted: a member ID, native agent ID or plugin RPC field never stands in for one.

### 14.12 Authority separation and fail-closed rules

- **No shadow input.** No authoritative decision reads shadow windows, observations, comparisons, the simulated lineage or Observer facts, and no shadow evaluator code path decides for a `kernel` Swarm (ADR §4, ATK-042). An observer calling any method of this section gets `forbidden`. No contrary Observer fact can enter for a `kernel` Swarm: `shadow.window.open`, `shadow.submit` and `shadow.gap` on a `kernel` Swarm get `conflict` / `not_native` in a 0.3 session (lower sessions get `forbidden` without data, §14.1), also for a window still recorded as open. `shadow.window.close` adds no facts and stays allowed. Outside the shadow module, the only reads of shadow state are the window lookups that gate the switch itself (`swarm.mode.set`, `operator approve` and the switch's open-window check), never a decision for a `kernel` Swarm; a server test guards this list (Lead ruling #1661).
- **Drain** is `driver.lease` (§7.1) on kernel state only: the kernel's queue order, FIFO and round-robin, its own `dispatching` holds and the authenticated Driver's occupancy reports as the concurrency input. Plugin-reported `cap`, `running`, `position` or `reserved` values are never read.
- **Expiry** uses the kernel's clock and the `expires_at_ms` that the kernel set, at admission or by the rule of §14.15. Plugin-reported points in time are never read; `retry_after_ms` (§14.15) is a duration, and the kernel bounds it.
- **Fail closed.** Each shadow `incomplete` cause maps to a refusal, never to an allow:

| Shadow cause | Authoritative counterpart |
|---|---|
| `facts_missing` | A known session that is not current: a `parent` or `actor` gets `forbidden` / `not_live`; a sender gets `conflict` (stale epoch, §7.1). A session reference the kernel never bound gets `not_found` (§7.1). A recipient without a session is queued, never delivered without a lease |
| `lineage_unknown` | A member in neither the policy nor the lineage: `not_found` (recipient, target, bind) or `forbidden` / `not_live` (sender, parent, actor; a sender's current session whose member is in neither gets `not_live`, not the stale-epoch `conflict`) |
| `proposal_missing` | `member.approve` of an unknown proposal: `not_found`. The approval gate (§12.4) runs first: without a valid grant the call gets `forbidden` / `approval_required` before the proposal is looked up |
| `baseline_missing` | No committed policy: every method that needs one gets `not_found` |
| `snapshot_drift`, `policy_stale` | Not applicable: authoritative decisions use the current revisions in the same transaction |
| `scope_*` | Not applicable: placement comes from the authority record (§14.8) |
| `evaluator_unavailable` | `internal`; nothing is committed |

- **Driver trust (residual).** The kernel trusts the authenticated Driver's attestation of `from`, `parent` and `actor` sessions, its occupancy reports, its availability reports (§14.15) and its outcome reports (R1/A4, ATK-029 to ATK-031). `handed_off` means Paseo accepted the prompt; without a declared `consumed` the kernel never marks a message read.
- **Native bypass (residual).** Native `send_agent_prompt` and native lifecycle tools stay outside the kernel (ADR §8, ATK-035; human decision Q3-A). Their detection is a plugin concern and never counts as kernel evidence.

### 14.13 Errors, reasons and limits

New `data.reason` values (0.3 sessions; closed enums in `schema/error.json`):

| Code | Reasons |
|---|---|
| `forbidden` | `approval_required`, `not_live`, `not_granted`, `delegation_exceeds`, `invalid_chain`, `not_ancestor`, `configured_target`, `spawn_refused` (with its `reasons`, §14.6) |
| `conflict` | `not_kernel_primary`, `not_native`, `transition_in_progress`, `transition_closed`, `already_in_mode`, `revision_mismatch`, `not_attached`, `attachment_revoked`, `stale_worker`, `epoch_advanced`, `launch_unknown`, `member_exists`, `member_busy`, `proposal_exists`, `proposal_closed`, `digest_differs`, `import_mismatch`, `parentless_member`, `settlement_incomplete`, `drain_pending`, `intent_required`, `intent_stale`, `intent_closed`, `bind_required`, `replay_key_in_use`, `already_consumed`, `operation_conflict`, `depth_exceeded`, `accept_duplicate_required`, `operator_live` (only printed by `swarm adopt`, §12.6; no method returns it) |
| `invalid_params` | `self_target`, `generated_member_in_policy`, `plan_incomplete`, `plan_invalid`, `binding_unknown` |

`not_found` and `busy` keep their 0.1 shapes. A `forbidden` reason never reveals resources of another Swarm (§6).

New delivery and intent `reason` values: `member_terminated`, `switch_abandoned`, `downgraded`, `superseded`, `expired`, `never_bound`, `dependency_failed`. They appear in audit events, `swarm.status` counts and the settlement results; delivery views (`message_record.delivery`) do not change shape in 0.3.

Limits introduced by this section (all constants in 0.3): the §14.4 caps; 8 intents per member and 1,024 per Swarm (§14.7); `plan`, `bindings`, `rebind` at most 512 entries; `import` and `parentless_generated` at most 256; `confirmed_differences` at most 5 (a closed set); settlement items at most 256 per call and 16,384 per transition; `driver.intents` `max` at most 64; one attached Driver connection per Swarm; hand-back `intents` at most 2,815, `lineage` at most 1,791 and `deliveries` at most 4,096; 512 open exempt intents before member additions and counted intents get `busy`; `depends_on` at most 2; one open transition per Swarm; one availability record per member, `retry_after_ms` at most 604,800,000, held messages until their hard end (24 hours from admission, or the deadline set at admission if that is later), and 20 + 1 per minute `unavailable` reports per member (§14.15); `drain_timeout_ms` 1,000–3,600,000; `last_native_seq` at most 2^40, far above any real ledger (a host beyond it cannot switch); grants at most 900 s.

### 14.14 Conformance vectors needed

For the verifier to derive (areas under `vectors/`; this list is the obligation, not the vectors):

1. **Version** (`version/`): 0.3 negotiation; a 0.2 session naming a `kernel` Swarm gets `forbidden` for every method; 0.3 methods in a 0.2 session are `protocol_error`; `native` Swarms unchanged under 0.3.
2. **Grants** (`operator/`): pinned PHC for a fixed salt; request-digest canonicalization; grant consumed before execution and kept on failure; replay of a committed `operation_id` without a grant; future-issued and over-900 s rows denied; uniform `approval_required`; read-grant method set (a read grant authorizes no write and no other method; message reads need no grant); instance purge at start; gating table per authority, including passphrase-less operators on `native` Swarms unchanged and `member.terminate` never gated.
3. **Authority and attachment** (`authority/`): `swarm.mode.get` revision 0 vs above 0; `swarm.list` bootstrap by `team_id` (never creates); `operation.lookup` committed vs absent; `swarm.register` registration refs and `swarm.list` returning them; gated `swarm.reconcile` (no grant refused; revision CAS; no authority change); `driver.attach` CAS; `worker_generation` lower (`stale_worker`, audited), equal (reattach) and higher (supersedes); attached-only methods from another connection (`not_attached`, `attachment_revoked`); connection close lapsing open leases with no revival on reconnect; `epoch_advanced` for old-epoch reports; a managed `native` Swarm refusing a retained Driver credential's send, bind, lease and report at 0.2 and 0.3.
4. **Switch** (`switch/`): begin both directions; import set mismatch; parentless block; resulting digest; manifest digest and count; settle idempotency and caps; commit with `settlement_incomplete` (missing item, extra item, digest mismatch), `revision_mismatch`; only manifest items leased in `draining_out`; commit revoking the attachment and lapsing its leases; import `active`/`admitted`; message numbers (the kernel's counter lower, higher and equal, 0, the upper limit, missing and out-of-range values, abort, a refused, failed and repeated commit, another node's counter, and switch, messages, hand-back, second switch); draining-out before and after the deadline; abort; replay of each step by `operation_id`; shadow window closed at commit; `swarm.mode.manifest` pages reproducing begin's digest while states change, its cursor binding, the per-page read bound, the largest manifest within `max_frame`, `recorded` for `to: kernel`, and `transition_closed` after commit and abort.
5. **Downgrade and hand-back** (CLI tests and `switch/`): `kernel_running` refusal; CAS; settlement; hand-back contents and digest (consumption fields excluded); `swarm.handback.get` paging; consume once, retry with the same consumer operation returns the same result, another consumer gets `already_consumed`; restart honours the record; `driver_epoch` advanced offline invalidates pre-downgrade reports.
6. **Member methods** (`member/`): every check of §14.6 in order, each reason; `out_of_policy` absent, `refuse` and `propose`; a refused spawn (every reason in order, nothing stored, the same `operation_id` before and after a policy change); pending proposals closed by a commit to `refuse`; identical and differing repeat spawns; caps and rate with a fake clock; approve re-authorization; reject; terminate scopes, cascade order, the policy revision written by `stop_all` and its committer, and the operator scopes with the token alone.
7. **Member state** (`member/`): sends to `admitted`, `terminated` and unbound `active` members; lease-time re-check after termination; bind/terminate interleavings; `never_bound` expiry.
8. **Intents** (`intent/`): issue on spawn, approve, plan, reset, placement and terminate; `publish` and `workspace` dependencies and `dependency_failed`; `workspace` done setting placement; lease order and per-member rule; bind completing `create`/`reset`/`rebind`; `bind_required`; supersession with cleanup; lapse with and without `idempotent_lifecycle`; `intent.resolve`; reconcile evidence; expiry.
9. **Apply plan** (`policy/`): `plan_incomplete`, `plan_invalid`, `member_busy`, `parent_removed` cascade, atomic result, `plan` refused on `native`, `generated_member_in_policy`.
10. **Reads** (`authority/`): `capability.check` allow and deny with narrowing; `swarm.status` counts; Feed: operator reads token-only on `kernel` and managed `native` Swarms; viewer rules for drivers; cursor bound to params and principal.
11. **Separation** (server tests): contrary observer facts and shadow stage data never change an authoritative decision; each row of the §14.12 fail-closed table.
12. **Availability** (`availability/`): every row of the §14.15 change table; each check in order; repeated, late and old-epoch reports; the budget; one probe, its closing by refusal, lapse and `idle`, and its state over a restart; other members of the provider unaffected; FIFO kept; holding, release, hard end and "out, back, out again" with a fake clock, also with a policy of more than 24 hours and with `outcome_unknown`; a wall clock that went back over a restart; `member.release`; `swarm.status`, `message.send` and the audit events; sessions without the capability, which see the 0.3 fields of before; attach without it; a hand-back with held messages before its deadline, online and offline.

### 14.15 Member availability

Decision: ADR 261214-014600 (accepted 2026-12-14). `kernel` Swarms only. Every message here needs the capability `availability` (§14.1).

A session can be idle and still unable to work, for example while its account is at a usage limit. Every message handed to it then starts a turn that fails. The Driver therefore reports that a member cannot work, and the kernel keeps its messages. Availability is separate from occupancy (§7.1), from member state (§14.3) and from the state of a delivery (§8).

**The record.** The kernel keeps at most one availability record per member, in the ledger. It survives a kernel restart and a change of the attached connection. A member without a record is `available`.

| State | Meaning | Leases to the member |
|---|---|---|
| `available` | No record. Default | §7.1 |
| `unavailable` | The Driver reported that turns of this session fail | None |
| `probing` | The wait is over, but no turn has worked yet | One delivery, see **Probe** |

**`driver.availability`** (driver; attached, §14.2; needs the capability, else `forbidden`). Not gated. Params:

- `swarm_id`; `session` (`session_ref`); `report_id` (1–128 printable ASCII characters, opaque);
- `state`: `available` or `unavailable`;
- with `unavailable` only: `reason`, required, one of `usage_limit`, `content_refused`, `overloaded`, `network`, `signed_out`, `runtime_lost`, `unknown`; and `retry_after_ms?` (0–604,800,000).

Any other member of params, such as a provider text, is `invalid_params`. The method stays allowed during `draining_out` (§14.9). Result: `{"state", "duplicate"}`, with `state` the state after the call (`available`, `unavailable` or `probing`).

- **Checks, in order;** the first that fails decides: the params (`invalid_params`), Swarm in scope (`not_found`), authority and attachment (§14.2), capability, session (`not_found` when unknown, of another Swarm or not bound by this Driver; `conflict` when its epoch is not current), `report_id` (**Repeat**), budget. Only a report that passes all of them and changes the record takes a token, when the change is stored. A repeat, a refused report, one whose change could not be stored and every `available` take none, so a repeat gets its answer also when the budget is used up.
- **Meaning.** `unavailable`: the last turn of this session failed for a cause outside the member's work. `available`: a turn of this session completed. A canceled turn proves neither, and the Driver reports nothing for it. Assistant text is never evidence.
- **Reason.** The kernel records and returns it. No kernel rule depends on it. The Driver decides for which reasons it gives a `retry_after_ms`. For `content_refused` and `unknown` it SHOULD send 0 for the first failure and a growing time for each further one without a good turn (for example 1, 5, 15, then 30 minutes). With 0 each time, a conversation in which every turn fails would use up the whole queue; with a long first wait, one message that trips a content check could silence a member.
- **Time.** `retry_after_ms` counts from the kernel's commit of the report, on the kernel's clock. Without it, only the other events below end the wait. A record stores the report time, the duration and the end. When a ledger is opened and the end is further away than the duration, because the wall clock went back while the kernel was stopped, the end becomes now plus the duration and is stored. The kernel does this after each start, before the first request or timer pass that it handles, so no client sees the stretched end; it writes no audit event. If the write fails, the kernel tries again at the next one. So each such restart can bring back at most the whole duration, never more. Elapsed times are never negative: `for_ms` is 0 when the stored start lies in the future. The hard end of a message (**Expiry**) is a stored deadline like any other (ADR 034151 §4): within one process a clock that goes back does not move it, and over a restart it has the same limits as every `expires_at_ms`.
- **When the wait is over.** The kernel's timer pass makes the change, at the first pass at which now ≥ end. Until then the member is `unavailable`, with `retry_after_ms` 0 in reads. One pass ends leases first, then handles message deadlines, then waits; a message whose hard end and wait fall on the same instant is therefore settled by its deadline first (**Expiry**).
- **Order.** The kernel applies reports in the order in which they arrive on the attached connection. A Driver MUST send them in the order of the turns, and MUST NOT repeat an unanswered report after it has sent a newer one for the same session.
- **Repeat.** A report with the `report_id` of the member's current record changes nothing: equal params return `duplicate: true`; other params get `conflict` / `operation_conflict`. The kernel remembers only that one ID, and only while the record exists; a new session starts without one. Against the repeat of an older report of the same session it has no other protection than **Order**. What such a report can do is bounded: it is an ordinary `unavailable` or `available`. A Driver SHOULD derive `report_id` from the failed turn, so that one failure always has one ID. `available` for a member without a record changes nothing, writes no audit event and returns `duplicate: false`.
- **Budget.** `unavailable` reports have a token bucket per member, 20 calls refilled at 1 per minute, kept in memory as for `capability.check` (§14.11). It belongs to the member, so a reconnect, a new attachment or a new session does not refill it; a restart of the kernel starts it full. Over budget: `busy` with `retry_after_ms`, and nothing changes. `available` is never refused for the budget.

**Changes of state**

| From | Event | To |
|---|---|---|
| any | `unavailable` report | `unavailable`, with the new reason, time and `report_id`. `since` keeps its value when a record exists |
| `unavailable` | `retry_after_ms` is over | `probing` |
| `unavailable` | `member.release` by an Operator | `probing` |
| `unavailable`, `probing` | `session.bind` gives the member a new session (reset, rebind, replacement) | `probing` for the new session, with no probe open |
| `unavailable`, `probing` | `available` report | `available` |
| `unavailable`, `probing` | the member is terminated or removed from the policy | record deleted; its deliveries follow §14.3. A later member with the same ID starts without a record |
| `unavailable`, `probing` | `driver.attach` by a connection without the capability `availability` | `available` |
| `unavailable`, `probing` | the Swarm becomes `native` (§14.9, §12.5) | record deleted; its deliveries are settled there |

Only a good turn makes a member `available` while its Driver supports this section; every other end of the wait leads to `probing`. `retry_after_ms: 0` means `probing` at once, in the transaction of the report, with two audit events: `member.unavailable`, then `member.probing` with the cause `time`. A report for an earlier session gets `conflict` and changes nothing, so a late report cannot stop a new session.

**Probe.** In `probing`, `driver.lease` gives the member one delivery, chosen as in §7.1, and records it as the open probe in the same transaction. While a probe is open, the member gets no other delivery, whatever its occupancy.

- `available` ends `probing`, and all other messages can be leased. `unavailable` starts a new wait.
- The probe closes, and the member stays in `probing`, in two cases. First, when its delivery becomes `queued` or `failed`, for whatever reason. Second, while its delivery is `handed_off` or `uncertain`, at the first `idle` entry for the member's current session that the kernel applies after that change, by `driver.occupancy` or `driver.reconcile`. An `idle` while the delivery is still `dispatching` closes nothing. `driver.reconcile` applies its delivery evidence before its session entries, so an `idle` in the same call as `handed_off` closes the probe. Closing is stored in the ledger, so a restart neither reopens nor loses a probe.
- Of all deliveries, only the one that is the open probe can close it. Late evidence, a lapse, a deadline or `delivery.resolve` for any other delivery, also for an earlier probe that is still `uncertain`, has its normal effect on that delivery and none on the probe.
- At its deadline a probe in `dispatching` becomes `uncertain` (§8), so the second case applies. The next lease may then give one more.
- The kernel cannot see when the Driver looked. That an `idle` is newer than the handoff is the Driver's duty (§7.1 `driver.lease`: no `idle` from an observation made before the handoff; after a reconnect it looks again). An `idle` that breaks this rule, or a repeated one after a later probe, closes a probe too early and costs at most one more message for each such entry. Independent of the Driver, at most one probe is open at any time.
- `unavailable` and a new session also close the open probe. A lost report therefore costs at most one message each time and never blocks the member for good.
- A Driver MUST report the availability after a turn before it reports the session `idle` again, as far as it can know. If it learns of the idle session first, the probe closes early and at most one more message is leased; nothing else changes, because the availability report that follows has its normal effect. The same holds for each report that is lost.
- The probe is a normal delivery. `handed_off` stays final also when its turn fails: the prompt is in the conversation, tools may have run, and the kernel never sends it again.

**Effect on leases.** `driver.lease` treats an `unavailable` member, and a `probing` one with an open probe, as a recipient without an eligible delivery. Its messages stay `queued` in FIFO order and count for the limits of §7.1 `message.send` rule 6. It takes no slot beyond its reported occupancy. Other members are not affected, also not those with the same provider. Leases already issued keep their rules, and `driver.intents` is not affected. The member may still send. `delivery.available` is not sent for messages that cannot be leased; a change to `probing` or `available` counts as new leasable work.

**Expiry.** While the recipient has a record (`unavailable` or `probing`), the time of its `queued` deliveries stands still:

- **Hold.** A delivery that is not held yet becomes held when its recipient gets a record while it is `queued`, or when it becomes `queued` (also by admission) while the recipient has one. The kernel stores the time it has left, `remaining = expires_at_ms − now`, and sets `expires_at_ms` to its **hard end**. A delivery with now ≥ `expires_at_ms` is not held and expires as usual.
- **Stays held.** A held delivery that is leased as a probe stays held. If it returns to `queued` while the record still exists, it keeps its stored `remaining`; nothing is computed again.
- **Hard end.** The later of the admission time + 24 hours and the `expires_at_ms` set at admission. It is set once and never moves. (A policy may allow more than 24 hours; holding never shortens that.)
- **Release.** When the record ends, every held delivery that is not terminal, whatever its state, is released: `expires_at_ms` becomes the earlier of now + `remaining` and the hard end, and the hold is over.
- **Again.** If the member goes out again, its `queued` deliveries are held with their new `remaining`. So only time in which a delivery is not held is used up. A delivery that was released while `dispatching` is not held again before it returns to `queued`; until then its time runs. A change between `unavailable` and `probing` moves nothing.
- The §8 rules at the deadline are unchanged: a `queued` delivery becomes `expired`, or `uncertain` with `outcome_unknown`; a `dispatching` one `uncertain`. The deadline is reached when now ≥ `expires_at_ms`. From then on `driver.lease` gives the delivery to nobody, also before the timer pass has settled it (§7.1). So an Operator may requeue an `uncertain` delivery after its deadline, but the next timer pass makes it `uncertain` again. The state machine has no new state.
- What the kernel gives to others at an expiry is also unchanged: the state, the audit event of the deadline and `message.state` (§9). Telling the sending member and the user is the task of the host.
- `expires_at_ms` in delivery views is the current value, so for a held message the latest possible end.

Example, 30 minutes to live, admitted at 10:00. The member is out from 10:10 (20 minutes left) to 13:00: the new end is 13:20. It is out again from 13:05 (15 minutes left) to 15:00: the new end is 15:15. Without a good turn it ends at 10:00 the next day.

Each change of one member writes at most the deliveries that wait for it, and a `driver.attach` that ends all records at most those of the Swarm, in the transaction of the change. The bounds are the configured limits of §7.1 rule 6 (defaults 256 and 4,096), not constants of their own. The budget limits how often `unavailable` can cause this. `available` writes deliveries only when it ends a record, so at most once for each `unavailable`, `member.release` writes none, and an attach is limited only by the Driver that makes it.

**`member.release`** (operator; not gated: token-only and audited, as `member.reset`). Params: `swarm_id`, `member_id`, `operation_id`. An `unavailable` member becomes `probing`. Result: `{"released"}`, `false` when the member has no record or is already `probing`. An unknown member gets `not_found`. It lets one message through and nothing more. Checks, in order: the params, Swarm in scope, capability (`forbidden`), an earlier call with this `operation_id` (§7.1), authority, member. A retry therefore returns the stored result and never acts on a later outage; that needs a new `operation_id`.

**What others see**

- **`swarm.status`**, for operators and drivers: the member's row has `availability`: `{"state", "reason", "for_ms", "retry_after_ms"?, "held"}`. `for_ms` is the time since the member went out, `retry_after_ms` the rest of the wait (only with `unavailable`), and `held` the number of `queued` deliveries to the member. (`queued_in` also counts `dispatching` and `uncertain` ones.) Both are durations at `as_of.read_at_ms`.
- **`message.send`**: when the recipient is not `available`, the result also has `recipient_availability`: `{"state", "retry_after_ms"?}`, read in the admission's transaction. It is not part of the stored result: a duplicate retry shows the current state. The reason is left out, because it can tell one member about the account of another. The Driver MUST NOT add it to what it tells the sending member.
- **Audit events**, with member, session epoch and cause: `member.unavailable` (reason, `retry_after_ms`, held deliveries), `member.probing` (`time`, `operator`, `new_session`), `member.available` (`turn`, `driver_without_availability`, `switched`, `downgraded`, `terminated`, `removed`). A `duplicate` and a call without effect write none. The deadline changes of the deliveries are part of these events and get none of their own.
- A policy or lineage revision never changes.

**After a (re)connect**, a Driver that declared the capability reads `swarm.status` and compares. It goes by the last turn of the member's current session that ended as completed or failed. Completed: it reports `available` when the member has a record. Failed: it reports `unavailable`, also when the member has a record, because the reason or the wait may be newer. For the failure the kernel already knows, the same `report_id` changes nothing. The kernel ends no record by itself because a connection closed.

**A Driver that is gone.** An unreachable Driver cannot report anything, so this is never a value of `driver.availability`. It is a separate fact that only the kernel can set. Version 0.3 does not define it: a Swarm has one attached Driver, nothing is leased while it is away, and `swarm.status` shows whether one is attached. The member field `driver_gone_for_ms` is reserved and never sent.

## 15. Harness-neutral core (version 0.4, draft)

Status: draft for phase H1 (ADR 261221-232657, accepted 2026-12-21, human decisions Q1–Q6 all A). Sources: `docs/coupling-audit.md` (AUDIT-1), `docs/harness-surfaces.md`, `docs/v0.4-design.md` (the reasoning, the old → new map and the task split). ADR 261221-232657 is normative for this section together with the ADRs named at the top of this file. Schemas: additions marked `x-since: "0.4"` in `common.json`, `handshake.json`, `policy.json`, `session.json`, `driver.json`, `message.json`, `lifecycle.json`, `authority.json`, `events.json` and `error.json`, the new `credential.json` (the session principal and its methods) and the new `ext-paseo.json` (the Paseo migration extension, §15.12).

Version 0.4 removes the assumption that one orchestrator, Paseo, carries every member. Paseo becomes one driver among several, and the parts of 0.2 and 0.3 that exist only to migrate Paseo Swarms move into a named extension that the kernel still implements.

Unless this section says otherwise, the 0.3 rules apply unchanged to `kernel`-authority Swarms. Unchanged are: framing (§3), the envelope (§4), the handshake order and proof (§5), the error codes (§6), the delivery state machine (§8, apart from `consumed` and the deadline of stranded deliveries, §15.9), per-pair FIFO and round-robin, idempotency, the ledger and retention, events, the discovery file (§11), the kernel home and principals (§12.1–§12.3), the Operator passphrase and grants (§12.4), lineage and `spawn_policy` (§14.4–§14.5, apart from §15.6), member methods (§14.6), intents (§14.7, apart from §15.8), authority separation (§14.12) and member availability (§14.15).

**Inherited text read neutrally (R2 notes).** Where §7–§14 name the plugin or Paseo for a core rule, 0.4 reads them as follows:
- "the Driver" and "the attached Driver" (§14.2–§14.15) mean the attachment that owns the session concerned (§15.4).
- `request_digest` is "the spawner's full spawn request", opaque (§15.8). The per-provider acknowledgements of §14.6 are a driver step outside the protocol, before the driver asks for an approval.
- `handed_off` means "the harness accepted the prompt" (§14.12 "Driver trust"). The native bypass of §14.12 is a residual of each harness, not of Paseo alone. Detecting it is the driver's concern, and the kernel never counts it as evidence.
- `swarm.status` reports drivers per attachment. The singular "whether a Driver is attached, with `driver_epoch` and `worker_generation`" of §14.11 becomes `drivers: [{driver_id, attached, attach_epoch, worker_generation, binding_kinds}]` (at most 16 entries, one per attachment record), beside the Swarm-level `driver_epoch`. The per-member `owner` and `owner_attached` are those of §15.4.
- The rules of §14.11 and §14.12 that keep plugin-reported values out of kernel decisions apply to every driver's reported values in the same way.

### 15.1 Version 0.4 and negotiation

- A 0.4 kernel offers exactly `["0.4"]`, in its discovery file (`versions`) and in `hello`. It implements no rule of 0.1–0.3 that this section changes, and keeps no second set of semantics (ADR 261221-232657 Q4 A).
- A client whose `hello.versions` does not contain `"0.4"` gets `unsupported_version` with `data.supported: ["0.4"]`, then the connection closes (§5). The `message` reads `protocol 0.4 required`. That error comes before `auth`, so a 0.3 client sends no credential.
- A client that reads `versions` from the discovery file and finds no version it speaks MUST report "kernel unavailable: protocol version" without connecting.
- `swarm-kernel version` prints `protocol_versions: ["0.4"]`.
- **Ledger.** Opening a ledger written by a 0.3 binary is defined in §15.13.
- **Capabilities.** `hello.capabilities` gains `ext.paseo` (§15.12), which `operator`, `driver` and `observer` may declare. The kernel echoes it when it implements the extension. Every `paseo.*` method, the `observer` role and every extension field need the echo; without it they get `forbidden` (methods) or `invalid_params` (fields). Unknown capability names are still ignored.

### 15.2 Principals and roles

| Role | Principal | Created by |
|---|---|---|
| `operator` | `op_…` | `principal create --kind operator` (§12.3) |
| `driver` | `drv_…` | `principal create --kind driver --operator …` (§12.3) |
| `observer` | `obs_…` | As in §13.2; only with `ext.paseo` |
| `session` | `cred_…` | `session.credential.issue` (§15.3) |

`hello.role` MUST name the kind of the principal that the token belongs to. A token of another kind gets `unauthenticated`, as an unknown token does, and the error does not say which check failed.

### 15.3 Session credentials

A **session credential** lets one agent session act for its member with at most the member's rights. It binds a token to `{swarm_id, member_id, session_ref, ceiling, expires_at_ms}` (ADR 261221-232657 Q2 A; ADR 034149). The kernel records it and issues it. Nothing in a message's content can stand in for it.

**`session.credential.issue`** (driver or operator; `credential.json`). Params: `swarm_id`, `session` (`session_ref`), `ceiling?` (a grant list in the policy grant format, 0–32 entries; §15.7), `ttl_ms?` (60,000–604,800,000; default 86,400,000), `operation_id?` (required on an operator call, refused with `invalid_params` on a driver call). A credential can be issued only for a session that is bound and current; there is no credential for a member without a session. Checks, in order; the first that fails decides:

1. Role (`forbidden`). The params' shape, including `operation_id` present on an operator call and absent on a driver call (`invalid_params`).
2. Swarm in the caller's scopes (`not_found`).
3. Replay (operator call): a committed `operation_id` returns the stored result as below, needs no grant and runs no later check.
4. Gate: an operator call needs a `token+passphrase` grant (§12.4). It is a new impersonation power, because an operator could not send as a member before. The grant is an `operation` grant: the request file holds the exact params including `operation_id`, `request_digest` covers them, and the grant is keyed by (principal, `session.credential.issue`, `operation_id`). It is consumed first, in its own committed transaction, and stays consumed whatever the outcome, as §12.4 says for every `operation` grant. A driver call is not gated: the driver already attests the sessions it bound.
5. Swarm state: the authority is `kernel` (`conflict` / `not_kernel_authority`). A driver must call on its attached connection for the Swarm (§15.4; `conflict` / `not_attached`).
6. Session: it names a session bound in the Swarm (`not_found`), and its epoch is current (`conflict`). A driver may name only a session that it owns (§15.4); any other session gets `not_found`, as if unknown (§7.1).
7. Member: a policy member or an `active` lineage member (`forbidden` / `not_live`).
8. Ceiling: every entry of `ceiling` is delegable from the member's effective grants at this moment, by the delegation rule of §14.6 rule 3 and §15.7 applied along the member's chain (`forbidden` / `ceiling_exceeds`). An absent `ceiling` means "the member's effective grants, whatever they are at each use". `ceiling: []` means **receive-only** (R3, #104 item 3): the credential receives (`message.inbox`, `message.ack`), reads its member's history and `session.info`, and nothing else is allowed: every send is refused and every `capability.check` answers not allowed. The ceiling bounds what a credential sends and does; it never bounds receiving (below, "Receiving is a basic right").
9. Limits: at most 4 live credentials per session, and at most 1,024 per Swarm (`busy` / `credential_limit`, with `retry_after_ms` absent: only a revocation or an expiry makes room).
10. Result size: the kernel encodes the complete result, token included, before it commits. A result that would not fit the connection's negotiated `max_frame` (§3) gets `invalid_params` and nothing is committed, so the once-only token is never lost in transit by its size. The first issue result is bounded by the 32-entry ceiling; the check exists for small frames.

**Order of every gated 0.4 call (R2 item 7).** The order above is the one rule for every gated method of 0.4 (`session.credential.issue`, `session.open`, `swarm.create`, and the 0.3 gated methods on `kernel` Swarms): first the checks that read only the request and the caller (role, shape, scope), then the replay lookup, then the gate, then every check that reads Swarm state. A request that fails before the gate consumes no grant, so a human is never asked to approve a request that cannot be well-formed. Every check after the gate runs after the grant was consumed, and the grant stays consumed whatever it answers (§12.4 consume first). §12.4's order for the 0.3 methods is the same: its "resource checks" are Swarm-state checks after the gate.

**What `operator approve` shows for impersonation (R2 item 7).** For `session.credential.issue` and `session.open` the approval summary names: the Swarm (`swarm_id` and title, when recorded), the `member_id`, the target session (`session_ref`), or for `session.open` "a new pull-only session" together with the current session it replaces and that session's owner, or "none"; the ceiling mode: "follows the member's grants" when `ceiling` is absent, "receive only" for `[]`, otherwise every entry; and the TTL. **The TTL is what is approved (R3, #104 item 5).** The request carries `ttl_ms`, not an expiry time, and the grant binds that duration. The summary may show the absolute expiry computed at approval time, marked as illustrative: the credential expires `ttl_ms` after its issue commits, which can be up to the grant's lifetime later. A request file without these values cannot be approved. The member, the title and the sessions come from the ledger at approval time. A request that names a Swarm or a session the kernel does not have, a session that is no longer current, or an `expected_session` other than the member's current one is refused before the passphrase is asked for, because the kernel would refuse the call.

Effect, in one transaction: create `credential_id` (`cred_` + base32 of 128 random bits), `token` (32 random bytes, base64url), the SHA-256 of the token, `issued_by` (the principal), `issued_at_ms`, `expires_at_ms` = now + `ttl_ms` (kernel wall clock), and the audit event `credential.issued`. The event holds every field except the token and its hash. Result: `{credential_id, token, expires_at_ms, ceiling?}`.

- **The token is returned once.** Neither the token nor its hash is ever written to the operation store or the audit log; the audit event holds only the fields named above.
  - A driver call takes no `operation_id` and is never answered from a stored result: a retry issues another credential.
  - An operator call is an operation (§7.1) whose stored result is `{credential_id, expires_at_ms, ceiling?, credential_withheld: true}`. A repeat of a committed `operation_id` with the same params returns that stored result, needs no grant, and never returns the token; different params get `conflict` / `operation_conflict`. A call refused before its commit (for example `ceiling_exceeds`) stores nothing, and its grant stays consumed.
  - A caller that lost a reply revokes by session (below) and issues again, with a new `operation_id` and, for an operator, a new approval. The kernel never logs or returns a token or its hash again, in any result, audit view or CLI output.
- **Handing the token to the agent** is the issuer's job and outside the protocol. A driver passes it only to the session's own agent-plane process, for example through that process's environment or an inherited file descriptor (ADR 261221-232657 Q2). The threat model records the limit: a process of the same OS user can read it (R1). The token is a bearer token: any connection that presents it with `role: session` authenticates as the credential. The socket accepts only the kernel home's user (§12.1).

**Revocation.** A credential stops working at the first of these:

| Event | Effect |
|---|---|
| `session.credential.revoke` | Params `swarm_id` and exactly one of `credential_id` or `session`. Callers: the operator with the Swarm in scope (not gated: it only removes power), or the driver principal that owns the session, attached or not, whatever kinds it declares. A `credential_id` or `session` that is unknown, belongs to another Swarm, or (for a driver) belongs to a session it does not own gets `not_found`, the same in each case. No `operation_id`; idempotent by nature. Result: `{revoked: [credential_id]}`, listing only the credentials this call moved from live to revoked: an already revoked or expired credential, and a repeat, give `[]` |
| `expires_at_ms` reached | By the kernel wall clock at each request and at the expiry timer. The first time the kernel observes it, it records the credential as `expired` in a committed transaction. From then on the credential stays dead whatever the clock does. Before that observation a backward clock step can still extend it, as for grants (R1) |
| The session ends | Its epoch stops being current: a new bind for the member (reset, replacement), `session.end` (§15.4), the archive of that session completing, or the end of the owning driver's sessions (§15.4) |
| The member ends | Termination, removal from the policy, `never_bound` |
| The issuer loses its standing | The issuing driver or operator is revoked. A rotation does not end credentials: rotation keeps the principal and its Swarms (§12.2) |
| The Swarm leaves `kernel` authority | Only through the extension (§15.12) |

The kernel checks every row at each request from a session principal, and at each event it sends. When one fails, the request gets `unauthenticated` and the connection closes, as for a rotated principal (§12.2). Unknown, expired and revoked tokens get the same `unauthenticated` at `auth` and later, which never says which check failed. The check reads the session's current epoch and the member's state in the request's transaction, so a new bind, a termination or a removal is in force from its own commit on. **An ended credential stays ended.** The transaction that commits one of these events also marks every live credential it ends as revoked, with the time and the cause (`revoked`, `authority_left`, `issuer_revoked`, `member_ended` or `session_ended`), or as `expired` when `expires_at_ms` had already passed. No later event makes such a credential valid again: not a member added again under the same ID, not a return to `kernel` authority, and not a backward clock step. An issuer without a principal record counts as revoked. The cause is not on the wire. The transaction writes one audit event `credential.ended` per Swarm, with the number of credentials per cause; `session.credential.revoke` writes its own event instead. The kernel closes the open connections of a credential when the event that ends it commits (revocation, bind, `session.end`, termination, removal, driver revocation), and closes those of an expired credential within 1,000 ms of `expires_at_ms` by its timer. A request that arrives on such a connection before it closes gets `unauthenticated`. A revoked or expired record, whatever ended it, is kept 30 days for audit, then pruned in bounded passes (§8). A Swarm keeps at most 8,192 such records; beyond that the oldest are pruned first. Their audit events stay in the audit log. This bounds the ledger rows that issue and revoke churn can leave, next to the live limits of check 9. **Audit growth is an issuer-privilege residual (R3, #104 item 6).** Each issue, each revocation that changes something, and each other transaction that ends credentials (one event per Swarm) writes an audit event of bounded size. The audit log is append-only and is never pruned: §8 retention deletes no audit event, also when message retention is configured (R4, #123 item 5). These rows are therefore unbounded under every retention setting. The kernel does not rate-limit issue or revoke: only an operator or a driver principal can issue, and such a principal can already grow the ledger without credentials, for example by binding and ending sessions or by sending. A driver that issues and revokes in a loop is a misbehaving trusted principal; the operator revokes it (§12.2). The threat model lists this residual next to R1.

**Presentation.** A session principal connects like every other principal (§5): `hello` with `role: "session"`, then `auth {token}`. Result: `{principal: {kind: "session", id: <credential_id>, swarm_id, member_id, session}, scopes: [swarm_id]}`. A credential may hold at most 4 authenticated connections at a time; more are closed after `auth` with `busy`. Session principals together may hold at most the authenticated connection cap (§8, default 64) minus 16. The 16 are reserved for `operator`, `driver` and `observer` principals, so credentials can never lock the operator or a driver out. A session connection beyond either limit is closed after `auth` with `busy`.

**What a session principal may call** (`credential.json` `x-methods`; everything else gets `forbidden`). **A session principal acts only in its own Swarm.** `message.send` and `capability.check` take no `swarm_id` from it: the Swarm is the credential's, and a `swarm_id` gets `invalid_params`. In `message.list` (`swarm_id`) and `message.get` (the Swarm of `message_id`), a Swarm other than the credential's gets `not_found`, as an out-of-scope Swarm does. Both are checked before any budget, rate or evaluation, and the request consumes and records nothing.

| Method | Rule |
|---|---|
| `message.send` | Neither `from` nor `swarm_id` is accepted (`invalid_params`): the sender is the credential's session, in the credential's Swarm. Checks as §7.1 and §14.3, with the member's effective grants narrowed by `ceiling`. The stored message records `sender_auth: "session"` and the `credential_id`. **`reply_to` (R3, #104 item 3)** uses exactly the visibility of the session's `message.get` (§15.9 "History is not pending delivery"): an inbound message whose delivery was never exposed or acknowledged is not visible, so naming it gets `not_found`, the same as an unknown or pruned ID (§7.1 rule 4) |
| `message.get`, `message.list` | `viewer` is not accepted (`invalid_params`): the viewer is the credential's member (§7.1 read rules). The visible messages are exactly those the member sent, and those it received once they were exposed to it (§15.9): a message no driver has leased yet stays hidden |
| `message.inbox` | §15.9 |
| `message.ack` | §15.9 |
| `session.info` | No params. Result: `{swarm_id, member_id, session, credential_id, expires_at_ms, ceiling?, effective: <the grants that apply now>, as_of}` |
| `capability.check` | Params `capability`, `scope?`, `purpose` (required; opaque, 1–64 bytes, §15.6). `swarm_id`, `actor`, `from` or `viewer` gets `invalid_params`: the actor is the credential's session, and the ceiling applies. The §14.11 budget is kept per (member, Swarm), shared by every credential of the member, so revoking and issuing again never refreshes it. The audit record names the `credential_id` |

A session principal never binds, leases, reports, spawns, terminates, resolves or reads another member's messages.

**Receiving is a basic right (R3, #104 item 3).** Every live session credential may call `message.inbox` and `message.ack`, whatever its ceiling: receiving its own member's messages is the least a session of the member can do, and the ceiling restricts only what it sends and does. The bookkeeping these calls write never widens any principal's authority (R4, #123 item 3):
  - **Same predicates.** A `queued` delivery is checked with the same authorization and deadline predicates as at a lease (§15.9 "One pre-delivery check"), and a failure is settled by the same rule (§8 authorization loss, or the deadline).
  - **Only the recipient's rows.** A call changes only deliveries addressed to the credential's member: never a delivery to another member, whoever sent it, and never another delivery of the same senders.
  - **Deliberate differences from a lease.** `message.inbox` marks a delivery `exposed` without taking a push lease and without waiting for its pair's FIFO head; `message.ack` alone produces `consumed`; and both settle a passed deadline as soon as they observe it, ahead of the timer. None of these gives the member more than its own messages.
  - **Exposure is history.** An inbox call that commits the `exposed` mark while the credential is valid puts the message into the member's history. A later revocation of a grant or of the credential does not remove it from that history; a revoked credential simply can no longer read anything (§15.3 "Revocation"). **There is no read-only session.** A consumer that must not change any state is an operator view (the operator's `message.get` and `message.list`, which the Feed uses) or an `observer` principal, not a session credential. An observer reads no messages in 0.4 (§13.2 allows it only `shadow.*`); a read-only message view for observers would be a new observer method, proposed with its client.

**Refuse when uncertain:** a credential whose session, member, issuer or Swarm the kernel cannot read consistently in the request's transaction gets `unauthenticated`, never a partial answer.

### 15.4 Bindings, drivers and session ownership

**Binding kinds.** `driver_binding` becomes `{kind, handle}` (`common.json` `driver_binding_v0_4`):

- `kind`: a `binding_kind`, 1–64 bytes, `^[a-z][a-z0-9]*(-[a-z0-9]+)*(\.[a-z][a-z0-9]*(-[a-z0-9]+)*)*$` (no empty, leading or trailing hyphen part). Undotted names are reserved for drivers in this repository and the plugin's: `paseo`, `claude-code`, `codex-app-server`, `opencode`, `pi-rpc`, `acp`. Any other driver uses a dotted name under a domain it controls (for example `com.example.agent`). The kernel compares kinds byte for byte and never interprets them. **The reservation is a naming convention, not a check:** the kernel accepts any well-formed kind other than `none` from any driver. The control is elsewhere: only an operator creates driver principals (§12.2), a kind gives a driver nothing by itself, and sessions reach a driver only by its own bind or, in the extension, by the operator naming its `driver_id` in a switch commit (§15.12). A third-party driver that declares `paseo` receives imported sessions only when that commit names it.
- `handle`: the native session handle, 1–256 printable ASCII bytes (0x21–0x7E), opaque. It replaces `agent_id`. Native IDs appear only here (§2).

**Several drivers per Swarm.** §14.2's single attachment is replaced:

- **`driver.attach`** (driver). Params: `swarm_id`, `worker_generation`, `binding_kinds` (1–8 distinct kinds), `operation_id`. Result: `{attach_epoch, driver_epoch}`. Each driver principal holds at most one attachment per Swarm, so the worker-generation rule of §14.2 applies per (Swarm, driver principal): a lower generation gets `conflict` / `stale_worker`, an equal one reattaches, and a higher one supersedes. An attach supersedes only the same principal's previous attachment. Another driver's attachment is never touched.
- A Swarm may have up to 16 attachment records, one per driver principal, attached or not (`busy` beyond). The kernel counts the records it has stored, so a closed attachment, a detach and a restart free nothing. A principal that already has a record may always reattach; a new principal beyond 16 gets `busy`. Revoking the driver principal deletes its records in every Swarm, in the revocation's transaction; nothing else retires a record (Lead #160).
- `attach_epoch` is per (Swarm, driver principal) and rises with each accepted attach of that principal. The Swarm-level `driver_epoch` rises with every accepted attach of any driver and with the extension events that revoke every attachment (§15.12). It exists only for the extension's compare-and-set.
- **Ownership.** A session belongs to the driver principal that bound it (`owner`). Only the owner's current attachment may lease its deliveries, report on them, report its occupancy and availability, attest it as `from`, `viewer`, `parent` or `actor`, issue credentials for it, and lease intents that act on it (below). For another driver the session does not exist (`not_found`, §7.1). `driver.lease` returns only deliveries whose recipient's current session the caller owns.
- **`binding_kinds`** contain no `none` (§15.4 pull-only).
- **Kinds.** Kinds are declared per attachment and are not stored with the principal; a reattach may declare other kinds. `session.bind` with a `binding.kind` that the caller's attachment did not declare gets `forbidden` / `binding_kind_undeclared`. An existing session never changes owner because of a declaration. The owner may act on it (lease its deliveries, `driver.report` and `driver.reconcile` entries, occupancy and availability entries, attest it as `from`, `viewer`, `parent` or `actor`, issue credentials, lease the `reset`, `archive` and `cleanup` intents that act on it) only while its current attachment declares the session's kind; otherwise the session is treated as if its owner were detached (below): its deliveries and intents wait, attestations and credential issue get `not_found`, reports get `conflict` / `epoch_advanced` (the lease lapsed at the reattach), and occupancy, reconcile and availability entries are ignored. A `cleanup` intent needs the kind of the intent it cleans up. A reattach that declares fewer or other kinds is accepted: sessions of a dropped kind keep their owner and wait until a later attach declares the kind again or a gated plan moves the member (§15.8). Acts that only remove power stay open to the owner whatever it declares: `session.end`, `session.credential.revoke` and `driver.detach`. A `(kind, handle)` pair may be the current binding of at most one session per (Swarm, owner) (`conflict` / `binding_in_use`). Two drivers may declare the same kind; their handles are separate namespaces. **The driver isolates its namespace (R2 note).** `binding_in_use` proves uniqueness only inside one (Swarm, owner) namespace. The kernel cannot prove that an opaque handle names a native object that only this driver controls. When two driver principals can reach the same native backend, each must isolate its objects or validate ownership before it acts, including through aliases of one object. A driver that cannot do so must not declare that kind in a Swarm where another principal declares it. A driver violates this rule if it archives, resets or cleans up an object that another principal's session is bound to. **Handle continuity (R4, #123 item 2).** The kernel treats `(principal, kind, handle)` as one deduplication domain (§15.9), so a handle is a promise: it stays the same exactly as long as the harness can still recognise a `delivery_id` it has seen under it (the native deduplication namespace). A driver MUST present a fresh handle, never a recycled one, for a native object or namespace that cannot recognise earlier deliveries: after a handle is reused for a new object, after the harness's or the driver's deduplication records are lost (including by a restart that does not keep them), and after the driver's `idempotent_deliver` capability changes. A driver that cannot establish that continuity for a handle MUST NOT bind it again; then the kernel's rules strand the old domain's deliveries instead of retrying them in a domain that cannot deduplicate. The kernel cannot check this obligation.
- **Fencing per driver.** When an attachment closes or is superseded, the §14.2 revocation rule applies to the leases issued to that attachment only: delivery and intent leases lapse at once by their recorded capability. Leases of other drivers are unaffected.
- **`attach_epoch` replaces `driver_epoch` for driver fencing.** Every delivery and intent lease records the `attach_epoch` of the attachment it was issued to, and returns it (`driver.json` `lease_v0_4`, `lifecycle.json` `intent_lease_v0_4`). §14.2 "Old epochs" applies per driver. A reattach or detach of a principal revokes its earlier attachment, so that attachment's leases have lapsed at the revocation by their recorded capability (§14.2). Then: `driver.report` for such a delivery lease gets `conflict` / `epoch_advanced`, and the claim waits as §14.2 says; `driver.intent_report` for such an intent lease gets `stale_lease`, and a bind that names the intent gets `conflict` / `intent_stale`. A lapsed intent returns to `pending` (with `outcome_unknown` where §14.7 says so), or becomes `uncertain`. It is leased again under §15.8. While it may have run it is pinned to the principal and kind that may have acted, and it never moves to another driver: it ends in its domain, or by a gated `abandon` (§15.8 "Unknown outcomes never cross domains"). `driver.reconcile` from the principal's current attachment may give late evidence for a delivery or intent that this principal last leased, if the attachment declares the kind recorded with that lease, whatever `attach_epoch` leased it, as §14.2 allows the attached connection. **Who may give evidence (R2 item 9, R3 #104 item 2).** Evidence for a delivery counts only from the principal of its recorded domain (§15.9 "Deduplication domain"), and only for an open lease, as §7.1 says: a lease is open while the delivery is `dispatching`, and stays open after a direct `dispatching` → `uncertain` lapse. A lease closes when its own transition's next state is `queued` (an idempotent lapse, a retryable refusal or `not_attempted`), also when the same write strands the delivery, so that it ends that write `uncertain` and stranded rather than `queued`; no evidence or late report about that lease counts afterwards, also when the delivery has since become `uncertain`. Only a transition that leaves `dispatching` directly for `uncertain` keeps the lease open; such a delivery settles only by the other ways of §15.9. Evidence for an intent counts only from the principal it is pinned to (§15.8), for its current `lease_epoch` as §14.7 says. This holds whoever owns the member's current session now, and also after the leased session ended or the member moved to another owner. Entries for anything else are ignored. Evidence settles only the delivery or intent it names. It never changes, binds or ends a session, and it never acts on a later session of the member. The one effect beyond the intent is the `archive` intent's own: its `done` ends the exact session it names while that session is current (`session.end` below). Another driver's attach, which raises the Swarm-level `driver_epoch`, never makes a lease stale. In 0.4 sessions, `as_of` (§14.11) seen by a driver carries the caller's `attach_epoch` beside the Swarm-level `driver_epoch` (`common.json` `as_of_v0_4`). A driver fences on `attach_epoch`; only the extension's compare-and-set (§15.12) uses `driver_epoch`.
- **Binds.** §14.3 holds on every `kernel` Swarm: a bind completes a `dispatching` intent leased to the caller's current attachment (`intent_id` required, errors as §14.3). A driver that does not own a member's current session binds for that member only by completing a `create` or `reset` intent leased to it under §15.8; nothing else moves a session to another driver. In the bind's transaction the old session's epoch ends, its credentials die (§15.3), and, when the owner changes, an `archive` intent for the old session is issued to the old owner (§15.8). `session.end` naming a session the caller does not own gets `not_found`.
- **Availability on attach.** §14.15's row "`driver.attach` by a connection without the capability `availability`" applies per driver: every accepted attach of a principal without that capability, a reattach and one that changes kinds included, ends only the availability records of members whose current session that principal owns.
- **A detached driver.** When an attachment closes without `driver.detach`, the driver's sessions stay current and stay its own. Their deliveries wait `queued` (FIFO, expiry and §14.15 unchanged), and their intents wait `pending`. A reconnect of the same principal continues. `swarm.status` shows for each member the session's `owner` and whether that owner is attached (`owner_attached`). This replaces the reserved `driver_gone_for_ms`.
- **`driver.detach`** (driver; attached). Params: `swarm_id`, `end_sessions` (boolean), `operation_id`. It ends the attachment, so its leases lapse. With `end_sessions: true` every session the driver owns in the Swarm ends in the same transaction (below). A session's queued deliveries then wait for the member's next session, as after a revocation (§7.1 `session.bind`). Result: `{ended_sessions: [{member_id, session}]}`, empty with `end_sessions: false`.
  - It is an ordinary operation (§7.1): a repeat of a committed `operation_id` with the same params returns the stored result, also after the attachment has ended. Only `driver.attach` is exempt from stored results (§14.2). A new detach on a connection that is not attached gets `conflict` / `not_attached`.
  - With `end_sessions: true` the transaction also: kills the credentials of each ended session (§15.3); strands the bound deliveries of each ended session's member (§15.9 "Deduplication domain"), which then settle by ack, by evidence for an open lease from a later attachment of the same principal, by their deadline or by `abandon`; leaves its `archive` intents to the same principal; and ends the reset intents that expect an ended session by the rule "A session ends" below. A member whose session ended needs a `create` intent (below).
- **Revoking a driver principal** (§12.2) ends its attachments and every session it owns in every Swarm, in the revocation's transaction. Revoking an operator does the same for every driver created under it, and ends the pull-only sessions the operator owns. A rotation ends none of them. **Damaged records.** Only a damaged `principals` row of the principal itself, or of a driver or observer revoked with it, may stop a revocation. Everything else the kernel reads for it is cleanup or information, and damage there never does. When a Swarm's records are corrupt or missing, so that its ending cannot be planned or written, the revocation still commits. In that Swarm the same transaction ends the sessions of every revoked principal and marks the credentials (§15.3) as anywhere else, and changes nothing else: its open deliveries and intents stay as they are. A session row that is damaged itself ends by its stored owner, whatever else in it cannot be read, and its credentials are marked. A credential in such a Swarm whose session or issuer has no readable record is marked as well, whoever issued it: it stays dead after a repair. The audit event `revocation.lifecycle_unsettled` records the Swarm's damage, `session.ended` says `unreadable` for each part of a session it cannot read, and `principal revoke` names the Swarm on stderr, or says that it cannot be read. When a stored principal or scope cannot be read, the revocation of an operator says on stderr that its list of orphaned Swarms may be incomplete; a driver or observer whose own `operator` cannot be read, or names no stored principal, is not revoked with it, and stderr names it (at most 20, then their number; one whose ID cannot be read is counted), so that the human can revoke it by its ID. Any other failure, such as a busy store, an I/O error or a session bound meanwhile, still fails the whole call and changes nothing. Once the records are repaired, the rules of §7.1 and §14.7 settle what is left, and the first tick ends the intents that were to replace an ended session, as "Stale resets end with it" says below. Until then they are leased to nobody (§15.8).
- **`session.end`** (driver: the owner, attached; operator: the owner of a pull-only session). Params: `swarm_id`, `session`, `reason` (`archived`, `exited`, `lost`), `operation_id`. Ends one session: its epoch is no longer current, and its credentials die. Use it when the native session is gone. An `archive` intent's `done`, by report or by evidence, ends the session it names in the same way, but only that exact session (`expected_session`, epoch included) and only while it is still current (R3, #104 item 4). When the member has since been bound again, the `done` settles the intent and ends nothing.
- **Pull-only sessions (`binding_kind` `none`).** A member can take part without a wake driver, by polling through the agent plane. **`session.open`** (operator; gated as `session.credential.issue`, §12.4). Params: `swarm_id`, `member_id`, `expected_session` (required: a `session_ref`, or `null` for "the member has no current session"), `credential?` (`{ceiling?, ttl_ms?}`), `operation_id`. The Swarm must be `kernel` (`not_kernel_authority`). **Which members (R3, #104 item 4).** A policy member, or a lineage member of the current generation that is `active`, or `admitted` before its admission deadline (now < deadline, kernel wall clock, in the call's transaction). Any other member, including an `admitted` one whose deadline has passed but whom the tick has not yet terminated, gets `forbidden` / `not_live`. **Compare-and-set (R2 item 3).** In the call's transaction, `expected_session` must equal the member's current session exactly, absence included: a ref when there is none, `null` when there is one, or another ref all get `conflict` / `revision_mismatch`. **Open lifecycle work.** Every intent kind that ends in a bind counts: `create`, `reset`, and on a registered Swarm the extension's `rebind` (R3, #104 item 4). Such an intent for the member that may have run (`dispatching`, `uncertain`, or `pending` with `outcome_unknown`) gets `conflict` / `member_busy`, and nothing changes. The operator settles it first (a gated `intent.resolve abandon`, §15.8), or waits for its bind, its report or its expiry. Every other open intent of these kinds for the member (`pending`, never leased since its last proven no-effect, §15.8) becomes `cancelled` / `superseded` in the open's transaction. It never ran, so it needs no `cleanup`. In one transaction the kernel:
  - binds a new session with binding `{kind: "none", handle: <session_id>}`, owned by the calling operator. Any previous session ends; if a driver owned it, an `archive` intent is issued to that driver as in §15.8;
  - makes the member `active` if it was `admitted`, as the first bind does (§14.3): `lineage_revision` rises once, and the admission deadline no longer applies, so the tick never ends the member as `never_bound`;
  - with `credential`, issues a credential for the new session as §15.3 does.

  **Result size (R3, #104 item 6).** §15.3 check 10 applies: the kernel encodes the complete fresh result, token included, before it commits. A result that would not fit the connection's `max_frame` gets `invalid_params`, and nothing is committed: the previous session, its credentials, the member's state and its intents stay exactly as they were, and the grant stays consumed (§12.4). The stored replay result is the fresh result without `token`, so it fits whenever the fresh one fit at the same `max_frame`.

  **Every bind checks its expectation (R3, #104 item 4).** The compare-and-set holds for every path that produces a session, each in its own transaction: `session.open` against `expected_session`; the bind that completes a `create` against absence (§15.8); the bind that completes a `reset`, or the extension's `rebind`, against the intent's `expected_session`, which must still be the member's current session (otherwise `conflict` / `intent_stale`, and the intent ends by §14.7 "Revocation"). A pull-only session is never the target of a `rebind`: the extension issues no `rebind` for a member whose current session is pull-only, and a pending `rebind` whose `expected_session` was replaced ends by the same rule.

  Result: `{session, revoked?, credential_id?, token?, expires_at_ms?}`. A retry with the same `operation_id` returns the stored result: the same without `token`, and with `credential_withheld: true` when the call issued a credential (§15.3); the caller revokes by session and issues again. One approval covers both the session and its first credential.
  - `none` is reserved: no driver may declare it (`invalid_params` at `driver.attach`), and no intent carries it.
  - Nothing ever leases a pull-only session. Its deliveries stay `queued` until the member's session principal acknowledges them (§15.9) or they expire (§8). FIFO, queue limits and expiry are unchanged.
  - It takes no pool slot: no driver reports occupancy for it, and §7.1 counts only reported occupancy and `dispatching` holds, of which it has none. `swarm.status` shows the owner as the operator ID, `pull_only: true`, and no `owner_attached`. §14.15 availability does not apply.
  - It ends only in these ways:
    - `session.end` from its operator;
    - the revocation of its operator (§12.2), end reason `revoked`. After the Swarm's adoption by another operator (§12.6), that operator opens a new one with `expected_session: null`;
    - another `session.open`;
    - the bind that completes a `reset` entry of a gated `policy.commit` plan naming a driver's `binding_kind` (below);
    - the member's end.

    A `create` never replaces it, because a `create` requires that the member has no current session, at issue (§14.8) and again at its bind (§15.8). Replacing a pull-only session issues no `archive`, because nothing native exists.
  - **Removal and termination (R2 item 9).** When the member is removed from the policy, terminated (any reason) or ends as `never_bound` while its current session is pull-only, that session ends in the same transaction, with its credentials. No `archive` intent is issued: no attachment could execute it, and nothing native exists. Its deliveries follow the §8 authorization-loss rule as for every ended member.
  - **Resets.** A pull-only session has no attachment, so the §15.8 rule "a same-kind reset waits for the owner" can never be met by a driver. `member.reset` of a member whose current session is pull-only gets `conflict` / `kind_change_gated` (§15.8), whatever launch an earlier driver session left behind. Only another `session.open` or a gated `policy.commit` plan with a `reset` entry naming a driver's `binding_kind` replaces it. So no token-only call moves a pull-only member onto a driver.
  - It cannot be `parent` or `actor` of a driver call, because only a driver attests those and no driver owns it. A pull-only member therefore cannot spawn or terminate in 0.4.
- **A session ends.** Its epoch stops being current without a new epoch, which is the same state as a member whose session was revoked by a later bind, except that no later session exists. §14.3's state comes only from the kernel. A `create` intent (§15.8) is the way back. **Stale resets end with it (R2 item 9).** In the transaction that ends a session (by `session.end`, `driver.detach` with `end_sessions`, an `archive` `done`, the revocation of its owner, removal or termination), every open `reset` intent whose `expected_session` is that session ends by the one rule of §14.7. One that may have run becomes `failed` / `superseded` with a `cleanup` pinned as §15.8 says. Any other becomes `cancelled` / `superseded`. Nothing waits for `intent.resolve` or expiry, except for the first tick after a repair ("Damaged records" above). §14.7 "Revocation" already says this for an `expected_session` that stops being current. This rule names the 0.4 events that end a session without a new bind. **End reasons.** The kernel records why each session ended, for `swarm.status` and the audit (`session.ended`): the `session.end` reasons `archived`, `exited` and `lost`, and the kernel's own `revoked` (the revocation of the driver or operator that owns the session) and `terminated`. `terminated` is the end of a member's session by termination (`member.terminate`) or by its removal from the policy; it is internal and is not a `session.end` reason on the wire.

### 15.5 Swarms born with kernel authority

**`swarm.create`** (operator; gated as `policy.commit` on a `kernel` Swarm, §12.4). Params: `operation_id`, `registration`, `policy` (§15.6, `format: 2` only), `plan?` (0–512 entries, only `create`; §14.8 rules with `binding_kind` per entry, §15.8). A `reset`, `archive` or `cleanup` entry gets `invalid_params`. The plan may name any subset of the policy members, each at most once; a member without an entry stays `admitted` with no session until a later plan entry gives it one. `parent_member_id` is refused as §14.5 refuses it on a `kernel` Swarm. `registration`: `{locator, team_id, title?, placement?}`. `locator` and `team_id` are the §7.1 `swarm.register` natural key, opaque. `title` is 1–240 bytes, as `thread_title`. `placement` is an `opaque_ref` (§15.8), the Project location recorded as data (ADR 034152).

**Gate (R2 item 6).** `swarm.create` names no existing Swarm, so its grant is a **pre-creation grant**: an `operation` grant (§12.4) without `swarm_id`, bound to the operator principal, `node_id`, `kernel_instance_id`, the method `swarm.create`, the `operation_id` and the exact `request_digest`. It authorizes that one request and nothing else. A grant without `swarm_id` matches no other method, and the grant of every other method must name its Swarm. `operator approve` writes it from a request file that has no `swarm_id`. **The summary shows the authority the definition grants (R3, #104 item 5)**, computed from the exact params that `request_digest` covers, with every omitted default written out: the natural key and the title; for every member its Role, its pool and its effective grants, each entry with its scope or "unscoped", or "default rules" with the capabilities they imply (§15.6); `contact_members` and `orchestrator_member_id` (display only); the pool caps and `expiry_minutes`; `spawn_policy` with every field, defaults included (§14.5: `auto_approve`, `max_generated_members`, `max_depth`, `allowed_pools`, `rate`, `out_of_policy`; an absent `spawn_policy` is shown as its defaults); and every plan entry with its member and `binding_kind`. A request file whose summary cannot be computed (an invalid policy) cannot be approved. The checks run in the order of §15.3: shape, replay, gate, then the steps below.

In one transaction:

0. **The operator is still live (R3, #104 item 5).** The kernel reads the calling operator's principal record again in this transaction. If it was revoked or rotated since the request authenticated (for example by an offline `principal revoke` between the grant's consumption and this commit), the call gets `unauthenticated`, nothing is created, no scope is published, and the connection closes as for a revoked principal (§12.2). The grant stays consumed.
1. A natural-key hit gets `conflict` / `swarm_exists` with `data.swarm_id`, the existing Swarm, when that Swarm is in the caller's scopes, and `not_found` without `data` otherwise. `swarm.create` never returns an existing Swarm as success, because its policy may differ.
2. The policy is validated as `policy.commit` validates it (§7.1, §14.5, §15.6).
3. Create `project_id` and `swarm_id` and the authority record with `authority: kernel` and `mode_revision` 0. Placement is recorded with `placement_revision` 1 when given, else 0. Add the Swarm to the scopes of the operator and of every live driver and observer created under it (as §12.2).
4. Commit policy revision 1, issue the plan's intents, and write the audit events.

Result: `{project_id, swarm_id, policy_revision: 1, lineage_revision: 0, intents}`. Idempotent per `operation_id` (§7.1).

The definition a human writes and the operator CLI reads (H2) is exactly `{registration, policy, plan?}`, `swarm_definition` in `policy.json`. A Swarm made this way never had a Paseo host: the extension's methods (§15.12) refuse it with `conflict` / `not_extension_swarm`.

**`swarm.register`** keeps its 0.1 meaning only inside the extension, as `paseo.swarm.register` (§15.12). It is the only way to make a `native` Swarm. **`swarm.list`** stays in core and lists both kinds, with `origin: "created" | "registered"`.

### 15.6 Policy format 2: pools, an optional Orchestrator, neutral grants

0.4 accepts only `policy.format: 2` (`policy.json` `policy_v0_4`); `format: 1` gets `invalid_params`. Changes against format 1:

- **Pools** replace providers (ADR Q4 item 3). `concurrency` is `{pools: {<pool_id>: cap}, expiry_minutes}`. `pool_id` has the pattern of the 0.3 `provider` (`^[a-z][a-z0-9_-]{0,63}$`); at most 64 pools; cap 1–1,024. A member has an optional `pool`. A member without a pool, and a pool absent from `pools`, is uncapped. The kernel does not know whether a pool stands for a harness, an account or a model. The §7.1 lease concurrency rule applies unchanged, with "the recipient's provider" read as "the recipient's pool" and the occupied count taken over the current sessions of every owner. `spawn_policy.allowed_providers` becomes `allowed_pools`. A spawn names the child's `pool?` in place of `provider`, and the reason `provider` becomes `pool`. **An omitted pool never sidesteps the allowlist (R2 item 8).** A spawn without `pool` is outside `allowed_pools` whatever the list holds, empty or not. With `out_of_policy: refuse` it gets `spawn_refused` with the reason `pool`; with `propose` it becomes a proposal. Only an approval admits a lineage member without a pool, and that member is then uncapped like every member without a pool. `swarm.status` reports per pool.
- **The Orchestrator is optional and has no powers.** `orchestrator_member_id` may be absent. When present it must name a member, and it is recorded and returned for display only. No rule reads it. Its former powers become grants:

  | 0.3 Orchestrator power | 0.4 |
  |---|---|
  | Terminates any generated member without `swarm.spawn` (§14.6 rule 3) | The grant `swarm.terminate` (no scope): every link of the actor's chain holds it, and it reaches generated (lineage) members only; configured members leave only through `policy.commit`. Without it, the 0.3 ancestor rule (chain holds `swarm.spawn` and actor is an ancestor) still applies |
  | Target of the rule-4 topology exception | `contact_members`: an optional policy list (0–16 distinct members of the same policy; a duplicate, a name that is not a policy member, or a 17th entry gets `invalid_params`). It names configured members only, unlike `team.message` scopes, which may name future members. A generated member may message its direct parent and every `contact_members` entry while its chain is live and its own effective grants contain at least one explicit `team.message` grant (omitted grants do not count). The exception applies only to generated members |
  | Default guide read/propose | The extension capabilities `paseo:read` and `paseo:swarm.propose` (below), granted explicitly |
  | Chain root of parentless generated members | Gone. On a `kernel` Swarm every lineage member has a parent (§14.5); parentless members exist only in extension imports, which refuse them (`parentless_member`) |

- **Grants.** Core capabilities in 0.4: `team.message` (scope as before), `swarm.spawn`, `swarm.terminate` (new, no scope), and `shell`, `web.search`, `web.fetch`, `files.read`, `files.write` (string scope as before). The last five are harness-enforced and kernel-recorded: the kernel only checks their presence, and the harness enforces them (§14.11 (d)). They are generic, not Paseo names. Every other capability is an **extension capability**: `{capability: "<namespace>:<name>", scope?: string_scope}` with `namespace` `^[a-z][a-z0-9-]{0,31}$` and `name` `^[a-z][a-z0-9._-]{0,63}$`. 0.3's `paseo.read` becomes `paseo:read`, whose scope strings are the tool names the plugin defines, and `swarm.propose` becomes `paseo:swarm.propose`. The kernel never interprets an extension capability (ADR Q4 item 4). Its only checks are these:
  - **Presence.** Omitted grants (the default rules) imply every core capability except `swarm.spawn` and `swarm.terminate`, and never imply an extension capability. With explicit grants, a check is allowed by a grant of exactly that capability: unscoped, or with a scope that contains the asked string exactly.
  - **Delegation only narrows.** A requested grant is delegable through a link when the link holds the same capability, and either the link's grant is unscoped or the requested scope is a subset of it. **What the link holds is the union of its grants of that capability (R3, #104 note).** A link may list the same capability more than once, for example `team.message` scoped `[bob]` and again scoped `[carol]`. Then any unscoped one makes the link unscoped for that capability; otherwise the link's scope is the union of the scopes, and a requested scope is delegable when every value is in that union, whether one grant or several hold the values. An unscoped request needs an unscoped grant. The presence rule reads the same union, so delegation never gives a child more than the link could use itself. Extension capabilities follow the same rule, by exact capability name. A link with omitted grants delegates exactly what it implies: every core capability except `swarm.spawn` and `swarm.terminate`, unscoped, and no extension capability. (0.3 let such a link delegate anything. That made no difference for spawns, because every link of a spawner's chain must hold `swarm.spawn` explicitly, so the change only tightens credential ceilings.) Hence an explicit list of `team.message` (unscoped), `shell`, `web.search`, `web.fetch`, `files.read` and `files.write` is equivalent to omitted grants for presence and for delegation; adding `swarm.terminate` to that list is the explicit form of "default rules plus terminate". This rule applies at `member.spawn`, `member.approve`, the extension's import and credential ceilings (§15.3).
  - `capability.check` drops the guide rules (a) and (b) of §14.11. `purpose` becomes an opaque recorded string of 1–64 bytes (`common.json` `purpose`). Rule (c) for `team.message` is unchanged, with the topology exception now using `contact_members`. **Presence only (R2 item 8).** The answer says whether the actor's chain holds the capability with the asked scope, together with a session's ceiling (§15.7). It does not say that a method the actor can call would accept the action: a session can hold a grant for an operation that its role cannot invoke, for example `swarm.spawn` (§15.3). Rule (c) is the exception, because it is `message.send`'s own decision.
- A Role may have any number of members, one included. A Role that exists only to give one member extra grants, for example the Orchestrator in a projected Paseo policy, is an ordinary Role.
- `parent_member_id` stays in the schema only for extension (`native`) policies. On a `kernel` Swarm it is refused as in §14.5.

### 15.7 Ceilings

A credential's effective grants at a request are the intersection of the member's effective grants under the current revisions (§14.3) and the `ceiling`. The intersection is computed per check: an action is allowed only if both the member chain allows it (§14.3) and the ceiling allows it by the presence rule of §15.6. Here the ceiling counts as one more link with explicit grants. An absent ceiling adds no link. A ceiling never widens: a later narrowing of the member's grants applies at once, and a later widening is still capped by the ceiling. A ceiling equal to the member's grants is allowed. An absent ceiling follows the member, including a later widening of its grants. That is the meaning of "no ceiling", and an issuer that wants a fixed bound sets one.

**Topology exception under a ceiling (R2 item 8).** The ceiling is matched against the target on its own. Some sends are allowed by the member's chain only through the topology exception of §15.6 (to the direct parent or to a `contact_members` entry). Such a send also needs the ceiling to allow `team.message` to that recipient by presence: an unscoped `team.message` entry, or one whose scope contains the recipient. A ceiling that leaves out the parent or the contact refuses the send. `ceiling: []` refuses every send. `capability.check` for `team.message` with a recipient scope runs the same kernel function as `message.send`, ceiling included, so the two always give the same answer.

### 15.8 Core intents and placement

- Core intent kinds: `create`, `reset`, `archive`, `cleanup`. `rebind`, `publish` and `workspace`, together with `placement.change` and the plan fields `publication` and `workspace`, move to the extension (§15.12).
- Every `create` and `reset` intent carries a `binding_kind`, which the plan entry, `member.spawn` or the approved launch supplies. It is leased only to an attachment that declared that kind, and the `session.bind` that completes it must use that kind (`conflict` / `intent_stale` otherwise). A `create` goes to whichever such attachment leases first. A `reset` whose `binding_kind` equals the expected session's kind goes only to that session's owner; it waits while the owner is detached, so a token-only `member.reset` can never move a member to another driver during a reconnect. A `reset` (or the extension's `rebind`) whose expected session is no longer current is leased to nobody (it is left over only after §15.4 "Damaged records"). A `reset` that names a different kind, which only a gated `policy.commit` plan can do, goes to any attachment that declared its kind, unless it is pinned (below), in which case it stays in its domain. When the new session's owner differs from the old session's owner, the kernel issues an `archive` intent for the old session, leased only to the old owner, in the bind's transaction.
- `archive` intents are leased only to the owner of the session they name. `cleanup` intents are leased only to the driver principal and kind that the intent they clean up was pinned to (below), because only that driver can know the native object under the `replay_key`. When that principal is revoked, they stay `pending` until a gated `intent.resolve abandon` or expiry. A `cleanup` never moves to another principal.
- **Unknown outcomes never cross domains (R2 item 1, R3 #104 item 1).** Every intent lease records its **effect domain**: the leasing driver principal and the intent's `binding_kind`. An intent that may have run (`dispatching`, `uncertain`, or `pending` with `outcome_unknown`) is **pinned** to the effect domain of the lease that may have run it. The pin is stored with the intent, apart from its last lease. Every later lease of a pinned intent is in the same domain, so the domain cannot change while the pin holds, and no lease, report or evidence from another domain ever refers to that intent. A `driver.intent_report` on a pinned intent, live or settled, from a caller that cannot act in its domain now (another principal, the pinned principal without an attachment to the intent's Swarm, or through an attachment that does not declare the pinned kind) gets the same `not_found` as an unknown intent ID, field for field, with no state change and no audit; the report names no Swarm, so any other answer would tell a known ID from an unknown one (Lead #256). Callers in the domain meet the fencing of §14.7 and §15.4. An unpinned intent keeps `not_attached` for an unattached caller. While it is pinned:
  - only an attachment of that principal that declares that kind may lease it, report on it (`driver.intent_report`), or give `driver.reconcile` evidence for it. This overrides, for 0.4, §14.7's "Unlike a delivery, an `uncertain` intent may have been leased by another Driver: the attached Driver settles what it inherits", and the routing of a `create` to whichever attachment leases first. A `reset` already goes only to its owner, which is the same principal;
  - the `cleanup` that the one rule of §14.7 issues for it is pinned to the same domain;
  - it waits while that principal is detached, or attached without declaring the kind. When the principal is revoked it waits for `intent.resolve abandon` or expiry (§14.7). On expiry it ends as `failed` / `expired`, and the pinned `cleanup` waits as every `cleanup` of a revoked principal does.

  **How a pinned intent ends.** Only in one of these ways:
  - (a) a report or evidence from its domain: `driver.intent_report` on its current lease, `driver.reconcile` evidence, or the `session.bind` that completes it, all from an attachment of the pinned principal that declares the kind;
  - (b) a gated `intent.resolve` with `action: abandon` (below);
  - (c) the kernel's own rules: expiry, and the revocation rules of §14.7 and §15.4 ("Stale resets end with it"), each by the one rule of §14.7, with any `cleanup` pinned to the same domain.

  **No transfer.** 0.4 has no way to move an intent that may have run to another domain. `intent.resolve` with `action: retry` returns an `uncertain` intent to `pending` in its own domain, with `outcome_unknown` kept (`accept_duplicate` as §14.7 requires); it never unpins. `accept_duplicate` never changes the domain. Recovery in another domain is always a **new** intent with a new `intent_id`, issued after the old one ended: a gated `policy.commit` plan with a `create` or `reset` entry, `member.reset` where §15.8 allows it, or `session.open`. Because the old and the new attempt never share an ID, no report or evidence from the new domain can settle or clear the old attempt.

  **`abandon` (R3).** In 0.4 `intent.resolve` with `action: abandon` accepts every non-terminal intent (`pending`, `dispatching`, `uncertain`), pinned or not, of every kind, including a `cleanup` or `archive` that was never leased. It stays gated (§12.4) and keeps its `operation_id`. In one transaction the intent becomes `failed` with the settlement reason `abandoned`, and its open lease, if any, closes: a later `driver.intent_report` on it meets the terminal rule (`conflict`, with an audit event that records it as possible evidence of a native effect), and later evidence for it is ignored. **Precedence (R4, #123 item 4).** For an abandoned intent this rule comes before §14.7's `stale_lease` check and before the terminal rule's "a matching outcome returns the state unchanged": a report from the authenticated last lessee on its last lease, whatever its outcome (a non-retryable refusal included, which would otherwise match `failed`), gets `conflict` and the audit event; a report on any other lease or from any other principal is answered as §14.7 says. Nothing reopens an abandoned intent. When a terminal report or bind commits before the `abandon`, the `abandon` meets a terminal intent and gets `conflict` / `intent_closed`. The audit event `intent.abandoned` names the intent, its kind, its member, its effect domain (principal and kind) when pinned, and whether it may have run; when it may have run, it records that the operator accepts the risk of a native leftover or a duplicate in that domain. As in 0.3 (Lead ruling #2548), `abandon` issues no `cleanup`. A `cleanup` that already exists for the same `replay_key` is a separate intent: it stays pinned to its domain until it ends there, expires, or is abandoned by its own gated `intent.resolve`. Dependents of an abandoned intent become `cancelled` / `dependency_failed` (§14.7). An abandoned `create` of a lineage member leaves the member `admitted` until a new `create` binds it or its admission deadline ends it as `never_bound` (§14.4).

  **Proven no effect.** The pin ends exactly when `outcome_unknown` is cleared, which §14.7 allows only for a retryable refusal from a lease in the pinned domain that declared `idempotent_lifecycle`, or when the intent ends. A `pending` intent without `outcome_unknown` is not pinned and routes by the rules above; its next lease records a new domain.
- **A `create` binds only into absence (R2 item 3).** The bind that completes a `create` checks again, in its transaction, that the member has no current session. If it has one (for example a session opened by `session.open` since the issue), the bind gets `conflict` / `intent_stale`, and the intent ends by the one rule of §14.7: `failed` / `superseded`, with a pinned `cleanup` when it may have run.
- `member.reset` pins the approved launch as before (§14.8), now `{launch_digest, prompt_digest, binding_kind}`. **A token-only reset never changes a member's kind:** when the pinned `binding_kind` differs from the kind of `expected_session`, which includes every pull-only session (kind `none`), the call gets `conflict` / `kind_change_gated` and issues nothing. A member's kind changes only through a gated `policy.commit` plan, or a gated `session.open`. Hence the "otherwise" branch of the `reset` routing rule above is reachable only from a gated plan or after the owner's revocation.
- `member.spawn` adds `binding_kind` (required) and replaces `provider` with `pool?`. `request_digest` is "the spawner's full spawn request", opaque.
- **Proposals pin kind and pool (R2 item 6).** A proposal (§14.6) gains `binding_kind` and `pool?`, and both count in three places:
  - **Identity.** Under §14.6 rule 4, a pending proposal equals a request only if `binding_kind` is equal, and `pool` is equal in presence and in value.
  - **Digest.** Both are in the object hashed into `proposal_digest`. An absent `pool` is left out of the object, so "no pool" and every named pool give different digests.
  - **Approval.** They are immutable launch fields. `member.approve` admits the member with the proposal's `pool` and issues the `create` intent with the proposal's `binding_kind`, `launch_digest`, `prompt_digest` and `replay_key`. Nothing in the approval can change them, and an approval whose `proposal_digest` was computed for another kind or pool gets `digest_differs`.
- **Placement.** The authority record holds `placement`, an optional `opaque_ref` (1–128 bytes of the §13.3 `opaque_ref` pattern), with `placement_revision`. `create` and `reset` intents carry the placement current at issue. The kernel records and passes it on; it never interprets it. The extension's `{project_ref, workspace_ref}` (§15.12) is not a core shape.

### 15.9 Consumed, inbox and acknowledgement

`consumed` (reserved since 0.1) becomes a terminal delivery state in 0.4.

- **Who produces it.** Only `message.ack` by a session principal of the recipient member. No driver report, reconcile evidence or operator action produces it. A driver's `handed_off` keeps its meaning: "the harness accepted the prompt", not "the model read it". The driver capability `consumed` stays unaccepted.
- **Transitions to `consumed`:** from `queued` (the agent pulled before a wake), `dispatching` (the lease closes; a later `driver.report` follows the terminal rule below), `handed_off` and `uncertain` (the acknowledgement is the evidence that settles it). Not from `expired` or `failed`. A held delivery (§14.15) is released by it.
- **Terminal rule.** A `driver.report` for a `consumed` delivery: `handed_off` returns `consumed` and changes nothing. Anything else gets `conflict` and an audit event, as §7.1 does for other terminal states. A `driver.reconcile` entry for it is ignored, like every entry for a closed lease (§7.1), and the rest of the call proceeds. `delivery.resolve` on `consumed` gets `conflict`.
- `consumed` counts as terminal everywhere: queue limits, FIFO (the pair's next message becomes the head), retention, hand-back sets and `swarm.status` counts.
- **`message.inbox`** (session). Params: `thread_id?`, `cursor?`, `limit?` (default 50, max 200). Returns the messages addressed to the member whose delivery is `queued`, `dispatching`, `handed_off` or `uncertain`, in local admission order, subject to the pre-delivery check below. Each item carries the `message_record` and `{delivery_state, expires_at_ms}`. **`message.inbox` is not a pure read.** Each call may write two things in its own transaction, with their audit events: the `exposed` mark of the deliveries it lists for the first time, and the settlements of the pre-delivery check below. It changes nothing else. A repeated call with the same params can therefore return fewer items than the previous one, but never a state that the previous call did not commit. Cursors follow §7.1. **Size (R2 item 11).** Pages are bounded by encoded size as `message.list` is (§7.1): a result never exceeds the negotiated `max_frame`, holds fewer items than asked when the next one would not fit but at least one, and then carries `next_cursor`. `message.send` admits a message only if it fits both as the single item of a `driver.lease` result and as the single item of a `message.inbox` result. After `max_frame` was lowered by configuration, an item that no longer fits is skipped as `message.list` skips it. It can still be acknowledged by ID. A `message.ack` result is at most 64 entries of fixed form.
- **One pre-delivery check for both planes (R2 item 4).** A delivery is **exposed** the first time it is leased (§7.1) or listed by `message.inbox`. The kernel records the mark in that transaction. A `queued` delivery is checked at every lease and at every inbox listing, with the check that §7.1 applies at lease time:
  - **Deadline.** A `queued` delivery with now ≥ `expires_at_ms` at the time of the request is neither leased nor listed. The inbox does not wait for the timer; the timer settles it (§8). The same holds for a stranded `uncertain` delivery past its deadline ("Deduplication domain" below): the inbox no longer lists it, and the timer settles it as `expired`.
  - **Authorization**, at member level under the current policy: the sender and the recipient are members, the sender's grants allow the pair, and a generated sender's chain is active. A delivery that fails is settled by the §8 authorization-loss rule in the transaction of that lease or inbox call (`expired`, or `uncertain` when `outcome_unknown` is set) and is not returned.

  So a revocation before first exposure cancels the pending delivery on both planes, whichever plane looks first, and `outcome_unknown` is kept as §8 requires. Deliveries in `dispatching`, `handed_off` or `uncertain` have been exposed: the inbox lists them without the check, and `message.ack` checks them (below).
- **History is not pending delivery (R2 item 4).** `message.get` and `message.list` are the member's history and never run the pre-delivery check or change a state. For a session principal, a message addressed to its member is in history only once its delivery was exposed or acknowledged. Before that, `message.get` answers `not_found` and `message.list` omits it, so a revocation before first exposure also keeps the body out of the member's history. Once exposed, a message stays in history whatever its delivery becomes later (`failed`, `expired`, abandoned). Messages the member sent are always in its history. The operator's reads (the Feed) and a driver's `viewer` reads keep the rules of §7.1 and §14.11.
- **FIFO and pull.** Per-pair FIFO (§7.1) orders push leasing only. `message.inbox` lists every unconsumed message in admission order, whatever its pair's head, and an agent may acknowledge in any order. A consumed delivery is terminal, so a lease never returns it. When a pair's head is consumed out of order, the next unconsumed message of the pair becomes the head. A message can be pushed by a driver and also appear in the inbox; the pushed envelope (`driver.lease` `message.message_id`) carries the `message_id` that the agent acknowledges. An acknowledgement while the delivery's lease is open closes that lease (above).
- **`message.ack`** (session). Params: `message_ids` (1–64, distinct; a duplicate gets `invalid_params`). One call is one transaction. Result: `{results: [{message_id, result}]}` in request order. Each ID is evaluated in order:
  1. Not addressed to the member, or unknown: `not_found` (indistinguishable).
  2. Authorization (R2 item 4): the check of the pre-delivery rule above, for every delivery in `queued`, `dispatching`, `handed_off` or `uncertain`. If it fails, the ID gets `closed`. A `queued` or `dispatching` delivery is settled by the §8 authorization-loss rule in the call's transaction (`queued` → `expired`, or `uncertain` with `outcome_unknown`; `dispatching` → `uncertain`). A `handed_off` or `uncertain` one keeps its state.
  3. A `queued` delivery whose deadline has been reached (now ≥ `expires_at_ms`, the time of the request) is first settled as the timer would settle it (§8): `expired`, or `uncertain` when `outcome_unknown` is set, with the timer's audit event. A stranded `uncertain` delivery whose deadline has been reached is settled as `expired`, with `outcome_unknown` kept ("Deduplication domain" below). Deadlines settle no other delivery, as in §8.
  4. `expired` or `failed`: `closed` (the state stays). `consumed`: `already_consumed`. Otherwise (`queued`, `dispatching`, `handed_off`, `uncertain`): `consumed`, and this call moved it.

  Calls are idempotent by nature, and each change writes the audit event `message.consumed` with the `credential_id`. The acknowledging session need not be the session that a driver handed the message to: identity and FIFO are per member (ADR 034151 §2).
- **What `consumed` proves (R2 item 10).** That a valid credential of the recipient member acknowledged the ID, nothing more. It does not prove that the body was fetched or that a model read it. It also does not prove that a process other than the issuer acted: the driver or the operator that issued the credential holds the same power (§15.3), and a process of the same OS user can read a token (R1). **`failed` and abandoned deliveries close both planes:** a delivery that a driver's refusal or an operator's `abandon` made `failed` leaves the inbox, and `message.ack` answers `closed` for it. If it was exposed, history still shows it.
- **Deduplication domain (R2 item 2, R3 #104 item 2).** Every delivery lease records its **deduplication domain**: the leasing driver principal and the recipient session's binding `(kind, handle)` at lease time. A harness can recognise a repeated handoff by `delivery_id` only inside that domain. The domain is `(principal, kind, handle)`, not a session: a later session of the member that the same principal binds with the same kind and handle is in the same domain, for example after a reset onto the same native object. **The lease also records its recipient session** `(member, epoch)` at lease time, apart from the domain. Occupancy and concurrency accounting (§7.1 `driver.lease`) use that session only: a `dispatching` delivery occupies the session it was leased to, and the `running` hold after its `handed_off` report applies to that session, never to a later session of the member, also one in the same domain.
  - **Bound to its domain.** A delivery that may have been handed off is bound to the domain of the lease that may have handed it off: while it is `dispatching`, `uncertain`, or `queued` with `outcome_unknown`. The domain is stored with the delivery, apart from its last lease. A bound delivery is never leased into a different domain, by any path: not after a bind, a session end, a lease that lapses back to `queued`, a refusal, or an operator requeue. A `queued` delivery that is not bound (no `outcome_unknown`) has no domain, and its next lease records one.
  - **Proven no effect.** The binding ends exactly when `outcome_unknown` is cleared, which §7.1 allows only for a retryable refusal from a lease in the domain by a driver that declared `idempotent_deliver`, or when the delivery reaches a terminal state.
  - **Stranded.** A bound delivery whose domain differs from the recipient member's current session (another owner, another kind or another handle, a pull-only session, or no current session) can no longer be pushed. The kernel checks this at every transition that could otherwise make it leasable:
    - in the transaction that changes the recipient's current session (a bind, a `session.open`, or the end of the session), for every bound delivery of the recipient;
    - at every exit from `dispatching` that does not reach a terminal state (a lapse, a retryable refusal, `not_attempted` evidence, the restart grace rule of §8), for that delivery, so a lease that was still open when the session changed is caught when it closes;
    - at `delivery.resolve` `requeue` (below).

    A bound delivery found outside its domain becomes **stranded** in that transaction: it enters `uncertain` (or stays there) with the settlement reason `owner_changed` and the stranded mark, and `outcome_unknown` stays set. A `dispatching` delivery is not stranded while its lease is open; the check runs when the lease ends. The mark is permanent: a stranded delivery is never leased again, also not when the recipient later returns to the domain, because a requeue could repeat a handoff the harness cannot recognise. This is intended, not a defect: a recipient that returns to the old domain still receives the message, but by pulling it (`message.inbox`, then `message.ack`), not by a push.
  - **How a stranded delivery ends.** It stays visible to the recipient's session principals through `message.inbox` and is settled only by:
    - the recipient's `message.ack` → `consumed`;
    - evidence or a late `driver.report` from the principal of its domain, for its open lease (§15.4 "Who may give evidence", §7.1): `handed_off` or `failed`. A delivery stranded from `queued` has no open lease, so this way is closed for it;
    - its deadline (below);
    - a gated `delivery.resolve` with `action: abandon` → `failed`.
  - **The deadline settles a stranded delivery.** At its deadline (now ≥ `expires_at_ms`, by the timer of §8 or at the request that observes it), a stranded `uncertain` delivery becomes `expired`, with `outcome_unknown` kept set in the record, so the ledger still says that it may have been handed off. This is the one exception to §8's rules that `outcome_unknown` never leads to `expired` and that the deadline never settles an `uncertain` delivery. It applies only to stranded deliveries; an `uncertain` delivery in its domain keeps the §8 rule and waits for evidence or the operator. A stranded delivery whose open lease is still `dispatching` at its deadline is handled when that lease ends. **Expiry first (R4, #123 item 4).** Every request that finds a stranded `uncertain` delivery past its deadline (now ≥ `expires_at_ms`, the time of the request) first settles it as `expired`, with the timer's audit event, in its own transaction, and then acts on the `expired` delivery: evidence and late reports for it are ignored or meet the terminal rule (§7.1), `delivery.resolve` gets `conflict`, and `message.ack` answers `closed`. The first request or timer pass that observes the deadline decides; evidence cannot win after the deadline. **Queue and retention.** Stranding makes the delivery `uncertain`, so it no longer holds its pair's push FIFO: only a `queued` or `dispatching` delivery holds back later messages of its pair (ADR 034151 §2). Its `expired` settlement frees its place in the queue limits of §7.1 rule 6, and its retention as a terminal delivery starts then (§8). The idempotency window still runs from admission (§8) and is not shortened.
  - **No cross-domain requeue.** `delivery.resolve` with `action: requeue` is allowed only for a delivery that is not stranded and only while the recipient's current session is in the delivery's domain; otherwise it gets `conflict` / `owner_changed` and changes nothing. `accept_duplicate` follows §8 for the lease in that domain and never changes the domain. The pull plane is the recovery path for a stranded delivery: the agent pulls and acknowledges it.
  - A refusal in a new domain cannot clear an old domain's uncertainty, because a bound delivery is never leased in a new domain.
- **Events.** `inbox.available` (only to connections of credentials that are live at send time, of the recipient member; no params beyond `swarm_id`; at most one per connection per 100 ms) is a hint as in §9. `message.state` carries `consumed`.

### 15.10 Methods and roles in 0.4

| Method | 0.4 callers | Change |
|---|---|---|
| `swarm.create` | operator | New (§15.5) |
| `swarm.list`, `swarm.status`, `lineage.get`, `intent.list`, `operation.lookup` | as 0.3 | Per-pool rows; member rows gain `owner`, `owner_attached` |
| `policy.commit`, `policy.get` | operator | Format 2. On a `native` Swarm only on a connection with the `ext.paseo` echo (§15.12); without it `conflict` / `not_kernel_authority` |
| `session.bind` | driver (owner, attached, kind declared) | Binding `{kind, handle}` |
| `session.end`, `driver.detach` | driver (`session.end` also operator, for its pull-only sessions) | New (§15.4) |
| `session.open` | operator | New: pull-only sessions (§15.4) |
| `session.credential.issue`, `session.credential.revoke` | driver, operator | New (§15.3) |
| `session.info`, `message.inbox`, `message.ack` | session | New (§15.3, §15.9) |
| `message.send` | driver (`from` attested), session | `sender_auth` recorded |
| `message.get`, `message.list` | operator, driver (`viewer`), session | — |
| `driver.attach`, `driver.lease`, `driver.report`, `driver.reconcile`, `driver.occupancy`, `driver.intents`, `driver.intent_report`, `driver.availability` | driver | Per-driver attachment and ownership (§15.4) |
| `member.spawn`, `member.terminate`, `member.approve`, `member.reject`, `member.proposals`, `member.reset`, `member.release`, `intent.resolve`, `delivery.resolve`, `capability.check` | as 0.3, plus session for `capability.check` | §15.6, §15.8 |
| `swarm.register`, `swarm.mode.*`, `swarm.handback.*`, `shadow.*`, `placement.change`, `swarm.reconcile` | — | Not core methods in 0.4: see §15.12 |

`not_kernel_primary` is renamed `not_kernel_authority`. A core method that 0.3 allowed on a never-switched `native` Swarm under 0.1 rules (`session.bind`, `message.send`, the lease cycle) gets `conflict` / `not_kernel_authority` on every `native` Swarm in 0.4. The native path decides there (§14.2), and no client sends kernel messages for such a Swarm. Operator reads (`policy.get`, `message.get`, `message.list`, `swarm.list`) stay available.

### 15.11 Errors and limits

New `data.reason` values (`error.json` `error_v0_4`, which carries every 0.3 reason except `not_kernel_primary`):

| Code | Reasons |
|---|---|
| `forbidden` | `ceiling_exceeds`, `binding_kind_undeclared` |
| `conflict` | `not_kernel_authority`, `not_extension_swarm`, `swarm_exists`, `binding_in_use`, `kind_change_gated`, `owner_changed` (`delivery.resolve requeue` of a stranded delivery or outside its domain, §15.9) |
| `busy` | `credential_limit` (0.4 lets `busy` carry `data.reason` for this one case) |

Renamed in 0.4 (the complete list): the error reason `not_kernel_primary` → `not_kernel_authority`; the spawn reason `provider` → `pool` (§14.5, in `spawn_refused` `reasons` and in proposals); the `swarm.status` per-provider rows → per-pool rows (`provider` → `pool`); in the extension's shadow data, `provider_counts` → `pool_counts`, with the same values keyed by pool. Two settlement reasons are new: `owner_changed` (§15.9 "Deduplication domain", with the stranded mark) and `abandoned` (an intent ended by `intent.resolve abandon`, §15.8). No other delivery, intent or settlement reason changes.

New limits (constants unless named in §8 as configurable): credentials 4 per session and 1,024 per Swarm; credential `ttl_ms` 60,000–604,800,000; 4 connections per credential; 16 attachment records per Swarm (stored, attached or not; §15.4); 8 binding kinds per attachment; `contact_members` 16; extension capability names as §15.6; `message.ack` 64 IDs; `purpose` 64 bytes; 8,192 revoked or expired credential records per Swarm (§15.3); session connections together at most the authenticated connection cap minus 16 (§15.3).

### 15.12 The Paseo migration extension (`ext.paseo`)

Everything here exists to run and migrate Swarms of the Paseo plugin. The kernel implements it, and a client uses it only after the `ext.paseo` echo (§15.1). Methods have the prefix `paseo.`, and the schemas are in `schema/ext-paseo.json`, which takes the 0.3 definitions over by reference. No core rule reads extension state, and no extension method acts on a Swarm made by `swarm.create` (`conflict` / `not_extension_swarm`).

| 0.3 | 0.4 extension | Notes |
|---|---|---|
| `swarm.register` (§7.1, §14.2 registration refs) | `paseo.swarm.register` | Makes a `native` Swarm (`origin: registered`). `registration` keeps `{project_ref, workspace_ref, team_title}` |
| Authority `native`, managed native, `native_mode` | Extension semantics | The core authority enum keeps `native` as "not decided by the kernel" |
| `swarm.mode.get`, `.begin`, `.settle`, `.commit`, `.abort`, `.manifest` (§14.9) | `paseo.swarm.mode.*` | Unchanged rules. At commit `to: kernel`, `bindings` entries carry `{member_id, driver_id, binding}` with `binding.kind: "paseo"`. `driver_id` follows §14.9: one of begin's `drivers`, a live driver principal under the operator that began, else `invalid_params`. It need not be attached, since no attachment exists on a `native` Swarm. It owns the imported session and acts on it only once its attachment declares `paseo` (§15.4). The bindings obey §15.4 `binding_in_use`: two entries with the same `driver_id` and `(kind, handle)`, or an entry equal to the binding of a session that stays current with the same owner, get `conflict` / `binding_in_use` before any effect (Lead #150). `drivers` stays (several drivers are now possible) |
| `swarm.handback.get`, `.consume` (§14.10) and the offline CLI (§12.5, §12.6) | `paseo.swarm.handback.*`; CLI names unchanged | A commit `to: native` revokes every attachment, which is why the Swarm-level `driver_epoch` exists |
| §13 shadow comparison, `stage-flow.md`, observer role | `paseo.shadow.*` | Pools replace providers in the comparator (`provider_counts` keyed by pool) |
| §13.5 `status` stage `provider_counts` | `pool_counts` | Same comparison, keyed by pool |
| Intent kinds `publish`, `workspace`, `rebind`; plan `publication`, `workspace`; `placement.change` | `paseo.placement.change`; extension intent kinds | Placement `{project_ref, workspace_ref}` is the extension's form of the core `opaque_ref`: the extension stores the pair and sets the core `placement` to its digest |
| `policy.commit`, `policy.get` on a `native` Swarm (shadow, §13) | Core methods, `ext.paseo` echo required | Format 2; `parent_member_id` allowed only here. Gated as §12.4 says for managed `native` Swarms |
| `swarm.reconcile` | **Removed** | See below |

**`swarm.reconcile` is removed, not moved.** It was specified for a Paseo host that lost both of its local control records, it was never implemented, and no client calls it (AUDIT-1 §6). Its only effect is to rewrite registration refs under a passphrase grant. In 0.4 the operator CLI (H2) lists Swarms (`swarm.list`) and shows their recorded refs. The plugin keeps its binding to a `swarm_id` in its own control record and rebuilds that record from the human's choice of `swarm_id`, which needs no kernel write. Keeping an unimplemented gated write in the extension would leave a method that nothing verifies. If a later Paseo recovery needs the kernel to record new refs, that is a new extension method, proposed with its client.

**Without the echo** (§15.1): every `paseo.*` method gets `forbidden`, and `swarm.reconcile` is an unknown method everywhere (§4). `policy.commit` and `policy.get` on a `native` Swarm get `conflict` / `not_kernel_authority`. Results leave out extension fields instead of failing: `swarm.list` omits a registered Swarm's `{project_ref, workspace_ref, team_title}` and `registration_revision` and keeps `origin` and `authority`. Other core results follow the rule below. An extension field in the params of a core method gets `invalid_params`.

**Extension data in core methods (R2 item 12).** Some core methods can carry extension data in their input or result:
- `policy.commit` plans with `publication` or `workspace`;
- the intent kinds `publish`, `workspace` and `rebind` in `driver.intents`, `driver.intent_report`, `driver.reconcile` and `intent.list`;
- the placement pair `{project_ref, workspace_ref}`;
- the `swarm.list` refs.

They carry it only when the Swarm's `origin` is `registered` and the connection has the `ext.paseo` echo. Otherwise an input with extension data gets `invalid_params`, and results are filtered:
- `driver.intents` never leases an extension-kind intent to a connection without the echo;
- `intent.list` leaves out extension-kind intents and extension fields;
- `swarm.list` leaves out refs as above.

A created Swarm never holds extension data.

**The schema contract before the protocol sync (H1-6, H1-7).** The schemas complete this rule:
- role- and version-specific shapes for every core result that can carry extension data (lease and attach results, `swarm.status`, `as_of`, intent records);
- `error_v0_4` with every 0.4 reason;
- the 0.4 message record of `message.get` and `message.list`, with `sender_auth` and `credential_id`;
- the `session.open` result in two exact shapes:
  - fresh: `session`, `revoked?`, and with `credential` the complete tuple `credential_id`, `token`, `expires_at_ms`, `ceiling?`;
  - replay: `session`, `revoked?`, `credential_id?`, `expires_at_ms?`, `ceiling?`, `credential_withheld: true`, and never `token`.

A whole-registry check loads every schema, resolves every reference, and round-trips the params and results of every vector through their schemas (§15.14 item 13).

**Effect domain of extension intents without a session (H1-6 contract, R4 #123 item 2).** `publish` and `workspace` intents name no session, so no session supplies their `binding_kind`. In the extension each such plan entry carries an explicit `binding_kind` (a kind other than `none`), recorded with the intent. They are leased only to an attachment that declared that kind and has the `ext.paseo` echo, and they are pinned like every intent (§15.8): the effect domain is (leasing principal, that kind). An entry without it gets `invalid_params`. H1-6 adds the field to the extension plan schema.

**Created Swarms never switch (R2 item 5).** `origin: registered` is a precondition of every switch and hand-back: the `paseo.swarm.mode.*` and `paseo.swarm.handback.*` methods, and the offline `swarm downgrade` (§12.5). It is checked before the operation replay lookup, before any passphrase is asked for, and before any effect. On the wire the answer is `conflict` / `not_extension_swarm`; in the CLI it is `not_extension_swarm`, with exit status 1 and nothing written. The CLI commands (§12.3) are covered as follows (CHALLENGE #92 C2):
- `swarm downgrade prepare` refuses a created Swarm before it writes a request file.
- `swarm downgrade` refuses it right after reading the request file: before the replay lookup, before it asks for the passphrase, and before any write.
- `swarm receipt consume` and `swarm receipt show` need no rule of their own: a created Swarm never gets a hand-back record, so they answer as for an unknown receipt.
- `swarm show` and `swarm adopt` stay available for created Swarms; adopting one never enables a switch. Offline adoption (§12.6) of a created Swarm moves its ownership to the adopter and nothing else; it never enables a native switch. A created Swarm has no native host to return to. When its sessions are lost, recovery goes through core plans: a gated `policy.commit` with `create` or `reset` entries, or `session.open`.

### 15.13 Ledgers written by 0.3

A 0.4 `serve` or CLI command that opens a ledger with a 0.3 schema:

- migrates it when no Swarm exists in it: principals, passphrases, `node_id` and the audit log carry over. **Grants do not (R2 note).** The migration deletes every grant, consumed or not, so no approval written for an earlier kernel instance can authorize a 0.4 operation. A grant lives at most 900 s anyway; the human approves again. Independently of this rule, a 0.4 kernel matches only grants whose `kernel_instance_id` is its own;
- otherwise, when it holds any Swarm, `native` ones included, refuses with `ledger_incompatible` (exit status 1, `swarm-kernel: ledger_incompatible: …`). The text names the Swarms, says that a 0.3 binary can still hand back kernel-authority Swarms (§12.5), and says that a 0.4 kernel needs a new kernel home. It writes nothing. Converting format-1 policies would change their digests and the meaning of the Orchestrator's rights silently. No production Swarm runs on the kernel today, so no other conversion is defined.
- The check runs before any write in `serve` and in every CLI command that opens the ledger. A command that does not open it (`version`) is unaffected. (Lead decision, `docs/v0.4-design.md` §7.)

### 15.14 Conformance vectors needed

For the verifier to derive (areas under `vectors/`; bodies come with the implementation tasks):

1. **Version** (`version/`): `v04-only-offered` (discovery and `hello` offer exactly `["0.4"]`); `v03-client-refused` (`hello.versions ["0.3"]` → `unsupported_version`, `data.supported ["0.4"]`, close, no `auth` read); `ext-paseo-echo` (echoed only when declared; `paseo.*` without echo → `forbidden`); `observer-needs-ext`.
2. **Credentials** (`credential/`): `issue-by-owner-driver`; `issue-by-operator-gated` (no grant → `approval_required`; the grant is consumed also when the call then fails; `operation_id` missing on an operator call or present on a driver call → `invalid_params`); `issue-by-operator-replay` (same `operation_id`: stored result with `credential_withheld`, no token, no grant needed; different params → `operation_conflict`); `issue-non-owned-session` (`not_found`); `issue-stale-epoch` (`conflict`); `issue-member-not-live`; `issue-native-swarm` (`not_kernel_authority`); `ceiling-exceeds` (wider than member, wider scope, extension capability not held → `ceiling_exceeds`); `ceiling-empty-receive-only` (R3: send refused and every `capability.check` not allowed; inbox and ack allowed, including the `exposed` mark and a settlement due for lost authorization and for a passed deadline); `ceiling-narrowing-after-issue` (member loses a grant → send refused); `limit-per-session` and `limit-per-swarm` (`credential_limit`); `token-once` (no result, audit or CLI output repeats it; retry issues a new ID); `role-kind-mismatch` (session token with `role: driver` → `unauthenticated`); `cred-spoofing` (unknown token, token of another Swarm, `from`/`viewer` supplied by a session principal → `invalid_params`); `expired`, `revoked-explicit`, `revoked-by-session-end`, `revoked-by-new-bind`, `revoked-by-termination`, `revoked-by-driver-revocation`, `survives-driver-rotation`, `revoked-by-archive-done` (each: next request `unauthenticated` and close; idle connection closed by the timer); `session-methods-only` (bind, lease, spawn, resolve → `forbidden`); `revoke-edges` (unknown, other-Swarm and non-owned IDs → `not_found` alike; repeat → `revoked: []`; detached owner may revoke); `close-on-commit` (connections close at the ending commit; expiry closes within 1,000 ms); `connection-cap` (5th connection `busy`).
3. **Bindings and drivers** (`driver/`): `binding-kind-open` (dotted and reserved kinds accepted; invalid pattern `invalid_params`; `const paseo` gone); `bind-undeclared-kind` (`binding_kind_undeclared`); `binding-in-use`; `two-drivers-one-swarm` (both attached, each leases only to its own sessions); `lease-to-non-owner` (driver B never receives A's deliveries; B's report on A's lease → `not_found`); `attach-supersedes-same-principal-only`; `stale-worker-per-driver`; `detach-keeps-sessions` (close → sessions current, deliveries wait, reconnect continues); `detach-end-sessions`; `driver-revoked-ends-sessions`; `attach-limit`; `pool-cap-across-drivers`; `occupancy-non-owner-ignored`; `availability-attach-without-capability-per-driver` (only that driver's members' records end); `reattach-drops-kind-then-act` (the owner reattaches without a kind: lease, report, occupancy, credential issue and intent lease for a session of that kind are refused or skipped, deliveries wait, no other driver gains the session; declaring the kind again resumes); `attach-epoch-per-driver` (driver B attaches; A's open leases stay valid, A's reports are accepted; A's own reattach makes its old delivery leases `epoch_advanced` and old intent leases `stale_lease`; A's reconcile from the new attachment settles its own `uncertain` deliveries); `reattach-drops-kind-power-reducing` (`session.end`, revoke and detach still work for a session of a dropped kind); `bind-without-intent-no-takeover`; `detach-replay` (stored result after the attachment ended; a new detach → `not_attached`); `detach-end-sessions-edges` (credentials die, `uncertain` stays, reset expecting an ended session → `intent_stale`); `reserved-kind-by-third-party` (accepted; gains no session without a bind or a commit naming it); `as-of-carries-attach-epoch`.
4. **Swarm creation** (`swarm/`): `create-kernel-authority`; `create-natural-key-hit` (`swarm_exists` in scope, `not_found` outside); `create-invalid-policy`; `create-plan-create-only` (other kinds → `invalid_params`; a plan naming a subset leaves the rest `admitted`); `create-format-1-refused`; `create-replay`; `extension-refuses-created-swarm` (`not_extension_swarm`).
5. **Policy format 2** (`policy/`): `format-1-refused`; `pools-caps`; `member-without-pool-uncapped`; `orchestrator-optional`; `orchestrator-no-powers` (terminate without `swarm.terminate` refused, guide capability without grant refused); `swarm-terminate-grant`; `contact-members-topology`; `contact-members-invalid` (unknown member, duplicate, 17 entries → `invalid_params`); `swarm-terminate-generated-only`; `extension-capability-presence` (default rules never imply it; exact scope match); `extension-delegation-narrows` (spawn and ceiling with a wider extension scope refused); `parent-member-refused-on-kernel`.
6. **Intents** (`intent/`): `member-reset-waits-for-detached-owner` (token-only `member.reset` while the owner is detached and another driver of the same kind is attached: the other driver never leases it; the owner's reattach leases it); `reset-pull-only-token-refused` (token-only `member.reset` of a member whose current session is pull-only, with an earlier driver launch on record → `kind_change_gated`, no intent); `reset-kind-change-token-refused` (any token-only reset whose pinned kind differs from the expected session's kind → `kind_change_gated`, no intent; the same change through a gated plan succeeds); `plan-reset-other-kind-moves` (gated plan with another kind is leased by that kind's driver, archive to the old owner); `create-leased-by-kind`; `bind-kind-must-match-intent`; `reset-by-other-driver-issues-archive-to-old-owner`; `archive-only-to-owner`; `cleanup-only-to-last-lessee`; `rebind-publish-workspace-not-core`.
7. **Consumed** (`message/`): `ack-from-queued`, `ack-from-dispatching` (later `handed_off` report returns `consumed`; `refused` → `conflict`, audited), `ack-from-handed-off`, `ack-from-uncertain`, `ack-expired-closed`, `ack-other-member-not-found`, `ack-idempotent`, `ack-duplicate-ids` (`invalid_params`), `ack-past-deadline` (queued past deadline → `closed`, expired with the timer's audit; with `outcome_unknown` → `consumed`), `reconcile-entry-for-consumed-ignored`, `driver-cannot-consume` (no driver path produces it; `consumed` capability not echoed), `consumed-releases-fifo`, `inbox-states-and-order`, `inbox-visibility`, `inbox-available-event`.
8. **Extension** (`ext-paseo/`): the 0.3 `authority/`, `switch/`, `shadow/` vectors re-keyed to `paseo.*` method names; `switch-commit-binding-kind-paseo` (a `driver_id` outside begin's `drivers` → `invalid_params`; the imported session's owner acts on it only after an attach declaring `paseo`); `native-policy-needs-echo` (`policy.commit` on a `native` Swarm without the echo → `not_kernel_authority`); `list-without-echo` (extension refs omitted); `swarm-reconcile-absent` (unknown method → `protocol_error`).
9. **Pull and FIFO** (`message/`): `pull-only-open` (gated; `none` session owned by the operator; credential issued with one approval; replay withholds the token); `pull-only-never-leased`; `pull-only-no-pool-slot`; `driver-declares-none-refused`; `pull-only-replaced-no-archive`; `ack-out-of-order` (a pair's later message acknowledged first; the next lease skips the consumed one and keeps FIFO for the rest); `ack-while-lease-open` (the lease closes; the late `handed_off` returns `consumed`); `pushed-and-pulled-same-id`.
10. **Ledger** (CLI tests): `migrate-empty-0.3-ledger`; `refuse-0.3-ledger-with-swarms` (`ledger_incompatible`, no write; also when the only Swarms are `native`; every ledger-opening command).
11. **Retired vectors.** 0.3 vectors of behaviour that 0.4 keeps are re-keyed (extension ones to `paseo.*`). Those of removed behaviour (`format: 1`, `provider`, `agent_id` bindings, core `paseo.read`, the Orchestrator rules, `swarm.reconcile`, 0.1 paths on `native` Swarms) are retired in H1-7 with the verifier and the Lead. At the end of H1 the schemas hold only 0.4 and the extension.
12. **Separation**: no core decision reads extension state for a created Swarm (a server test, as §14.12's guard).
13. **R2 additions** (from verifier-critical's REPORT, items 1–12 and notes):
    - **Intent pinning** (`intent/`): `uncertain-create-pinned-to-lessee` (another driver of the same kind never leases it, reports on it or gives evidence for it); `pending-outcome-unknown-pinned`; `idempotent-refusal-unpins`; `pinned-cleanup-same-domain`; `pinned-principal-revoked-waits`.
    - **Delivery domain** (`message/`): `handoff-unknown-then-owner-change` (queued with `outcome_unknown` → `uncertain` / `owner_changed` at the bind); `handoff-unknown-then-handle-change`; `uncertain-acked-by-recipient`; `old-domain-evidence-settles`. (R3 retired the R2 cases of a cross-domain requeue; item 14 replaces them.)
    - **`session.open`** (`message/`): `open-cas-absence` (a ref when none, `null` when one); `open-member-busy` (leased or `uncertain` create/reset); `open-supersedes-pending-create`; `create-bind-into-existing-session-stale`; `pull-only-ends-on-removal-and-termination` (no `archive`).
    - **Pre-delivery** (`message/`): `grant-removed-before-first-pull` (inbox settles and omits it; ack `closed`); `grant-removed-before-first-lease`; `overdue-before-timer` (inbox omits it, ack settles it); `history-hides-unexposed`; `history-keeps-exposed`; `failed-before-pull` (inbox omits, ack `closed`).
    - **Created Swarms** (`swarm/`): `create-pre-creation-grant` (a grant without `swarm_id` authorizes only that request; another method's grant without `swarm_id` never matches); `created-downgrade-refused-wire`; `created-downgrade-refused-cli` (`swarm downgrade prepare` writes no request file; `swarm downgrade` refuses before the passphrase; nothing written); `created-receipt-unknown` (`swarm receipt show`/`consume` answer as for an unknown receipt); `created-adopt-no-switch`.
    - **Proposals** (`policy/`): `proposal-identity-kind-and-pool` (requests that differ only in kind or in pool presence are different proposals); `approve-stale-kind-digest` (`digest_differs`); `approve-carries-kind-and-pool`.
    - **Credentials** (`credential/`): `session-other-swarm-not-found` (no budget used); `gated-order-shape-before-gate` (no grant consumed); `gated-order-state-after-gate` (grant consumed); `expiry-persisted-against-clock-step`; `budget-survives-reissue`; `session-connections-reserve`; `issue-result-too-large` (nothing committed); `approve-summary-impersonation` (CLI).
    - **Policy** (`policy/`): `pool-allowlist-omitted`; `ceiling-intersection` with the topology rows under a scoped ceiling and `[]`.
    - **Pull-only lifecycle** (`intent/`): `session-end-cancels-pending-reset`; `session-end-fails-leased-reset-with-cleanup`; `evidence-after-owner-move-from-old-lessee`.
    - **Extension contract** (`ext-paseo/`): `extension-intent-not-leased-without-echo`; `intent-list-filters-extension`; `registry-round-trip` (all schemas, all vectors).
    - **Ledger** (CLI tests): `migrate-drops-grants`.
14. **R3 additions** (verifier-critical REPORT #104, Lead TASK #106):
    - **Intents never cross domains** (`intent/`): `retry-keeps-domain` (`intent.resolve retry` with or without `accept_duplicate` leaves the intent pinned; another driver of the kind never leases it); `abandon-pinned-uncertain` (`failed` / `abandoned`, audit names the domain and the accepted risk, no `cleanup`); `abandon-dispatching-then-report` (the late `driver.intent_report` meets the terminal rule: `conflict`, audited); `abandon-pending-never-leased-cleanup`; `abandon-pending-outcome-unknown`; `abandon-then-new-intent` (recovery is a new `intent_id`; a report or evidence naming the old ID from the new domain changes nothing); `revoked-principal-pinned-then-abandon` (the transfer case of #104 item 1: a pinned intent of a revoked principal waits, is abandoned, and a gated plan issues a new `create` that another driver leases); `cleanup-stays-pinned-after-abandon`.
    - **Deliveries never cross domains** (`message/`): `dispatching-at-bind-then-lapse` (a lease open when the session changes lapses afterwards: the delivery is stranded at the lapse, not requeued); `dispatching-at-bind-then-retryable-refusal-idempotent` (the refusal clears `outcome_unknown` in the domain: the delivery returns to `queued` unbound and is leased in the new domain); `dispatching-at-bind-then-retryable-refusal-non-idempotent` (stranded); `not-attempted-after-session-change` (stranded when `outcome_unknown` was set, `queued` otherwise); `stranded-not-leased-after-return` (the recipient returns to the same `(principal, kind, handle)`; the stranded delivery stays unleased); `same-handle-keeps-domain` (a reset by the same principal onto the same handle keeps a bound `queued` delivery leasable); `session-end-strands`; `pull-only-open-strands`; `stranded-deadline-expired` (`expired` with `outcome_unknown` kept; inbox omits it after the deadline; ack `closed`); `stranded-from-queued-evidence-ignored` (no open lease: evidence and a late report are ignored or `stale_lease`); `stranded-open-lease-evidence-settles` (direct lapse, evidence from the domain → `handed_off`); `stranded-requeue-refused` (`conflict` / `owner_changed`, also with `accept_duplicate`); `requeue-in-domain-allowed`; `stranded-abandon`; `stranded-acked`.
    - **Receive right** (`credential/`): `ceiling-empty-receive-only` (item 2); `reply-to-unexposed-not-found` (a session's `reply_to` naming an unexposed inbound message gets `not_found`, the same as an unknown ID; after exposure it is accepted).
    - **`session.open`** (`message/`): `open-admitted-member` (`active`, `lineage_revision` + 1, no `never_bound` later); `open-admitted-past-deadline` (`not_live`); `open-rebind-busy` (registered Swarm: a `rebind` that may have run → `member_busy`; a never-leased one is superseded); `open-result-too-large` (small `max_frame`: `invalid_params`, the old session, its credentials and the member's intents unchanged, the grant consumed); `archive-done-ends-only-named-current` (after a rebind of the member, the `archive` `done` ends nothing).
    - **Creation** (`swarm/`): `create-operator-revoked-after-consume` (an offline revocation between the grant's consumption and the commit: `unauthenticated`, nothing created, no scope published); `create-approve-summary-authority` (CLI: the summary lists effective grants, pool caps, `spawn_policy` defaults and plan kinds).
    - **Policy** (`policy/`): `split-scope` (delegation from the union of same-name grants at a link, core and extension).
