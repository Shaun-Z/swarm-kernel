# Swarm Kernel Protocol — Specification

- Version: **0.4** (`MAJOR.MINOR`), a draft. It is not stable before 1.0. §15.15 says what may change within 0.4; every other change of the protocol gets a new MINOR and updates the vectors.
- Owner: Kernel Lead. Changes go through a QUESTION or CHALLENGE to the Lead first (see `AGENTS.md`, "Protocol and interfaces").
- This file is the rule. The ADRs hold the decisions and their reasons; `AGENTS.md` says where they are. Where this file and an ADR disagree, that is a defect: an implementer follows this file and reports it to the Lead.
- Layout: `SPEC.md` (this file, the core), `EXT-PASEO.md` (the Paseo migration extension, §15.12), `schema/` (JSON Schema 2020-12, one file per message family), `vectors/` (conformance vectors; see §10).

The keywords MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## Contents

A section keeps its number for ever, so the numbers do not say in which order to read. This does. Who writes a client of one kind reads the first part and the part of that kind.

**Every client**

- §1 Scope
- §14 Swarms that the kernel decides for
- §2 Identifiers
- §3 Framing
- §4 Envelope
- §11 Discovery file
- §5 Handshake and authentication
- §15 Sessions, credentials, ownership and records
- §15.2 Principals and roles
- §6 Error codes
- §14.1 Versions and error data
- §14.13 Error reasons
- §7 Methods
- §7.1 Per-method rules
- §8 Delivery state machine
- §9 Events
- §15.15 Changes within 0.4
- §15.16 What a client tells its user, and what it repeats
- §10 Conformance vectors

**A client of an agent session**

- §15.3 Session credentials
- §12.7 The MCP server of an agent
- §12.8 The commands of an agent
- §12.9 Online operator commands
- §15.7 Ceilings
- §15.9 Consumed, inbox and acknowledgement

**A driver**

- §15.4 Bindings, drivers and session ownership
- §14.2 Swarm authority record, lookup and Driver attachment
- §14.3 Effective membership and member state
- §14.7 Lifecycle intents
- §15.8 Core intents and placement
- §14.15 Member availability
- §14.4 Lineage
- §14.6 Member methods
- §14.11 Capability checks, status, provenance and who sees which messages
- §14.12 Authority separation and fail-closed rules

**An operator and its tools**

- §12 Local administration and the `swarm-kernel` binary
- §12.1 Kernel home and files
- §12.2 Principals and tokens
- §12.3 Commands
- §12.4 Operator passphrase and grants
- §15.5 Creating a Swarm
- §15.6 The policy: pools, contacts and grants
- §14.5 `spawn_policy`
- §14.8 Apply plan, reset and placement
- §15.11 Limits and damaged records
- §15.13 Ledgers
- §12.6 Offline adoption
- §15.17 Several devices

**Only a pointer to another place:** §12.5, §13, §14.9, §14.10, §14.14, §15.1, §15.10, §15.12, §15.14.

## 1. Scope

The protocol covers a single node with local IPC. A kernel carries messages between the members of a Swarm, whatever harness each of them runs in. The protocol defines:

- framing, the envelope, the handshake and authentication, and the error model;
- how a Swarm, its policy and its members come to exist and end;
- message admission, delivery and acknowledgement;
- sessions, the drivers that own them, and pull-only sessions without a driver;
- lifecycle intents, the work that a driver carries out in its harness;
- events and the reads of the state;
- the operator's passphrase and the commands of the `swarm-kernel` binary.

`EXT-PASEO.md` defines an extension for Swarms of the Paseo plugin. A client that does not declare the capability `ext.paseo` (§5) needs nothing from it.

The protocol reserves, without defining:

- network transport;
- delegated credentials;
- multi-node identifiers in use (§15.17);
- Project file services.

## 2. Identifiers

All identifiers are strings on the wire.

| Name | Format | Notes |
|------|--------|-------|
| `node_id` | `node_` + 26 chars Crockford base32 of 128 random bits | Stable across key rotation |
| `project_id`, `swarm_id` | `proj_` / `swarm_` + 26 chars base32 (UUID bits) | Kernel-assigned |
| `member_id` | Team definition member ID, `^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`, case-sensitive. The kernel does not trim whitespace; a client that wants it trimmed does so itself. `role_id`, `team_id` and `thread_id` use the same pattern | Unique within a swarm |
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
   Clients are not required to detect these.
5. Size limits on fields are measured in decoded UTF-8 bytes.

   | Field | Limit (UTF-8 bytes) | Other rules |
   |-------|---------------------|-------------|
   | `body` | 1 – 196,608 | No U+0000 |
   | `summary` | 1 – 480 | No C0/C1 controls (U+0000–U+001F, U+007F–U+009F), so no line breaks |
   | `thread_title` | 1 – 240 | As `summary` |
   | `reason` (driver outcomes) | 1 – 256 | As `summary` |

   A UTF-16 code unit encodes to at most 3 UTF-8 bytes (a surrogate pair is 2 units and 4 bytes). So a client that counts in code units and allows a third of a limit (65,536 for `body`, 160 for `summary`, 80 for `thread_title`) never exceeds it. No string field anywhere may contain U+0000. Trimming is the client's job; the kernel compares bytes as sent.

   The frame limit applies on top of field limits. JSON escaping can expand a control character to 6 bytes, so a `body` within its byte limit can still exceed `max_frame` when encoded. A client MUST check the encoded frame length before sending and fail locally; the kernel treats an oversized `L` as in rule 3. A `body` of at most 65,536 code units encodes to at most 393,216 bytes and always fits.
6. When a frame violates rules 2–4, or its envelope carries no valid request `id`, the kernel closes the connection without writing a response, because no `id` exists to answer. A client treats such a close as `protocol_error` locally.

## 4. Envelope

The envelope is shaped like JSON-RPC 2.0, but the `jsonrpc` member is omitted.

- Request: `{"id": <uint>, "method": <string>, "params": <object>}`
- Response: `{"id": <uint>, "result": <object>}` or `{"id": <uint>, "error": {"code": <string>, "message": <string>, "data"?: <object>}}`
- Event, sent kernel → client only: `{"event": <string>, "params": <object>}`

Rules:

- `id` is unique per connection among the requests in flight.
- `params` and `result` MUST NOT contain credentials, except in `auth` params.
- Unknown members in `params` MUST be rejected (`invalid_params`), except before authentication (§5).
- Envelope violations with a valid `id` (for example a `jsonrpc` member, both or neither of `result` and `error`) get `protocol_error`, then the connection closes.
- A request whose `method` is not defined for the negotiated version is an envelope violation: `protocol_error`, then close. Versions are negotiated, so a conforming client never sends such a method; there is no separate "method not found" code. A defined method that the authenticated role may not call (§7) is an authorization denial: `forbidden`, and the connection stays open.

## 5. Handshake and authentication

The order is mandatory. The client MUST NOT send any credential before step 3.

1. Client → `hello` with params:
   - `versions`: array of `"MAJOR.MINOR"`. A kernel of this version offers exactly `["0.4"]`, here and in its discovery file (§11);
   - `role`: one of `operator`, `driver`, `session` or `observer`;
   - `capabilities`: array;
   - `client_nonce`: 32 random bytes, base64url.
2. Kernel → result:
   - `version`: the selected version;
   - `kernel_instance_id`;
   - `node_id`;
   - `server_nonce`;
   - `capabilities`;
   - `max_frame`: chosen by the kernel alone, within 16384–1048576. The client cannot request a value; a client that cannot accept the chosen value closes the connection;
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
   - The client verifies, in order, before sending anything else:
     1. `kernel_instance_id` equals the one in the discovery file it read;
     2. `version` is in its own `versions`;
     3. `proof` equals its own HMAC, compared in constant time.

   If `versions` does not contain `"0.4"`, the kernel returns the error `unsupported_version` with `data.supported: ["0.4"]` and the `message` `protocol 0.4 required`, and closes the connection. That comes before `auth`, so such a client sends no credential. A client that reads `versions` from the discovery file and finds no version it speaks MUST report "kernel unavailable: protocol version" without connecting.
3. The client verifies `proof`. If verification fails, the client MUST close the connection without sending anything else. If it succeeds, the client sends `auth` with params `{"token": <base64url 32 bytes>}`.
4. The kernel replies with the result `{principal}` or the error `unauthenticated`, then closes on error. When the ledger cannot be read just now, the error is `busy`, the same for every token (§6), and the connection closes too.

Additional rules:

- The handshake MUST complete within a deadline: by default 5,000 ms from accepting the connection to sending the `auth` result. On expiry the kernel closes the connection without a response.
- The kernel caps concurrent unauthenticated connections, by default at 16. It closes connections beyond the cap immediately without reading from them.
- After the login, the kernel can end the connection of an agent that has no work when somebody else needs the place. A client treats that as normal and connects again (§8).
- **Capabilities.** A client declares capabilities in `hello.capabilities`, and the kernel echoes the subset that it accepts. Names that it does not accept for the role, unknown ones included, are ignored and not echoed. A client uses what belongs to a capability only after the echo (§15.15).

  | Capability | Roles | What it is for |
  |---|---|---|
  | `ack`, `occupancy` | driver | Echoed; no rule depends on them |
  | `idempotent_deliver` | driver | §8 |
  | `lifecycle`, `idempotent_lifecycle` | driver | Lifecycle intents (§14.7) |
  | `availability` | driver, operator | Member availability (§14.15) |
  | `ext.paseo` | operator, driver, observer | The extension of `EXT-PASEO.md`, which gives all its rules |

  `consumed` and `withdraw` are reserved names and are not accepted. The role `session` has no capability yet.
- Any method other than `hello` or `auth` before authentication completes is a protocol error. One that the kernel does not know gets the reason `unknown_method` there too (§6).
- The `Delegated` credential form is `auth` params `{"delegated": <string>}` (schema `auth.params`). The kernel rejects it with `unsupported_credential`.
- Every error before authentication completes is followed by closing the connection. Schema violations in `hello` or `auth` params, including credential fields inside `hello`, get `protocol_error` rather than `invalid_params`.

## 6. Error codes

| Code | Meaning |
|------|---------|
| `protocol_error` | Framing or envelope violation; the connection is closed. For a method that the kernel does not know, `data.reason` is `unknown_method`, before login and after it. No other `protocol_error` has `data` |
| `unsupported_version` | No common version; `data.supported` lists the versions the kernel supports |
| `unauthenticated` | Bad or missing credential |
| `unsupported_credential` | A reserved credential form was used |
| `forbidden` | Authorization denied; the message MUST NOT reveal whether the resource exists. Member IDs of the caller's own swarm are not confidential: every member receives the member directory, so `message.send` may answer `not_found` for an unknown `to` and `forbidden` for a member the sender may not message. Grants, other swarms, sessions and messages stay indistinguishable |
| `not_found` | The resource does not exist or is not visible to the caller (indistinguishable) |
| `invalid_params` | Schema violation |
| `conflict` | Idempotency key reused with a different request fingerprint, or a stale expected revision or epoch |
| `busy` | Backpressure, or another process holds the write lock of the ledger, so nothing of the request was stored. One exception: an approval that the request needed can be used up (§12.4 "Consume first"). Also: the kernel could not read who is calling (**Unread caller**, below). `data.retry_after_ms` |
| `stale_lease` | A driver report for a non-current `lease_epoch` |
| `corrupt_store` | Integrity failure detected; the operation is refused |
| `internal` | Unexpected kernel failure; no details are leaked |

**Unread caller.** Before anything of a request begins, the kernel reads who is calling: at `auth`, and again before each request (§12.2, §15.3). This read can fail for a reason that says nothing about the stored data, such as a disk that does not answer for a while.

- **The answer is `busy`,** with the same `retry_after_ms` for every token: a valid one, one of another role, an ended or revoked one, and one that nobody ever had. So it says nothing about the token.
- **Nothing is ended by it.** No approval is consumed, no credential, session or attachment ends, and after `auth` the connection stays open. As soon as the ledger can be read again, the same credential works on the same connection.
- **A client tries again within its usual limits.** When they are used up it reports that the kernel cannot be reached now. It MUST NOT say that its access has ended.
- **What is damaged is not covered** (§15.11): there the answer stays `unauthenticated`. A failure that the kernel cannot tell from damage counts as damage.
- **A read that fails later,** while a method runs, is `internal`.
- The kernel's log names the cause once when it begins and once when it is over.

## 7. Methods

The table names the principals that may call each method, and where its rules are. The schemas are in `schema/`: `<method>.params` and `<method>.result` in the family file. `EXT-PASEO.md` adds the methods of the extension; all of them begin with `paseo.`.

| Method | Caller | Purpose | Schema family | Rules |
|--------|--------|---------|---------------|-------|
| `hello`, `auth` | everyone, before authentication | Handshake and authentication | `handshake.json` | §5 |
| `swarm.create` | operator | Create a Swarm with its policy and, if wanted, its first intents | `policy.json` | §15.5 |
| `swarm.list` | operator, driver, observer | The Swarms in the caller's scopes | `authority.json` | §14.2 |
| `swarm.status` | operator, driver | Members, pools, drivers and what is open | `authority.json` | §14.11 |
| `policy.commit` | operator | Commit a reviewed policy, with an Apply plan if wanted | `policy.json` | §7.1, §14.8, §15.6 |
| `policy.get` | operator | The current policy and its revision; `not_found` if none has been committed | `policy.json` | §7.1 |
| `operation.lookup` | operator, driver | Whether an earlier call was committed, and its result | `authority.json` | §14.2 |
| `driver.attach`, `driver.detach` | driver | Begin and end the attachment to a Swarm | `authority.json`, `driver.json` | §14.2, §15.4 |
| `driver.lease` | driver | Claim messages to hand off. Result: a list of `{delivery_id, lease_epoch, message, recipient}`, where `recipient` is `{member_id, session, binding}` | `driver.json` | §7.1 |
| `driver.report` | driver | Report `{delivery_id, lease_epoch, outcome}`, where `outcome` is `handed_off`, `refused{retryable}` or `uncertain` | `driver.json` | §7.1 |
| `driver.reconcile` | driver | After reconnecting: the evidence per delivery, and the epochs and occupancy of the sessions | `driver.json` | §7.1 |
| `driver.occupancy` | driver | Report per session `running`, `awaiting_permission`, `initializing` or `idle`. It updates the current sessions; entries for stale or unknown sessions are ignored. The result is `{}` | `driver.json` | §7.1, `driver.lease` |
| `driver.availability` | driver | Report that a member cannot take messages for a while | `availability.json` | §14.15 |
| `driver.intents`, `driver.intent_report` | driver | Claim lifecycle work, and report what came of it | `lifecycle.json` | §14.7 |
| `session.bind` | driver (attached, kind declared, with the lease of the intent) | Give a member a new session: `session_id` and `epoch`. It replaces the previous one | `session.json` | §7.1, §15.4 |
| `session.open` | operator | Give a member a pull-only session, without a driver | `session.json` | §15.4 |
| `session.end` | driver; operator for its pull-only sessions | End a session | `session.json` | §15.4 |
| `session.credential.issue`, `session.credential.revoke` | driver, operator | Give out and end the credential with which a session speaks for itself | `credential.json` | §15.3 |
| `session.info` | session | What the session is and may do | `credential.json` | §15.3 |
| `session.members` | session | The members that the session may message now | `credential.json` | §15.3 |
| `message.send` | driver (attesting the session in `from`), session | Admit a message. Result: `message_id`, `state: "admitted"` | `message.json` | §7.1 |
| `message.get`, `message.list` | operator, driver (attesting the session in `viewer`), session | Read the messages visible to the caller, `message.list` in pages | `message.json` | §7.1 |
| `message.inbox`, `message.ack` | session | Read the messages to the own member, and say which were received | `message.json` | §15.9 |
| `delivery.resolve` | operator | Move an `uncertain` delivery to `failed` (abandon) or `queued` (requeue), or end a `queued` one as `expired` (cancel) | `delivery.json` | §7.1, §8 |
| `member.spawn` | driver (attesting the session in `parent`) | Add a generated member, or propose it | `lifecycle.json` | §14.6 |
| `member.approve`, `member.reject` | operator | Decide a proposal | `lifecycle.json` | §14.6 |
| `member.terminate` | driver (scope `one`), operator (scopes `remove`, `stop_all`) | End members with everything below them | `lifecycle.json` | §14.6 |
| `member.reset` | operator | Give a member a new native session with its approved launch | `lifecycle.json` | §14.8 |
| `member.release` | operator | Call a member available again | `availability.json` | §14.15 |
| `lineage.get`, `member.proposals`, `intent.list` | operator, driver | Read the generated members, the proposals and the intents | `lifecycle.json` | §14.6, §14.7 |
| `approval.list` | operator | Page through open proposals and uncertain intents and deliveries | `approval.json` | §7.1 |
| `audit.list` | operator | Page through the events of a Swarm in the audit trail | `audit.json` | §7.1 |
| `credential.list` | operator | Page through the credentials of a Swarm, and whether each works | `credential.json` | §7.1, §12.3 |
| `intent.resolve` | operator | Settle an intent whose outcome is uncertain | `lifecycle.json` | §14.7 |
| `capability.check` | driver (attesting the session in `actor`), session | Ask whether a member's grants allow something | `authority.json` | §14.11 |

### 7.1 Per-method rules

These rules apply to every method:

- A request from a principal not listed for the method gets `forbidden`.
- An operator or driver acts only on swarms in its scopes; other swarms get `not_found`. Scopes belong to the principal and are persisted with it; the kernel evaluates them per request. The `auth` result does not name them: an operator may have any number of Swarms, and one frame has a limit. A client reads them with `swarm.list` (§14.2).
- `swarm.create` names no existing Swarm, so no scope is checked. A new Swarm is added to the scopes of its operator in the same transaction, and the change applies to the caller's current connection.
- A driver may name a session in `from` or `viewer` only if that session was bound through the same driver principal. Any other session gets `not_found`, as if unknown: a driver credential never replaces the identity of the viewer.
- Methods that take `operation_id` are idempotent per (principal, method, `operation_id`). A retry with identical params returns the original result. The same `operation_id` with different params gets `conflict` / `operation_conflict`, for every such method.
- A session reference (`from`, `viewer`, `session`) must name a session bound in that swarm. An unknown session gets `not_found`. A known session whose epoch is not current gets `conflict`.
- Results are sent only after the change they report is durably committed.
- A response never exceeds the negotiated `max_frame`. `message.list` and `driver.lease` return fewer items than asked when the encoded result would not fit, but at least one, and `message.list` then carries `next_cursor`. So that every admitted message can be returned, `message.send` rejects with `invalid_params` a message whose encoding as the single item of a `driver.lease` result would exceed `max_frame`. A stored message can then fail to fit only if `max_frame` was lowered by configuration after its admission: `message.get` answers `internal` for it, `message.list` and `driver.lease` skip it (the delivery stays `queued` and expires at its deadline), and the connection stays open. A skipped item does not count against `max` or `limit`. The FIFO rule is unchanged: while the skipped delivery is `queued`, later messages of the same (sender, recipient) pair stay behind it until it expires or an operator cancels it; other pairs and recipients are unaffected. The same rule covers the policy: `policy.commit` rejects with `invalid_params` a policy whose `policy.get` result, encoded as it would be served, plus 512 bytes reserved for the response envelope, would exceed `max_frame` (the reserve `message.list` and `driver.lease` use). A stored policy can then fail to fit only after `max_frame` was lowered by configuration: `policy.get` answers `internal` with an operational note, the connection stays open, and every other read is unaffected. `swarm.list`, `member.proposals` and `intent.list` follow the same rule as `message.list`: fewer items when the encoded result would not fit, but at least one, and then `next_cursor`. Any other response that would exceed `max_frame` is answered `internal` with an operational note, and the connection stays open. For a method that changes state, `internal` does not mean that nothing was committed: a retry with the same `operation_id` never applies the change twice and returns the stored result once it fits. Until then `operation.lookup` also answers `internal`, never `absent`.

**`policy.commit`**

- The call succeeds only if `expected_revision` equals the current revision (0 when none). Otherwise it gets `conflict`.
- The kernel validates the policy and rejects it with `invalid_params` when any of these hold:
  - `member_id` or `role_id` values are not unique;
  - a member references an unknown role;
  - `orchestrator_member_id` is not a member;
  - a `parent_member_id` is unknown, or the parent links form a cycle.
- `parent_member_id` is present only for generated members that have a recorded parent; the kernel narrows such a member's grants along its ancestor chain. A member without `parent_member_id`, including a generated member whose parent was never recorded, is bounded only by its own Role grants, which the human reviewed at Apply.
- A `team.message` scope entry that names no current member is kept, not rejected. It matches nothing until a member with that ID exists, because scopes may name members that are spawned later.
- `grants` absent and `grants: []` are different: the first means the default rules (§15.6), the second no grant at all.
- `digest` is recorded as provenance and is not recomputed.
- `policy_digest` = `"sha256:"` + hex(SHA-256(JCS(policy))), where JCS is RFC 8785. A client can compute it too. The audit event `policy.committed` names the revision and this digest (§15.11).
- The result `revision` is the previous revision + 1.

**`session.bind`**

- `member_id` must be a member of the current policy or a live generated member; otherwise `not_found` (§14.3).
- The bind issues a new `session_id`, with an `epoch` one higher than the member's previous epoch (1 for the first bind), and revokes the previous epoch.
- Revocation does not change existing deliveries: `queued` deliveries are bound to the recipient member and resolve its current session at lease time; `dispatching` deliveries keep their lease rules.

**`message.send`**

The kernel checks the request in this order and admits it in one transaction:

1. The `from` session is current; its member is the sender.
2. `to` is a member of the current policy or an `active` generated member (§14.3; otherwise `not_found`) and is not the sender (`invalid_params`).
3. The sender may message `to` under the current policy: otherwise `forbidden`.
4. `reply_to`, if present, names a message that already exists and is visible to the sender (§7 read rules): otherwise `not_found`, whatever the reason.
5. Idempotency: the key is (swarm, sender member, `idempotency_key`) within the window in §8.
   - A retry with the same request fingerprint returns the original result with `duplicate: true`, even if the `from` epoch has since changed.
   - A different fingerprint gets `conflict`.
   - The fingerprint is SHA-256 over the canonical form of `to`, `thread_id`, `thread_title`, `reply_to`, `summary`, `tag` and `body`. It is internal and never on the wire.
6. Queue limits: otherwise `busy` with `retry_after_ms`. Limits count non-terminal deliveries (`queued`, `dispatching`, `uncertain`). Defaults, configurable per kernel: 256 per sender member, 256 per recipient member, 4,096 per swarm, 16,384 per kernel; `retry_after_ms` 1,000. The per-swarm limit may be lowered but not raised above 4,096: a configuration above it is refused at start, because other limits rest on it (`EXT-PASEO.md` §14.10).

Admission allocates `origin_seq` and `delivery_id`, sets `expires_at_ms` = admit time + the policy's `expiry_minutes`, and creates the delivery in `queued`, all in one transaction. The answer's `state: "admitted"` says that the message was accepted and committed. It is not a delivery state (§8), and no delivery ever has it.

**`message.get`, `message.list`**

- An operator reads every message of its swarms and MUST NOT send `viewer` (`invalid_params`). A driver MUST send `viewer`.
- A viewer sees exactly the messages its member sent or received. A `reply_to` ID inside a visible message is shown even if the referenced message is not visible.
- `message.get` of any other message gets `not_found`.
- `message.list` returns visible messages in ascending (`origin_node`, `origin_seq`) order, optionally filtered by `thread_id`.
  - `limit` defaults to 50; the maximum is 200.
  - `next_cursor` is present only when more messages exist.
  - A cursor is opaque and valid only for the same params and the same principal, except that `message.inbox` lets `limit` and `max_bytes` change (§15.9). Every paged read follows this rule: `message.list`, `message.inbox`, `swarm.list`, `intent.list`, `member.proposals`, `approval.list`, `audit.list`, `credential.list` and the `swarm.status` member cursor. A cursor issued for other params or to another principal, including one with the same scopes, gets `invalid_params`, the existing invalid-cursor error. A client whose cursor gets it restarts the listing from the first page. The binding is an unkeyed hash over a per-method label, the principal and the params, not a MAC, and it does not cover the position, so a client can construct a cursor with any position for its own principal and params. The kernel treats the position as untrusted input: a malformed one gets `invalid_params`, and scope, visibility and the per-page limits are applied to every row, so a constructed position only moves that caller's own page start or ends its listing early. Clients still treat cursors as opaque.
  - The cursors of `audit.list` and `credential.list` are different in one thing: they cover their position, with a key that the kernel makes for itself and keeps in memory only. A position there is a number that counts the rows of every Swarm, so a client can neither read it nor choose one. A cursor that the client made or changed gets `invalid_params`, and so does every cursor from before a restart of the kernel.

**`approval.list`**

- Params: `swarm_id`, optional `cursor` and `limit` (default 50, maximum 200). The operator must have the Swarm in scope. A foreign Swarm is indistinguishable from an unknown one, and the same authority and damage rules apply as for `member.proposals` and `intent.list`. An intent hidden by extension visibility is also hidden here.
- The result carries `items`, the kernel time `as_of_ms`, and `next_cursor` only when more items follow. This is a paged read: cursor binding and the negotiated frame limit apply as above. Each page contains, in order, pending unexpired proposals by `(created_at_ms, proposal_id)`, uncertain intents by issue order, and uncertain deliveries by admission order, each oldest first. A row that enters a part already passed is seen on the next listing from the start. A cursor whose last record is gone is invalid.
- Items carry typed IDs, member names, and a `decisions` list of `{method, action?, approval, requires_accept_duplicate?}`. A proposal gives its reasons, digest and times; an intent gives its kind and creation time; a delivery gives `admitted_at_ms` and its expiry, because the ledger does not record when the delivery became uncertain. No item includes a message body, native handle or launch material.
- Decisions are hints: the method checks again whether each action is allowed and whether it has the required approval. `member.approve` requires approval; `member.reject` does not. A retry or requeue that needs `accept_duplicate` says so. Clients must accept new result fields, item kinds, methods and actions; show unknown kinds or decisions as unknown and continue. Never act on an unknown decision.

**`audit.list`**

- Params: `swarm_id`, optional `cursor` and `limit` (default 50, maximum 200). The operator must have the Swarm in scope; that is checked first, and a foreign Swarm is indistinguishable from an unknown one. When damage gives the Swarm to two live operators (§12.2), both get `corrupt_store`. No authority is asked for: a Swarm for which the kernel does not decide has a trail too. No approval is needed.
- The result carries `as_of_ms`, `entries`, the newest first, and `next_cursor` only when older ones follow. An entry has `at_ms`, `kind`, `actor` (the ID of a principal, `kernel` or `local:cli`) and `detail`, and a `delivery_id` when the event is about a delivery. Each page is read from one commit. Events that are written later are at the top of the next listing and move nothing in this one.
- **Whoever has the Swarm now sees all its events**, also those from before they had it, such as before an adoption (§12.6). So whoever acts in a Swarm is visible to its operator: the IDs of operators, drivers, observers, sessions and credentials that did something there, and when.
- No answer says that events of other Swarms exist, or of none, or how many: an entry has no number. Those without a Swarm, and those that do not say readably whose they are, are only in the offline `audit show` (§12.3).
- `detail` is for people. Its form is not promised, and no client acts by it. It ends after at most 2,048 bytes, at the boundary of a character, and only the text up to there, with the character that the cut divides, is checked for damage; `detail_truncated` is then true, and the offline `audit show` shows the whole text. It holds digests and IDs, and never a token or the hash of one. The list of kinds grows; a client shows one that it does not know.
- A field that cannot be read is left out, and `damaged` names it. What is stored there is never shown, because it could be anything, also a token. A page has at least one entry, and as many as `limit` and `max_frame` allow.

**`credential.list`**

- Params: `swarm_id`, optional `all` (default false), `cursor` and `limit` (default 50, maximum 200). Scope, authority and approval are as for `audit.list`.
- The result carries `as_of_ms`, `credentials`, and `next_cursor` only when more follow. An entry has the fields of `credential show` and its rules for damage (§12.3), and one more: `ceiling_omitted` is true when the ceiling is longer than 8,192 bytes of JSON. Then `ceiling` is absent, without being damaged; `credential show` shows it whole. Never a token, or the hash of one.
- Without `all` it shows the credentials that are stored as `live`, except those whose time had passed at `as_of_ms`; one whose time cannot be read is shown. With `all` it also shows those that are stored as anything else. So one whose `state` cannot be read is there only with `all`. `usable` says whether a login with the credential, and the first request after it, would succeed now.
- The order is not promised. Each page is read from one commit. The pages neither repeat nor skip an entry that stays in the list asked for, whatever happens to others in between, also when the last one of a page is deleted. One that ends between two pages is there once with `all`. One that is issued meanwhile can be on a later page.
- A credential that does not say readably whose it is, or has no state at all (`NULL`), is only in the offline `credential show`. The next start marks the Swarm of such a credential when it can name it (§15.11).

**`driver.lease`**

- Returns up to `max` deliveries (default 16) that are all of the following:
  - `queued`;
  - the head of their (sender member, recipient member) FIFO;
  - addressed to a recipient member with a current session bound through this driver;
  - within the cap of the recipient's pool, given the reported occupancy.
- Concurrency. A pool absent from `concurrency.pools`, and a member without a pool, is uncapped (§15.6). A pool's occupied count is the number of its current sessions that are reported `running`, `awaiting_permission` or `initializing`, or that hold a `dispatching` delivery. A delivery to a recipient whose current session the driver last reported `running` or `awaiting_permission` needs no extra slot, because the harness queues it into that run. Any other recipient needs its pool's occupied count to be below the cap, and counts itself in that count if it is occupied. That includes a recipient that is `initializing`, or occupied only by a `dispatching` hold or by the `running` a `handed_off` report sets, as well as an `idle` one: being occupied alone does not let a recipient past the cap.
  - A session that holds a `dispatching` delivery is occupied whatever occupancy the driver reports for it: an `idle` report does not free the slot while the outcome of the handoff is open.
  - A `handed_off` report sets the recipient session's occupancy to `running` until the driver's next occupancy report for that session, so the slot stays taken between the handoff and the first report of the run. After reporting `handed_off`, a driver MUST NOT report that session `idle` from an observation made before the handoff.
  - Any other exit from `dispatching` (refusal, lapse, reconcile) releases the delivery's hold; the reported occupancy applies again.
- Fairness: within one recipient, heads of different sender FIFOs are leased round-robin across senders, so one sender cannot starve the others. Precisely: among the eligible sender heads for one recipient, the kernel picks the sender it leased to that recipient least recently (a sender never leased to counts as least recent), breaking ties by the head that is earliest in local admission order. The service order is kept per (recipient member) and survives restarts.
- Local admission order is the order in which this kernel committed admissions: a total order across swarms that equals `origin_seq` order within one (swarm, origin node). The store persists it.
- Selection order: the kernel selects one delivery at a time until `max` is reached or nothing is eligible. Each recipient's candidate is its round-robin choice; among the candidates of all recipients, the earliest in local admission order is selected. A recipient whose candidate is blocked by the concurrency cap is skipped and does not block others. Eligibility, occupancy and the round-robin order are re-evaluated after each selection. The result lists deliveries in selection order.
- A sender is bounded by the per-sender queue limit (`message.send` rule 6) and by this fairness rule. There is no limit on the rate of admissions, and only a configured retention period (§8) bounds the stored messages.
- At lease time the kernel re-checks that the sender may still message the recipient under the current policy. The check is at member level: sender and recipient are members of the current policy, the sender's grants allow the recipient, and a generated sender's ancestor chain is still active. It does not require the admitting session epoch to be current, or the sender to have a current session: identity and FIFO are scoped to members so that a session reset does not drop admitted messages. While the sender's current session, or one above it, is only suspended (§15.4), its messages wait `queued`: they are neither leased nor settled by this check. A denial applies authorization loss (§8): `expired`, or `uncertain` when `outcome_unknown` is set.
- A `queued` delivery whose deadline has been reached (now ≥ `expires_at_ms`, with the time of the request) is not eligible. This comes before the check of its authorization: the lease leaves such a delivery as it is, and the next timer pass settles it by its deadline (§8). Until then it stays the head of its sender's FIFO, so later messages of that pair wait; other senders are not affected. The kernel MUST start a timer pass no later than 1 second after the end of the previous one, or directly after the request it is working on when that ends later. A pass works in parts, and other requests run between them. What is over when the pass begins is for this pass, and what ends later is for the next one. A pass settles at most 256 deliveries whose deadline was reached: the first 64 of each Swarm, the Swarms in turn, and then more of each while there is room. When some are left, the next pass starts directly and begins with the Swarm that comes next. The same limit holds for the delivery leases that are over, for the waits that end (§14.15) and for the intent leases that are over (§14.7), each kind on its own. What a pass has left of the leases it also leaves with their deadlines: at the same instant the lease ends first. The timer also records the end of a credential, closes its idle connection and lapses the leases of a revoked driver. That comes a limited time after the end, but a request with that credential is refused at once (§12.2, §15.3). So a lease finds a delivery in this condition only when its deadline was reached, or it came back to the queue, after the last pass looked for it, or when more than 256 were due. A failed write makes the wait longer too: the next pass tries again. A delivery in `dispatching` is not affected; its deadline makes it `uncertain` (§8).
- Each returned delivery moves to `dispatching` with `lease_epoch` one higher than before, in the same transaction, before the response is sent.
- The kernel records the leasing driver and whether it had declared `idempotent_deliver` with each lease. That recorded capability governs every later transition of that lease: the lapse rule, also after a restart of the kernel (§14.2), and whether a retryable refusal clears `outcome_unknown`. A driver that reconnects with different capabilities does not change the rules for leases it already holds.
- `lease_ttl_ms` defaults to 120,000 (monotonic, in-process). A lease that lapses without a report is handled like an unknown outcome:
  - if the driver declared `idempotent_deliver`, the delivery returns to `queued` with `outcome_unknown = true` and the same `delivery_id`;
  - otherwise it becomes `uncertain`.
- A `delivery.available` event tells drivers when to call `driver.lease`; drivers MUST NOT poll faster than once per second without an event.

**`driver.report`**

- Accepted only from the driver that holds or last held the lease, for the delivery's current `lease_epoch`, while the delivery is `dispatching` or is `uncertain` because that lease lapsed. A report for any other epoch, or for a delivery that has returned to `queued`, gets `stale_lease`. A report for a delivery never leased to the caller gets `not_found`. Checks apply in this order: `not_found`, then `stale_lease`, then the terminal rule.
- A lease closes when the delivery enters `queued` from any state (from `dispatching`, or by an Operator requeue from `uncertain`), or when a new lease is issued. A `queued` delivery never has an open lease. A report for a closed lease gets `stale_lease`, even if the delivery has since become `uncertain` through `queued` (deadline or lost authorization). Only a direct `dispatching` → `uncertain` lapse keeps the lease open for late reports; after an Operator requeue, the Operator has already accepted a possible duplicate, so a late report on the old lease is not applied.
- Terminal rule: a report whose outcome matches the current terminal state (`handed_off` for `handed_off`; `refused` with `retryable: false` for `failed`) returns that state unchanged, whatever produced the state (report, reconcile or operator). Outcomes are compared by kind and `retryable`; `reason` is free text and is not compared. Any other report on a terminal delivery gets `conflict`, and the kernel writes an audit event recording it (for example a `handed_off` report after an operator abandon is evidence of a possible delivery).
- Outcomes from `dispatching`:
  - `handed_off` → `handed_off`;
  - `refused` with `retryable: true` → `queued`. `outcome_unknown` is cleared only if the reporting driver declared `idempotent_deliver`: then the harness deduplicates by `delivery_id`, so a definite refusal also shows that no earlier attempt was accepted. Otherwise an earlier lease may already have been handed off, and the flag keeps its value;
  - `refused` with `retryable: false` → `failed`;
  - `uncertain` → the lapse rule of `driver.lease`.
- Outcomes from `uncertain` (late report for the lapsed lease): `handed_off` → `handed_off`; `refused` with `retryable: false` → `failed`; anything else leaves it `uncertain`.
- The result is the new state with both marks (§15.16). After a restart of the kernel no report settles a lease from before it: it gets `conflict` / `epoch_advanced` (§14.2), and only `driver.reconcile` brings late evidence for that lease.
- The report speaks about the handoff only. A turn that fails after `handed_off` changes no delivery; the Driver reports it with `driver.availability` (§14.15).

**`driver.reconcile`**

Sent after (re)connecting. For each delivery whose `lease_epoch` is current and whose lease is open (§7.1 lease rules); entries for a closed lease are ignored, like entries for an older epoch:

| Evidence | From `dispatching` | From `uncertain` |
|----------|--------------------|------------------|
| `handed_off` | `handed_off` | `handed_off` |
| `refused` | `failed` | `failed` |
| `not_attempted` | `queued`, `outcome_unknown` unchanged (the evidence covers only the current lease) | Stays `uncertain` (§8 allows only `handed_off` or `failed`) |
| `unknown` | No change; the lease keeps its TTL | No change |

The evidence of one call, about deliveries and about intents (§14.7), is stored in one transaction. A call that gets an error has stored none of it. Only when the commit itself fails can everything be stored all the same. So the driver may send the same call again after every error: it gets the whole answer, or, when everything was stored already, an answer that names no delivery. When the kernel fails to read what an entry names, it does not ignore the entry: the whole call gets an error.

`refused` is allowed only when the driver holds a durable record that the harness definitely and non-retryably refused this lease's handoff. `not_attempted` is allowed only when the driver holds a durable record, written before any handoff call for this lease, showing that it never called the harness. The harness merely lacking the delivery is **not** `not_attempted`: an absent native queue row after a handoff is inconclusive, because the harness may already have consumed and dropped it. The driver MUST report `unknown` in that case. Other entries are ignored. `resolved` in the result has each delivery that the call changed: its state then, with both marks (§15.16). A call whose answer would not fit `max_frame` gets `invalid_params` and changes nothing. That can happen only when the call itself takes more than three quarters of `max_frame`; the driver then sends fewer deliveries in one call, and the session entries with the last of these calls, because an `idle` closes a probe only after its delivery has left `dispatching` (§14.15). Session entries update occupancy. Reported sessions whose epoch is not current are returned in `stale_sessions`. The list says only that the kernel took nothing from these entries: the epoch is not current, this connection may not act on the Swarm (§15.4), or the Swarm is damaged and not served (§15.11). It is no instruction: a driver MUST NOT end, archive or reset a native session because it is listed. Only an intent (§14.7) asks for that, and the session may be served again after a repair or a new attach.

**`delivery.resolve`** (bound facts in §12.4)

- `abandon` and `requeue` only for a delivery in `uncertain`, and `cancel` only for one in `queued`; any other state gets `conflict` and changes nothing. So a driver that leases the message first wins, and the operator sees it.
- `abandon` → `failed`.
- `cancel` → `expired`, with `outcome_unknown` as it was. It asks no policy, so it reaches every message that waits. It only takes something away, so it needs no approval (§12.4).
- `requeue` → `queued`, with `outcome_unknown` kept `true`. When the last driver that leased the delivery did not declare `idempotent_deliver`, the request MUST carry `accept_duplicate: true`, or it gets `conflict`.
  - The sender must pass the check that the next lease makes (above), because that lease would only settle the message again. Otherwise the call changes nothing and gets `forbidden` with the right that the sender lacks (`not_granted`, `invalid_chain`), or with `not_live` when it is no member. §15.9 is checked first: a delivery whose sender or recipient ended gets `conflict` / `owner_changed`. `operator approve` refuses a requeue that would get one of these before it asks for the passphrase, says why, and names `abandon`.
  - A sender that has no session, that was reset or whose session is only suspended passes.
- The result is the `state` after the action with both marks (§15.16). `outcome_unknown: true` is there after every `abandon` and every `requeue`, and after a `cancel` of a message that waited again after a lease that may have delivered it.
- Every action writes an audit event naming the operator. `accept_duplicate` with another action than `requeue` gets `invalid_params`.

**Events**

- `delivery.available` goes to every authenticated driver whose swarms gained leasable work. That includes the next message of a pair when the one before it leaves `queued` without a lease (it expired, an operator canceled it, or its check failed): the kernel then sends it at the next timer pass, to the recipient's driver, when a message to that member still waits. At most one is sent per driver per 100 ms.
- `message.state` goes to operator connections scoped to the swarm and to the driver that attested the sender. A message sent with a session credential (§15.3) has no such driver: its events go to operators only, at every state change, never to the driver that owns the sender's session, the issuer or the recipient's driver. It is emitted after every committed state change, on a best-effort basis (§9).

## 8. Delivery state machine

A delivery is created as `queued`, in the transaction that admits its message (§7.1).

| State | Meaning | Over |
|-------|---------|------|
| `queued` | Waits for a lease, or to be pulled by the recipient | no |
| `dispatching` | A driver has it under an open lease | no |
| `uncertain` | It may have been handed off, and nobody can say so yet | no |
| `handed_off` | The harness accepted the prompt. That does not say that a model has read it | yes, except that the recipient can still acknowledge it |
| `consumed` | A session of the recipient acknowledged the message (§15.9) | yes |
| `failed` | The harness refused it for good, or an operator abandoned it | yes |
| `expired` | It waited until its deadline, lost its authorization, was canceled, or was ended after a token had been stolen (`--leaked`). Nothing sends it any more. With `outcome_unknown` it may have been handed off before | yes |

Each delivery carries a persisted flag `outcome_unknown`: an earlier lease may have handed it off. These are all transitions. Any other one MUST be refused, and recorded as an internal error if the kernel itself attempted it.

| From | What happens | To | `outcome_unknown` |
|------|--------------|----|-------------------|
| `queued` | `driver.lease` (§7.1) | `dispatching` | kept |
| `queued` | The deadline, or lost authorization (below); the flag is not set | `expired` | not set |
| `queued` | The deadline, or lost authorization (below); the flag is set | `uncertain` | set |
| `queued` | It is found outside its deduplication domain (§15.9 "Stranded"); only with the flag set | `uncertain`, stranded | set |
| `queued` | An operator cancels it (§7.1) | `expired` | kept |
| `dispatching` | Report or evidence `handed_off` | `handed_off` | kept |
| `dispatching` | Report `refused` with `retryable: true` | `queued` | cleared if the leasing driver declared `idempotent_deliver`, else kept |
| `dispatching` | Report `refused` with `retryable: false`, or evidence `refused` | `failed` | kept |
| `dispatching` | Report `uncertain`, or the lease lapses; the leasing driver declared `idempotent_deliver` | `queued` | set |
| `dispatching` | Report `uncertain`, or the lease lapses; it did not | `uncertain` | set |
| `dispatching` | Evidence `not_attempted` | `queued` | kept |
| `dispatching` | The deadline, or the authorization-loss rule (below) | `uncertain` | set |
| `uncertain` | A late report for the lapsed lease, or evidence: `handed_off` | `handed_off` | kept |
| `uncertain` | A late report `refused` with `retryable: false`, or evidence `refused` | `failed` | kept |
| `uncertain` | An operator abandons it | `failed` | kept |
| `uncertain` | An operator requeues it. Not when it is stranded (§15.9). When the last leasing driver did not declare `idempotent_deliver`, the request MUST carry `accept_duplicate: true`, and the kernel MUST write an audit event | `queued` | set |
| `uncertain`, stranded | Its deadline (§15.9) | `expired` | kept |
| `queued`, `dispatching`, `handed_off`, `uncertain` | The recipient's `message.ack` (§15.9) | `consumed` | kept |
| `queued` | `principal rotate --leaked` or `principal revoke --leaked` ends what the holder of a stolen token left (§12.2) | `expired` | kept |
| `dispatching`, `uncertain` | `principal rotate --leaked` or `principal revoke --leaked` ends what the holder of a stolen token left (§12.2). A driver may have handed the message over | `expired` | set |

- **A bound delivery that leaves `dispatching`** for `queued` with the flag set is `uncertain` and stranded instead when it is outside its deduplication domain at that moment (§15.9).
- **The authorization-loss rule.** A `queued` delivery that has lost its authorization, or that the kernel settles because its sender or recipient ended (§14.6), becomes `expired`, or `uncertain` when the flag is set. A `dispatching` one that the kernel settles this way becomes `uncertain`, whatever its driver declared. `uncertain` stays. What is `uncertain` after the end of its sender is also stranded (§15.9). The kernel never takes `queued` to `failed`. A sender that is only suspended has not lost its authorization: the delivery waits (§15.4).
- **`expired` with the flag set.** Without the flag, `expired` says that the message was never handed off. So a `queued` delivery with the flag never expires by its deadline or by lost authorization. The table has three exceptions, in which `expired` can have the flag set:
  - A canceled message keeps the flag that it had.
  - A stranded delivery at its deadline keeps it too. It always has it.
  - A message that `--leaked` ends keeps it from `queued`, and gets it from `dispatching` and `uncertain`. As `uncertain` it would be shown in the inbox and could be requeued.
  So whoever wants to send an `expired` message again looks at `outcome_unknown` first.
- **Why only an idempotent driver clears the flag.** Its harness recognises a repeated `delivery_id`, so its refusal shows that no earlier attempt was accepted. A refusal from another driver says nothing about an earlier lease.
- The lease and reconcile rules are in §7.1, and what a restart of the kernel does to a lease is in §14.2 "Revocation".


Defaults (configurable per kernel home):

| Setting | Default | Rule |
|---------|---------|------|
| Idempotency window | 7 days | MUST be at least the longest `expiry_minutes` a policy may set (10,080 minutes, the schema maximum). A key is remembered for the window, measured from admission in wall-clock time |
| Lease TTL | 120,000 ms | See §7.1 `driver.lease` |
| Handshake deadline | 5,000 ms | See §5 |
| Unauthenticated connection cap | 16 | See §5 |
| In-flight requests per connection | 64 | A request that would exceed it gets `busy` with `retry_after_ms`; the connection stays open |
| Authenticated connection cap | 64 | A connection that would exceed it is closed right after its `auth` succeeds, with `busy` as the `auth` error |
| Kernel request queue | 1,024 | Places for authenticated requests other than observers, whose 256 places are separate. Requests left by closed connections can keep the total above this limit until they run. A request that would exceed it gets `busy` with `retry_after_ms`; the connection stays open. An unauthenticated connection may have one request queued or executing at a time; a second one closes it |
| Outbound queue per connection | 4 MiB of encoded frames | An event that would exceed it is dropped (events are best-effort, §9). A response that would exceed it closes the connection: the client is not reading. Never less than 2 × `max_frame` |
| Write stall limit | 30,000 ms | A client that takes none of the bytes that wait for it for this long is closed. The time starts again whenever the operating system takes more bytes from the kernel. For that the client may first have to empty most of the socket's buffer, so one that reads very slowly can be closed too. Any other slow client stays connected as long as its answers fit in the outbound queue |
| Close deadline | 5,000 ms | What a connection may still receive of the answers that were queued when the kernel closed it. After that they are dropped |
| Answers for closed connections | 64 MiB together | What waits for clients whose connection is closed. When there is more, the connection that closed last gets only what its client takes at once |
| Drain deadline at shutdown | 5,000 ms | See §12.1 |
| Ledger retention | Unlimited (no pruning) | When set to N days, see the retention rules below |

**Whose turn it is.** The kernel runs one request at a time. The requests of one connection run in the order in which they came; between connections the order of arrival does not count. One exception: a method whose answer or effect settles what became of earlier requests of the same principal runs behind all requests of that principal that the kernel had read before it, on whatever connection. Later ones do not hold it up. These methods are `driver.attach`, `operation.lookup`, and `session.credential.revoke` with `session`. So a `driver.report` finds its lease also when the driver has already logged in again, before the kernel has seen the end of the old connection, nothing that a look-up calls `absent` is carried out afterwards, and no credential of the session that the same principal had asked for before comes to life after the revocation. What another principal has asked for is not covered. A session that has ended gets no credential any more (§15.4). What the kernel has not read yet is not covered (§14.2). Everybody who waits gets the same time: first the principals among each other, with all session credentials of a Swarm together as one of them, then the members of that Swarm, then the connections of one principal or member. So more connections, more credentials or more requests give nobody more time. What an observer asks runs when nobody else waits (`EXT-PASEO.md` §13.7).

**Operator stop turns.** A well-formed operator `member.terminate` with scope `remove` or `stop_all` can go first when it is at the head of its connection, including any earlier work that is parked. Among ready stops, the operator who least recently had a stop turn goes first. Operators with no recorded stop turn go first, and ties go to the earlier request, with each operator's connections ordered as usual. Each stop attempt, including a refused or newly parked one, sets the ordinary time owed to its own charged time. The next stop waits for that much eligible ordinary work unless none can run. Only ordinary requests that run pay down the debt, and both charges count at least 1 µs. A parked stop that becomes ready returns to this choice with its original arrival order. Authorization and observer scheduling stay as above.

**Which request finds a place.** Under the in-flight limit and the size of the queue there are these limits. A request beyond one of them gets `busy` with `retry_after_ms`, and the connection stays open. The kernel decides that when the request arrives. So nothing is stored, and no approval is used up.

- Each authenticated connection has 8 places of its own, whatever others do. All other places are shared, and one principal has at most a quarter of them. All session credentials of a Swarm together count as one principal here too.
- A request keeps its place until it has run, also when it has to wait for something else, and also when its connection is closed. All that a closed connection left counts as shared. When no shared place is available to the payer, an open connection cannot use its own places while a closed connection of the same principal, or of the same member of a Swarm, still has requests waiting. For an agent, this follows the member across all its credentials. So a client that connects, sends and closes again and again does not fill the queue.
- The requests that wait on one connection have at most 4 MiB together. A single one always fits.
- Of the `message.send` requests of one driver, at most 8 for one session, 32 for one Swarm and 48 together wait at a time. The rest of its places is for its own work, such as `driver.report`.
- The requests of observers have their own share (`EXT-PASEO.md` §13.7).

**Which connection finds a place.** These limits hold beside the authenticated connection cap. Whoever finds no place gets `busy` as the `auth` error.

- An operator has at most 8 connections. The last 4 places under the cap are only for operators with fewer than 3 connections, so an operator can log in whatever agents, drivers and observers do.
- A driver has at most 8 connections. One with an attachment does not count.
- Observers and session credentials have at most 4 each, and all session credentials together the cap minus 16 (§15.3).
- Up to 8 places, and at most half of those that agents can have, stay free for the first agent of each Swarm under the authority of `kernel` that has no agent connected.

**An agent without work can lose its connection.** When an agent finds no place, the kernel closes a connection of another agent for it. It does the same for an operator or a driver as long as more than 8 agents are connected. It closes only a connection without work: no request waits or runs, no answer is on its way, and no part of a frame has arrived. Its login or its last answer other than `busy` was at least one second ago. The kernel does not wait for that second when the connection has had an accepted request, and its Swarm, or its member when both are of the same Swarm, has at least two connections more than the one that wants the place. It takes the connection from the Swarm with the most connections, there from the member with the most, and there the one that has rested longest.

This end comes without a message, and a frame that the client sends at the same moment is not carried out. **A client MUST treat the end of a connection without work as normal:** it connects again when it needs the kernel, and tells nobody that its access has ended. Only a refused `auth` says that.

These numbers are for the default limits. With another cap a sixteenth of it, at least 1, is kept for operators. The kernel refuses to start with a cap below 3, because an operator and a driver could not be connected at the same time. The kernel also refuses to start when `request_queue` is less than twice `authenticated_connections`. With another queue the 8 own places become at most half of its share for each connection.

**A closed connection.** Whatever the reason, from the moment the kernel closes a connection it reads no further request from it, and its place under the connection caps is free at once, also when the client reads nothing. Requests it read before are carried out, and answers that are ready only then are lost. The Driver attachments of the connection end behind these requests (§14.2), so a `driver.report` that came before the close still finds its lease. A connection that has not authenticated has the handshake deadline as its limit: the kernel serves it one request at a time and its answers are short. Other connections and the shutdown (§12.1) never wait for a client that does not read.

By default nothing removes a message. A configured retention period removes messages with their delivery and idempotency rows. Nothing bounds the audit log, the stored results of operations and the ended sessions, whatever is configured. The ended sessions and the used IDs (§14.3) make no request slower, however many there are, with two exceptions: a request that gives a new ID reads all used IDs once, and a `policy.commit` that gives a used ID again reads the records of the whole Swarm, its past sessions included (§14.8).

Retention rules, when a retention period is configured:

- A message is pruned, together with its delivery row and its idempotency row, only when both hold: its delivery reached a terminal state more than N days ago, and it was admitted longer ago than the idempotency window. The effective retention is therefore never shorter than the idempotency window, and a duplicate retry never returns the IDs of a pruned message. A message with a non-terminal delivery is never pruned.
- Sequence counters and local admission order are never pruned: a pruned `origin_seq` is never reused.
- A pruned message is indistinguishable from one that never existed or is not visible: `message.get` and a `reply_to` naming it get `not_found`.
- The audit log is append-only. Retention never deletes or rewrites audit events, including those about pruned messages; audit events hold identifiers, states, principals and times, never message content. Each pruning pass that removes at least one message adds one audit event with the count and the `origin_seq` range per (swarm, origin node); a pass that removes nothing writes nothing.
- A pruning pass is bounded (default at most 1,000 messages per pass) so that it cannot stall timers; the remainder is pruned by later passes.

**Audit.** Every audit event names its actor: who caused what it records. The actor has one of four forms:

- the ID of the principal of the connection (`op_…`, `drv_…`, `obs_…`);
- the ID of the session credential (`cred_…`), when a session makes the call;
- `local:cli` for an offline command (§12). From the moment such a command has verified the secret of an operator, that operator is the actor;
- `kernel` for what the kernel does by itself (its start, its timers and its retention), and for what a call only finds.

**An event names the caller only if this call caused it.** All that follows from a call is caused by it: when an operator terminates a member, the events for its session and its messages name the operator, and when a driver attaches again or detaches, the lapse of the leases that this ends (§14.2) names the driver. What had ended before the call names `kernel`, also when the detail gives the reason:

- a time that ran out: `credential.expired`, `delivery.deadline`, `intent.expired`, `member.proposal_expired`. Such a time counts from when the kernel records it. A call that ends the thing before that, for another reason, is the cause. An expired credential is the exception: it always gets `credential.expired`, unless its own record cannot be read. When its session is revoked, such a credential gets `credential.revoked` with the caller, expired or not;
- `delivery.authorization_lost`: the authorization of a waiting message was lost before;
- `delivery.lapsed` and `intent.lapsed` of a lease that ran out, or whose attachment was gone before, for example with an earlier kernel;
- `delivery.stranded` `after lease`: `driver.lease` meets a delivery whose recipient got another session before;
- `intent.superseded` with the reason `binding_in_use` (another session already used the native object) or `member_has_session` (the member already had a session);
- `member.proposal_superseded` of a member that was `admitted another way` before;
- what the kernel cleans up by itself: `operator.passphrase.nobodys_deleted` inside an offline command (§12.4), and `operator.grant.purged`, the grants of an earlier kernel that a start deletes.

One transaction can hold events of both. An event of a Swarm names no session, member or ID of another Swarm. An event of a credential names its member only when that is the member of the credential's session or, if the session is lost, an ID that the Swarm has used. Otherwise it says `unreadable`.

`kernel` and `local:cli` mean the node that holds the log. An export of the log names that node, so that logs of several nodes can be read together.

The actor is a record. The kernel decides nothing on it, and an actor that cannot be read stops neither a call nor the start. The one exception is `swarm adopt` (§12.6), which asks the log who got the Swarm last.

## 9. Events

| Event | Recipient | Params |
|-------|-----------|--------|
| `delivery.available` | driver | Hint that `driver.lease` has work; carries no message data (§7.1) |
| `lifecycle.available` | driver | Hint that `driver.intents` has work (§14.7) |
| `inbox.available` | session | Hint that `message.inbox` may have more (§15.9) |
| `message.state` | operator, the driver that attested the sender (none for a message sent with a session credential, §7.1) | `{message_id, delivery_id, state, outcome_unknown, stranded?, withdrawn?, exposed?}` (schema `events.json`) |

Events are hints, not a reliable channel. The kernel emits them only after the change is committed, never before, but an event can be lost: the connection may drop, or the kernel may fail between the commit and the send. There is no event replay. The ledger is the source of truth: a client that needs the current state reads it (`message.get`, `message.list`, `driver.lease`, `driver.reconcile`), and MUST do so after (re)connecting. A driver MUST also poll `driver.lease` periodically instead of relying on `delivery.available`.

## 10. Conformance vectors

Each vector is one JSON file under `vectors/<area>/`. It contains:

- `id`;
- `spec_section`;
- `applies_to`: `kernel`, `client` or `both`;
- `description`;
- `input`: a frame byte sequence as hex, or a sequence of frames, or a sequence of operations;
- `expected`: frames, error codes and the final state.

Vectors are owned by the verifier and derived from this specification and the threat model. Implementations MUST NOT edit vectors to make them pass. What they have to cover is listed in `docs/vectors-needed.md`.

## 11. Discovery file

The discovery file is node-local operational data, not part of the wire protocol: it tells a local client where the kernel of one kernel home listens and holds the secret for the hello proof (§5). Paths may appear here because the file never leaves the node. Schema: `schema/discovery.json`.

- Location: `<kernel home>/discovery.json`.
- Permissions: owner-only (Unix 0600 in a 0700 kernel home; on Windows an ACL granting only the owner SID). A client MUST refuse a file that grants group or other access or is owned by another user, and MUST refuse a file larger than 4096 bytes.
- Client checks on Unix, all before reading the contents; any failure is "kernel unavailable":
  1. `lstat` the kernel home: it MUST be a directory (not a symlink), owned by the effective UID, with `mode & 0o077 == 0`. Ancestors of the kernel home are not checked.
  2. Open `discovery.json` with `O_NOFOLLOW` (a symlink is refused), then `fstat` the opened descriptor: a regular file, owned by the effective UID, `mode & 0o077 == 0`, size at most 4096 bytes. Read at most 4097 bytes from that descriptor, so a file that grows after `fstat` is still refused.
  The kernel applies the same ownership and mode rules to its kernel home at start-up and refuses to start otherwise.
- Lifecycle: the kernel writes it atomically (temporary file in the same directory, then rename) after it is listening, and removes it on clean shutdown. `discovery_secret` and `kernel_instance_id` change at every start.
- Contents:

  ```json
  {
    "format": 1,
    "versions": ["0.4"],
    "endpoint": { "transport": "unix", "path": "/run/user/1000/swarm-kernel-3f9c2a1b.sock" },
    "kernel_instance_id": "inst_…",
    "pid": 4242,
    "discovery_secret": "<base64url, 32 bytes>"
  }
  ```

  - `format` is the file format version, independent of the protocol version. A client MUST treat an unknown `format` or any unknown member as "kernel unavailable" and connect to nothing.
  - `endpoint` is a tagged union. `unix` carries an absolute `path`. `named_pipe` (Windows, reserved until the platform crate exists) carries `name`, a pipe name of the form `\\.\pipe\…`. Neither may contain C0 or C1 control characters, including NUL. Network transports never appear here: a client reaches only the kernel of its own machine.
  - `pid` is informational only (diagnostics and stale-file hints). Liveness and identity come from connecting and verifying the hello proof, never from the PID, because PIDs are reused.
- A missing file, a refused connection or a missing endpoint is "kernel unavailable". A proof that does not verify means the file is stale or foreign: the client sends nothing further (§5).
- Clients MUST NOT log `discovery_secret`.

## 12. Local administration and the `swarm-kernel` binary

This section is node-local and not part of the wire protocol. It defines how principals and tokens come to exist, and the command-line contract that tests and clients rely on. Authority for every command here is OS access to the kernel home: whoever can write the kernel home is the kernel's owner. This is called **R1** below.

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
- Principals are created, rotated and revoked only through the commands in §12.3. No wire method manages principals.
- A driver principal is created under exactly one operator principal, which must not be revoked, and starts with that operator's current scopes. When an operator creates a Swarm (§15.5), the Swarm is added to the scopes of the operator and of every non-revoked driver and observer created under it, in the same transaction.
- **A driver or an observer acts only under a live operator.** Its operator's record must exist, be an operator's and not be revoked. The kernel checks this wherever it checks the principal itself: at `auth`, at every request, inside every write, before every event and for every credential the principal issued (§15.3). When it does not hold, the answer is `unauthenticated` and the connection closes. No kernel leaves such a record, so this is damage: nothing is marked as ended, and after a repair the token and the credentials work again. `principal list` and `principal revoke` on that principal go on working.
- Rotation keeps the kind, the operator link and the scopes, and replaces the token hash and raises the credential epoch in one transaction. The old token stops working at once. A revoked principal cannot be rotated. Rotating an operator does not rotate the drivers and observers created under it, and it deletes the operator's passphrase and grants (§12.4).
- Revocation invalidates the token, raises the credential epoch and empties the scopes, in one transaction. Revoking an operator revokes every driver created under it in the same transaction. Revoking a driver or an operator also ends the sessions it owns, in every Swarm (§15.4): a driver's own sessions, an operator's pull-only sessions and, through its drivers, theirs. Revocation is idempotent: revoking a revoked principal succeeds and changes nothing. An unknown `principal_id` is an error.
- **At any time at most one live operator has a Swarm in its scopes.** An operator gets a Swarm only by creating it (§15.5) or by adopting it when no live operator has it (§12.6). The drivers and observers created under that operator share it.
- **Revoking an operator orphans its Swarms.** After `principal revoke`, every Swarm that operator had in its scopes has no operator. Until another operator adopts it offline (§12.6), nothing can change its policy. Revocation still always succeeds.
- **A lost passphrase:** rotate the operator, do not revoke it, and set a passphrase again (§12.4). Revoke an operator only when none of its Swarms is needed any more.
- **A leaked token:** rotate with `--leaked`, do not revoke. When the principal is revoked already, or can no longer be used, `principal revoke --leaked` does the same without a new token ((e) below). A plain rotation stops the old token and leaves the session credentials alone that its holder issued with it: they work until they expire.

  **`principal rotate --leaked --id <principal_id>`** (§12.3). In the transaction of the rotation it also ends every live credential that this principal ever issued, in every Swarm (§15.3; cause `revoked`, or `expired` when its time had passed), the honest ones too: the kernel cannot tell them apart. It also ends a credential whose stored issuer cannot be read or is no stored principal, because a repair could bring back one of the thief's. For the same reason a credential whose stored end does not read as one is not over: `state`, its time and its cause must agree. This is the one exception to "Damage ends no credential" (§15.11), made because a human says that a token was stolen. It may come after a plain rotation: it finds what was issued before that, and rotates once more. For a driver it also sets the stored `worker_generation` back to 0 in every Swarm (§15.4), because the holder can have attached with the largest one.

  For an operator or an observer it ends nothing else that the holder did. For a driver it also ends what the driver would carry on by itself. What is left to a human after that, in this order (each is described below the rules):

  1. Before the driver gets its new token: look at the open archives and at the placement.
  2. Give the driver its new token.
  3. End the generated members that you do not know.
  4. Accept or replace the suspended sessions.
  5. Bring back what was ended and is still wanted.
  6. Issue new credentials.

  **(a) A driver's token.** The rotation does this in its transaction, in every Swarm:
  - It ends every message that the driver vouched for and that is not settled: those that it sent for its members, and those sent with a credential that it issued or that was for one of its sessions. It also ends every such message **from a member that counts as asked for by the driver** (below), whoever vouched for it, also when that member has ended. The state is `expired`, also when the message may have been handed over; then `outcome_unknown` is set (§8). No driver gets it any more; one that has it at this moment may still hand it over until its lease ends. One that is `handed_off` keeps its state and leaves the inbox of its recipient (§15.9).
  - It **suspends** every current session of the driver (§15.4). It also suspends the current session of each generated member that counts, whichever driver runs it and also when the policy has adopted the member. All credentials for these sessions end.
  - It ends open work, whichever state it is in and whoever leased it. A `create` or `reset` ends when one of these holds:
    - The driver leased it. Work that was leased more than once counts as leased by it, because the ledger names only the last driver.
    - It goes to a **placement that the driver reported**, or of which nobody can say who set it. Only with an extension can a driver report a placement. The placement in the work decides, not the current one of the Swarm. One that an operator set, or that another driver reported, spares it.
    - It waits (`depends_on`) for work that the driver ever leased or that ends here, directly or through other work, also when that is `done`: the holder can have reported that, and with it where the next one runs. A dependency that is missing or cannot be read counts as the driver's.
    - It is the `create` or the `reset` of a member that counts: it starts the member with the launch and the prompt that the holder chose. The work of a member that only the policy brought goes on.

    Such a `create` or `reset` that is `pending`, that this driver readably never leased, and of which no earlier lease may have run (`outcome_unknown` is not set), is `cancelled`. Any other is `failed`, with a `cleanup` (§14.7) for the driver that leased it. That `cleanup` closes no agent that a current session has (§14.7).
  - It terminates the generated members without a session that count, also those that a human approved. It rejects the pending proposals that count by the same rule. One that another driver asked for too ends as well, and that driver has to ask again, with a new `operation_id`; the ID is free.
  - Generated members can stand **below a member that it terminates**, or below one that has ended before. The output names all of them (`ends_with_parent`, §12.3), whoever asked for them. The rotation suspends their sessions, and the kernel ends the members, with everything that a termination settles (§14.6): a running one with its next timer pass (§14.3), else at its next start, and in a damaged Swarm after the repair (§15.11). A member stays when an operator brings the one above it back before that, with a `create` in the plan of a `policy.commit`; it is still suspended then. One that the policy names, and those below it, stay in any case.

  **Which members count.** The kernel keeps with each used ID (§14.3) the drivers that asked for the member **or for any member above it**. A member counts as asked for by the driver when that list names the driver. It is written with the ID, and nothing that ends or prunes the member changes it. It can get longer, but it never loses a driver:

  | How the ID came into the Swarm | Its list |
  |---|---|
  | A `member.spawn` that is admitted at once | The driver that asked, and the list of the parent |
  | A proposal that a human approves | The list of the proposal, and that of the parent now. The proposal has every driver that asked for it, and what the list of the parent was each time. The driver chose the launch, so the approval clears nobody |
  | A `policy.commit` that names a new ID | Nobody |
  | A used ID that the policy names again or adopts | It keeps the list that it has |

  Members also count when nobody can say who asked for them: the list or the ID is missing or cannot be read, or the list names a driver that is not stored. A member below one of which nobody can say it is one too. Where the name of a member or its Swarm cannot be read, every used ID that can be meant has to be spared. An honest member can end for this reason. Messages **to** members that count, and those of other members, stay until their usual deadline.

  **A new agent of an operator.** A `create` in the plan of a `policy.commit` starts a new agent with a launch that the operator chose, and the kernel accepts it only when the member has no session and no open work. From the first such `create` on, the member and what it asks for no longer count; the messages that were sent under the ID before it, and the proposals that were asked for before it, still do. Nothing else clears an ID: not an adoption, not a commit without a `create`, not a `reset` in a plan (the old agent acts until the new one is bound). So a member that the driver once asked for and that got a new agent by a `reset` is suspended when the token of that driver leaks, and a human who knows it accepts it.

  **A list that cannot be read** is damage, and the Swarm is not served until its repair (§15.11). Until then, and after a repair that writes every driver into the list, the member counts for **every** driver, and so does everybody that it asks for later. A `--leaked` rotation can then end more than the driver's. The output counts all of it and names the first 100 of each kind (`messages_of_count` and `messages_of`, `spawned_count` and `spawned`); `session list` shows every suspended session. Accept the sessions that you know, and ask the members to send again what is missing.

  A row that does not readably say that something is another principal's counts as the driver's. The honest things end too: the kernel cannot tell them apart. An old message that was already handed over can leave an inbox for this reason; it stays in the history.

  Then, in this order:
  1. **Before the driver gets its new token.** It carries out what is open as soon as it has it, so look at that first.
     - **Archives** (`open_archives`, §12.3). The rotation ends no `archive`, because the kernel cannot tell the holder's from the honest ones. The holder can have ended a member, and the driver then closes its agent. Look at them with `intent.list`. End each one that you did not cause (`intent.resolve`, `abandon`) and save the work of its agent. Another driver can have an open archive too: `intent.list` shows all.
     - **The placement** (`placement_to_check`, §12.3): the driver reported the current one, or the ledger cannot say who set it because of damage. The rotation ended the open work that goes there and keeps the placement, for later work. Check it, and set it before you issue a `create`; the word of an operator counts also when the value stays the same. Look at the agents that were started since, too.
  2. **Give the driver its new token.** If somebody else can still start agents in the driver's harness, end that access first. The rotation ends only the token, and the kernel cannot see who started an agent. The driver attaches with any `worker_generation`. The kernel keeps the last occupancy that the old token reported, which can hold up a pool until the driver reports again.
  3. **Generated members** (`spawned` in the output, and `lineage.get`). End each one that you do not know: `member.terminate`, `scope: remove` (§14.6). That also ends its messages and every member below it. It can run at another driver. One that the policy has adopted (`adopted`) ends with a `policy.commit` without it; `member.terminate` gets `forbidden` / `configured_target`. Do this before you accept or replace a session: a member acts again when its own session and all above it do. Do not replace one that you do not know: the new agent gets the launch and the prompt that the holder chose.
  4. **Sessions** (`swarm-kernel session list`, §12.3). A suspended session gets no messages and no credential, and it cannot act. Neither can a generated member below it. Look at them soon, because waiting mail keeps its deadline. Compare member, kind and handle **together** with what runs in the harness of the owner, because the holder may have chosen them. For a generated member the list says so, and who asked for it. Accept those that you know (`swarm-kernel session accept`, takes the passphrase). Replace the others with `member.reset`, or with a `reset` in the plan of a `policy.commit` when it gets `launch_unknown`. Not every driver can carry out a `reset`; its intent then ends as `failed`. When the owner does not declare the kind of the session, nobody is offered the `reset`: let the owner end the session (`session.end`), and issue a new `create`. Otherwise end the member.
  5. Release each member that is `unavailable` for no reason that you know (`member.release`, §14.15), and commit a new `create` for each policy member whose `create` was ended and for each in `adopted_ended`. A `reset` that was ended has to be issued again, if you still want it. While the `cleanup` of the ended work is open, such a `create` gets `member_busy`: let the driver carry it out first. When the driver does not declare the kind of the `cleanup`, nobody is offered it: end it (`intent.resolve`, `abandon`). Its object then stays in the harness, so remove it there. A generated member of another driver that lost its `create` (`spawn_again`) gets no new one, because its ID names only that member: spawn it again under another ID.
  6. The sessions that go on get new credentials (`session.credential.issue`). `credential show` (§12.3) shows what is left.

  **What the kernel cannot tell.**
  - The holder can have started an agent under the `replay_key` of open work. A driver that keeps the contract of §14.7 does not take it over and refuses the work: `replay_key_in_use`. Until you have looked at the driver's harness, such an agent can be there. It has no session. Remove it, and issue the work again.
  - The holder can have taken honest messages to the driver's members and reported them as `handed_off`, so that the agent never got them. Look at the `handed_off` messages to these members since the token may have leaked (`message.list`), ask the agents, and send again what is missing.
  - A member that the holder ended is over for good, and its ID with it (§14.3). Its agent may be closed already: another driver can have carried out the `archive` before the rotation.
  - A withdrawn message has probably been read: it was in the inbox, and a driver had handed it over.
  - What the holder wrote stays in the history: whoever could read it still finds it with `message.list` and `message.get`.
  - An `uncertain` message whose credential the kernel no longer has (30 days after its end) ends as well, also when a member of another driver sent it.
  - The rotation does not see a row that is missing from the ledger. If a repair puts back rows that were missing, run `--leaked` once more.

  Only a plain `rotate` is needed when the new token was lost. A second `--leaked` suspends again what was accepted.

  **(b) A driver's token, Swarm that the kernel does not decide for.** Only an extension has such Swarms (`EXT-PASEO.md` §12.2).

  **(c) An operator's token.** The operator's tools get the new token at once, because all other steps need it.
  1. Rotate with `--leaked`. If the operator had a passphrase, set one again (§12.4): until then no approved call works, and no session can be accepted.
  2. **The drivers and observers under it.** The rotation ends only what the operator itself issued. The output names the others that are not revoked, also those whose stored operator cannot be read or is no stored one, and those whose stored revocation contradicts itself (a token is still stored). For each whose token may have leaked too, follow (a) or (d). Each rotation is complete by itself, so rotate them one after the other without waiting for the clean-up of another. Until a driver is rotated, its holder still sends, and another driver delivers that. So rotate all of them first and look at the sessions afterwards.
  3. **Pull-only sessions** (`swarm.status`). Opening one takes an approval (§12.4). End each one that you do not know: `session.end`. The others need new credentials (`session.credential.issue`, approved).
  4. An operator sends no messages, so none has to be stopped. It can also have ended things (below the table).

  **(d) An observer's token.** It only submits observations. It issues no credentials, opens no sessions and spawns nobody, so the rotation is all.

  **(e) A principal that is revoked.** A plain `principal revoke` ends the token, the attachments and the sessions of the principal and the credentials that it issued. For a driver, everything else that its holder set in motion goes on: the generated members that it asked for, the messages that it sent, its open work and its proposals. The command says so.

  **`principal revoke --leaked --id <principal_id>`** (§12.3) ends that too. It works in two transactions:
  1. It revokes the principal, exactly as without `--leaked`. When it is revoked already, this changes nothing and writes no event.
  2. It ends what `principal rotate --leaked` ends, by the same rules, and writes the same audit event `principal.leaked`. It does so only for a principal that is stored as revoked.

  They are two so that damage which stops the second one does not keep the token alive. Then, or when the program dies in between, the ledger is the one that a plain `principal revoke` leaves. Run the command again: it does the rest. Each later run suspends again what was accepted before.

  The steps after it are those of (a), with these differences:
  - There is no new token to give out. The sessions of the driver ended with the revocation. A member of the policy that it ran starts at another driver, with a `create` in the plan of a `policy.commit`. A generated member below one without a session cannot act.
  - An `archive` and a `cleanup` of this driver are offered to nobody any more, also those that the second transaction issues. End each (`intent.resolve`, `abandon`), and remove its object in the harness yourself where it has to go.
  - For an operator, `not_covered` names every driver and observer that is stored under it, also those that were revoked before it, because the ledger does not keep when a principal was revoked. Run the command for each whose token may have leaked too.
  - The command does not see a row that is missing from the ledger. If a repair puts back rows that were missing, run it once more, before the kernel starts. When the row of the principal itself is missing, `principal revoke` fails and revokes nothing, with or without `--leaked`: the row that a repair puts back has the old token, and it works again until the command has run.

  **What the holder can have done, and what shows it.** The holder of a driver's token needs no lease to read (`message.list` with `viewer`), and the holder of an operator's token reads every message. So take every message from or to a member of the driver, or of the operator's Swarms, as read.

  | What | Shown by | Not shown |
  |---|---|---|
  | Sessions bound or opened | `swarm.status`: the current session of each member; also its owner | earlier sessions; when it was bound |
  | Members spawned | `lineage.get`: parent, state and `admitted_at_ms` of each that has not ended | which driver asked |
  | Members proposed (`member.spawn` outside the policy) | `member.proposals` | which driver asked |
  | Messages sent as a member | `message.list`: the messages; `sender_auth` and, for a session credential, its `credential_id`, which `credential list` and `credential show` with `--all` map to its issuer | for `sender_auth: driver`, which driver |
  | Messages leased and not delivered | `message.list`: `handed_off` or `failed` when the holder reported so. When it did not report, or reported a refusal that can be retried, `uncertain` or `queued`, and a `queued` one is delivered later. The member may never have seen the others: send them again. The rotation ended those that the driver itself vouched for | who reported it |
  | Messages acknowledged for a member | `message.list`: state `consumed`. The kernel does not deliver such a message again, so the member that it was for never saw it: send it again | by which credential |
  | Work leased: a `create` or `reset` | `intent.list`: `failed`, by the holder's report or by the rotation | who leased or reported it |
  | Work reported as `done` that was never done: `archive` and `cleanup` | `intent.list`: `done`. After a false `archive` or `cleanup`, the old agent may still run in its harness; the kernel gives it no power. Look there and end it. | that it was not done |
  | Members reported as `unavailable`, for up to 7 days: their messages wait | `swarm.status` on a connection with the capability `availability`: `state`, `retry_after_ms`, `held`. `member.release` (§14.15) needs the same capability | who reported it |

  Names that the holder used stay used: an `operation_id` or `idempotency_key` that the driver happens to choose too gets `conflict`, and a member ID is not given out again (§14.3).

  **What the holder ended** no command shows: sessions and generated members with all that is below them. Compare `swarm.status` and `lineage.get` with what should be there.

  The ledger, above all its audit log, has that and what the last column names, and no command prints it.
- Every create, rotate and revoke writes an audit event in the same transaction: the `principal_id`, kind, action and time, never the token or its hash.
- The kernel re-validates the principal's credential epoch on every request: every later request on a connection whose principal was rotated or revoked gets `unauthenticated`, and the connection closes. A request already executing may still complete reads (any write it completed before the revocation or rotation committed stands, and the revocation sees it, §12.3), but no write it would make after that commit takes effect: every write made for that request re-checks the principal inside its transaction and is refused as `unauthenticated`, and the connection closes. Timer, tick and offline maintenance writes are made for no request principal and are not checked this way. So no Swarm is created (`swarm.create`, §15.5 step 0) for an operator after its revocation or rotation committed; after a revocation it would have no operator and be missing from what the revocation reported. A caller inside the kernel's own process, which authenticated with no credential, is refused only when its principal is stored and revoked.
- **Connections that send nothing.** The kernel checks the epoch before it sends an event, and sends none to a connection whose principal was rotated or revoked. Its timer also closes every such connection that has no request in flight, which frees the connection's slot and ends its Driver attachments (§14.2). This applies to operators, drivers and observers. A client can therefore find the connection closed instead of getting `unauthenticated` for its next request. Connecting again with the old token gets `unauthenticated` in the handshake.

**Token delivery**

- With `--token-file <path>`: the command creates the file exclusively (it fails if the path exists, including as a symlink), owner-only, writes the token and syncs it, and only then commits the principal or the new epoch. If the commit fails, it removes the file. If the file cannot be created or written, nothing is committed. A crash between the two leaves at most a file holding a token that was never valid. The command prints `{"principal_id", "token_file"}` with the absolute path: the argument as given when it is absolute, otherwise joined to the current directory. Symlinks in parent directories are not resolved, so the printed path is textually the one the caller chose.
- Without `--token-file`: the command commits, then prints the token on stdout. If writing stdout fails, `principal create` revokes the principal it just created and exits non-zero. `principal rotate` exits non-zero; the old token is already invalid, and the recovery is to rotate again. A token is never printed on an error path. Automation should use `--token-file`.

### 12.3 Commands

The form is `swarm-kernel [--home <absolute path>] <command> [<subcommand>] [options]`: `--home` is a global option and comes before the command; command options come after it. Each option takes its value as the next argument (`--home /path`, not `--home=/path`), except `--new-recovery-code`, `--leaked`, `--all`, `--text` and `--help`, which take none. An unknown option, a repeated option (apart from `--member` and `--message-id` of `agent ack`) or a missing value is an error. Output is one JSON object on stdout; diagnostics go to stderr; the exit status is 0 on success and non-zero otherwise. The `agent` and online operator commands also print text for a human and give each non-zero status a meaning (§12.8 and §12.9). No command prints a token except those that create one.

| Command | Effect |
|---------|--------|
| `swarm-kernel serve` | Runs the kernel in the foreground until SIGINT or SIGTERM, then shuts down as in §12.1. Exits non-zero if another instance holds the lock |
| `swarm-kernel principal create --kind operator` | Creates an operator. Prints `{"principal_id", "token"}` |
| `swarm-kernel principal create --kind driver --operator <op_id>` | Creates a driver under that operator, with the operator's current scopes. Prints `{"principal_id", "token"}` |
| `swarm-kernel principal rotate --id <principal_id>` | Prints `{"principal_id", "token"}` |
| `swarm-kernel principal rotate --leaked --id <principal_id>` | As `rotate`, and ends every credential that the principal issued (§12.2 "A leaked token"). Prints the fields of `rotate` and those below |
| `swarm-kernel audit list --token-file <absolute path> --swarm <swarm_id> [--limit <count>] [--cursor <cursor>] [--text]` | Reads one page of the events of the Swarm through the socket (§12.9) |
| `swarm-kernel audit show [--swarm <swarm_id>] [--limit <count>] [--before <id>]` | Prints `{"entries": [...]}`, the events in the ledger, newest first, see below. Changes nothing |
| `swarm-kernel credential list --token-file <absolute path> --swarm <swarm_id> [--all] [--text]` | Reads the credentials of the Swarm through the socket (§12.9) |
| `swarm-kernel credential show [--swarm <swarm_id>] [--issuer <principal_id>] [--all]` | Prints `{"credentials": [...]}`, those in the ledger, see below; never tokens or hashes. Changes nothing |
| `swarm-kernel credential issue --token-file <absolute path> --swarm <swarm_id> --member <member_id> --out <new path> [--text]` | Issues a credential for the current session with approval (§12.9) |
| `swarm-kernel session list --swarm <swarm_id>` | Prints `{"sessions": [...]}`, the current sessions of the Swarm, see below. Changes nothing |
| `swarm-kernel session open --token-file <absolute path> --swarm <swarm_id> --member <member_id> --out <new path> [--text]` | Opens a pull-only session and issues its first credential with one approval (§12.9) |
| `swarm-kernel session accept --operator <op_id> --swarm <swarm_id> (--member <member_id>)... \| --all` | Ends the suspension (§15.4) of these sessions, or of every one. Asks for the operator's passphrase. Prints `{"swarm_id", "accepted", "still_suspended"}`, see below |
| `swarm-kernel principal revoke --id <principal_id>` | Prints `{"principal_id", "revoked": true, "orphaned_swarm_count", "orphaned_swarms"}`; see below |
| `swarm-kernel principal revoke --leaked --id <principal_id>` | As `revoke`, and ends what a stolen token left, also when the principal is revoked already (§12.2 (e)). Prints the fields of `revoke` and those that `rotate --leaked` adds |
| `swarm-kernel principal list` | Prints `{"principals": [{"principal_id", "kind", "operator"?, "scopes", "revoked", "credential_epoch", "damaged"?}], "unreadable"?}` in creation order; never tokens or hashes. Damaged ones: see "Beside damage" |
| `swarm-kernel status` | Prints `{"running": <bool>, "versions", "kernel_instance_id"?, "pid"?}`; see below |
| `swarm-kernel version` | Prints `{"version", "protocol_versions"}`, with `protocol_versions: ["0.4"]` |
| `swarm-kernel mcp --credential-file <absolute path> [--result-bytes <n>]` | The MCP server of one agent on stdin and stdout, until its input ends (§12.7). Opens no ledger |
| `swarm-kernel agent send\|inbox\|read\|ack\|info\|key` | What an agent does in its Swarm, one call for each command (§12.8) |
| `swarm-kernel policy get --token-file <absolute path> --swarm <swarm_id> [--out <new path>] [--text]` | Reads policy through the socket (§12.9) |
| `swarm-kernel credential revoke --token-file <absolute path> --swarm <swarm_id> (--credential <credential_id> \| --member <member_id>) [--text]` | Revokes a credential or the credentials of a member's current session (§12.9) |
| `swarm-kernel approvals list --token-file <absolute path> [--swarm <swarm_id>] [--text]` | Lists the decisions awaiting the operator (§12.9) |
| `swarm-kernel swarm list --token-file <absolute path> [--text]` | Lists Swarms in the operator's scope (§12.9) |
| `swarm-kernel swarm status --token-file <absolute path> --swarm <swarm_id> [--text]` | Reads the state of the Swarm and all its members (§12.9) |
| `swarm-kernel message list --token-file <absolute path> --swarm <swarm_id> [--thread <thread_id>] [--limit <count>] [--cursor <cursor>] [--text]` | Reads one page of messages (§12.9) |
| `swarm-kernel message get --token-file <absolute path> --swarm <swarm_id> --message-id <node_id>:<seq> [--text]` | Reads the message with that key (§12.9) |
| `swarm-kernel member list --token-file <absolute path> --swarm <swarm_id> [--text]` | Reads generated member lineage (§12.9) |
| `swarm-kernel member proposals --token-file <absolute path> --swarm <swarm_id> [--state <state>] [--text]` | Lists proposals, including their decisions when closed (§12.9) |
| `swarm-kernel intent list --token-file <absolute path> --swarm <swarm_id> [--state <state>] [--text]` | Lists lifecycle intents and their IDs (§12.9) |
| `swarm-kernel delivery cancel --token-file <absolute path> --swarm <swarm_id> --delivery <delivery_id> [--text]` | Cancels a waiting delivery (§12.9) |
| `swarm-kernel member remove\|reset\|release --token-file <absolute path> --swarm <swarm_id> --member <member_id> [--text]` | Removes a generated member and its descendants, requests a reset, or releases an availability wait (§12.9) |
| `swarm-kernel swarm stop --token-file <absolute path> --swarm <swarm_id> [--text]` | Stops generated members and disables automatic spawn approvals (§12.9) |
| `swarm-kernel session end --token-file <absolute path> --swarm <swarm_id> --member <member_id> [--text]` | Ends the operator's current pull-only session for the member (§12.9) |
| `swarm-kernel member approve\|reject --token-file <absolute path> --swarm <swarm_id> --proposal <proposal_id> [--text]` | Decides a proposed member. Approval takes a passphrase; rejection does not (§12.9) |
| `swarm-kernel delivery abandon\|requeue --token-file <absolute path> --swarm <swarm_id> --delivery <delivery_id> [--text]` | Decides an uncertain delivery with approval (§12.9) |
| `swarm-kernel intent abandon\|retry --token-file <absolute path> --intent <intent_id> [--text]` | Decides an intent with approval (§12.9) |
| `swarm-kernel swarm create --token-file <absolute path> --file <definition> [--prepare <new path>] [--text]` | Creates a kernel Swarm with approval (§12.9) |
| `swarm-kernel policy commit --token-file <absolute path> --swarm <swarm_id> --file <policy> [--prepare <new path>] [--text]` | Commits a new policy at a specified revision with approval (§12.9) |
| `swarm-kernel operator passphrase set --id <op_id>` | (§12.4) Only when the operator has no passphrase. Reads the new passphrase twice, shows a new recovery code once on the terminal, writes both hashes and an audit event. Prints `{"principal_id", "passphrase_set": true}` |
| `swarm-kernel operator passphrase change --id <op_id> [--new-recovery-code]` | Reads the current passphrase (subject to backoff), then the new one twice. Keeps the recovery code unless `--new-recovery-code`. Deletes the operator's unconsumed grants, which were approved with the old passphrase. Audited |
| `swarm-kernel operator passphrase recover --id <op_id>` | Reads the recovery code (subject to backoff), then a new passphrase twice; replaces both hashes, shows a new recovery code, deletes the operator's unconsumed grants. Audited as `recovered` |
| `swarm-kernel operator passphrase status --id <op_id>` | Prints `{"principal_id", "passphrase_set", "failures", "set_at_ms"?, "changed_at_ms"?, "next_attempt_at_ms"?}`; never a hash. `set_at_ms` and `changed_at_ms` are present only while a passphrase is set: `change` and `recover` move only `changed_at_ms`, and a `set` after a rotation starts both again. `failures` and `next_attempt_at_ms` are those of this operator |
| `swarm-kernel operator approve --request <path> [--expect-digest <sha256:…>] [--receipt <path>] [--ttl-seconds <n>]` | Issues one grant for the request (§12.4). Needs a running kernel. Prints `{"grant_id", "expires_at_ms"}` |
| `swarm-kernel swarm adopt --operator <op_id> --swarm <swarm_id>` | Gives a Swarm without a live operator to this operator (§12.6). Needs the kernel stopped. Prints the adoption record |
| `swarm-kernel swarm show --swarm <swarm_id>` | Prints the current authority state and policy of a Swarm from the ledger, see "Reading without a kernel". Needs the kernel stopped. Changes nothing |

- The `principal` commands work whether or not `serve` is running: they write through the store's own transactions. They never migrate the schema while another process holds the lock. If the store has an older schema that this kernel upgrades (§15.13), the command takes the lock, migrates and proceeds; if `serve` holds the lock, the command fails and says the kernel must be stopped to upgrade.
- **Beside damage.** `principal list`, `principal rotate`, `principal revoke`, `credential show`, `session list`, `session accept`, `operator approve` and `swarm adopt` accept every ledger that `serve` would start with (§15.11 "A kernel starts beside a broken value"), whether or not a kernel runs, and run the same check first. A row that the command itself needs and cannot read fails it with `corrupt_store` and a message that names the table; nothing has changed then. `principal list` fails for no damaged row: it is where the human looks for the damage. A principal with a grant that cannot be read has the scopes that can be read, and `"damaged": true`. One whose record cannot be read or contradicts itself has only `principal_id` and `"damaged": true`. `unreadable` is the number of rows whose ID cannot be read, and is absent when there are none. `principal revoke` is the exception: it also accepts a ledger that no kernel would start with because of a value in it, and it succeeds whenever a row carries the ID, whatever else in that row is damaged (§15.4 "Damaged records"). `principal rotate` of an operator, not of a driver or an observer, also accepts a ledger that a start refuses only because of a passphrase that names no operator (§12.4 "A passphrase of nobody"); every other check of the start still runs first and refuses it. `operator approve` refuses when the request names a Swarm with damaged records, because the kernel would refuse the approved request too; it does so before it asks for the passphrase. `session accept` refuses such a Swarm in the same way, because what it shows could be wrong; damage of another Swarm stops neither session command. What `swarm adopt` needs is in §12.6.
- `principal revoke` on an operator reports the Swarms it leaves without a live operator (§12.2), read in the same transaction as the revocation: `orphaned_swarm_count` is their number and `orphaned_swarms` the first 100 of their IDs in order. For a driver, an observer or an operator that was already revoked they are 0 and `[]`. When the number is above 0, the command also names `swarm adopt` (§12.6) on stderr as the way to give such a Swarm to another operator. The command never prompts. If the result cannot be written to stdout, the revocation has still been committed: the command says so on stderr and exits 0. `principal create` and `principal rotate` exit non-zero in that case, because the new token is lost (§12.2).
- **Output of `principal rotate --leaked`:** `credentials_ended` (those that the principal issued), `unreadable_issuer_ended` (those whose issuer cannot be read or is no stored principal), `swarm_count` and `swarms`, the first 100 by ID as `{"swarm_id", "ended", "sessions"}` (`swarm_id` is null when it cannot be read; `sessions` counts the sessions that the ended credentials were for). One whose time had passed is recorded as expired and counted nowhere. For an operator also `not_covered_count` and `not_covered`, the first 100 by ID of the drivers and observers that are not revoked and stand under it or whose operator cannot be read or is no stored one, as `{"principal_id", "kind", "operator_known", "live_credentials"}`; `principal_id` is null when it cannot be read, and then so are `kind` and `live_credentials`. After `principal revoke --leaked` it also names those that are revoked (§12.2 (e)), and `credentials_ended` counts only what the second transaction ended; the revocation ended the others. The same in words, and what to do next (§12.2), goes to stderr. When the output cannot be written, the credentials have ended all the same: the command says so and exits non-zero, because the new token is lost, or is only in the token file. The flag opens the ledger as the rotation without it does. **When it fails before the commit**, the error names the cause first, then says that the old token still works and that the same command, once that is corrected, is the way on. `principal revoke --leaked` comes last, for when that is impossible (§12.2 (e)): it stops whoever has the token, also when it cannot end the rest at once, and the error says what it costs. For an ID that no principal has, only the cause is said, because no token works. For one that is revoked, no token works either, and the error names `principal revoke --leaked`.
  For a driver there are also:
  - `session_credentials_ended`: the credentials that another principal issued for a session of the driver.
  - `messages_ended`, `messages_withdrawn` (`handed_off` ones that left an inbox), `sessions_suspended`, `work_ended`, `members_terminated` and `proposals_rejected`: each in total, and again in each entry of `swarms`.
  - `messages_of_count` and `messages_of`, the first 100 members that sent the messages in `messages_ended` and `messages_withdrawn`, each once, as `{"swarm_id", "member_id"}`.
  - `adopted_ended`: every generated member that ended although the policy has adopted it, in the same form. Never cut: each needs a new `create`.
  - `spawned_count` and `spawned`, the first 100 live generated members that count as asked for by the driver (§12.2), as `{"swarm_id", "member_id", "state", "adopted"}`. `adopted` says whether the policy has it. A value that cannot be read is null.
  - `spawn_again`: every generated member that does not count and whose `create` was ended, in the form of `adopted_ended`. Never cut.
  - `ends_with_parent`: every live generated member below one that has ended, in the form of `adopted_ended`. Never cut. The kernel ends them by itself (§12.2); they are not in `members_terminated`, and those with a session are in `sessions_suspended`.
  - `open_archives`: the open `archive` intents that this driver will be offered, that is those of its sessions and those of which nobody can say whose session it is, as `{"swarm_id", "count"}`; `swarm_id` is null when it cannot be read.
  - `placement_to_check`: the ID of each Swarm whose current placement this driver reported, or of which nobody can say who set it. It is about later work; the open work that goes there has ended and is in `work_ended`.
  - `native_suspended`: the ID of each Swarm with authority `native` in which a session was open and is suspended now. Always there, and never cut. `[]` when there are only created Swarms.
- **`principal revoke`** of a driver says on stderr what goes on, and names `principal revoke --leaked`. With `--leaked` it prints the fields of both commands, never a token, and the steps that are left on stderr. When the second transaction (§12.2 (e)) does not commit, it prints only the fields of `principal revoke`, says on stderr why, and exits non-zero. The second transaction needs what `principal rotate` of this principal needs ("Beside damage"). `principal rotate --leaked` of a revoked principal is refused, changes nothing and names this command.
- **`session list`** shows the sessions that have not ended and that no other one replaced, by member: `{"swarm_id", "member_id", "session_id", "epoch", "owner", "kind", "handle", "suspended", "generated"?, "damaged"?}`. `generated` is there for a generated member, also an adopted one: `{"parent_member_id", "asked_by", "imported", "new_agent", "ends_with_parent"}`. `asked_by` lists the drivers that asked for it or for a member above it (§12.2); it is null when nobody can say. `imported` says that no driver did, because an operator brought it in with an extension; then the list is empty. It is false for every member of a created Swarm. `new_agent` says that an operator has started a new agent for the member since (`create`, §12.2). Then the member no longer counts as asked for by a driver, although the list can name one; `--leaked` still suspends its session when that is one of the leaked driver itself. `ends_with_parent` says that a member above it has ended: the kernel is about to end it too (§14.3), and `session accept` refuses it. A field that cannot be read is left out and named in `damaged`; `["session"]` there means that the fields read but do not agree. Such a session cannot be accepted before a repair. The holder of a stolen token may have chosen the handle, so every character that acts on a terminal is escaped as `\uXXXX`; it stays the same JSON.
- **`session accept`** works whether or not a kernel runs. The Swarm must be in the operator's scopes. It shows member, session, epoch, owner, kind and handle of each session on the terminal, for a generated member also who asked for it and the same of each generated member above it, and then reads the passphrase (subject to backoff, §12.4). It accepts exactly the sessions that it showed, all in one transaction, or none: when one was replaced, ended or suspended again meanwhile, it names the member and changes nothing. A `--member` without a suspended session is refused before anything is shown, and so is one with `ends_with_parent`; `--all` leaves such a one suspended. `accepted` has `{"member_id", "session_id", "epoch"}` of each. `still_suspended` is the number of the Swarm's other suspended sessions after it, also of one that was suspended while the human compared; when it is above 0, the command says so on stderr too. With nothing to accept it asks for nothing. The running kernel sends no event for it: a driver finds the waiting messages with its next `driver.lease`.
- **`list` and `show`.** For events and credentials, `list` asks the running kernel with the token of an operator and shows one Swarm of that operator (§12.9). `show` reads the ledger as the owner of the home, for every Swarm, and takes no token. `list` without `--token-file` is a wrong invocation and never reads the ledger instead.
- **`credential show`** reads one commit and shows the credentials that are live and whose time has not passed, by Swarm, member and ID; with `--all` also the ended ones that are still kept (§15.3). An entry: `{"credential_id", "swarm_id", "member_id", "session": {"session_id", "epoch"}, "issued_by", "ceiling"?, "issued_at_ms", "expires_at_ms", "state", "ended_at_ms"?, "cause"?, "usable", "issuer_stored"?, "damaged"?}`. Without `ceiling` it follows its member's grants; `[]` is receive-only. `usable` says whether a login with it, and the first request after that, would succeed now at a kernel that serves this ledger: false also for a live one that is refused, for example because of damage, or because an older row was put back and the log says that it ended (§15.11). Invisible characters are escaped. `issuer_stored` is there, and false, when no stored principal has the ID `issued_by`. **No damage hides a row:** a field that cannot be read, or a `member_id` that neither the session of the credential nor, without a readable session, the names that the Swarm has used confirm, is left out and named in `damaged`, and what is stored there is not printed, because it could be anything, also a token. A row whose Swarm or issuer cannot be read, or whose issuer is no stored principal, passes the filter for it; one whose state cannot be read is shown without `--all`.
- **`audit show`** prints `{"entries": [{"id", "at_ms", "swarm_id"?, "delivery_id"?, "kind", "actor", "detail", "damaged"?}]}`, the newest first and by default 50, at most 1,000. `--before <id>`, from 1 on, shows only events with a lower `id`: give the last `id` of one output to see what was before it. Without `--swarm` it shows every event, also those of no Swarm and those that do not say readably whose they are; with it, only those that name this Swarm readably. `detail` is whole. Invisible characters are escaped.
  - **Damage.** A field that cannot be read, or that has not the form of its kind, is left out and named in `damaged`, and what is stored there is not printed. No damaged event hides another one, and none changes the exit status. The command makes no check of a start, so it reads a ledger that no kernel would serve.
  - **Access and lock.** It needs no token and shows what the owner of the home can read anyway (R1). It reads as `swarm show` does ("What stays unchanged" below), in one read transaction, and also beside a running kernel. It takes the instance lock when that is free, and keeps it until it exits. A refusal has a code of the table below, never `kernel_running` or `not_found`.
- `credential_epoch` starts at 1 and rises by one with every rotation and with the revocation. A rotation of a record that is older than the log (§15.11) sets it to what the log's rotations add up to. An epoch or a `set_at_ms` that the human cannot account for is a sign that someone else rotated the operator; see §12.4 "After a rotation that nobody can account for".
- `status` creates nothing. `running` is true exactly when another process holds the instance lock, tested with a non-blocking lock attempt on an existing `lock` file; an absent home or lock file means `running: false`. `versions` comes from the binary. `kernel_instance_id` and `pid` are printed only when `running` is true and `discovery.json` passes the §11 checks. An invalid home exits non-zero. `status` connects to nothing and never prints the secret.
- Windows: `serve` exits with an "unsupported platform" error until the platform crate provides named pipes and ACL checks. The other commands work.
- The `operator passphrase`, `operator approve`, `session accept` and `swarm adopt` commands are Unix-only and fail closed elsewhere (§12.4). `swarm show` reads no secret and works on every platform. No `operator` command removes a passphrase, or replaces one without the current passphrase or the recovery code. When both are lost, use `principal rotate`, which deletes the passphrase, the recovery code and the grants, and then `operator passphrase set`. Both are audited and need only access to the kernel home. The operator keeps its `principal_id` and its Swarms. `principal revoke` and `principal create` is not a replacement: the new operator gets the old one's Swarms only by adopting them one by one with the kernel stopped (§12.6).

**Reading without a kernel.** `swarm show` gives the current state of a Swarm while the kernel is stopped or cannot start.

- **Output.** One object, `swarm_show_record` in `schema/ext-paseo.json` (not a wire result): `{"format": 1, "mode", "policy"}`. `mode` is `{record, policy_revision, lineage_revision}`, and `record` is the authority record of the Swarm (§14.2) with `native_mode` and `mode_revision`, which are `off` and 0 for a created Swarm. An extension can add members to both. `policy` is the result that `policy.get` would give (§7.1), or `null` when the Swarm has none. All of it is read in one read transaction.
- **Access.** The command asks for no token or passphrase, and prints none, no hash of one, and no text of a message. It shows what the owner of the home can read anyway (R1). It is not limited to the Swarms of one operator. It does not read `config.json`, because an invalid one may be the reason why the kernel does not start.
- **What stays unchanged.** `ledger.sqlite3` and `ledger.sqlite3-wal` keep their exact bytes, and no ledger is created, upgraded or repaired. Taking the instance lock may create `lock`.
  - **After a crash** the newest transactions may exist only in `ledger.sqlite3-wal`. The command reads them, ignores an unfinished transaction at the end, and does not move anything into the ledger file. The next command that opens the ledger for writing does that. A kernel must not read the ledger file alone here: it would find old values.
  - **Index file.** SQLite may create or rewrite `ledger.sqlite3-shm`, and create an empty `ledger.sqlite3-wal` when there was none. Both hold no ledger data of their own, are owner-only and may remain.
- **Damage.** The command runs the check of a start first (§15.11 "The check at the start"), but a passphrase that names no operator does not stop it. It gets `corrupt_store` only when `serve` would not start with the ledger for another reason, or would not serve this Swarm. Damage of another Swarm does not stop it.
- **Lock.** The command takes the instance lock and keeps it until it exits; beside `serve` it fails with `kernel_running`, because there the wire methods answer. A `serve` that starts while the command holds the lock exits non-zero, so a caller does not start both at the same time.
- **Size.** The output is at most 1,114,112 bytes (1 MiB and 64 KiB): a committed policy fits a frame (§7.1), and `mode` is small. A reader may refuse more.

**Refusals.** A refused `swarm show` prints nothing on stdout, exits with status 1 and writes one line on stderr: `swarm-kernel: <code>: <text>`. The code is stable and is one of this table; the text is for humans and may change. A program reads the code up to the second colon and treats anything else (another status, another code, no line) as an unknown failure. They are checked in this order:

| Code | Case | Way on |
|---|---|---|
| `invalid_params` | The ID has a wrong form | |
| `home_unusable` | The home is missing, not a real directory, open to others, owned by another user or not writable, or its `lock` file is not usable | |
| `kernel_running` | `serve` or another command holds the lock | Use the wire methods, or try again |
| `ledger_missing` | There is no ledger, or its file is empty. None is created | |
| `ledger_unusable` | A ledger file is a symlink, open to others or not writable by its owner, or SQLite cannot open it. Or a process died in the middle of a write that SQLite has to take back first, which a command that only reads cannot do | In the last case, with the kernel stopped: `swarm-kernel principal list`, then again |
| `ledger_incompatible` | The ledger is from before protocol 0.4 (§15.13) | Use a new kernel home. The text names the Swarms of the old ledger and what to do with them first |
| `ledger_older` | The schema is one of 0.4 and older than the binary's | With the kernel stopped: `swarm-kernel principal list`, then again. The text names it with its `--home` |
| `ledger_newer` | The schema is newer than the binary's | Use the newer binary |
| `corrupt_store` | No kernel would start with the ledger, or records of this Swarm are damaged ("Damage" above) | |
| `not_found` | The ledger has no such Swarm | |
| `output_failed` | stdout cannot be written. Part of the object may have arrived | Run it again |

A wrong invocation exits with status 2, and its line has no code. An older binary without `swarm show` answers like that too.

`principal list` upgrades an older ledger of 0.4 under the instance lock. It needs no terminal, token or passphrase and prints no secret. It cannot be undone: an older binary refuses the ledger afterwards. Reading therefore never does it unasked.

### 12.4 Operator passphrase and grants

**Model.** The operator's client writes the exact kernel request it will send into a request file. The human runs `operator approve` (§12.3) in a terminal on the kernel's machine. The CLI verifies the passphrase and writes a **grant** bound to that request. The client then sends the unchanged request; the kernel matches the grant by digest and consumes it before executing. No secret passes through the client or the socket, and no wire method creates, reads or removes a passphrase or a grant. There is no operator session: each grant is for one request, except a read grant (below).

**Stored records** (in `ledger.sqlite3`; never returned by any method or command, never logged):

- Per operator: the Argon2id PHC string of the passphrase, the Argon2id PHC string of the recovery code, a record `format` (1), and set/changed times.
- With the passphrase, the attempts at this operator's two secrets ("Backoff"): consecutive `failures`, `booked` (the number of the last attempt) and `last_attempt_at` (wall-clock ms).
- Grants: `grant_id` (`grt_` + 64 hex chars of 256 random bits; not a bearer secret, nothing presents it), `principal_id`, `node_id`, `kernel_instance_id`, `kind` (`operation` or `read`), `method` (`operation`) or the read method set (`read`), `swarm_id`, `operation_id`, `request_digest` and `facts_digest` (`operation` only), `issued_at_ms`, `expires_at_ms`, `consumed_at_ms`.
- Revoking or rotating an operator deletes its passphrase record and all of its grants in the same transaction; a rotated operator must set a passphrase again.

**Argon2id.** Parameters m = 131,072 KiB, t = 3, p = 1, a 16-byte random salt, constant-time verification. A stored hash whose parameters are below the floor (m ≥ 65,536 KiB, t ≥ 2) is treated as corrupt and never verifies. Verification runs only in the CLI process, never in `serve`.

**Passphrase input.**

- Read only from the controlling terminal with echo off, never from stdin, arguments or the environment; without a terminal the command fails with `no_terminal`. This is a guard against accidental scripting, not a security boundary.
- Unix only. On other platforms every command that reads a passphrase or recovery code fails closed with `unsupported_platform`.
- 12 to 1,024 bytes of UTF-8, not normalized; one trailing `\n` or `\r\n` is stripped. Buffers are zeroed after use (best effort).
- On Linux the process marks itself non-dumpable before reading a secret.
- Recovery code: 20 random bytes, base32 in groups, shown once on the terminal (never on stdout) when the passphrase is set, stored only as an Argon2id hash. The human keeps it off the host.

**Backoff** (applies to `approve`, `change`, `recover`, `swarm adopt` and `session accept`, and to every command of an extension that asks for this passphrase):

- **Each operator has a count and a wait of its own,** for its passphrase and its recovery code together. A right secret of one operator changes nothing for another one.
- The first 3 consecutive failures have no delay. After failure n > 3 the next attempt is possible min(2^(n−3) s, 60 s) after the last attempt was booked (`next_attempt_at_ms`). An attempt before then fails with `backoff` and the remaining time, without reading a secret.
- **There is no permanent lockout,** but somebody who guesses all the time disturbs the human. While a process of the same OS user keeps guessing, the human can be refused again and again, also with the right secret. It ends with the guessing. How to see it: `failures` in `operator passphrase status` rises, and the audit has an `operator.passphrase.attempt` for each guess. The way out: stop that process, or `principal rotate` and then `operator passphrase set`, which also gives the operator a new token.
- **At the same time.** Several prompts can be open at once, so what holds before a prompt does not hold after it. When the secret was typed, one transaction reads the count again, looks at the wait again with the time of that moment, books the attempt as a failure with the next number, and writes `operator.passphrase.attempt`. Only then is the secret compared, and only with the hash that this transaction read. A hash that is stored later belongs to a passphrase for which this attempt was not booked. During a wait nothing is booked and nothing is compared: the answer is `backoff` with the remaining time, in the same words for a right and a wrong secret. When other attempts at this operator were booked since the look before the prompt, the answer says so and names `operator passphrase status`. N wrong guesses at the same time therefore leave the count and the wait of N in a row. When the attempt cannot be booked, nothing is compared either.
- **A process that ends between the booking and the answer** has used its attempt, whatever was typed.
- **A right secret** takes its own attempt and all earlier ones back at once, also when the command does nothing afterwards. Attempts with a higher number stay. Taking back never raises the count, and `booked` never goes down.
- **`change` and `recover`** set the count back by the right old secret, by the rule above, and not by storing the new one: wrong guesses that were booked in between stay. After `principal rotate` a new passphrase starts at 0, because the old secret is gone.
- **When the clock went back** behind the last attempt, the whole delay counts from the next attempt on, which is refused. So no attempt is free, and nobody waits until the old time comes again.
- **An operator without a passphrase** has no count and no wait, because there is nothing to guess. The command asks and answers as for a wrong passphrase, also when the operator got its first passphrase while the command was asking. `operator passphrase status` tells the same without a secret.
- A wrong passphrase, a wrong recovery code and a missing or corrupt hash produce the same message and the same audit event. One invocation is one attempt; the CLI never retries.

**A secret that was replaced gives nothing any more.** Each command of "Backoff" compares, in the transaction that does what was approved, that the operator still has the hash that the typed secret matched (`phc`, for `recover` the recovery hash). If not, it answers `conflict: the passphrase was changed meanwhile; nothing was done` (`recover`: `the recovery code was changed meanwhile`). So a command that waits with the old passphrase does not undo the human's `change` or `recover`. A `recover` that waits stays valid across a `change` that keeps the recovery code. Grants that were issued before `change`, `recover` or a rotation and are not consumed are deleted with the old secret.

**Request digest.** `request_digest` = `"sha256:"` + hex(SHA-256(C({"method": m, "params": p}))), where C is the canonical JSON of RFC 8785 restricted to I-JSON integers (the protocol has no floating-point values): object members sorted by UTF-16 code units, no insignificant whitespace, strings in the RFC 8785 escaping. `params` are exactly the params that the client will send.

**Grant rules.**

- **Lifetime:** `--ttl-seconds` defaults to 300 and is at most 900. The kernel denies a grant when its clock is before `issued_at_ms` (issued in the future) or when `expires_at_ms − issued_at_ms` exceeds 900 s, whatever wrote the row. Expiry uses the kernel's wall clock; a backward clock step can extend a grant by the size of the step (documented under R1).
- **Consume first:** an `operation` grant is consumed in its own committed transaction before the operation executes, and stays consumed whatever the outcome (including `invalid_params` and `conflict`). A failed operation needs a new approval. So does one that got `busy` after its grant was consumed: the next try is refused with `approval_required`. When another process held the write lock of the ledger from the start, the grant could not be consumed either: it stays, and the next try works. One exception: when a record that the bound facts (below) come from cannot be read or contradicts itself, the facts cannot be compared. The call then gets `corrupt_store` and the grant is not consumed. The repair needs a stop, and the next start deletes the grant. A retry of an `operation_id` whose operation already committed returns the stored result (§7.1) and needs no grant.
- **Read grants** are multi-use until expiry (at most 900 s) and cover a closed method set for one Swarm. A read grant never authorizes a write or any other method. No method of the core needs one; an extension names its set.
- **Message reads are not gated.** The Operator's `message.get` and `message.list` are token-only on every Swarm: a view of the messages is used all the time, and gating reads gives no confidentiality under R1, because a same-user process can read `ledger.sqlite3` directly. Member-level filtering stays, through the Driver-attested `viewer` rule (§7.1, §14.11). Residual: any holder of the operator token reads every message of its Swarms.
- **Bound facts:** an `operation` grant is also bound to the ledger facts that change what the human agrees to, that the request does not fix and that can change without another approval. `facts_digest` = SHA-256(C({"format": 1, "method": m, "facts": f})); it is never sent. The gate computes it again before it consumes the grant. Another process can change the ledger after that, so the request compares it once more, each time that it runs (§14.13), and rests only on what it read by then: a later change makes its write fail.

  | Method | `f` |
  |---|---|
  | `policy.commit` | `adopted`: `{member_id, generation, parent}` of every member of the new policy that the committed one does not have and that has a live lineage generation. `returning`: the ID of every other member of the new policy that the committed one does not have and whose ID the Swarm has used (§14.3). Both sorted by ID |
  | `intent.resolve` with `retry`, `delivery.resolve` | `state`, `outcome_unknown` and `lease_epoch` of the intent or delivery. The epoch is the number of the attempt: another approved `retry` or `requeue` starts a new one, which can end in the same state |
  | `intent.resolve` with `abandon` | `{}`. It ends the intent in every open state (§15.8), and a driver that leases it again and again must not end each approval. An intent that is over by the time of the call gets `intent_closed`, and the grant is used up |
  | Every other gated method | `{}`: the request fixes everything |

  When no usable grant of the request has the current digest, every usable one is consumed, so that none counts later when the facts are back, and the call is refused as without a grant. The audit event then has the outcome `facts_changed`. When only the comparison of the request itself finds the change, the grant has its event with `consumed` already, and one with `facts_changed` follows. For a method with bound facts, a Swarm, intent or delivery that does not exist counts as changed facts.
- **Members and the approval of a `policy.commit`:** what a member with `swarm.spawn` does can change `adopted` and `returning` only for an ID that the new policy adds, and at most twice for each such ID: once when it spawns the ID and once when that generation ends. Then the ID is used, and nobody can spawn it again. A commit that adds no ID cannot be delayed this way. So an operator who takes power away commits the removal first and adds members in a second commit.
- **`session.open` beside an open `create`:** a driver that leases the `pending` `create` of the member after the approval makes the call fail with `conflict` / `member_busy` (§15.4), and the approval is used up. The way out is to `abandon` the `create` first (`intent.resolve`, approved) and then to approve the `session.open`.
- **Binding:** a grant is valid only for its principal, on its `node_id`, under the current `kernel_instance_id`. `serve` deletes every grant of earlier instances at start, with one audit event carrying the count, so a restart always needs a fresh approval.
- **Uniform deny:** a missing, mismatched, expired, consumed, future-issued, over-long or foreign-instance grant gets the same error: `forbidden` with `data.reason: "approval_required"`. It never says which check failed.

**When a request needs a grant** (the gated methods):

| Swarm authority (§14.2) | Gated methods | Applies to |
|---|---|---|
| None yet | `swarm.create` (§15.5) | As for `kernel` |
| `kernel` | `policy.commit`, `member.approve`, `delivery.resolve`, `intent.resolve`, `session.open` (§15.4), `session.credential.issue` when an operator calls it (§15.3) | Every operator, with or without a passphrase. An operator without a passphrase cannot perform them. `delivery.resolve` with `cancel` is never gated: it only takes something away |

Not gated are:
- `member.reject`;
- `member.reset`: it only re-creates a session from an approved launch digest. It is token-only and audited, and a reset by a process of the same user is a denial of service that stays possible under R1;
- `member.terminate` with scope `remove` or `stop_all`: it only takes authority away, and a stop must not wait for a passphrase (what stays possible: §14.6);
- `member.release`, `session.end` and `session.credential.revoke`;
- `driver.attach` and every other call of a driver;
- the reads: the Operator's `message.get` and `message.list` (above), `policy.get`, `swarm.list`, `operation.lookup`, `lineage.get`, `member.proposals`, `intent.list`, `approval.list`, `audit.list`, `credential.list`, `capability.check` and `swarm.status`.

An extension can gate methods of its own, and it says which calls for its own Swarms need a grant.

**Check order** for a gated request: role authorization (§7.1), then the grant lookup, the bound facts and the consumption, then resource checks. A missing grant reveals nothing about the resource. This holds beside damage too, with one exception, because the kernel first has to know the Swarm to tell whether a grant is needed: `intent.resolve` by an operator without a passphrase. When that intent cannot be read, the answer is `corrupt_store`.

**Recording.** Every gated operation records `auth_method` (`token` or `token+passphrase`) and `grant_id` on the committed record (policy revision, approval, resolution, and the records of an extension) and in its audit event. An operator's `member.terminate` and `delivery.resolve` with `cancel` are not gated but record `auth_method: "token"` in the same two places.

**After a rotation that nobody can account for.** Anyone with access to the kernel home can rotate an operator and set a new passphrase (R1). Both steps are audited, but no command prints those audit events today. The traces that a command does show are `credential_epoch` in `principal list` and `set_at_ms` in `operator passphrase status` (§12.3).

**After the rotation of an operator** the command says on stderr that the operator has no passphrase now, what that means for its requests, and how to set one.

**A lost passphrase is not "none".** The record of the operator says whether it has a passphrase. When that and the stored passphrase do not agree, because either is lost, whatever asks for it is refused:

- Its gated requests get `corrupt_store`.
- `operator passphrase set` and `status` fail and say that an integrity check failed. `operator approve` and the other commands of "Backoff" answer as for a wrong passphrase ("Backoff").
- The kernel starts, and the log names the operator. Everything else goes on.
- **A count that cannot be read** (`failures`, `booked` or `last_attempt_at` of a passphrase that is there) counts as a passphrase that cannot be read, with one difference: every command that asks for a secret of this operator fails before it asks, and says that an integrity check failed. The log says that a passphrase row is damaged. A value that breaks a rule of the table stops these commands for every operator, except those of §12.3 "Beside damage", until the row is repaired or its operator is rotated.
- **Way out,** as for a passphrase and a recovery code that nobody knows any more: `principal rotate` of the operator, then `operator passphrase set`. Both write an audit event.

**A passphrase of nobody** is a stored passphrase that names no operator that is stored and not revoked: its name is damaged, or the row of its operator is lost. While an operator that is not revoked has no passphrase, it may be the one of that operator, and no kernel starts (§15.11).

- **Rotating or revoking a driver or an observer** deletes no passphrase, also not one that bears its ID: that is a passphrase of nobody.
- **Rotating or revoking an operator** also deletes every passphrase of nobody, in the same transaction, unless it could be the one of another stored principal. It could not if every other principal is readably revoked, or its ID and its `kind` both read as a driver or an observer, or it has its own passphrase under its own readable ID. Every other principal, also one whose ID cannot be read, counts as an operator without a passphrase: after a repair it would count as one that never had a passphrase. This gives away nothing new: a rotation deletes the operator's own passphrase without asking for it as well.
- **If such a row stays**, the command says so, names every principal that holds it back and what to repair first, and says whether the kernel refuses to start.
- **Ways out:** put the ID of its operator back into the row while the kernel is stopped, or delete the row if that operator is gone. Without editing the ledger: rotate the operator that has no passphrase and set a new one. If there are several, revoke all but one first.

**Audit events** (identifiers only; never passphrases, recovery codes, hashes or salts): `operator.passphrase.set`, `.changed`, `.recovered` (with `recovery_code_rotated`); `operator.passphrase.attempt` (`command`, `attempt`, `failures`), written with every booking; `operator.passphrase.failed` (`command`, `failures`), for a wrong one (an attempt without a later `failed` was a right secret, or its process ended before the answer); `operator.passphrase.nobodys_deleted` (`rowid`, the stored name if it is a principal ID and `unreadable` otherwise, the operator that was rotated or revoked); `operator.grant.issued` (`grant_id`, `principal_id`, `node_id`, `kind`, `method`, `swarm_id`, `operation_id`, `request_digest`, `expires_at_ms`); `operator.grant.consumed` (`grant_id`, outcome); `operator.grant.purged` (new `kernel_instance_id`, count).

**Request file** (read by `operator approve`): opened without following a symlink, owner-only, at most 1 MiB of I-JSON: `{"format": 1, "operator": <op_id>, "kind": "operation" | "read", "method": <string>, "params": <object>, "receipt": <absolute path>?}`. Unknown members are rejected. `method` must be a gated method of the kind, with its name on the wire. For `operation`, `params` must carry `operation_id`. For `read`, `method` is one method of the read set and `params` is `{"swarm_id"}`; the grant covers the read set for that Swarm and nothing else. `operator approve` reads the file alone; file approval does not check whether a later call fits the running kernel's negotiated frame size. The CLI derives the summary shown to the human from `method`, `params` and the ledger. It shows every field of the params, and for a request that names a record it shows what the record is about. A request that cannot be shown in full is not approved, and neither is one about a Swarm, intent, delivery, proposal, session or member that does not exist.

**Prepared digest.** `operator approve --expect-digest` compares the given SHA-256 request digest with the digest of the request read from the file. A mismatch is refused before the approval summary or the passphrase prompt. A malformed digest is a wrong invocation. The summary shows the digest above the request details in either case. Without `--expect-digest`, the human compares it with the digest printed by preparation.

**What the summary of a `policy.commit` shows.** It compares the new policy with the committed one: every member that is removed, changed, adopted (a live generated member), coming back (a used ID) or added, with Role, pool and effective grants; the generated members that end with a removed one; the Swarm-wide settings before and after; the plan; and the number of pending proposals that the commit closes: those of the generated members that end, or all of them when the new policy refuses proposals (§14.6). For a member that comes back it also gives the number of messages that `message.inbox` will show it (§15.9). For an adopted member it also names the pool and the effective grants that it has until now, the session, the live credentials and the launch and prompt digests that it was started with, and the live generated members that stay below it at that time. A member that comes back and still has a session is shown with it too. The members that end or stay, the messages, the rights until now, the proposals, sessions, credentials and digests are shown and not bound. The counts stand in the last line, directly above the prompt, with the number of generated members that would end now.

**What the summary of other operations shows beside the record.** `intent.resolve`: the `binding_kind` of the intent and the effect domain in which it may have acted, for a `cleanup` always the domain that it carries from the start (§15.8); for `abandon` that the state shown is the one of now, that a driver that has the intent may still finish it, also after the call, and that what it started or left running stays (for a `cleanup`: what it was to clean up); for `abandon` of the `create` of a generated member that the member ends at its admission deadline unless a new `create` or a `session.open` gives it a session before then (§14.4); and every `pending` intent that waits for this one and ends with it (`dependency_failed`, §14.7), with its member. `session.open`: the open `create` or `reset` of the member, and whether the call ends it or is refused because of it (§15.4). None of these is bound: they are the state at the time of the summary.

**How the summary is written.** Values are JSON-encoded. A character that acts on the terminal, has no width or changes the order of others is escaped, and so is every space that follows another one in a value. The CLI breaks long lines itself, at the width of the terminal or at 80 columns when that is unknown, and each further row of a line begins with `↳ `, which no value can contain. So no part of a value can look like a line of the summary. On a terminal with fewer than 40 columns the request is refused before the passphrase.

**`operator approve` steps.** (1) Read and validate the request file. (2) Require a running kernel (`status` logic and discovery); otherwise fail with `kernel_not_running`; record its `node_id` and `kernel_instance_id`. Refuse a request for a Swarm with damaged records with `corrupt_store` (§12.3 "Beside damage"). (3) Read the bound facts and what the summary needs from one commit of the ledger, and show the summary. Neither is read again: the grant gets the digest of the facts that were shown, and the gate finds a later change. (4) Apply backoff, read and verify the passphrase ("Backoff", which also sets the counter back). (5) In one transaction: check the operator is not revoked and its credential epoch is unchanged, compare the verified hash ("A secret that was replaced"), insert the grant, append `operator.grant.issued`. The lifetime of the grant begins when the passphrase was verified, so the time to read the summary is not taken from it. (6) If a receipt path is supplied, write it exclusively and owner-only: `{"operationId", "digest", "grantId"}`; if that fails, withdraw the grant in a second transaction if unused, otherwise keep the used record and say that the approval was used already. Exit non-zero in either case. (7) Print `{"grant_id", "expires_at_ms"}`.

### 12.5 Offline downgrade

This section is in `EXT-PASEO.md`. How `swarm show` reads a ledger without a kernel is in §12.3.

### 12.6 Offline adoption

`swarm adopt` is for a Swarm whose operator is revoked. A lost token or passphrase is not a reason to adopt: rotate the operator instead (§12.2).

The command:

1. Takes the instance lock (§12.1) and keeps it until it exits. If `serve` holds it, the command fails with `kernel_running`.
2. Reads the current state and runs every check of step 4. A run that cannot succeed therefore costs no passphrase attempt. If the named operator already has the Swarm, the command says so, changes nothing and exits 0 without asking for a passphrase.
3. Shows on the terminal: the Swarm and its team title, the adopter and the earlier operator ("revoked" only when that is so), the authority, `mode_revision`, `policy_revision`, `lineage_revision`, `placement_revision` and `driver_epoch`, and the drivers and observers that will get the Swarm. It then applies the backoff and verifies the adopter's passphrase against the store. A wrong passphrase writes `operator.passphrase.failed` with `command: "swarm adopt"`.
4. In one store transaction:
   - checks the adopter: not revoked, and its credential epoch unchanged since the passphrase was read;
   - checks that no live operator has the Swarm in its scopes;
   - compares the authority, the revisions and `driver_epoch` with the values it showed;
   - adds the Swarm to the scopes of the adopter and of every live driver and observer created under it, as `swarm.create` does (§12.2);
   - writes the audit event `swarm.adopted`.
5. Prints the adoption record.

**Beside damage.** Damage of another Swarm does not stop the command. In step 2 it gets `corrupt_store` and changes nothing when:

- records of the Swarm are damaged, so that a kernel would not serve it (§15.11);
- a stored grant names no readable Swarm: it may be a grant of this one;
- a grant of the Swarm belongs to no principal that can be read, because that principal may be a live operator;
- the record of the adopter cannot be read, or that of a principal that may be under the adopter, because it would get the Swarm too;
- the operator who got the Swarm last is neither the adopter nor readably revoked. Only a revocation takes a Swarm away from an operator, so a live one has lost its grant. It adopts the Swarm itself to have it back;
- nobody can say who that operator is: the log has no event that gave the Swarm to an operator, the last one names none that can be read, or a later event may be one, because its kind or its Swarm cannot be read;
- that operator is revoked and has a grant, of this or another Swarm, or any other revoked operator has one of this Swarm. A revocation takes all of them away, so the operator may be live.

The command takes no expected values from the caller. It reads, shows and compares the current ones itself, so it needs no `prepare` step.

It changes no authority, revision, `driver_epoch`, policy, lineage, session, delivery, intent or registration, and no revoked principal. It writes no grant row and no operation record. The `principal` commands need no lock, so another terminal can revoke or rotate the adopter, or create a driver under it, while the prompt is open; step 4 sees the result.

**After a crash or a lost reply,** the state is the answer: run the same command again. Either nothing was committed and it asks again, or the operator already has the Swarm.

**Sessions.** The revocation of the earlier operator ended every session that its drivers owned, in every Swarm (§15.4 "Revoking a driver principal"), so no session stays bound to a revoked driver, and the stale-reset rule of §15.4 "A session ends" applies. The adoption brings back none of them: it moves the ownership to the adopter and does nothing else. The members are reached again through a `policy.commit` whose plan has a `create` for them, or a `reset` for one that still has a session (§14.8), or through `session.open` (§15.4).

**Output.** One object, `adopt_record` in `schema/authority.json` (not a wire result): `{"format": 1, "adopted": true, "swarm_id", "operator", "previous_operator"?, "granted": [<driver or observer ID>], "authority", "mode_revision", "policy_revision", "lineage_revision", "placement_revision", "driver_epoch", "closed_transition"?, "adopted_at_ms"}`. `closed_transition` is there only when an extension had something open that the adoption ended. When the operator already has the Swarm, the record has `adopted: false` and the current state, without `previous_operator`, `granted`, `closed_transition` and `adopted_at_ms`. The audit event `swarm.adopted` keeps the same facts, plus `offline: true` and `auth_method: "token+passphrase"`. If stdout cannot be written after the commit, the adoption stands: the command says so on stderr and exits 0, as `principal revoke`.

`previous_operator` is the operator who got the Swarm last: the one in its last `swarm.adopted` audit event, otherwise the actor of the event that made it (`swarm.created`). It is the adopter itself when that one had lost its grant. An event that may be a later one of these makes the operator unknown: its kind is none of the kernel or cannot be read, or it does not say which Swarm it is of. Retention never removes these events. A later rule that does MUST keep the last one of each Swarm: without it nobody can adopt the Swarm.

**Refusals,** checked in this order. Every refusal exits non-zero and changes nothing, except that a wrong passphrase writes its audit event and counts for the backoff.

| Case | Answer |
|---|---|
| `serve` is running | `kernel_running` |
| The adopter is unknown or revoked, or was rotated since the passphrase was read | `forbidden` |
| Unknown Swarm | `not_found` |
| Another live operator has the Swarm | `conflict` / `operator_live` |
| The adopter has no passphrase, a wrong passphrase, backoff, no terminal | As in §12.4 |
| The store no longer has the state that was shown | `conflict` / `revision_mismatch` |
| Damaged store | `corrupt_store`, at any step |

If a damaged store has a Swarm in the scopes of two live operators, the invariant of §12.2 is already broken and nobody can adopt it: `operator_live`, also for either of the two.

### 12.7 The MCP server of an agent

`swarm-kernel mcp` lets an agent in any harness that speaks the Model Context Protocol (MCP) take part in a Swarm. The harness starts one process for each agent session. The process is an ordinary client of the kernel with the role `session` (§15.3): it has no right that its credential does not have, and it needs only the kernel home, the socket and the credential file.

**The credential file** holds the token of §15.3, with at most one newline after it.

- Its path is an argument and no secret. The token itself stands in no argument and in no environment variable.
- The process refuses a file that is a link, is no regular file, belongs to another user, gives rights to group or others, has a second name (hard link), or is larger than 1,024 bytes. It opens the file without waiting and checks the open file. The directory of the file must be a real directory, owned by the user, without rights for group or others.
- The file stays as long as the session, because a harness may start the server again. Whoever issued the credential removes the file when the session ends.
- **Each session has a path of its own.** The process belongs to the Swarm, the member and the session of its first successful `auth`, and refuses a token of any other. A path for each member instead would give the credential of a new session to a process of the old one that starts again.
- The process reads the file for every new connection. An issuer renews a credential by writing a new file and renaming it over the old one while the old credential still works.
- The argument belongs only into a configuration that is made for this one launch. In a configuration of a user, a project or a server, every session that loads it would act as the member.
- A recommended place is a directory `credentials` beside the socket (§12.1), with random file names.

A process of the same OS user can read the file (R1), and so can an agent with an unrestricted shell. Only a sandbox or another OS user prevents that.

**Tools.** `swarm_send`, `swarm_inbox`, `swarm_read`, `swarm_ack` and `swarm_info` stand for `message.send`, `message.inbox`, `message.get`, `message.ack`, and `session.info` with `session.members`. A result is one JSON text.

- `status` is a fixed sentence about the kernel. What a member wrote stands only in `from_member`, and no error has any of it; the names of members are chosen by members too. Control, format and other invisible characters are written as `\uXXXX`.
- A message ID is written `<origin_node>:<origin_seq>`. The Swarm is always that of the credential.
- `outcome` in the result of `swarm_read` is a fixed sentence too. It says to the sender and to the recipient what became of the message, also when it ended (§15.16).
- **Size.** No result is longer than `--result-bytes` (8,192 to 1,048,576; default 16,384). Every message of a page that the kernel returned is in the result of `swarm_inbox`. One whose body does not fit has `body: null`, and `swarm_read` returns the body in parts. When the kernel refuses a cursor, the list starts again from the first message, and the result says so when it lists a message. An empty list says that nothing waits only when the call had neither a thread nor a cursor that the kernel accepted; otherwise it says what it looked at.
- **Limits.** The limits of the kernel for `summary`, `thread_title` and `body` (§3) count bytes of UTF-8. An error for a longer one names the input, its limit and its length.
- **`swarm_ack`** passes on only messages whose body the process has given out completely, unless `unread_ok` is `true`. `swarm_inbox` and `swarm_read` never acknowledge.
- **`swarm_send`** makes a new idempotency key for each message and repeats a call without an answer under the same key. When it is still unknown whether the message was stored, the result says so and has the key as `retry_key`; `unauthenticated` for a call on an open connection counts as unknown (§15.16). A repeat with that key within 7 days of the first call (§8) stores the message at most once. The process accepts only a key that this program made. A call with a `retry_key` never answers that nothing was sent: every failure gives the key back, except that the kernel has another message under it. When a repeat **without** a `retry_key` finds that another message has the key of the first call, the first call stored nothing, and the process sends this message once under a new key, unless it is one that the last sentence of this item holds back. While the process still knows the first call, a repeat may leave out `tag`, `thread_title` and `reply_to`. It may leave out `thread_id` too when it names the `retry_key` or the `reply_to`; otherwise a call without a thread means `general`. A call that names another thread or another `reply_to` than the first one, or a `reply_to` that the first one did not have, is a message of its own. It does not send the same recipient, thread, `reply_to`, summary and body again within 10 minutes unless `again` is `true`.
- **`swarm_info`** names in `you_may_write_to` the members to whom this one may write now, in the order of `session.members` (§15.3). `about_the_list` is a fixed sentence: that the list is of this moment, that it is cut, or why it is empty.
  - A list that does not fit into the result, or that the kernel itself cut, ends with the name in `more_after`. The input `after`, a member ID, asks for the names after it.
  - When the kernel gives no list, `you_may_write_to` is absent and not empty, `about_the_list` says so, and the rest of the result is as always. The process waits at most 2 seconds for the list. When the credential is refused at this moment, the whole call is refused.
  - A kernel that does not know `session.members` answers `protocol_error` and closes the connection (§4). The process then does not ask this run of the kernel for a list again.
  - For a value of `none_because` that it does not know, the process says only that this member may write to nobody now.
  - When `swarm_send` without a `retry_key` ends with `forbidden` or with `not_found`, its sentence points to `swarm_info`.
- **`this_call`.** When the end of a `swarm_send` or `swarm_ack` is unknown, the result says in the field `this_call` what this call got, with one of the values below. An earlier attempt, also one of the same call, may have had another end. A caller repeats only where the table says so, and only a few times: a script that repeats on every unknown end would never stop.

  | `this_call` | What this call got | Repeat |
  |---|---|---|
  | `no_answer` | No answer, and the kernel may have carried it out | yes |
  | `not_reached` | The kernel was not reachable | yes |
  | `busy`, `internal` | This error code (§6) | yes |
  | `conflict` | This error code without a reason, or with the reason `transition_in_progress` (§14.13) | yes |
  | `lasting_conflict` | `conflict` with any other reason, also with one that the program does not know. `reason` in the result says more | no |
  | every other code of §6 | This error code | no |
  | `unknown_code` | An error code that the program does not know | no |
  | `access_ended` | The credential was refused, or speaks for another session now | no |
  | `no_credential` | There is no credential file that the program can use | no |
  | `invalid_input` | The program refused the input | no |
  | `too_large` | The call is too large for the kernel | no |
  | `unreadable_answer` | An answer that does not fit the call. For `swarm_ack` also one that leaves a message out or has a word for it that the program does not know: then `results` is there too and says `unknown` for that message | no |
- A call takes at most about 10 seconds, with every repeat. A connection that is not used for 30 seconds is closed, because all sessions share a limited number (§15.3).

**MCP.** One JSON-RPC 2.0 message per line of at most 1,048,576 bytes; a longer line and a batch are refused. The server serves the revisions 2024-11-05 to 2025-11-25, which begin with `initialize`, and 2026-07-28, in which every request names its version. It sends no request and no notification, and writes no log.

The command is Unix-only so far: elsewhere no credential file passes the checks, and each tool says so.

### 12.8 The commands of an agent

`swarm-kernel agent <command>` is for an agent whose harness can run commands and has no MCP. Each command is one call of §12.7 in a process of its own:

| Command | Tool | Input |
|---|---|---|
| `agent send [--file <path>]` | `swarm_send` | One JSON object with the inputs of the tool, each name once, on stdin or in the file. With `--file`, stdin is not read |
| `agent inbox [--thread-id <id>] [--cursor <cursor>] [--limit <n>]` | `swarm_inbox` | The options |
| `agent read --message-id <id> [--offset <n>]` | `swarm_read` | The options |
| `agent ack --message-id <id> …` | `swarm_ack` | The option, once for each message |
| `agent info [--after <member>]` | `swarm_info` | The option |
| `agent key` | none | None. Prints `{"retry_key"}`. Needs no kernel and no credential |

`agent --help` and `agent <command> --help` print the help as text. What §12.7 says of the credential file, the tools, the size of a result, the time of a call and `this_call` holds here too, and the JSON object is the same, with these differences:

- A sentence names commands and options where that of a tool names tools and inputs. An input of `agent send` that does not exist is named, when it looks like a name.
- **A command knows nothing of earlier ones.** `agent send` cannot notice that the same message was sent before, so running it twice stores two messages. A repeat after an unknown end needs the `retry_key`. `agent ack` acknowledges each message that it is given, whether its body was read or not. So the inputs `again` and `unread_ok` do not exist here.
- `agent send` answers an input that the program itself refuses as refused also when it has a `retry_key`. The sentence then speaks only of this command: an earlier one may have stored a message under the key.

**Input.** The arguments of a process can be read by the other users of the host. So no text of a message is an argument, and the commands other than `send` never read stdin. The `thread_id` of `agent inbox` is an argument. `agent send` takes at most 1,048,576 bytes and reads for at most 30 seconds, from stdin and from the file; the time of the call begins after that. When stdin is a terminal, it ends at once.

**Credential.** `--credential-file <path>` or the variable `SWARM_KERNEL_CREDENTIAL_FILE` names the file, as an absolute path; an empty variable counts as none. When both are there and name different files, the command ends before it reads one. The commands use no token of an operator or driver and do not read `SWARM_KERNEL_TOKEN_FILE`. Every process that an agent starts inherits its variables: **another harness that the agent starts, with an agent of its own, then acts as this member**, and the kernel cannot tell the two apart. Whoever starts one removes the variable first.

**Output.** One JSON object, bounded by `--result-bytes` (§12.7). `--text` prints the same as lines for a human: every line of the text of a member begins with `| `, at most 76 columns are used, and control, format and other invisible characters stand as `\uXXXX`. The bound counts the bytes of the JSON object. A wrong option is reported on stderr only. A stdout that is closed from the start counts as `/dev/null`: the caller wants no result.

**Sandboxes.** The commands need access to the credential file and to the socket of the kernel: a sandbox that forbids the socket looks like a kernel that is not reachable (exit code 4), and that does not pass by itself.

**A command that is killed** before it prints its result leaves nothing behind that says whether the message was stored. Whoever may be killed makes a key first, with `agent key`, and puts it into the input of `agent send`. The same command, run again within 7 days, then stores the message at most once. A key from `agent key` or `agent send` works in the MCP server too, and the other way round. With a `retry_key`, a refusal of the kernel has exit code 5 too: the command cannot know whether an earlier one stored the message.

**Exit codes.** The last column speaks of this command only, not of earlier ones with the same `retry_key`.

| Exit code | Meaning | Was something done? |
|---|---|---|
| 0 | Done. For `ack`: the kernel answered for every message, and `results` says what | yes |
| 1 | The program failed, or it could not write the result of a command that only reads | no |
| 2 | The program or the kernel refuses the input, an option or a variable | no |
| 3 | The kernel refuses the call. Another try right away does not help; the sentence in the result says more | no |
| 4 | The kernel is not reachable, or refuses for a reason that can pass by itself | no |
| 5 | The end is unknown (`this_call`), also when the result of a `send` or an `ack` that reached the kernel could not be written | unknown |
| 6 | The access has ended, or there is no credential file that the program can use | no |

`agent inbox` marks the messages that it lists as `exposed`, and `agent read` the received message that it reads (§15.9), whatever becomes of the output. They stay in the inbox until they are acknowledged.

The exit code for each error code of the kernel, when the call itself gets it:

| Error code | `send` | `ack` | `inbox`, `read`, `info` |
|---|---|---|---|
| `protocol_error` | 5 | 5 | 3 |
| `unsupported_version` | 3 | 3 | 3 |
| `unauthenticated` | 5 | 5 | 6 |
| `unsupported_credential` | 6 | 6 | 6 |
| `forbidden` | 3 | 3 | 3 |
| `not_found` | 3 | 3 | 3 |
| `invalid_params` | 2 | 2 | 2 |
| `conflict` | 4 | 4 | 4 |
| `busy` | 4 | 4 | 4 |
| `stale_lease` | 3 | 3 | 3 |
| `corrupt_store` | 3 | 3 | 3 |
| `internal` | 5 | 5 | 4 |
| any other | 5 | 5 | 3 |

- `unauthenticated` at the `auth` of the connection is 6, because the call was not made. Only a `send` with a `retry_key` ends with 5.
- `conflict` with a reason (§14.13) is 3, except `transition_in_progress`. With the reason `already_committed`, `send` ends with 0: the message is stored.
- `send` with a `retry_key` ends with 5 for every code, and also when the kernel is not reachable or no credential file can be used. There are two exceptions: `conflict` without a reason is 3, because the key belongs to a message with other content, and `conflict` with the reason `already_committed` is 0.

The commands are Unix-only so far, as the MCP server is, except `agent key` and the help.

### 12.9 Online operator commands

These Unix commands use the running kernel's socket. Only inline approvals open the ledger and read a passphrase on the controlling terminal. The commands take the operator token only from the private, owner-only file named by the absolute `--token-file` path in an owner-only directory. The operator's ID is the authenticated ID returned by the kernel. The commands put no token in their standard output or diagnostics.

- **`policy get`** reads `policy.get` and prints its result with `swarm_id` and `swarm_origin`. Use `--out` to write `{"revision", "policy"}` for editing. The file is written completely under an owner-only temporary name beside the final path and then published in a single step. The parent directory must be owner-only. Invisible characters are escaped in the editable JSON. An existing final path, including a symlink, is refused.
- **`credential revoke --credential`** sends that credential ID to `session.credential.revoke`. **`--member`** finds the member in the pages of `swarm.status`, takes its current session ID and epoch, and sends that exact reference. A missing session is a refusal. A later attempt due to `busy` keeps the same reference. The command never follows a replacement session. The answer contains `swarm_id`, `swarm_origin` and `revoked`, the IDs that the kernel revoked. After a member lookup, an empty list says that nothing was revoked and the member may have a newer session.
- **Origin.** `swarm_origin` is `created` or `registered`, as reported by `swarm.status`. If it cannot be determined it is `unknown`. A policy owned by an external authority is refused with `not_kernel_authority`. A failed origin lookup does not change a confirmed revocation.
- **`approvals list`** reads `approval.list` for the named Swarm or for the Swarms returned by `swarm.list`. It renders decision commands from the typed results. It does not submit decisions that require `accept_duplicate`. When no Swarm is named, a Swarm under external authority is listed with its authority and a note that its waiting work is not shown, without affecting the exit status; naming it explicitly is refused. A damaged Swarm or one whose queue otherwise cannot be read is included with its error, other available results are kept, and the exit status is nonzero.
- **Decisions.** `member approve`, `delivery abandon` or `requeue`, and `intent abandon` or `retry` use the inline grant above or `--prepare <new path>`, `operator approve --request`, then `--request <path>` on the same command. The request file's action and any explicitly named Swarm or item must match the command. A requeue or retry that requires `accept_duplicate` is refused before the passphrase; the CLI does not add that parameter. `member reject` needs only the operator token.
- **Inspection.** `swarm list` reads all pages of `swarm.list`; it names damaged entries and exits nonzero on damage or `incomplete`. `swarm status` keeps the first page's summary and `as_of` and reads all member pages. `member list` reads `lineage.get`; `member proposals` and `intent list` read every page of `member.proposals` and `intent.list`, optionally filtering by state. A later page error keeps the rows already obtained and returns a nonzero status. `credential list` reads every page of `credential.list` in the same way and prints `as_of_ms` of the last page and `credentials`, sorted by member and ID, those without a readable one first. `audit list` reads a single page of `audit.list` (default 50, maximum 200), the newest first, and shows `next_cursor` if there are older events. Both also answer for a Swarm with damaged records; a damaged entry names its fields in `damaged` and does not change the exit status. `message list` reads a single page (default 50, maximum 200) and shows `next_cursor` if there is more. Pass it as `--cursor` with the same options. `message get` reads `message.get` by the origin node and sequence in the named Swarm.
- **Token-only changes.** `delivery cancel` sends `delivery.resolve` with `cancel`; only a waiting delivery can be canceled. `member remove` and `swarm stop` use `member.terminate` with `remove` and `stop_all`; the result names the generated members that ended and warns that any `unarchived_members` may still have sessions that must be ended in their harness. Stop disables `spawn_policy.auto_approve` when the policy can be updated; afterwards the CLI reads and checks the policy against its `policy_digest`, retains the stop results, and exits 3 if approval is on again or cannot be confirmed (if the ledger is damaged, repair it as in §15.11 and repeat the stop). Use `policy get --out` and `policy commit` to turn it on again. `member release` calls `member.release` to end an availability wait. `member reset` pins the current session and chooses a fresh replay key; the kernel selects the launch. `session end` pins the current pull-only session and ends it with reason `exited`. Neither follows a replacement session. These commands do not request approval. After an uncertain write they repeat the same request and operation ID on the same kernel instance, for the same operator, within the original deadline. If they cannot confirm the answer, they exit 5 and name the read that shows the state.
- In the message commands, `message_id` and `reply_to` use the same `<node_id>:<seq>` form as `--message-id`. Proposal listings show `decided_by` and `decision_auth_method` when present, show `unknown` for a decided proposal whose operator is recorded without an authentication method or whose decision value is unrecognized, and show only digests of launch material.

Each invocation prints one JSON result or an object with `error`, containing `code`, `message` and, when supplied, a recognized `reason` or `unknown`. With `--text` it prints those values as lines for a person. Both formats escape invisible terminal characters. A wrong invocation gives exit status 2 with a diagnostic on stderr.

Exit status follows §12.8. Status 1 includes inability to publish an output file. Status 3 includes a denied request or a missing record. Status 4 includes an unavailable kernel or persistent `busy`. A `busy` answer can be retried within the command's time limit. If a revocation answer is lost or is replaced by `unauthenticated` after the request was sent, status 5 means the revocation may have happened. Check with `swarm-kernel credential list --token-file <path> --swarm <swarm_id> --all`. Status 6 includes an unreadable token file or a refused login. Status 7 means that a new approval is needed.

**Creating a Swarm and committing a policy.** For `swarm create`, `--file` is a private JSON Swarm definition (§15.5). For `policy commit` it is the private `{"revision", "policy"}` file that `policy get --out` produces. Commit uses the file's revision and computes the new policy digest. A removed member's current driver session is named by exact ID and epoch in an archive plan. The kernel compares the revision, the approval facts and the plan when it receives the request.

- **One command.** With `--file` alone, the command reads the input once, builds and checks a request, shows the approval summary and asks for the passphrase on the controlling terminal. It uses the same request for the grant and for the socket call. The inline grant lasts 30 seconds. The CLI withdraws an unused grant when it finishes; if it cannot, the original expiry holds. A lost answer is retried within the call's time limit with the same operation ID and params. The command never seeks another grant during recovery.
- **Three steps.** With `--file` and `--prepare`, the command atomically writes a new private request file and prints its digest. No grant is issued. Run the printed `operator approve --request <path> --expect-digest <digest>` command, then the original command with `--request <path>` in place of `--file` and `--prepare`. If `--swarm` is supplied with `--request`, it must agree with the file. The command refuses a different method or operator. The grant matches the exact approved request and facts (§12.4).
- Before publication or a passphrase prompt, the online command checks the request-file limit (§12.4) and the size of the actual call against the negotiated frame limit. The output gives the measured size and the limit. Members that share a Role require less space.
- For gated commands a reasonless `conflict` is a refusal (status 3 rather than 4); `transition_in_progress` remains retryable (status 4). After an uncertain inline attempt, return status 7 rather than 5 only if cleanup removes its unused grant and, in the same transaction, finds no other grant record with the same request digest, regardless of use, expiry or facts.

**Opening a session and issuing a credential.** `session open` approves opening or replacing the member's exact current session (or the absence of one) and issuing the first token, in one `session.open` call. `credential issue` approves a token for the exact current session ID and epoch; it does not open a session. Both use the protocol's default lifetime and the member's current grants. No `--prepare` or `--request` is available: the same terminal command that arranges approval must deliver the token to its private output.

- The CLI reserves an owner-only temporary file in the checked output directory before asking for the passphrase. It writes only the token and a newline, syncs the file, and publishes it under `--out` in one step with no overwrite. A process killed between writing and publishing can leave an owner-only temporary file holding a live token; it does not leave a partial credential at `--out`. Use `swarm-kernel credential list` with `--token-file` and `--swarm` to identify the credential and `swarm-kernel credential revoke` to end it. The result gives `swarm_id`, `credential_id`, `credential_file` and `expires_at_ms`; `session open` also gives the new `session` and, if replaced, `revoked`.
- A lost answer or another process making the approved call first can yield `credential_withheld`. The CLI revokes that exact credential ID. If it confirms the credential ended, status 7 names `session list` and `credential list` to look for other sessions and credentials and `credential issue` to obtain a new approval. If it cannot confirm, status 5 names the credential and the command to revoke it. It also attempts revocation if a fresh token cannot be published.
- To renew a credential at a path that an agent already uses, issue to a new path in the same private directory and rename the new file over the old one. Use `credential revoke --credential` with the old ID to end its power.

## 13. Shadow comparison

This section, with §13.1 to §13.8, is in `EXT-PASEO.md`.

## 14. Swarms that the kernel decides for

In a Swarm with the authority `kernel` the kernel decides and records. A driver performs the effects in its harness (delivering prompts, creating and archiving sessions) only on decisions of the kernel. Where the two diverge, the record of the kernel wins and the divergence stays visible.

The schemas do not say which methods are gated; §12.4 does.

### 14.1 Versions and error data

- Versions and capabilities are in §5.
- **Error data.** `forbidden`, `conflict` and `invalid_params` MAY carry `data: {"reason": <string>}`. Errors produced by the rules of §14 and §15 MUST carry a reason of §14.13, except where a rule says that there is no `data`. Schema: `error.json`.

### 14.2 Swarm authority record, lookup and Driver attachment

Each Swarm has one persisted authority record. `swarm.status` shows it (§14.11):

| Field | Meaning |
|---|---|
| `authority` | `kernel`, or `native`: the kernel does not decide in this Swarm |
| `driver_epoch` | Unsigned; advanced by every accepted `driver.attach` |
| `worker_generation` | The highest `worker_generation` accepted by `driver.attach` for this Swarm |
| `placement_revision`, `placement` | Where the Project is, as an opaque reference (§15.8), and how often that changed |

**Authority `native`.** `swarm.create` makes only Swarms with the authority `kernel` (§15.5), and nothing in the core changes that. A `native` Swarm belongs to the extension (`EXT-PASEO.md` §14.2). A driver's `session.bind`, `message.send`, `message.get` and `message.list` (with `viewer`), `driver.attach`, `driver.detach`, `driver.report`, `driver.intents`, `driver.availability` and `capability.check` get `conflict` / `not_kernel_authority` there, and so do `member.*`, `policy.commit`, `policy.get`, `intent.list`, `approval.list`, `intent.resolve`, `lineage.get`, `swarm.status`, `session.open`, `session.end` and `session.credential.issue`. The operator can still read its messages and settle what waits, with `message.get`, `message.list` and `delivery.resolve`. `driver.lease` returns nothing of it. `driver.intent_report` gets `not_found` for an intent that is pinned to a driver (§15.8), and else `not_kernel_authority`. Entries of `driver.reconcile` and `driver.occupancy` for it are ignored. `swarm.list` and `operation.lookup` answer, and `session.credential.revoke` is not refused for the authority. `audit.list` and `credential.list` answer too (§7.1). A session cannot log in there: its credentials end when the Swarm leaves `kernel` (§15.3).

**`swarm.list`** (operator, driver, observer; read-only, never creates). Params: `team_id?`, `cursor?`, `limit?` (default 50, at most 200). For an operator it lists the Swarms in the caller's scopes, oldest first: `{swarm_id, project_id, team_id, origin, registered_at_ms, authority, policy_revision, lineage_revision}`. A damaged Swarm has the entry `{"swarm_id", "damaged": true}` instead, after all others and with any `team_id`, and `incomplete: true` in the result says that one may be missing (§15.11). A Swarm that a stored grant of the caller names and that has no record counts as damaged. A client that lost its own records finds its Swarms again with it. The kernel never says which Swarm belongs to which client: neither a single result nor a matching `team_id` is proof, so the human chooses.

A driver and an observer get entries of `{swarm_id}` only, ordered by ID. `team_id` from them gets `invalid_params`. A driver reads the rest with `swarm.status`. A Swarm that comes while a client reads the pages may be missing in them, so a client that waits for one reads the list again from the start.

**`operation.lookup`** (operator, driver). Params: `method`, `operation_id`. Result: `{"status": "committed", "params_digest", "result"}` or `{"status": "absent"}`, for the caller's own principal (§7.1 scope). `corrupt_store` says that nobody knows: the operation may have committed or not, because its record cannot be read or answers of this caller were lost (§15.11). A client treats it neither as committed nor as absent, and looks at what the operation would have changed. `params_digest` is the request digest of §12.4 over the committed params. A client that lost a reply learns whether its original operation committed without re-sending it. `absent` is final for every request that the kernel had read before the look-up (§8). A request whose bytes may still be on their way is not covered: a client that wants certainty closes the old connection first and repeats the request with the same `operation_id`, which is safe. After a lost answer, a read of a state can show it from before the request, and `operation.lookup` settles it. Not gated; the stored result carries no message content beyond what the original result carried.

**Driver attachment: the execution permit.** In each `kernel` Swarm a Driver principal has at most one attached connection, and only that connection may perform or report native effects for the sessions of this Driver (§15.4). A Driver serializes effects within its worker; the single attachment excludes other workers of the same principal.

- **`driver.attach`** (driver). Params: `swarm_id`, `worker_generation` (unsigned, at most 2^53−1), `binding_kinds` (§15.4), `operation_id`. Result: `{driver_epoch, attach_epoch}`. `attach_epoch` fences the leases of this attachment (§15.4); it is the `driver_epoch` that this attach gave.
  - Accepted for a `kernel` Swarm; on a `native` one it gets `conflict` / `not_kernel_authority`.
  - **Worker generation.** Compared per (Swarm, driver principal) (§15.4): the kernel persists the highest `worker_generation` it has accepted from this driver in this Swarm. A lower one gets `conflict` / `stale_worker` and an audit event. An equal one reattaches the same worker after a reconnect; a higher one is a new worker and is recorded as the new highest. A driver derives it from a counter of its own that it increments at every worker start. A same-user process can forge a higher generation (R1); the target is workers that linger after their driver was started again. The `worker_generation` of the authority record is another number, the highest that any driver ever attached with in the Swarm. A driver MUST NOT take its next number from it: another driver, or the holder of a stolen token, can have set the largest value, which has no successor. The driver's own record stands in `drivers` of `swarm.status` (§14.11), and a driver that has lost its counter goes on from there. `swarm.status` does not answer for a `native` Swarm; there the row stands in the result that `EXT-PASEO.md` §14.2 describes.
  - Each accepted attach advances `driver_epoch` and makes the calling connection the only attached one of its principal, revoking the previous one of the same principal. Attachments of other Drivers stay.
  - `driver.attach` is never answered from a stored result: every call, including a repeat of an `operation_id` with the same params, is evaluated afresh, so a success always means the calling connection is attached at the returned `driver_epoch`; the same `operation_id` with different params gets `conflict` / `operation_conflict`, and `operation.lookup` returns the latest committed attach for it.
- **Attached-only methods.** For a `kernel` Swarm, these are accepted only on the attached connection: `session.bind`, `message.send`, a driver's `message.get` and `message.list` (with `viewer`), `driver.intents`, `member.spawn`, `member.terminate` scope `one`, `capability.check`, `driver.availability`, `driver.detach`, a driver's `session.end` and `session.credential.issue`, and `driver.report`. On any other connection they get `conflict` / `not_attached`, or `attachment_revoked` when this connection's attachment was superseded. `driver.lease` names no Swarm: it returns nothing of a `kernel` Swarm that the connection is not attached to. So an empty answer does not say that the connection is still attached. It is attached only when its row in `swarm.status` has `attached: true` and its own `attach_epoch`. `stale_sessions` of `driver.reconcile` shows it too, but only to a driver that sends a session. `driver.intent_report` gets `not_found` for an intent that is pinned to a driver (§15.8), and else the same error. Entries of `driver.reconcile` and `driver.occupancy` for a `kernel` Swarm from any other connection are ignored (reconcile lists them in `stale_sessions`).
- **Revocation.** When the attached connection closes, behind the requests that the kernel had read from it (§8), or its attachment is superseded (a new attach, which runs behind the requests that the kernel had read from the driver before, §8), every delivery and intent lease issued to it is treated as lapsed at once: a may-have-run effect becomes `uncertain`, or returns to `queued`/`pending` with `outcome_unknown`, according to the lease's recorded capability (§7.1 lapse rule, §14.7). Nothing is re-issued without that flag. A reconnect never revives a lease. What the kernel has not read yet when the new attach arrives is not covered: a driver that wants to be certain waits for the answers to its reports before it attaches elsewhere, or gives the evidence with `driver.reconcile` afterwards. **A restart of the kernel ends every attachment**, so every lease from before it lapses by the same rule, whatever the authority of its Swarm: when its principal attaches again, and at the latest with the first timer pass. There is no grace period. A delivery lease that cannot be written is tried again with the next pass and holds up no other. The intents of one Swarm lapse in one transaction: when one of them cannot be written, all of them stay open, and the next pass tries again. Until then no driver gets such an intent, and no report under an old lease settles it.

  The kernel may work through the Swarms of a closed connection one after the other and answer other requests in between. No request sees a Swarm that it has not reached. A request that names it, or that names no Swarm and comes from somebody who may see it, waits until the leases have lapsed and the events of that are sent. Later requests of the same connection wait behind it. A caller that may not see the Swarm never waits for it, and gets the answer of an unknown ID (§6). A timer pass in between (§7.1) leaves out every Swarm whose leases have not lapsed or whose events are not all sent; what is due there is for the next pass. When at least two passes in a row have left a Swarm out and at least three attachments to it ended with their connections meanwhile, a `driver.attach` to it waits until a pass has reached it, whichever driver asks. The answer comes later, and there is no error for it. So drivers that attach and close again and again do not keep the deadlines of a Swarm from ending. When the leases of a Swarm cannot be written, such a request gets `busy` or `internal` (§6) and changes nothing. The kernel tries again when such a request comes and with its timer, but at most once a second for each Swarm. In between the request gets the same error at once. `driver.detach`, `session.end`, `session.credential.revoke` and `member.terminate` run all the same.

  A `dispatching` delivery always has an open lease with its driver, `driver_epoch` and `attach_epoch`; a stored one without them is damage, and its Swarm is not served (§15.11).
- **Old epochs.** A report for a delivery lease of an earlier attachment of the principal gets `conflict` / `epoch_advanced`; the claim stays `uncertain` (or `queued`/`pending` with `outcome_unknown`) for the late evidence of `driver.reconcile` from the attached connection, or for `delivery.resolve` / `intent.resolve`. For an intent the lapse at the revocation comes first: it is no longer `dispatching`, so `driver.intent_report` gets `stale_lease` and a bind that names it `conflict` / `intent_stale` (§14.3).
- A wedged but connected attached worker keeps its leases until the lease TTL.

**Admission gate.** On a `native` Swarm the methods of §14.6–§14.8 and `driver.attach` get `conflict` / `not_kernel_authority`. While a switch of the extension is open, new admissions can get `conflict` / `transition_in_progress`: `message.send`, `member.spawn`, `member.approve`, `policy.commit`, `member.reset`, `session.bind`, `session.open` and `driver.attach`. A client treats it like `busy`: the request was refused as a whole, and may succeed later.

### 14.3 Effective membership and member state

For a `kernel`-authority Swarm:

- **Effective membership** is the committed policy together with the non-terminated lineage members (§14.4). Authorization uses it as one snapshot: a lineage member is `MemberOrigin::Generated { parent, grants }`; its own grants are its stored `grants` (the default rules when absent), narrowed along its ancestor chain at each check (a configured link through its Role's grants, a generated link through its own grants). The committed policy never gains synthetic Roles.
- **Member state comes only from** the kernel's policy, its lineage and `session.bind` by the attached Driver (§14.2). `driver.occupancy` and `driver.reconcile` occupancy are concurrency inputs only, and `driver.availability` (§14.15) decides only when the member's messages are leased and when they expire; neither is ever member state.
- **Recipients and targets.** A `message.send` recipient must be a policy member or an `active` lineage member; an `admitted` or `terminated` lineage member, or an unknown ID, gets `not_found`. A recipient with no current session is queued and waits for a lease. The same rule applies to the lease-time re-check (§7.1): a recipient or sender that is now `terminated` follows the authorization-loss rule of §8, with reason `member_terminated`.
- **Senders.** The `from` session must be current and belong to a policy member or an `active` lineage member.
- **A member ID names one member for good.** An ID is *used* from the moment it is in a committed policy of the Swarm or in its lineage, also when that member never bound, and it stays used after the member has ended and its records are pruned. An ID that was only proposed is not used. One place that has the ID is enough: its own record, the policy, the lineage, or a session, current or over. When its own record is lost and another of them still has it, that is damage of the Swarm: a request that gives the ID to somebody gets `corrupt_store`, the Swarm is marked, and nothing writes the record again. An ID counts as new only after a read of all records, not after a search that a damaged key can mislead. `member.spawn` and `member.approve` refuse a used ID with `conflict` / `member_exists`. Only the operator brings an ID back, by naming it in a `policy.commit`: it is then the same member again, with its history, its open mail and its idempotency keys, and it starts without a session. With the ID the kernel keeps which drivers asked for the member or for one above it (§12.2 "Which members count"). No answer on the wire shows that list.

**`session.bind`** also follows these rules:

- `intent_id` is required: the bind must complete a `dispatching` `create` or `reset` intent leased to the caller's current attachment, for that member and generation (§14.7, §15.4). Otherwise `conflict` / `intent_required` or `intent_stale`. A plain bind, a hook or a label never registers an epoch.
- The member must be a policy member or a non-terminated lineage member of the generation the intent names; otherwise `not_found`. For a policy member that the policy adopted (§14.8), an intent of its live generation from before the adoption is valid as well.
- The first bind of an `admitted` member makes it `active` and raises `lineage_revision`, in the same transaction as the new epoch and the intent's `done`. The same holds for an adopted member whose generation is still `admitted`, whichever `create` completes, and for `session.open` (§15.4).
- Binds and terminations are serialized by the store's single writer; each transaction re-reads the member state. A bind after a termination gets `not_found`; a termination after a bind revokes the new epoch.

### 14.4 Lineage

A lineage member is a generated member that is not in the committed policy. Fields: `member_id`, `generation` (1 for the first lineage record of that `member_id` in the Swarm, +1 for each later one; nothing in the core makes a later one), `parent_member_id`, `pool?`, `grants` (at most 32, policy grant format; optional: absent means the default rules, and `member.spawn` always sets it), `depth` (1 + the parent's depth; configured members have depth 0; derived, never taken from the wire), `state`, `origin_node` (this node; reserved for multi-device), `admitted_at_ms`, `activated_at_ms`, `terminated_at_ms`, `terminated_reason`, `terminated_by`.

States: `admitted` → `active` → `terminated`; `admitted` → `terminated`. `terminated` is final.

- `admitted`: allowed by an automatic spawn or an approval. Counts toward caps. It cannot send or receive until `active`.
- `active`: its first `session.bind` succeeded.
- `terminated`: frees its cap slot; binds, sends and leases for it fail. No spawn gets its `member_id` again (§14.3).
- **Admission deadline:** an `admitted` member not bound within 15 minutes of `admitted_at_ms` (kernel wall clock) is terminated by the kernel tick with reason `never_bound`, an audit event and its open intents settled (§14.7). In the same transaction every generated member below it ends with `ancestor_terminated`, deepest first, with everything that a termination settles (§14.6), also one that has a session. The tick also ends, in the same way, a live generated member whose parent is neither in the policy nor a live generated member, with everybody below it, as every start does (§15.11 "After the repair"). `principal rotate --leaked` leaves such members (§12.2). The tick resumes after a restart. A backward clock step can delay it (R1).

**One state of the live chain.** A decision that depends on the live chain (the member and each of its ancestors has a current session) and the write that decision allows use the same state of the chain: when one of those sessions ends before the write commits, the write does not happen, and no idempotency key or `operation_id` is recorded. `member.spawn`, `member.approve` and `member.terminate` then answer `forbidden` / `not_live`. The other methods answer as their own check does:

- `message.send`: `forbidden`.
- `session.credential.issue` with a `ceiling`: `forbidden` / `ceiling_exceeds` (§15.3).
- `driver.lease`: the delivery is left out and stays as it was, `queued` and without a new lease epoch; the other deliveries are leased. The kernel signals `delivery.available` again, and the next lease settles the delivery (§7.1).
- `capability.check`: this concerns an answer that would be `allowed: true`. It becomes `allowed: false` and the reason in the audit row is `not_live` (§14.11). A denial allows nothing, so it is not checked again and keeps the reason that the evaluation found.

**`lineage_revision`** is per (Swarm, `origin_node`), separate from `policy_revision`, and raised by every transaction that changes lineage state (admit, activate, terminate, expire). Automatic spawns never change the policy revision. Audit events carry both revisions.

**Caps** (constants):

| Limit | Value | Over the limit |
|---|---|---|
| Lineage depth (hard, approvals included; the schema maximum of `max_depth`) | 16 | `conflict` / `depth_exceeded` |
| Grants of one lineage member: entries / bytes of their canonical JSON (§12.4 `C`) | 32 / 8,192 | `invalid_params` at `member.spawn` and `member.approve`. The byte cap keeps every item of a lineage within one page at the minimum `max_frame` of 16,384 |
| Non-terminated lineage members per Swarm | 256 | `busy` |
| Policy members + non-terminated lineage members per Swarm | 512 | `busy` |
| Pending proposals per Swarm / per parent member | 64 / 8 | `busy` |
| Proposal lifetime | 24 h | `expired` by the tick |
| Admission deadline | 15 min | `never_bound` by the tick |
| Spawn history | pruned when older than 1,440 min | — |

Terminated lineage records, decided proposals and settled intents are retained 30 days, then pruned in bounded passes (§8). A completed `create` or `reset` stays longer while an older one of the same member and generation is stored, and a member while its spawn counts for the rate limit (§14.5) or its `create` is stored. The latest generation of a terminated member also stays while a live one names it as its parent, because a start has to know the parent of every live member (§15.11). Audit events are never pruned.

### 14.5 `spawn_policy`

`policy.spawn_policy` is optional. It is part of the policy digest and changes only through the gated `policy.commit`, or through the `stop_all` rule in §14.6, which can only turn `auto_approve` off. Turning it on again needs `policy.commit`.

| Member | Type | Meaning |
|---|---|---|
| `auto_approve` | boolean | `false` gives every authorized spawn the reason `disabled` |
| `max_generated_members` | integer 0–256 | Non-terminated lineage members; reaching it gives reason `count` |
| `max_depth` | integer 0–16 | A child depth above it gives reason `depth` |
| `allowed_pools` | array of pools, 0–64, unique | A pool outside it, or no pool, gives reason `pool` (§15.6) |
| `rate` | optional `{window_minutes 1–1440, max_spawns 0–1000}` | Automatic admissions in the sliding window; reaching `max_spawns` gives reason `rate`. An admission leaves the window when it is exactly `window_minutes` old |
| `out_of_policy` | optional, `refuse` \| `propose` | What an authorized spawn with at least one reason leads to. `refuse`, also when absent: `member.spawn` is refused with every reason. `propose`: a proposal (§14.6) |

- Absent `spawn_policy` means `auto_approve: false`, 6, 2, `[]`, no rate and `refuse`: every spawn is refused with `disabled` and `pool`.
- With `out_of_policy: refuse` any reason refuses the spawn. With `propose`, reasons only route between automatic admission and a proposal, and an approval overrides them. The §14.4 hard caps refuse even approvals.
- The kernel never writes a default into a policy: a policy without `out_of_policy` keeps its bytes and its digest.
- Counts, depth and rate come from kernel state and the kernel clock: non-terminated lineage members, the chain, and a persisted spawn history of automatic admissions only (approvals do not count).
- `policy.commit` rejects a policy whose members carry `parent_member_id` (`invalid_params` / `generated_member_in_policy`): generated members live only in the lineage.

### 14.6 Member methods

All are refused on `native` Swarms (§14.2). Mutations take `operation_id` with §7.1 idempotency. `parent`/`actor` are `session_ref`s attested by the calling Driver (§7.1 `from` rule). Views: the **lineage member view** carries every §14.4 field except `terminated_*` (`terminated_at_ms` and `terminated_reason` appear only in terminate results); the **proposal view** carries every proposal field. Neither carries prompt text or launch details, only digests.

**Proposals.** Fields: `proposal_id` (`prop_` + base32 of 128 random bits, kernel-assigned), `parent_member_id`, `member_id`, `binding_kind`, `pool?`, `grants`, `depth`, `request_digest`, `launch_digest`, `prompt_digest`, `replay_key`, `reasons` (non-empty subset of `disabled`, `count`, `depth`, `pool`, `rate`), `proposal_digest`, `state` (`pending` → `approved` | `rejected` | `expired` | `superseded`), `created_at_ms`, `expires_at_ms`, `decided_at_ms?`, `decided_by?`, `decision_auth_method?`. `proposal_digest` = `"sha256:"` + hex(SHA-256(C(o))) with C as in §12.4 and o the object of `swarm_id` and every field above from `proposal_id` to `reasons`. A proposal is `superseded` when an approval finds its `member_id` already used, its parent is terminated, or a `policy.commit` makes the policy refuse: when the committed policy has `out_of_policy: refuse` (or no such member), every pending proposal of the Swarm becomes `superseded` in the same transaction.

**`member.spawn`** (driver). Params: `swarm_id`, `parent`, `member_id`, `binding_kind` (never `none`), `pool?`, `grants` (0–32), `request_digest` (SHA-256 of the spawner's full spawn request; never interpreted), `launch_digest`, `prompt_digest`, `replay_key`, `operation_id`. Checks, in one transaction and in this order:

1. `parent` is current (§7.1) and belongs to a policy member or an `active` lineage member: otherwise `forbidden` / `not_live`.
2. `member_id` is not used in this Swarm (§14.3): otherwise `conflict` / `member_exists`.
3. Authorization: every link of the parent's chain is live and grants `swarm.spawn`, and every requested grant is within every link's effective grants: otherwise `forbidden` / `not_granted`, `delegation_exceeds` or `invalid_chain`.

Then, with `out_of_policy: refuse`, the reasons of §14.5: if there is any, the call gets `forbidden` / `spawn_refused` and the checks below do not run. Otherwise, and with `propose`:

4. A pending proposal with the same parent, `member_id`, `binding_kind`, `pool`, grants and digests is returned unchanged (`outcome: "pending"`, no new row). A pending proposal for the same `member_id` with any other content gets `conflict` / `proposal_exists`.
5. Hard caps (§14.4): `busy`.
6. Routing by §14.5. No reason: the member is admitted (`admitted`, generation n), a spawn-history row and a `create` intent (§14.7) are written; result `{"outcome": "admitted", "member", "intent_id", "lineage_revision"}`. Otherwise (`propose`) a proposal is stored, subject to the proposal caps (`busy`); result `{"outcome": "pending", "proposal"}`.

**A refused spawn** carries `data: {"reason": "spawn_refused", "reasons", "next_available_at_ms"?}`. `reasons` holds every reason, in the order `disabled`, `count`, `depth`, `pool`, `rate`. `next_available_at_ms` is present only with the reason `rate` and `max_spawns` above 0: the first time at which the window has room again. The refusal creates no proposal, member, intent or spawn-history row and does not count toward the rate; its audit event (with `policy_revision`) commits before the error is sent. It stores no operation: the same `operation_id` is evaluated again against the current policy. A transport MUST NOT deliver a request twice, because a late duplicate of a refused spawn could be admitted after the policy has changed. The reasons come before the hard caps, so the caller sees all of them; `max_generated_members` and `max_depth` never exceed the caps of 256 and 16.

Every outcome, `refused` included, writes an audit event (parent, `member_id`, outcome, reasons, `lineage_revision`).

**`member.approve`** (operator; gated on every call, §12.4). Params: `swarm_id`, `proposal_id`, `proposal_digest`, `operation_id`. Checks in order:

1. The proposal exists in the Swarm (`not_found`) and is `pending` (`conflict` / `proposal_closed`).
2. `proposal_digest` equals the stored digest: otherwise `conflict` / `digest_differs`.
3. Re-authorization against current state: the parent is a policy member or an `active` lineage member with a live chain, and the stored grants are still delegable: otherwise `forbidden` with the reasons of `member.spawn` rule 3, or `not_live`.
4. `member_id` is still unused (§14.3): otherwise the proposal becomes `superseded` and the call gets `conflict` / `member_exists`.
5. Hard caps: `busy`. `spawn_policy` reasons do not apply.
6. The member is admitted and a `create` intent written with the proposal's pinned digests and `replay_key`; the proposal becomes `approved` with `decided_by`, `auth_method` and `grant_id`. No spawn-history row (manual approvals do not count toward the rate). Result: `{"member", "intent_id", "lineage_revision"}`.

What a human has to acknowledge for one harness is a step of the driver, outside the protocol, before it asks for the approval.

**`member.reject`** (operator; not gated). Params: `swarm_id`, `proposal_id`, `operation_id`. `pending` → `rejected`; a closed proposal gets `conflict` / `proposal_closed`. Result: `{"proposal"}`. Audited.

**`member.terminate`.** Params: `swarm_id`, `scope` (`one`, `remove`, `stop_all`), `actor` (scope `one` only, required), `target_member_id` (absent only for `stop_all`), `operation_id`. Scope `one` is a driver call attesting `actor`; `remove` and `stop_all` are operator calls that need only the Operator token (§12.4): a grant for such a call is neither looked up nor consumed, and `operator approve` refuses the method. A driver calling `remove`/`stop_all` or an operator calling `one` gets `forbidden`. Checks in order:

1. Scope `one`: `actor` is current: otherwise `forbidden` / `not_live`.
2. The target is a non-terminated lineage member. A configured member gets `forbidden` / `configured_target`; an unknown or terminated ID gets `not_found`; `actor`'s own member gets `invalid_params` / `self_target`.
3. Scope `one`: every link of the actor's chain grants `swarm.terminate`, or the actor is an ancestor of the target and its chain grants `swarm.spawn` (§15.6): otherwise `forbidden` / `not_granted` or `not_ancestor`.
4. In one transaction:
   - terminate the target and every non-terminated lineage descendant (`stop_all`: every non-terminated lineage member), with reason `terminated`, `removed` or `stop_all`, and `ancestor_terminated` for descendants; revoke their session epochs;
   - settle deliveries (below) and intents (§14.7): archive intents for current sessions, cleanup intents for every `create` and `reset` that may have run;
   - supersede pending proposals whose parent is terminated;
   - `stop_all` only: end every other pending proposal too, as `superseded`, because what was asked for before the stop must not take effect after it. A proposal made after the stop can be approved;
   - `stop_all` only: if `spawn_policy.auto_approve` is true, commit a new policy revision identical except `auto_approve: false` (`out_of_policy` stays, so later spawns are refused with `disabled` or become proposals), recorded with the call's `auth_method`. This kernel-made revision keeps the committer of the revision it replaces; the call's audit event names the caller. It also keeps the previous revision's `digest`, which then no longer describes the content: a client reads `spawn_policy` from `policy.get` and never infers it from an equal digest. When there is nothing to turn off, the stop commits a new revision with the same content, so that a `policy.commit` made before the stop gets `conflict`. Only a policy that does not match its `policy_digest` gets no new revision (§15.11);
   - one audit event per terminated member, with counts of changed deliveries per state, and one for the call, with the caller and, for an operator, `auth_method`.

Result: `{"terminated": [{member_id, generation, reason}], "intents": [intent_id], "lineage_revision", "policy_revision"}`, deepest member first; at most 256 entries, never truncated.

**Native sessions left behind.** The result may also hold `unarchived_members: [member_id]`, for the scopes `remove` and `stop_all`. These members have ended and have no rights in the Swarm any more. But their session row is damaged (§15.4 "Damaged records"), so the kernel could not issue the `archive` intent for them: their native session may still be running, and somebody has to end it in the harness. That includes a member whose session row is not found, because the row no longer says readably whose it is: an `active` generation has a session with an epoch of at least its `activated_epoch`, ended or not, and one without it is named. It also includes an `active` member that ends without an open session of its own while the Swarm holds an open session row, neither ended nor replaced and not pull-only, whose member cannot be read, or one that names the member but no Swarm of the ledger: that row may be the member's. A row of the Swarm whose member can be read but is no member of the Swarm names nobody. Such a row stays as it is until the repair, and the Swarm is marked; the next start then ends the session (§15.11 "After the repair"). Each of them is also in `terminated`. A damaged session row that is not the member's own neither ends with it nor names it: every row under the name of an `admitted` member, which never bound, and one whose epoch reads as lower than the `activated_epoch` of an `active` member. An earlier holder of the name left it, and its native session may work for another member now. A row whose epoch cannot be read may be the member's. The field is absent when it would be empty. It names no member that was still `admitted`, none whose session had ended before, none whose session is pull-only, and none with an open `archive` intent for that session. A repeat of the operation returns the same field. The audit event `member.unarchived` names the same members.

**Residual of the token-only scopes.** Whoever holds the Operator token can end every generated member, which expires their queued messages; this cannot be undone (ATK-036, ATK-039). A call that changes nothing is still committed and writes one operation and one audit event, without a limit on the number of such calls. Each `stop_all` also writes a policy revision, which has its own event.

**Deliveries of a terminated member** (sender or recipient), in the termination's transaction, follow the §8 authorization-loss rule with reason `member_terminated` (recorded in each delivery's audit event and the per-member summary counts): `queued` → `expired`, or `uncertain` when `outcome_unknown` is set (a kernel-made settlement never takes `queued` to `failed`); `dispatching` → `uncertain` (§8; a later report follows the terminal rule, the Operator settles it with `delivery.resolve`); `uncertain` and terminal states unchanged, except that every delivery which the member sent and which is `uncertain` afterwards is stranded (§15.9). Queue-limit counts are released accordingly. The same holds for a configured member that a `policy.commit` removes, in the commit's transaction. Nothing that waited for the removed member is pushed to a later member with the same ID, and nothing the removed one sent goes out under it. What may have been handed off stays `uncertain`, and `message.inbox` still lists it to a member with that ID. A generated member whose ID the new policy adopts is not removed, and its deliveries stay.

A driver archives native sessions only by leasing the archive intents. An archive failure does not undo the termination: the kernel has already revoked the epochs, so a surviving native session can neither bind nor exchange kernel messages. What a harness lets agents send each other by itself stays outside the kernel (§14.12).

**Reads** (operator and driver; not gated; no message content):

- `lineage.get`: params `swarm_id`. Result: `{policy_revision, lineage_revision, members}` with the non-terminated lineage members (at most 256).
- `member.proposals`: params `swarm_id`, `state?`, `cursor?`, `limit?` (default 50, at most 200). Result: proposals newest first, with `next_cursor` as for `message.list`. A Driver gets them without `replay_key` (§14.7).

### 14.7 Lifecycle intents

`member.*`, `policy.commit` and `swarm.create` decide; they never touch native sessions. Every native lifecycle effect is a kernel-issued **intent** that an attached Driver leases, executes idempotently and settles.

**Fields.** `intent_id` (`int_` + base32 of 128 random bits), `swarm_id`, `kind`, `member_id`, `generation` (lineage members; absent for configured members), `origin` (`spawn`, `approve`, `apply`, `reset`, `terminate`, `remove`, `stop_all`, `parent_removed`, `never_bound`, `superseded`), `expected_session` (the `session_ref` a `reset` or `archive` acts on), `binding` (`archive`: the native handle to archive), `launch_digest` and `prompt_digest` (`create`, `reset`: what the Driver may launch), `placement` (`create`, `reset`: §15.8), `binding_kind` (the kind that a Driver has to declare to get the intent, §15.8), `depends_on` (0–2 `intent_id`s of the same plan), `replay_key`, `state`, `lease_epoch`, `attach_epoch` (while `dispatching`: the attachment that has the lease, §15.4), `outcome_unknown`, `issued_at_ms`, `expires_at_ms`, `settled_at_ms`, `reason`.

**Kinds.** `create` (a new session for a policy member or an `admitted` lineage member), `reset` (replace `expected_session`), `archive` (archive `expected_session`'s native session), `cleanup` (archive whatever native object the Driver created under `replay_key` for a superseded intent).

**Dependencies.** An intent whose `depends_on` names unfinished intents is not leasable. When a dependency ends `failed` or `cancelled`, its dependents become `cancelled` with reason `dependency_failed`. No intent of the core depends on another one today.

**`replay_key`.** 1–128 printable ASCII characters, unique among the Swarm's non-terminal intents (`conflict` / `replay_key_in_use`), supplied by the issuing request (the key under which the harness finds the native object again) and stable across leases. Before the Driver makes a native object for an intent, it MUST look for one by `replay_key`, whatever `outcome_unknown` says. What it may do with what it finds, the rule "An object that the Driver did not start" says.

**Who sees the key.** `driver.intents` always gives it. `intent.list` gives it to an operator, and to the Driver that has or last had the lease: a key names a native object, and nobody else has a use for it. A Driver that never leased an intent gets the row without `replay_key`. `member.proposals` gives the key of a proposal to an operator and to no Driver: the Driver that asked chose it, and gets it with the lease of the `create`. The answer to a `member.spawn`, also to a repeated one, has it, because the caller sent it. `lease_epoch` above 1 says that an earlier lease existed.

**An object that the Driver did not start.** An object under the key proves nothing: the holder of a stolen Driver token can have started it, with a lease or without one. For a `create` or a `reset` a Driver therefore MUST do this:

1. It looks up the `replay_key`, whatever `outcome_unknown` says.
2. When it finds nothing, it first writes a durable record of its own that it starts this work, and only then starts anything.
3. When it finds an object, it takes it over only if it holds that record. Without the record it changes nothing, starts nothing, and reports `refused` with `retryable: false` and the reason `replay_key_in_use`, also when it declared `idempotent_lifecycle`.

The record lives where the Driver runs. A Driver that has lost its records so gives up work that it had begun. The kernel cannot check any of this. When an earlier lease may have run, "One rule" (below) then issues a `cleanup`; after a first lease the object stays for the operator. The other kinds: an `archive` acts on the binding of `expected_session` and takes nothing from the key. A `cleanup` is not bound by the rule: it removes what is under the key, whoever made it, within its own rule below.

**`idempotent_lifecycle`.** A Driver MUST NOT declare this capability unless both of these hold. First, repeating an intent under its `replay_key` continues the earlier attempt and never creates a second native object, even while that attempt may still be running. Second, it reports a `create` or `reset` as `refused` only when its look-up shows that no earlier attempt has left a native object or still can. The kernel relies on the first when it offers a lapsed intent again without the operator, and on the second when a retryable refusal clears `outcome_unknown`, after which an expiry issues no `cleanup`.

**States.** `done`, `failed` and `cancelled` are terminal. These are all changes of state; the rules below say more about each:

| From | To | When |
|---|---|---|
| `pending` | `dispatching` | `driver.intents` leases it |
| `pending` | `cancelled` | It never ran, and its member or session is gone, `session.open` gave the member a session, what it waited for has ended without `done`, or `--leaked` ends it (§12.2). Also an `archive` whose object is in use again |
| `pending` | `failed` | It expires, also when its member ends as `never_bound`, an operator abandons it, or an earlier lease may have run and it can no longer be bound or `--leaked` ends it (§12.2) |
| `dispatching` | `done` | The bind that names it, a report or evidence |
| `dispatching` | `failed` | A final refusal, it can no longer be bound, `--leaked` ends it (§12.2), or an operator abandons it |
| `dispatching` | `pending` | A retryable refusal, or evidence `not_attempted`. Also a lapse, a report `uncertain` or evidence `unknown`, when the lease declared `idempotent_lifecycle` |
| `dispatching` | `uncertain` | A lapse, a report `uncertain` or evidence `unknown`, when it did not |
| `uncertain` | `done` | Evidence |
| `uncertain` | `failed` | Evidence `refused`, it can no longer be bound, `--leaked` ends it (§12.2), or an operator abandons it |
| `uncertain` | `pending` | An operator retries it |

- `create` and `reset` become `done` only through the `session.bind` that names them (§14.3); the bind and the intent's completion are one transaction. `archive` and `cleanup` become `done` through `driver.intent_report` or the evidence of `driver.reconcile`.
- **One rule.** When a `create` or `reset` that may have run can no longer be bound, the kernel ends it as `failed` and issues a `cleanup` with the same `replay_key` in the same transaction; a later bind or `intent.resolve` naming it gets `conflict` / `intent_stale` or `intent_closed`. "May have run" means `dispatching`, `uncertain`, or `pending` with `outcome_unknown`. One that never ran leaves nothing behind and gets no `cleanup`. A final refusal (`refused` with `retryable: false`, or `refused` evidence) speaks only for the lease it names, so it counts as "can no longer be bound" when an earlier lease may have run: from `dispatching` when `outcome_unknown` is set, and from `uncertain`, where the lapse has set that flag for every intent, when `lease_epoch` is above 1; whether the refusing lease declared `idempotent_lifecycle` makes no difference. The intent then ends as `failed` without a `reason`, like every refused one, and the `cleanup` has `origin` `superseded`; it may find nothing. A refusal of the only lease gets no `cleanup`. The operator's `abandon` (below) is the one exception: it ends the intent without a `cleanup`.
- **Driver rule for `cleanup` and `archive`.** A Driver MUST NOT archive a native object that a current session which the Driver owns is bound to, in any Swarm. If the object it finds under the `replay_key` of a `cleanup` is bound to a current session, or if it finds none, nothing is left to remove, and it reports `done`. If it cannot tell, it reports `refused` with `retryable: true` and archives nothing. The kernel cannot check this for a `cleanup`: it never learned which native object, if any, the unfinished attempt created. For an `archive` it does what the next rule says, but one that is already leased when a session is bound to its object depends on the Driver. An object that can never be archived is reported as `refused` with `retryable: false`; otherwise its intent stays open for up to 30 days and the member stays `member_busy` for an Apply plan.
- **Revocation.** When the member is terminated or removed from the policy, its generation changes, or `expected_session` stops being current, its open `create` and `reset` intents for the old state can no longer be bound: those that may have run become `failed` / `superseded` by the rule above, the others `cancelled` / `superseded`. When the member itself ends as `never_bound` (not one below it), its `pending` `create` becomes `failed` / `expired` instead, by the same rule. An open `archive` or `cleanup` continues, because nothing else ends the native session it names. The one exception is a native object that is in use again (next rule).
- **An `archive` of an object in use.** An `archive` ends the native object of the session it names, so it must not run once another session uses that object. Two sessions use the same object when they have one owner and an equal `binding`, compared by value and not as text. The kernel makes such an `archive` `cancelled` / `superseded` in two places. A `session.bind` cancels every `pending` `archive` of the Swarm for the object it binds, whichever member it names. And when `driver.intents` would lease an `archive`, also after a lapse or a `retry`, the kernel compares it with the current sessions of the owner in **every** Swarm, because a native object can be bound in more than one, and cancels it instead when a session other than the one it names uses the object. An `archive` of a member's own current session is leased as planned. A session record whose ID or `binding` cannot be read is not compared, so for its object the driver rule above is the only protection. No bind changes an intent of another Swarm.
- **Expiry.** A `pending` intent past `expires_at_ms` becomes `failed` / `expired`, by the rule above when it may have run (the `cleanup` then has `origin` `superseded`). `archive` and `cleanup` intents expire 30 days after issue, so that they outlive a Driver that stays away; `create` intents of lineage members expire with the member's admission deadline, and expiring one terminates the member as `never_bound`, with everybody below it (§14.3); every other intent, including the `create` of a configured member, expires 15 minutes after issue and terminates nothing.
- **Per member order.** At most one intent per member is `dispatching`; later ones wait. Caps: 8 non-terminal intents per member and 1,024 per Swarm, else `busy` for the request that would issue them. `archive` intents issued by a termination, and every `cleanup`, are exempt from the caps so that terminations, binds and expiry always complete. While 512 or more exempt intents of the Swarm are non-terminal, every operation that adds a member or issues a counted intent answers `busy`: `member.spawn`, `member.approve`, `member.reset` and a `policy.commit` whose plan issues intents. Terminations, binds, reports and resolutions are never refused for it. This bounds the non-terminal intents of a Swarm plus its live lineage members at 1,024 + 511 + 256 = 1,791.

**`driver.intents`** (driver; requires the `lifecycle` capability, else `forbidden`). Params: `swarm_id`, `max` (default 16, at most 64). Returns `pending` intents in issue order, subject to the per-member rule, each moved to `dispatching` with `lease_epoch` + 1 in the same transaction. The leasing attachment, the current `driver_epoch` and whether the connection declared `idempotent_lifecycle` are recorded with the lease. A `lifecycle.available` event (like `delivery.available`, at most one per 100 ms) hints at new intents.

**`driver.intent_report`** (driver; attached, §14.2). Params: `intent_id`, `lease_epoch`, `outcome`: `{"kind": "done"}` (only `archive` and `cleanup`; for the others `conflict` / `bind_required`), `{"kind": "refused", "retryable": bool, "reason"}` or `{"kind": "uncertain"}`. `not_found`, `stale_lease` and the terminal rule apply as for `driver.report` (§7.1). `refused` non-retryable → `failed`, with a `cleanup` where the one rule above asks for it; `refused` retryable → `pending` (clears `outcome_unknown` only when the lease declared `idempotent_lifecycle`); `uncertain` and a lapsed lease (lease TTL as §8, or the attachment revoked) → `pending` with `outcome_unknown` when the lease declared `idempotent_lifecycle`, else `uncertain`. Result: the new state.

**`driver.reconcile`** also takes `intents`: evidence `{intent_id, lease_epoch, evidence}` per intent lease, with the durability requirements of §7.1:

| Evidence | From `dispatching`, leased to the current attachment | From `uncertain`, when the Driver declared `lifecycle` |
|----------|----------------------------------------------------------|--------------------------------------------------------|
| `done` for an `archive` or `cleanup` | `done` | `done` |
| `done` for any other kind (the bind is missing) | Ignored, audited | Ignored, audited |
| `refused` | `failed`, with a `cleanup` where the one rule above asks for it | The same |
| `not_attempted` | `pending`, `outcome_unknown` unchanged | Stays `uncertain` |
| `unknown` | The lapse rule of `driver.intent_report` | No change |

An entry counts only from the attached connection and with the intent's current `lease_epoch`. Entries for any other state, `pending` with `outcome_unknown` included, are ignored. Of several entries for one intent, the first with its current `lease_epoch` decides, also when it changes nothing. A lost connection has already lapsed its leases when the Driver is attached again (§14.2), so for `uncertain` the `attach_epoch` of the lease does not matter. An intent that may have run is pinned to one driver principal and kind, and only an attachment of that principal which declares the kind can settle it (§15.8). It needs the `lifecycle` capability, because only such a Driver can lease intents.

**`intent.resolve`** (operator; gated; bound facts in §12.4). Params: `intent_id`, `action` (`abandon` → `failed`; `retry` → `pending` with `outcome_unknown` kept and `expires_at_ms` renewed to now plus the lifetime of the kind, except that the `create` of a lineage member keeps its admission deadline), `accept_duplicate?`, `operation_id`. `retry` is only for `uncertain` intents and `abandon` for every open one (§15.8), else `conflict` / `intent_closed`. `retry` of an intent whose last lease did not declare `idempotent_lifecycle` requires `accept_duplicate: true`, else `conflict` / `accept_duplicate_required`. Audited.

**Reads.** `swarm.status` (§14.11) returns intent counts per state; `intent.list` (operator, driver; params `swarm_id`, `state?`, `member_id?`, `cursor?`, `limit?`) returns intent records (identifiers, digests, states and reasons; never prompt text or launch details), newest first, paginated as `message.list`.

### 14.8 Apply plan, reset and placement

**`policy.commit` with a plan** (required on `kernel` Swarms, where it is gated; bound facts in §12.4). `plan` is an array of 0–512 entries, one per member at most: `{"action": "create" | "reset" | "archive", "member_id", "expected_session"?, "launch_digest"?, "prompt_digest"?, "binding_kind"?, "replay_key"}`:

- `create`: the member is in the new policy and has no current session and no non-terminal intent; needs both digests and the `binding_kind` (§15.8). This holds also for a member that the committed policy does not have: a live generated member that the policy adopts may be running, and a `create` would start a second agent for it.
- `reset`: the member is in the new policy and `expected_session` is its current session; needs both digests and the `binding_kind`.
- `archive`: `expected_session` is the member's current session.
- For a `reset` and an `archive` the member must be in the committed policy as well, else `plan_invalid`: the commit that adopts a member or brings it back does not also stop or replace the agent that it takes over. A second commit does.
- Every member that the new policy removes and that has a current session needs an `archive` entry (`invalid_params` / `plan_incomplete`). Lineage descendants of a removed configured member are terminated with reason `parent_removed`, and their archive and cleanup intents are issued by the kernel. A descendant that the same commit names in the new policy is adopted instead: the operator approved it by name, so it is not terminated, and its session, deliveries, credentials and open intents stay: one that has not bound yet still binds with its `create` (§14.3), and if that expires first, only the intent ends. `member.reset` uses the launch that the member was last bound with, before or after the adoption. The termination does not go through an adopted member, so what is below it stays as well. From the commit on, the adopted member has the rights of its policy Role and no others, and every member below it is narrowed by them (§14.3).
- **A used ID that the policy gives again** (§14.3), to a member that comes back or to a live generated member that it adopts, takes over whatever still names that ID. So such a commit is refused with `corrupt_store` and changes nothing while an unsettled session, delivery, proposal, intent or lineage record of the Swarm is damaged (§15.11 "After the repair").
- A removed member that the policy had adopted before still has a live lineage generation. The commit terminates it with reason `removed`, so that it does not come back as `active`; everything below it ends with `parent_removed`, and its open `create` and `reset` intents end like those of every removed member.
- Any other inconsistency: `invalid_params` / `plan_invalid`; a member with a non-terminal intent: `conflict` / `member_busy`.
- The policy revision, the terminations and every intent commit in one transaction; the result adds `intents` (`[{member_id, intent_id}]`: every new intent that names a member, in issue order, the kernel-issued archive and cleanup intents of terminated descendants and removed members included) and `lineage_revision`. There is no prepared state: a crash leaves either the whole plan or nothing.
- A policy whose `out_of_policy` is `refuse` or absent also closes every pending proposal as `superseded`, in the same transaction (§14.6).

**`member.reset`** (operator; not gated: token-only and audited). Params: `swarm_id`, `member_id`, `expected_session`, `replay_key`, `operation_id`. Issues one `reset` intent pinned to the member's **approved launch**: the `launch_digest` and `prompt_digest` of the last `create` or `reset` intent that completed for that member (and generation), persisted with the member when its bind completed. The kernel keeps only the launch of the latest such bind, so the answer does not depend on intents that retention removes. The request cannot supply digests, so a token-only reset cannot introduce a new launch; a member with no approved launch gets `conflict` / `launch_unknown`. It gets a launch with a `reset` entry of a gated `policy.commit` plan, which is also the way to new or changed digests; when that `reset` has completed, `member.reset` works again. The member must be a policy member or an `active` lineage member whose current session is `expected_session` (`conflict` / `revision_mismatch` otherwise). Result: `{"intent_id"}`. `queued` deliveries wait for the new epoch.

**Placement.** `placement` and `placement_revision` of the authority record (§15.8) are set by `swarm.create` (§15.5). Only `swarm.create` sets them, so an operator did.

### 14.9 Switch (online)

This section is in `EXT-PASEO.md`.

### 14.10 Downgrade and the hand-back record

This section is in `EXT-PASEO.md`.

### 14.11 Capability checks, status, provenance and who sees which messages

**Provenance (`as_of`).** Results of `message.get`, `message.list`, `swarm.status`, `lineage.get`, `intent.list` and `capability.check` for a Swarm carry `as_of`: `{policy_revision, lineage_revision, placement_revision, driver_epoch, attach_epoch?, read_at_ms}`, all read in the same transaction as the result. Each page carries its own `as_of`; a client that caches pages keeps them per `as_of`. `attach_epoch` is there only for an attached Driver and is that of its own attachment. When it is missing after a `driver.attach`, another connection has taken over or the attachment has ended.

**`capability.check`** (driver). Params: `swarm_id`, `actor` (`session_ref`), `capability` (a grant capability, `schema/policy.json`), `scope?` (one string, 1–1,024 bytes as `string_scope` items), `purpose` (an opaque string of 1–64 bytes, §15.6; recorded only). The actor must be current and belong to a policy member or an `active` lineage member (`forbidden` / `not_live`). The kernel evaluates the actor's effective grants (§14.3) for the capability and scope under the current revisions. Result: `{allowed, actor_epoch, as_of}`; `allowed: false` carries no reason on the wire (the reason is recorded only in the audit event). Read-only apart from one audit event per evaluated call (actor, capability, purpose, SHA-256 of `scope`, outcome). A caller that gates an effect of its own with the answer asks again immediately before the effect and compares `as_of`.

- **Evaluation**. The invariant: `capability.check` never answers `allowed: true` where the operation it describes would be refused, and, for `team.message`, never answers `false` where `message.send` would admit. Rule (a) runs over the actor's live chain (the actor and, for a generated member, each ancestor), and every link must pass:
  - (a) `team.message` with `scope`: the scope is the recipient's `member_id`, and the answer is `message.send`'s own decision (§7.1 steps 2–3), computed by the same kernel function: the recipient is a policy member or an `active` lineage member and not the actor, and the policy allows the pair, including the topology exception of §15.6 (a generated member may message its direct parent and every `contact_members` entry while its chain is live, given at least one explicit `team.message` grant of its own). A scope that is not a member ID, an unreachable recipient or the actor itself is `allowed: false` (`message.send` answers `invalid_params`, `not_found` or `invalid_params` there). `team.message` without `scope` and every other capability: omitted grants allow what they imply (§15.6). With explicit grants, a grant of that capability must exist; a question without `scope` is allowed by any such grant; with `scope`, by an unscoped grant or one whose scope list contains the string exactly. An extension capability needs an explicit grant.
  - (b) Scope strings are compared byte for byte. The kernel has no glob, prefix, host or path interpreter: a grant `files.read ["/repo/*"]` does not cover `/repo/a.md` (`allowed: false`), while an unscoped grant covers any scope. For `files.read`, `files.write` and `web.fetch` the check is therefore a conservative pre-check that may answer `false` where the harness would allow; the harness stays authoritative for those effects. The error direction is always deny.
- **Kernel only.** `capability.check` and `swarm.status` answer `conflict` / `not_kernel_authority` on a Swarm whose authority is not `kernel` (§14.12). A `capability.check` must arrive on the attached Driver connection (`conflict` / `not_attached`).
- **Order and audit.** Scope, authority and attachment are checked first, then the budget below, then the actor (`not_found` for a session the caller never bound; `forbidden` / `not_live` when its epoch is not current, or for a member in neither the policy nor the lineage). Only a call that reaches evaluation writes its audit event, `capability.checked`: the principal, the actor session and epoch, member, capability, purpose, the SHA-256 of `scope` (or `-`), `allowed` and the deny reason. The reason is the one the evaluation found, or `not_live` when it allowed the action and a session of the live chain ended before the audit event was written (§14.4). The scope itself is never stored. Its detail is at most 460 bytes. The longest measured rows, with a 64-byte member ID, purpose and extension capability name, a 32-byte namespace and a 53-bit epoch, have 451 bytes for a session principal and 450 for a driver; the longest reason name would make them 458 and 457.
- **Budget**. Each (principal, Swarm) pair has a token bucket: `capability_check_burst` calls (default 60, 1–10,000) refilled at `capability_check_per_minute` calls per minute (default 10, 1–6,000). The kernel refuses to start with a value outside these bounds. A call over budget gets `busy` with `retry_after_ms` (the time until one call is available, at least 1), writes no audit event and allows nothing. Buckets live in memory: closing a connection or reconnecting never refills one; only a full bucket is dropped, and a restart starts every pair full (a recorded residual). Ledger growth per pair is at most burst + per_minute × 1,440 rows a day, 14,460 at the defaults. Measured on the SQLite `audit` table with a 334-byte detail, a row takes about 459 bytes with its index, so at most about 6.6 MB per pair per day. The total scales with the number of (principal, Swarm) pairs in use.

**`swarm.status`** (operator, driver; not gated; kernel only; no message content). Params: `swarm_id`, `member_cursor?`. Result:

- `origin` (`created` | `registered`, §15.5), the authority record and the revisions;
- `pools`, one row per pool: `{pool, cap?, occupied, dispatching, queued, uncertain}`, computed as for `driver.lease` from the kernel's queue and the Driver occupancy reports;
- `members`, at most 512: `{member_id, origin (configured | generated), state, generation?, session?, owner?, owner_attached?, pull_only?, suspended?, occupancy?, queued_in, queued_out}`. `queued_in` and `queued_out` count the member's non-terminal deliveries (`queued`, `dispatching`, `uncertain`) as recipient and as sender, as the §7.1 `message.send` rule 6 limits do. `owner` is the principal of the current session (§15.4). `owner_attached` says whether that Driver is attached and declares the kind of the session. A pull-only session has `pull_only: true` instead. `suspended: true` stands there while the rotation of a leaked token has the session suspended (§12.2);
- `intents`, the counts of the open ones per state;
- `drivers`, one row per attachment record, at most 16: `{driver_id, attached, attach_epoch, worker_generation, binding_kinds}`;
- `as_of`.

A client never substitutes the queue of a harness for it.

- **Availability.** In a session with the capability `availability`, the row of a member that is not `available` also has `availability` (§14.15). It counts for the page size as every other part of the row: a page then holds fewer members, and one member always fits at the smallest `max_frame`.
- **Member paging**. Members are the policy members and every live (non-terminated) lineage member, ordered by `member_id`, at most 512 per page and fewer when the encoded result would exceed `max_frame` (at least one). `members_next_cursor` is present only when more members remain; the next page passes it as `member_cursor`. The cursor is bound to the params and the principal (§7.1). Every other part of the result (pools, intent counts, drivers, `as_of`) always covers the whole Swarm, on every page.
- **Pools.** One row per pool that has a configured cap, a non-terminal delivery or a reported occupied session; at most 64 rows. A Swarm that would need more is answered `internal` with an operational note. The same holds when the rows of pools and drivers do not fit into `max_frame`: at their longest (64 pools and 16 drivers with 8 kinds each) they take about 24,000 bytes, so only a kernel with a `max_frame` below 32,768 can get there.
- **Bounded reads.** The result is computed in one transaction from point and index reads, the same reads as the `driver.lease` view: the policy and the live lineage (at most the §14.4 lineage cap, 1,791), the Swarm's non-terminal deliveries (at most the per-Swarm queue limit, 4,096), one lineage point read per distinct recipient that is no longer a member, its open intents (at most 1,024), the current sessions of pending recipients and of reported busy sessions, and one current-session point read per member on the page (at most 512). It never reads message bodies, terminal deliveries or retired lineage generations.

**Who sees which messages:**

- An operator's `message.get` and `message.list` are token-only (§12.4) and return every message of the Swarm. Both results carry `as_of`. A cursor carries no authority and is valid only for the same params and the same principal. A client must not show this unfiltered view to a member; a view for one member uses the proof below.
- A driver reads with `viewer` (§7.1), which must be the current session of a policy member or an `active` lineage member of a `kernel` Swarm; the viewer sees exactly its own member's messages. A read with `viewer` is accepted only on the attached connection (§14.2). A request with `viewer` from an operator or a session gets `invalid_params` before any of this, whatever the Swarm (§7.1).
- No other proof of a member viewer is accepted: a member ID, the ID of an agent in its harness or a field of another program never stands in for one.

### 14.12 Authority separation and fail-closed rules

- **Drain** is `driver.lease` (§7.1) on kernel state only: the kernel's queue order, FIFO and round-robin, its own `dispatching` holds and the authenticated Driver's occupancy reports as the concurrency input. A cap, a position or a count that a driver reports beside them is never read.
- **Expiry** uses the kernel's clock and the `expires_at_ms` that the kernel set, at admission or by the rule of §14.15. Points in time that a driver reports are never read; `retry_after_ms` (§14.15) is a duration, and the kernel bounds it.
- **Fail closed.** What is missing or cannot be read leads to a refusal, never to an allow:

  | What is missing | What the kernel answers |
  |---|---|
  | The current session | A known session that is not current: a `parent` or `actor` gets `forbidden` / `not_live`; a sender gets `conflict` (stale epoch, §7.1). A session reference the kernel never bound gets `not_found` (§7.1). A recipient without a session is queued, never delivered without a lease |
  | The member | A member in neither the policy nor the lineage: `not_found` (recipient, target, bind) or `forbidden` / `not_live` (sender, parent, actor; a sender's current session whose member is in neither gets `not_live`, not the stale-epoch `conflict`) |
  | The proposal | `member.approve` of an unknown proposal: `not_found`. The approval gate (§12.4) runs first: without a valid grant the call gets `forbidden` / `approval_required` before the proposal is looked up |
  | The policy | No committed policy: every method that needs one gets `not_found` |
  | The means to decide | `internal`; nothing is committed |

  A decision cannot rest on an outdated policy: it uses the current revisions in the same transaction.

- **Driver trust (residual).** The kernel trusts the authenticated Driver's attestation of `from`, `parent` and `actor` sessions, its occupancy reports, its availability reports (§14.15) and its outcome reports (R1/A4, ATK-029 to ATK-031). `handed_off` means that the harness accepted the prompt, and never that a message was read. Every other value that a driver reports about its harness, for example a count, a cap or a time, is a record only, whichever driver it is.
- **What a harness does by itself (residual).** Tools with which agents of a harness message, start or stop each other without the kernel stay outside it. Finding such actions is the driver's concern, and the kernel never counts them as evidence.

### 14.13 Error reasons

All values of `data.reason` in the core (`schema/error.json`; §15.15 says what a client does with one that it does not know):

| Code | Reasons |
|---|---|
| `forbidden` | `approval_required`, `not_live`, `not_granted`, `delegation_exceeds`, `invalid_chain`, `not_ancestor`, `configured_target`, `spawn_refused` (with its `reasons`, §14.6), `ceiling_exceeds`, `binding_kind_undeclared` |
| `conflict` | `not_kernel_authority`, `transition_in_progress`, `revision_mismatch`, `not_attached`, `attachment_revoked`, `stale_worker`, `epoch_advanced`, `launch_unknown`, `member_exists`, `member_busy`, `proposal_exists`, `proposal_closed`, `digest_differs`, `intent_required`, `intent_stale`, `intent_closed`, `bind_required`, `replay_key_in_use`, `operation_conflict`, `depth_exceeded`, `accept_duplicate_required`, `swarm_exists`, `binding_in_use`, `kind_change_gated`, `owner_changed` (`delivery.resolve requeue` of a stranded delivery or outside its domain, §15.9), `operator_live` (only printed by `swarm adopt`, §12.6; no method returns it), `capability_required` and `already_committed` (§15.15) |
| `invalid_params` | `self_target`, `generated_member_in_policy`, `plan_incomplete`, `plan_invalid` |
| `busy` | `credential_limit` |
| `protocol_error` | `unknown_method` |

**A change by somebody else is not a `conflict` of the caller.** `principal revoke` and other commands write to the ledger while a request runs. When one of them changes what a `member.spawn`, `member.approve`, `member.reject`, `member.terminate`, `member.reset`, `member.release`, `policy.commit`, `delivery.resolve`, `intent.resolve`, `session.open`, `session.bind`, `session.end`, `driver.detach`, `driver.report`, `driver.intent_report` or `driver.availability` rests on after its checks and before its write, that write stores nothing, and the kernel runs the request once more on the new state. The caller gets the answer for that state: a request that names a session or a revision which is no longer current gets its usual refusal. So the decision about a proposal that a `--leaked` command has rejected meanwhile gets `conflict` / `proposal_closed`. When the same happens to the second run, the answer is `busy` with `retry_after_ms`, and nothing is stored. An approval that the request used stays used up (§12.4 "Consume first"), so the same request then needs a new one. The second run compares the bound facts of the approval again. When the change was one of them, as for a `delivery.resolve`, or an `intent.resolve` with `retry`, whose delivery or intent changed meanwhile, the answer is `approval_required` and not `conflict`: the operator looks at the new state and approves again. `abandon` of an intent binds no facts, so its second run ends the intent in the state that it finds, or gets `conflict` / `intent_closed` when the intent is over. A report of a driver is judged again in the same way: when the command has stranded the delivery (§15.9), its outcome is still stored. It gets `stale_lease` only when its lease is over, and `conflict` when the delivery or the intent has ended (§7.1).

`not_found` has the shape of §6, and so has `busy` in every other case. A `forbidden` reason never reveals resources of another Swarm (§6).

The `reason` of an intent that the kernel ended: `superseded`, `expired`, `dependency_failed`, `abandoned` (§15.8). It appears in `intent.list`, in audit events and in the settlement results. The audit event of a delivery also names `member_terminated` (§14.6) and `owner_changed` (§15.9). `EXT-PASEO.md` §14.13 has the reasons that only the extension gives.

### 14.14 Conformance vectors needed

This list is in `docs/vectors-needed.md` (§10).

### 14.15 Member availability

`kernel` Swarms only. Every message here needs the capability `availability` (§5). On a connection for which the kernel did not echo it, the two methods of this section get `forbidden` (no `data`) and no result carries a field that this section adds: its shape is that of a kernel without this section. Values can still differ, because the state is the same for everyone: `expires_at_ms` of a held message is later, and `delivery.available` is not sent for messages that wait for an unavailable member.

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

Any other member of params, such as a provider text, is `invalid_params`. Result: `{"state", "duplicate"}`, with `state` the state after the call (`available`, `unavailable` or `probing`).

- **Checks, in order;** the first that fails decides: the params (`invalid_params`), Swarm in scope (`not_found`), authority and attachment (§14.2), capability, session (`not_found` when unknown, of another Swarm or not bound by this Driver; `conflict` when its epoch is not current), `report_id` (**Repeat**), budget. Only a report that passes all of them and changes the record takes a token, when the change is stored. A repeat, a refused report, one whose change could not be stored and every `available` take none, so a repeat gets its answer also when the budget is used up.
- **Meaning.** `unavailable`: the last turn of this session failed for a cause outside the member's work. `available`: a turn of this session completed. A canceled turn proves neither, and the Driver reports nothing for it. Assistant text is never evidence.
- **Reason.** The kernel records and returns it. No kernel rule depends on it. The Driver decides for which reasons it gives a `retry_after_ms`. For `content_refused` and `unknown` it SHOULD send 0 for the first failure and a growing time for each further one without a good turn (for example 1, 5, 15, then 30 minutes). With 0 each time, a conversation in which every turn fails would use up the whole queue; with a long first wait, one message that trips a content check could silence a member.
- **Time.** `retry_after_ms` counts from the kernel's commit of the report, on the kernel's clock. Without it, only the other events below end the wait. A record stores the report time, the duration and the end. When a ledger is opened and the end is further away than the duration, because the wall clock went back while the kernel was stopped, the end becomes now plus the duration and is stored. The kernel does this as its own work after each start, before the first request that it handles, so no client sees the stretched end; it writes no audit event. If the write fails, the timer pass tries again, never a request, and reads can show the stretched end until it succeeds. So each such restart can bring back at most the whole duration, never more. Elapsed times are never negative: `for_ms` is 0 when the stored start lies in the future. The hard end of a message (**Expiry**) is a stored deadline like any other: within one process a clock that goes back does not move it, and over a restart it has the same limits as every `expires_at_ms`.
- **When the wait is over.** The kernel's timer pass makes the change, at the first pass at which now ≥ end. Until then the member is `unavailable`, with `retry_after_ms` 0 in reads. One pass ends leases first, then handles message deadlines, then waits; a message whose hard end and wait fall on the same instant is therefore settled by its deadline first (**Expiry**). When more messages are due than one pass settles (§7.1), the wait can end before that; no lease gives the message out, and its deadline still settles it.
- **Order.** The kernel applies reports in the order in which they arrive on the attached connection. A Driver MUST send them in the order of the turns, and MUST NOT repeat an unanswered report after it has sent a newer one for the same session.
- **Repeat.** A report with the `report_id` of the member's current record changes nothing: equal params return `duplicate: true`; other params get `conflict` / `operation_conflict`. The kernel remembers only that one ID, and only while the record exists; a new session starts without one. Against the repeat of an older report of the same session it has no other protection than **Order**. What such a report can do is bounded: it is an ordinary `unavailable` or `available`. A Driver SHOULD derive `report_id` from the failed turn, so that one failure always has one ID. `available` for a member without a record changes nothing, writes no audit event and returns `duplicate: false`.
- **Budget.** `unavailable` reports have a token bucket per member, 20 calls refilled at 1 per minute, kept in memory as for `capability.check` (§14.11). It belongs to the member, so a reconnect, a new attachment or a new session does not refill it; a restart of the kernel starts it full. Over budget: `busy` with `retry_after_ms`, and nothing changes. `available` is never refused for the budget.

**Changes of state**

| From | Event | To |
|---|---|---|
| any | `unavailable` report | `unavailable`, with the new reason, time and `report_id`. `since` keeps its value when a record exists |
| `unavailable` | `retry_after_ms` is over | `probing` |
| `unavailable` | `member.release` by an Operator | `probing` |
| `unavailable`, `probing` | `session.bind` gives the member a new session (reset, replacement) | `probing` for the new session, with no probe open |
| `unavailable`, `probing` | `available` report | `available` |
| `unavailable`, `probing` | the member is terminated or removed from the policy | record deleted; its deliveries follow §14.3. A later member with the same ID starts without a record |
| `unavailable`, `probing` | `driver.attach` by a connection without the capability `availability` | `available` |

Only a good turn makes a member `available` while its Driver supports this section; every other end of the wait leads to `probing`. `retry_after_ms: 0` means `probing` at once, in the transaction of the report, with two audit events: `member.unavailable`, then `member.probing` with the cause `time`. A report for an earlier session gets `conflict` and changes nothing, so a late report cannot stop a new session.

**Probe.** In `probing`, `driver.lease` gives the member one delivery, chosen as in §7.1, and records it as the open probe in the same transaction. While a probe is open, the member gets no other delivery, whatever its occupancy.

- `available` ends `probing`, and all other messages can be leased. `unavailable` starts a new wait.
- The probe closes, and the member stays in `probing`, in two cases. First, when its delivery becomes `queued` or `failed`, for whatever reason. Second, while its delivery is `handed_off` or `uncertain`, at the first `idle` entry for the member's current session that the kernel applies after that change, by `driver.occupancy` or `driver.reconcile`. An `idle` while the delivery is still `dispatching` closes nothing. `driver.reconcile` applies its delivery evidence before its session entries, so an `idle` in the same call as `handed_off` closes the probe. An acknowledged probe (`consumed`, §15.9) follows the second case: the member's turn may still be running. Closing is stored in the ledger, so a restart neither reopens nor loses a probe.
- Of all deliveries, only the one that is the open probe can close it. Late evidence, a lapse, a deadline or `delivery.resolve` for any other delivery, also for an earlier probe that is still `uncertain`, has its normal effect on that delivery and none on the probe.
- At its deadline a probe in `dispatching` becomes `uncertain` (§8), so the second case applies. The next lease may then give one more.
- The kernel cannot see when the Driver looked. That an `idle` is newer than the handoff is the Driver's duty (§7.1 `driver.lease`: no `idle` from an observation made before the handoff; after a reconnect it looks again). An `idle` that breaks this rule, or a repeated one after a later probe, closes a probe too early and costs at most one more message for each such entry. Independent of the Driver, at most one probe is open at any time.
- `unavailable` and a new session also close the open probe. A lost report therefore costs at most one message each time and never blocks the member for good.
- A Driver MUST report the availability after a turn before it reports the session `idle` again, as far as it can know. If it learns of the idle session first, the probe closes early and at most one more message is leased; nothing else changes, because the availability report that follows has its normal effect. The same holds for each report that is lost.
- The probe is a normal delivery. `handed_off` stays final also when its turn fails: the prompt is in the conversation, tools may have run, and the kernel never sends it again.

**Effect on leases.** `driver.lease` treats an `unavailable` member, and a `probing` one with an open probe, as a recipient without an eligible delivery. Its messages stay `queued` in FIFO order and count for the limits of §7.1 `message.send` rule 6. It takes no slot beyond its reported occupancy. Other members are not affected, also not those of the same pool. Leases already issued keep their rules, and `driver.intents` is not affected. The member may still send. `delivery.available` is not sent for messages that cannot be leased; a change to `probing` or `available` counts as new leasable work.

**Expiry.** While the recipient has a record (`unavailable` or `probing`), the time of its `queued` deliveries stands still:

- **Hold.** A delivery that is not held yet becomes held when its recipient gets a record while it is `queued`, or when it becomes `queued` (also by admission) while the recipient has one. The kernel stores the time it has left, `remaining = expires_at_ms − now`, and sets `expires_at_ms` to its **hard end**. A delivery with now ≥ `expires_at_ms` is not held and expires as usual.
- **Stays held.** A held delivery that is leased as a probe stays held. If it returns to `queued` while the record still exists, it keeps its stored `remaining`; nothing is computed again.
- **Hard end.** The later of the admission time + 24 hours and the `expires_at_ms` set at admission. It is set once and never moves. (A policy may allow more than 24 hours; holding never shortens that.)
- **Release.** When the record ends, every held delivery that is not terminal, whatever its state, is released: `expires_at_ms` becomes the earlier of now + `remaining` and the hard end, and the hold is over.
- **Again.** If the member goes out again, its `queued` deliveries are held with their new `remaining`. So only time in which a delivery is not held is used up. A delivery that was released while `dispatching` is not held again before it returns to `queued`; until then its time runs. A change between `unavailable` and `probing` moves nothing.
- The §8 rules at the deadline are unchanged: a `queued` delivery becomes `expired`, or `uncertain` with `outcome_unknown`; a `dispatching` one `uncertain`. The deadline is reached when now ≥ `expires_at_ms`. From then on `driver.lease` gives the delivery to nobody, also before the timer pass has settled it (§7.1). So an Operator may requeue an `uncertain` delivery after its deadline, but the next timer pass makes it `uncertain` again.
- What the kernel gives to others at an expiry is also unchanged: the state, the audit event of the deadline and `message.state` (§9). Telling the sending member and the user is the task of the driver.
- `expires_at_ms` in delivery views is the current value, so for a held message the latest possible end.

Example, 30 minutes to live, admitted at 10:00. The member is out from 10:10 (20 minutes left) to 13:00: the new end is 13:20. It is out again from 13:05 (15 minutes left) to 15:00: the new end is 15:15. Without a good turn it ends at 10:00 the next day.

Each change of one member writes at most the deliveries that wait for it, and a `driver.attach` that ends all records at most those of the Swarm, in the transaction of the change. The bounds are the configured limits of §7.1 rule 6 (defaults 256 and 4,096), not constants of their own. The budget limits how often `unavailable` can cause this. `available` writes deliveries only when it ends a record, so at most once for each `unavailable`, `member.release` writes none, and an attach is limited only by the Driver that makes it.

**`member.release`** (operator; not gated: token-only and audited, as `member.reset`). Params: `swarm_id`, `member_id`, `operation_id`. An `unavailable` member becomes `probing`. Result: `{"released"}`, `false` when the member has no record or is already `probing`. An unknown member gets `not_found`. It lets one message through and nothing more. Checks, in order: the params, Swarm in scope, capability (`forbidden`), an earlier call with this `operation_id` (§7.1), authority, member. A retry therefore returns the stored result and never acts on a later outage; that needs a new `operation_id`.

**What others see**

- **`swarm.status`**, for operators and drivers: the member's row has `availability`: `{"state", "reason", "for_ms", "retry_after_ms"?, "held"}`. `for_ms` is the time since the member went out, `retry_after_ms` the rest of the wait (only with `unavailable`), and `held` the number of `queued` deliveries to the member. (`queued_in` also counts `dispatching` and `uncertain` ones.) Both are durations at `as_of.read_at_ms`.
- **`message.send`**: when the recipient is not `available`, the result also has `recipient_availability`: `{"state", "retry_after_ms"?}`, read in the admission's transaction. It is not part of the stored result: a duplicate retry shows the current state. The reason is left out, because it can tell one member about the account of another. The Driver MUST NOT add it to what it tells the sending member.
- **Audit events**, with member, session epoch and cause: `member.unavailable` (reason, `retry_after_ms`, held deliveries), `member.probing` (`time`, `operator`, `new_session`), `member.available` (`turn`, `driver_without_availability`, `terminated`, `removed`). A `duplicate` and a call without effect write none. The deadline changes of the deliveries are part of these events and get none of their own.
- A policy or lineage revision never changes.

**After a (re)connect**, a Driver that declared the capability reads `swarm.status` and compares. It goes by the last turn of the member's current session that ended as completed or failed. Completed: it reports `available` when the member has a record. Failed: it reports `unavailable`, also when the member has a record, because the reason or the wait may be newer. For the failure the kernel already knows, the same `report_id` changes nothing. The kernel ends no record by itself because a connection closed.

**A Driver that is gone.** An unreachable Driver cannot report anything, so this is never a value of `driver.availability`. Nothing is leased to its sessions while it is away, and `swarm.status` shows whether the owner of a session is attached (`owner_attached`, §14.11). The member field `driver_gone_for_ms` is reserved and never sent.

## 15. Sessions, credentials, ownership and records

These rules hold together with those of §14, for every Swarm that the kernel decides for. Every message family has its own schema file; `credential.json` has the session principal and its methods. A reference from another file into `ext-paseo.json` stands for something that only a connection with the `ext.paseo` echo sends or gets.

"The Driver" and "the attached Driver" in §14.2–§14.15 mean the attachment that owns the session concerned (§15.4).

### 15.1 Versions and negotiation

The versions that a kernel offers and the capabilities are in §5, `swarm-kernel version` in §12.3 and the ledgers of earlier versions in §15.13.

### 15.2 Principals and roles

| Role | Principal | Created by |
|---|---|---|
| `operator` | `op_…` | `principal create --kind operator` (§12.3) |
| `driver` | `drv_…` | `principal create --kind driver --operator …` (§12.3) |
| `observer` | `obs_…` | `principal create --kind observer --operator …`. Only a connection with the `ext.paseo` echo can have this role (`EXT-PASEO.md`) |
| `session` | `cred_…` | `session.credential.issue` (§15.3) |

`hello.role` MUST name the kind of the principal that the token belongs to. A token of another kind gets `unauthenticated`, as an unknown token does, and the error does not say which check failed.

### 15.3 Session credentials

A **session credential** lets one agent session act for its member with at most the member's rights. It binds a token to `{swarm_id, member_id, session_ref, ceiling, expires_at_ms}`. The kernel records it and issues it. Nothing in a message's content can stand in for it.

**`session.credential.issue`** (driver or operator; `credential.json`). Params: `swarm_id`, `session` (`session_ref`), `ceiling?` (a grant list in the policy grant format, 0–32 entries; §15.7), `ttl_ms?` (60,000–604,800,000; default 86,400,000), `operation_id?` (required on an operator call, refused with `invalid_params` on a driver call). A credential can be issued only for a session that is bound and current; there is no credential for a member without a session. Checks, in order; the first that fails decides:

1. Role (`forbidden`). The params' shape, including `operation_id` present on an operator call and absent on a driver call (`invalid_params`).
2. Swarm in the caller's scopes (`not_found`).
3. Replay (operator call): a committed `operation_id` returns the stored result as below, needs no grant and runs no later check.
4. Gate: an operator call needs a `token+passphrase` grant (§12.4). With the credential an operator can act as a member. The grant is an `operation` grant: the request file holds the exact params including `operation_id`, `request_digest` covers them, and the grant is keyed by (principal, `session.credential.issue`, `operation_id`). It is consumed first, in its own committed transaction, and stays consumed whatever the outcome, as §12.4 says for every `operation` grant. A driver call is not gated: the driver already attests the sessions it bound.
5. Swarm state: the authority is `kernel` (`conflict` / `not_kernel_authority`). A driver must call on its attached connection for the Swarm (§15.4; `conflict` / `not_attached`).
6. Session: it names a session bound in the Swarm (`not_found`), and its epoch is current (`conflict`). A driver may name only a session that it owns (§15.4); any other session gets `not_found`, as if unknown (§7.1).
7. Member: a policy member or an `active` lineage member (`forbidden` / `not_live`).
8. Ceiling: every entry of `ceiling` is delegable from the member's effective grants at this moment, by the delegation rule of §14.6 rule 3 and §15.7 applied along the member's chain, or a `team.message` entry with a `scope` whose every recipient is delegable that way or one that the topology exception of §15.6 lets this member reach at this moment (`forbidden` / `ceiling_exceeds`). So a generated member can get a ceiling that names its parent although its own grants do not. The exception opens nothing else: neither an entry without a scope nor `"*"`, no other member and no other capability. `member.spawn` does not use it: a member never delegates the exception to a child. An absent `ceiling` means "the member's effective grants, whatever they are at each use". `ceiling: []` means **receive-only**: the credential receives (`message.inbox`, `message.ack`), reads its member's history and `session.info`, and nothing else is allowed: every send is refused and every `capability.check` answers not allowed. The ceiling bounds what a credential sends and does; it never bounds receiving (below, "Receiving is a basic right").
9. Result size: the kernel encodes the complete result, token included, before it commits. A result that would not fit the connection's negotiated `max_frame` (§3) gets `invalid_params` and nothing is committed, so the once-only token is never lost in transit by its size. The first issue result is bounded by the 32-entry ceiling; the check exists for small frames.
10. Limits: at most 4 live credentials per session, and at most 1,024 per Swarm (`busy` / `credential_limit`, with `retry_after_ms` absent: only a revocation or an expiry makes room). They are counted inside the write.

**Order of every gated call.** The order above is the one rule for every gated method (§12.4): first the checks that read only the request and the caller (role, shape, scope), then the replay lookup, then the gate, then every check that reads Swarm state. A request that fails before the gate consumes no grant, so a human is never asked to approve a request that cannot be well-formed. Every check after the gate runs after the grant was consumed, and the grant stays consumed whatever it answers (§12.4 consume first). The "resource checks" of §12.4 are Swarm-state checks after the gate.

**What `operator approve` shows for impersonation.** For `session.credential.issue` and `session.open` the approval summary names: the Swarm (`swarm_id` and title, when recorded), the `member_id`, for `session.open` whether it is a configured member or a generated one and of which parent, the target session (`session_ref`), or for `session.open` "a new pull-only session" together with the current session it replaces and that session's owner, or "none"; the ceiling mode: "follows the member's grants" when `ceiling` is absent, "receive only" for `[]`, otherwise every entry; and the TTL.

- **The TTL is what is approved.** The request carries `ttl_ms`, not an expiry time, and the grant binds that duration. The summary may show the absolute expiry computed at approval time, marked as illustrative: the credential expires `ttl_ms` after its issue commits, which can be up to the grant's lifetime later. A request file without these values cannot be approved. The member, the title and the sessions come from the ledger at approval time. A request that names a Swarm or a session the kernel does not have, a session that is no longer current, or an `expected_session` other than the member's current one is refused before the passphrase is asked for, because the kernel would refuse the call. A `session.open` for an ID that names no member that may have a session now is not approved: an agent could give the free ID to somebody else before the call.

Effect, in one transaction: create `credential_id` (`cred_` + base32 of 128 random bits), `token` (32 random bytes, base64url), the SHA-256 of the token, `issued_by` (the principal), `issued_at_ms`, `expires_at_ms` = now + `ttl_ms` (kernel wall clock), and the audit event `credential.issued`. The event holds every field except the token and its hash. Result: `{credential_id, token, expires_at_ms, ceiling?}`.

- **The token is returned once.** Neither the token nor its hash is ever written to the operation store or the audit log; the audit event holds only the fields named above.
  - A driver call takes no `operation_id` and is never answered from a stored result: a retry issues another credential.
  - An operator call is an operation (§7.1) whose stored result is `{credential_id, expires_at_ms, ceiling?, credential_withheld: true}`. A repeat of a committed `operation_id` with the same params returns that stored result, needs no grant, and never returns the token; different params get `conflict` / `operation_conflict`. A call refused before its commit (for example `ceiling_exceeds`) stores nothing, and its grant stays consumed.
  - A caller that lost a reply revokes by session (below) and issues again, with a new `operation_id` and, for an operator, a new approval. The kernel never logs or returns a token or its hash again, in any result, audit view or CLI output.
- **Handing the token to the agent** is the issuer's job and outside the protocol. A driver passes it only to the session's own agent-plane process, for example through that process's environment or an inherited file descriptor. `swarm-kernel mcp` reads it from a file (§12.7). The threat model records the limit: a process of the same OS user can read it (R1). The token is a bearer token: any connection that presents it with `role: session` authenticates as the credential. The socket accepts only the kernel home's user (§12.1).

**Revocation.** A credential stops working at the first of these:

| Event | Effect |
|---|---|
| `session.credential.revoke` | Params `swarm_id` and exactly one of `credential_id` or `session`. Callers: the operator with the Swarm in scope (not gated: it only removes power), or the driver principal that owns the session, attached or not, whatever kinds it declares. A `credential_id` or `session` that is unknown, belongs to another Swarm, or (for a driver) belongs to a session it does not own gets `not_found`, the same in each case. A damaged session row does not keep its credentials alive: with a `credential_id`, the operator needs only the credential's own record; otherwise the kernel reads only the session's ID, Swarm and epoch, and for a driver its owner, and one of these that cannot be read is `corrupt_store`. A `session` also ends its credentials whose own records cannot be read, so that no repair brings them back, and `revoked` lists the IDs that can be read. A `credential_id` whose own record cannot be read is `corrupt_store`: revoke by `session` then. No `operation_id`; idempotent by nature. Result: `{revoked: [credential_id]}`, listing only the credentials this call moved from live to revoked: an already revoked or expired credential, and a repeat, give `[]` |
| `expires_at_ms` reached | By the kernel wall clock at each request and at the expiry timer. The first time the kernel observes it, it records the credential as `expired` in a committed transaction. From then on the credential stays dead whatever the clock does. Before that observation a backward clock step can still extend it, as for grants (R1) |
| The session ends | Its epoch stops being current: a new bind for the member (reset, replacement), `session.end` (§15.4), the archive of that session completing, or the end of the owning driver's sessions (§15.4) |
| The member ends | Termination, removal from the policy, `never_bound` |
| The issuer loses its standing | The issuing driver or operator is revoked. A rotation does not end credentials: rotation keeps the principal and its Swarms (§12.2) |
| The Swarm leaves `kernel` authority | Only through the extension (§15.12) |

The kernel checks every row at each request from a session principal, and at each event it sends. When one fails, the request gets `unauthenticated` and the connection closes, as for a rotated principal (§12.2). Unknown, expired and revoked tokens get the same `unauthenticated` at `auth` and later, which never says which check failed. The check reads the session's current epoch and the member's state in the request's transaction, so a new bind, a termination or a removal is in force from its own commit on.

- **An ended credential stays ended.** The transaction that commits one of these events also marks every live credential it ends as revoked, with the time and the cause (`revoked`, `authority_left`, `issuer_revoked`, `member_ended` or `session_ended`), or as `expired` when `expires_at_ms` had already passed. No later event makes such a credential valid again: not a member added again under the same ID, not a return to `kernel` authority, and not a backward clock step. An issuer without a principal record counts as revoked. One that may not act because its operator is gone (§12.2) does not: its credentials are refused while that lasts. The cause is not on the wire. The transaction writes one audit event `credential.ended` per Swarm, with the number of credentials per cause, and none when it ended none; `session.credential.revoke` writes its own event instead. A credential whose time had passed before is not counted there: it gets a `credential.expired` of its own, whose actor is `kernel` (§8). The kernel closes the open connections of a credential when the event that ends it commits (revocation, bind, `session.end`, termination, removal, driver revocation), and closes those of an expired credential within 1,000 ms of `expires_at_ms` by its timer. A request that arrives on such a connection before it closes gets `unauthenticated`. A revoked or expired record, whatever ended it, is kept 30 days for audit, then pruned in bounded passes (§8). A Swarm keeps at most 8,192 such records; beyond that the oldest are pruned first. Their audit events stay in the audit log. This bounds the ledger rows that issue and revoke churn can leave, next to the live limits of check 10.
- **Audit growth is an issuer-privilege residual.** Each issue, each revocation that changes something, and each other transaction that ends credentials (one event per Swarm, and one for each credential whose time had passed) writes audit events of bounded size. The audit log is append-only and is never pruned: §8 retention deletes no audit event, also when message retention is configured. These rows are therefore unbounded under every retention setting. The kernel does not rate-limit issue or revoke: only an operator or a driver principal can issue, and such a principal can already grow the ledger without credentials, for example by binding and ending sessions or by sending. A driver that issues and revokes in a loop is a misbehaving trusted principal; the operator revokes it (§12.2). The threat model lists this residual next to R1.

**Presentation.** A session principal connects like every other principal (§5): `hello` with `role: "session"`, then `auth {token}`. Result: `{principal: {kind: "session", id: <credential_id>, swarm_id, member_id, session}}`. `swarm_id` is its one Swarm. A credential may hold at most 4 authenticated connections at a time; more are closed after `auth` with `busy`. Session principals together may hold at most the authenticated connection cap (§8, default 64) minus 16. The 16 are reserved for the other principals, so credentials can never lock the operator or a driver out. A session connection beyond either limit is closed after `auth` with `busy`.

**What a session principal may call** (`credential.json` `x-methods`; everything else gets `forbidden`). **A session principal acts only in its own Swarm.** `message.send` and `capability.check` take no `swarm_id` from it: the Swarm is the credential's, and a `swarm_id` gets `invalid_params`. In `message.list` (`swarm_id`) and `message.get` (the Swarm of `message_id`), a Swarm other than the credential's gets `not_found`, as an out-of-scope Swarm does. Both are checked before any budget, rate or evaluation, and the request consumes and records nothing.

| Method | Rule |
|---|---|
| `message.send` | Neither `from` nor `swarm_id` is accepted (`invalid_params`): the sender is the credential's session, in the credential's Swarm. Checks as §7.1 and §14.3, with the member's effective grants narrowed by `ceiling`. The stored message records `sender_auth: "session"` and the `credential_id`. **`reply_to`** uses exactly the visibility of the session's `message.get` (§15.9 "History is not pending delivery"): an inbound message that is not in the member's history is not visible, so naming it gets `not_found`, the same as an unknown or pruned ID (§7.1 rule 4) |
| `message.get`, `message.list` | `viewer` is not accepted (`invalid_params`): the viewer is the credential's member (§7.1 read rules). The visible messages are exactly those the member sent, and those it received once they are in its history (§15.9): a message that no driver has leased and no inbox has listed yet stays hidden |
| `message.inbox` | §15.9 |
| `message.ack` | §15.9 |
| `session.info` | No params. Result: `{swarm_id, member_id, session, credential_id, expires_at_ms, ceiling?, effective: <the grants that apply now>, as_of}` |
| `session.members` | Params `cursor?` (a `member_id`), `limit?` (1–512, default 512). The members that this session may message now; see below |
| `capability.check` | Params `capability`, `scope?`, `purpose` (required; opaque, 1–64 bytes, §15.6). `swarm_id`, `actor`, `from` or `viewer` gets `invalid_params`: the actor is the credential's session, and the ceiling applies. The §14.11 budget is kept per (member, Swarm), shared by every credential of the member, so revoking and issuing again never refreshes it. The audit record names the `credential_id` |

**`session.members`** answers to whom the session may write at this moment. Result: `{members, next_cursor?, none_because?}`.

- **`members`** has a `member_id` exactly when steps 2 and 3 of `message.send` (§7.1) allow a message of this session to it. The same kernel function decides both, with the ceiling and the topology exception of §15.6. The list is in the order of the bytes, and the caller is never in it.
- **It is about rights, not about delivery.** A member without a session is in it, because a message to it waits. A full queue changes nothing. While an open switch refuses every `message.send` with `transition_in_progress`, the list still says what the rights are.
- **Nobody else.** The answer gives no name, number, time, parent, Role or state of a member that is left out. That keeps no secret: `message.send` answers `forbidden` for a member and `not_found` for a name of nobody.
- **It holds for one moment.** Every send is decided anew.
- **Pages.** A page has at most `limit` names and fits `max_frame`. `next_cursor` is there only when more names follow, and is the last name of the page. The next page begins after the name in `cursor`, whether or not a member has it, and the answer does not say so. Each page is decided on its own: a member that ends between two pages moves no other, and none comes twice. A member that joins with a name before the cursor is missed.
- **`none_because`** is there only when the session may message nobody at all, on whichever page:

  | Value | Meaning |
  |---|---|
  | `above_not_live` | The live chain (§14.3) is broken: a member above this one has no live session. This can pass by itself |
  | `not_granted` | The chain is live, but the member, one above it or the ceiling holds no `team.message` |
  | `no_recipient` | `team.message` is held, and reaches no member of now |

  The first one that applies is given. It never says which member it is.
- **Budget.** Each (member, Swarm) pair has a bucket of its own, shared by every credential of the member, with the configured size and refill of the `capability.check` budget (§14.11). Each page takes one call. Over budget: `busy` with `retry_after_ms`.
- The call stores nothing and writes no audit event. In a damaged Swarm it answers as `message.send` does (§15.11).

A session principal never binds, leases, reports, spawns, terminates, resolves or reads another member's messages.

**Receiving is a basic right.** Every live session credential may call `message.inbox` and `message.ack`, whatever its ceiling: receiving its own member's messages is the least a session of the member can do, and the ceiling restricts only what it sends and does. The bookkeeping these calls write never widens any principal's authority:
  - **Same predicates.** A `queued` delivery is checked with the same authorization and deadline predicates as at a lease (§15.9 "One pre-delivery check"), and a failure is settled by the same rule (§8 authorization loss, or the deadline).
  - **Only the recipient's rows.** A call changes only deliveries addressed to the credential's member: never a delivery to another member, whoever sent it, and never another delivery of the same senders.
  - **Deliberate differences from a lease.** `message.inbox` marks a delivery `exposed` without taking a push lease and without waiting for its pair's FIFO head; `message.ack` alone produces `consumed`; and `message.ack` settles a passed deadline as soon as it observes it, ahead of the timer, while `message.inbox` leaves such a delivery out and to the timer. None of these gives the member more than its own messages.
  - **Exposure is history.** An inbox call that commits the `exposed` mark while the credential is valid puts the message into the member's history. A later revocation of a grant or of the credential does not remove it from that history; a revoked credential simply can no longer read anything (§15.3 "Revocation"). **There is no read-only session.** A consumer that must not change any state is an operator view (the operator's `message.get` and `message.list`) and not a session credential.

**Refuse when uncertain:** a credential whose session, member, issuer or Swarm the kernel cannot read consistently in the request's transaction gets `unauthenticated`, never a partial answer. That is for records that are gone, damaged or contradict each other. When only the read failed, the answer is `busy` (§6 "Unread caller"), and nothing of the request runs either.

### 15.4 Bindings, drivers and session ownership

**Binding kinds.** The binding of a session is `{kind, handle}` (`driver_binding` in `common.json`):

- `kind`: a `binding_kind`, 1–64 bytes, `^[a-z][a-z0-9]*(-[a-z0-9]+)*(\.[a-z][a-z0-9]*(-[a-z0-9]+)*)*$` (no empty, leading or trailing hyphen part). Undotted names are reserved for drivers in this repository and that of the extension's plugin: `paseo`, `claude-code`, `codex-app-server`, `opencode`, `pi-rpc`, `acp`. Any other driver uses a dotted name under a domain it controls (for example `com.example.agent`). The kernel compares kinds byte for byte and never interprets them. **The reservation is a naming convention, not a check:** the kernel accepts any well-formed kind other than `none` from any driver. The control is elsewhere: only an operator creates driver principals (§12.2), a kind gives a driver nothing by itself, and sessions reach a driver only by its own bind or by an operator who names the driver.
- `handle`: the native session handle, 1–256 printable ASCII bytes (0x21–0x7E), opaque. Native IDs appear only here (§2).

**Several drivers per Swarm.** A Swarm can have several attached drivers, each with the sessions that it owns:

- **`driver.attach`** (driver). Params: `swarm_id`, `worker_generation`, `binding_kinds` (1–8 distinct kinds), `operation_id`. Result: `{attach_epoch, driver_epoch}` (§14.2). Each driver principal holds at most one attachment per Swarm, so the worker-generation rule of §14.2 applies per (Swarm, driver principal): a lower generation gets `conflict` / `stale_worker`, an equal one reattaches, and a higher one supersedes. `principal rotate --leaked` (§12.2) sets the driver's stored generation back to 0 in every Swarm, in its transaction, so that its next attach is accepted with any generation; a rotation without the flag does not. Nothing of the old worker passes because of that: its token is dead, and its leases and reports are held to the `attach_epoch`, which goes on rising. The Swarm's highest `worker_generation` (§14.2) is not set back. It fences nothing here, so a driver compares its number with its own record. An attach supersedes only the same principal's previous attachment. Another driver's attachment is never touched.
- A Swarm may have up to 16 attachment records, one per driver principal, attached or not (`busy` beyond). The kernel counts the records it has stored, so a closed attachment, a detach and a restart free nothing. A principal that already has a record may always reattach; a new principal beyond 16 gets `busy`. Revoking the driver principal deletes its records in every Swarm, in the revocation's transaction; nothing else retires a record.
- The Swarm-level `driver_epoch` rises with every accepted attach of any driver and with every event of an extension that revokes all attachments. The `attach_epoch` of an attach is the `driver_epoch` that this attach gives the Swarm. So no two attachments of a Swarm ever have the same number, whatever driver they are of, and a driver whose record was lost or repaired gets none again that was in use. When `driver_epoch` cannot rise any more, the attach gets `internal`. **What a driver may rely on:** its own `attach_epoch` only rises. The number says nothing about how often the driver has attached, and the first one need not be 1.
- **Ownership.** A session belongs to the driver principal that bound it (`owner`). Only the owner's current attachment may lease its deliveries, report on them, report its occupancy and availability, attest it as `from`, `viewer`, `parent` or `actor`, issue credentials for it, and lease intents that act on it (below). For another driver the session does not exist (`not_found`, §7.1). `driver.lease` returns only deliveries whose recipient's current session the caller owns.
- **Suspended sessions.** `principal rotate --leaked` (§12.2) suspends the current sessions of the driver and of the generated members that count as asked for by it, whoever owns them, and those whose stored owner cannot be read. A suspended session stays the current one of its member, but it neither acts nor receives:
  - It is not live for any check of the live chain (§14.3): attested as `from`, `viewer`, `parent` or `actor` it gets `forbidden` / `not_live`, and no credential is issued for it. A generated member below it cannot act either.
  - Nothing is leased to it. Its messages wait `queued` with their deadline, as for a member without a session. Messages **from** its member or from a generated member below it that the rotation did not end wait in the same way, for example when nobody can say whose the session is: they are neither handed out nor settled as an authorization loss, and `message.ack` of one that is not in the member's history gets `not_found`. When the chain also has a link that is really lost, that link decides and the message is settled as always (§15.9).
  - It counts as current everywhere else: for `expected_session`, `session.end`, status, stranding and pool occupancy.
  - Four methods accept it, because they give it nothing: `driver.report`, `driver.reconcile`, `driver.occupancy` and `driver.availability`. So one suspended session stops no report about the others.
  - A session that a `create` or `reset` or `session.open` makes is not suspended.
  - `session accept` (§12.3) ends the suspension, and nothing else does. A suspended session that has also ended has ended. The wire does not show the suspension; `session list` does.
- **`binding_kinds`** contain no `none` (§15.4 pull-only).
- **Kinds.** Kinds are declared per attachment and are not stored with the principal; a reattach may declare other kinds. `session.bind` with a `binding.kind` that the caller's attachment did not declare gets `forbidden` / `binding_kind_undeclared`. An existing session never changes owner because of a declaration. The owner may act on it (lease its deliveries, `driver.report` and `driver.reconcile` entries, occupancy and availability entries, attest it as `from`, `viewer`, `parent` or `actor`, issue credentials, lease the `reset`, `archive` and `cleanup` intents that act on it) only while its current attachment declares the session's kind; otherwise the session is treated as if its owner were detached (below): its deliveries and intents wait, attestations and credential issue get `not_found`, reports get `conflict` / `epoch_advanced` (the lease lapsed at the reattach), and occupancy, reconcile and availability entries are ignored. A `cleanup` intent needs the kind of the intent it cleans up. A reattach that declares fewer or other kinds is accepted: sessions of a dropped kind keep their owner and wait until a later attach declares the kind again or a gated plan moves the member (§15.8). Acts that only remove power stay open to the owner whatever it declares: `session.end`, `session.credential.revoke` and `driver.detach`. A `(kind, handle)` pair may be the current binding of at most one session per (Swarm, owner) (`conflict` / `binding_in_use`). Two drivers may declare the same kind; their handles are separate namespaces.
  - **The driver isolates its namespace.** `binding_in_use` proves uniqueness only inside one (Swarm, owner) namespace. The kernel cannot prove that an opaque handle names a native object that only this driver controls. When two driver principals can reach the same native backend, each must isolate its objects or validate ownership before it acts, including through aliases of one object. A driver that cannot do so must not declare that kind in a Swarm where another principal declares it. A driver violates this rule if it archives, resets or cleans up an object that another principal's session is bound to.
  - **Handle continuity.** The kernel treats `(principal, kind, handle)` as one deduplication domain (§15.9), so a handle is a promise: it stays the same exactly as long as the harness can still recognise a `delivery_id` it has seen under it (the native deduplication namespace). A driver MUST present a fresh handle, never a recycled one, for a native object or namespace that cannot recognise earlier deliveries: after a handle is reused for a new object, after the harness's or the driver's deduplication records are lost (including by a restart that does not keep them), and after the driver's `idempotent_deliver` capability changes. A driver that cannot establish that continuity for a handle MUST NOT bind it again; then the kernel's rules strand the old domain's deliveries instead of retrying them in a domain that cannot deduplicate. The kernel cannot check this obligation.
- **Fencing per driver.** When an attachment closes or is superseded, the §14.2 revocation rule applies to the leases issued to that attachment only: delivery and intent leases lapse at once by their recorded capability. Leases of other drivers are unaffected.
- **`attach_epoch` fences a driver.** Every delivery and intent lease records the `attach_epoch` of the attachment it was issued to, and returns it. §14.2 "Old epochs" applies per driver. A reattach or detach of a principal revokes its earlier attachment, so that attachment's leases have lapsed at the revocation by their recorded capability (§14.2). Then: `driver.report` for such a delivery lease gets `conflict` / `epoch_advanced`, and the claim waits as §14.2 says; `driver.intent_report` for such an intent lease gets `stale_lease`, and a bind that names the intent gets `conflict` / `intent_stale`. A lapsed intent returns to `pending` (with `outcome_unknown` where §14.7 says so), or becomes `uncertain`. It is leased again under §15.8. While it may have run it is pinned to the principal and kind that may have acted, and it never moves to another driver: it ends in its domain, or by a gated `abandon` (§15.8 "Unknown outcomes never cross domains"). `driver.reconcile` from the principal's current attachment may give late evidence for a delivery or intent that this principal last leased, if the attachment declares the kind recorded with that lease, whatever `attach_epoch` leased it, as §14.2 allows the attached connection.
  - **Who may give evidence.** Evidence for a delivery counts only from the principal of its recorded domain (§15.9 "Deduplication domain"), and only for an open lease, as §7.1 says: a lease is open while the delivery is `dispatching`, and stays open after a direct `dispatching` → `uncertain` lapse. A lease closes when its own transition's next state is `queued` (an idempotent lapse, a retryable refusal or `not_attempted`), also when the same write strands the delivery, so that it ends that write `uncertain` and stranded rather than `queued`; no evidence or late report about that lease counts afterwards, also when the delivery has since become `uncertain`. Only a transition that leaves `dispatching` directly for `uncertain` keeps the lease open; such a delivery settles only by the other ways of §15.9. Evidence for an intent counts only from the principal it is pinned to (§15.8), for its current `lease_epoch` as §14.7 says. This holds whoever owns the member's current session now, and also after the leased session ended or the member moved to another owner. Entries for anything else are ignored. Evidence settles only the delivery or intent it names. It never changes, binds or ends a session, and it never acts on a later session of the member. The one effect beyond the intent is the `archive` intent's own: its `done` ends the exact session it names while that session is current (`session.end` below). Another driver's attach, which raises the Swarm-level `driver_epoch`, never makes a lease stale. The `as_of` (§14.11) that a driver sees carries the caller's `attach_epoch` beside the Swarm-level `driver_epoch` (`common.json` `as_of_v0_4`). A driver fences on `attach_epoch`, not on `driver_epoch`.
- **Binds.** A bind completes a `dispatching` intent leased to the caller's current attachment (`intent_id` required, errors as §14.3). A driver that does not own a member's current session binds for that member only by completing a `create` or `reset` intent leased to it under §15.8; nothing else moves a session to another driver. In the bind's transaction the old session's epoch ends, its credentials die (§15.3), and, when the owner changes, an `archive` intent for the old session is issued to the old owner (§15.8). A session that an earlier holder of the member's name left counts as no old session: the bind, and `session.open`, name it in no `revoked` and issue no `archive` for it, because its native session may work for another member by now. `session.end` naming a session the caller does not own gets `not_found`.
- **Availability on attach.** §14.15's row "`driver.attach` by a connection without the capability `availability`" applies per driver: every accepted attach of a principal without that capability, a reattach and one that changes kinds included, ends only the availability records of members whose current session that principal owns.
- **A detached driver.** When an attachment closes without `driver.detach`, the driver's sessions stay current and stay its own. Their deliveries wait `queued` (FIFO, expiry and §14.15 unchanged), and their intents wait `pending`. A reconnect of the same principal continues. `swarm.status` shows for each member the session's `owner` and whether that owner is attached (`owner_attached`).
- **`driver.detach`** (driver; attached). Params: `swarm_id`, `end_sessions` (boolean), `operation_id`. It ends the attachment, so its leases lapse. With `end_sessions: true` every session the driver owns in the Swarm ends in the same transaction (below). A session's queued deliveries then wait for the member's next session, as after a revocation (§7.1 `session.bind`). Result: `{ended_sessions: [{member_id, session}]}`, empty with `end_sessions: false`.
  - It is an ordinary operation (§7.1): a repeat of a committed `operation_id` with the same params returns the stored result, also after the attachment has ended. Only `driver.attach` is exempt from stored results (§14.2). A new detach on a connection that is not attached gets `conflict` / `not_attached`.
  - With `end_sessions: true` the transaction also: kills the credentials of each ended session (§15.3); strands the bound deliveries of each ended session's member (§15.9 "Deduplication domain"), which then settle by ack, by evidence for an open lease from a later attachment of the same principal, by their deadline or by `abandon`; leaves its `archive` intents to the same principal; and ends the reset intents that expect an ended session by the rule "A session ends" below. A member whose session ended needs a `create` intent (below).
- **Revoking a driver principal** (§12.2) ends its attachments and every session it owns in every Swarm, in the revocation's transaction. Revoking an operator does the same for every driver created under it, and ends the pull-only sessions the operator owns. A rotation ends none of them.
  - **Damaged records.** No damaged record stops a revocation when a `principals` row carries the ID. The row itself is read as far as it can be: its token goes and it is marked as revoked, whatever its other values are, and an epoch that is no number of the protocol becomes the largest one (2^53 − 1). A driver or observer under the principal whose own ID cannot be read is revoked with it, without an audit event of its own. Everything else the kernel reads for a revocation is cleanup or information. When a Swarm's records are corrupt or missing, so that its ending cannot be planned or written, the revocation still commits. In that Swarm the same transaction ends the sessions of every revoked principal and marks the credentials (§15.3) as anywhere else, and changes nothing else: its open deliveries and intents stay as they are.
  - **One definition of a current session.** The ledger keeps the current sessions in one table, `sessions`, at most one for each member. A session that ends or is replaced moves to another table, `past_sessions`, in the same transaction. So a session is current when it is in `sessions`. Requests, the marks on credentials and the limits of §15.3 use this one definition. Nothing rests on a row whose owner or binding cannot be read, on two current rows for one member or one session ID, or on a current session that is also in `past_sessions`: every request that would give power by it gets `corrupt_store`, reads included. So whatever a revocation marks as ended was refused before it. A request that does nothing but take power away, and a revocation, end such a row like any other. A current session row that is damaged itself ends by its stored owner, whatever else in it cannot be read, and its credentials are marked. A credential in such a Swarm whose session is not current or whose issuer has no record is marked as well, whoever issued it: it stays dead after a repair. One that is only refused, because an owner, a binding or an issuer's operator cannot be read, works again after the repair. The audit event `revocation.lifecycle_unsettled` records the Swarm's damage, `session.ended` says `unreadable` for each part of a session it cannot read, and `principal revoke` names the Swarm on stderr, or says that it cannot be read. When a stored principal or scope cannot be read, the revocation of an operator says on stderr that its list of orphaned Swarms may be incomplete; a driver or observer whose own `operator` cannot be read, or names no stored principal, is not revoked with it, and stderr names it (at most 20, then their number; one whose ID cannot be read is counted), so that the human can revoke it by its ID. Any other failure, such as a busy store, an I/O error or a session bound meanwhile, still fails the whole call and changes nothing. Once the records are repaired, the next start settles what is left before the first request (§15.11 "After the repair"). Until then the Swarm is marked and nothing of it is leased. A `principal revoke` runs beside a serving kernel, which may not have met the damage and has marked nothing; when the repair comes first, that kernel goes on without a new start. Then nothing is leased to a revoked driver, the first bind of the member strands what the revoked driver was handed (§15.9), and the next tick ends the intents that were to replace an ended session (§15.8).
  - **The same for one session.** `session.end`, `driver.detach` with `end_sessions`, and `member.terminate` with the scopes `remove` and `stop_all` also end a session whose row is damaged, if the row still says readably whose it is: the Swarm, and the session with its epoch and owner (`session.end`), the owner (`driver.detach`) or the member (`member.terminate`). The session ends and its credentials are marked; the deliveries bound to it and the intents that name it are settled with it as far as they can be read, and the rest at the next start after the repair (§15.11 "After the repair"). The audit events are `session.ended`, with `unreadable` for each part that cannot be read, and `session.lifecycle_unsettled`. `driver.detach` passes over a damaged session of another owner, and it lists each session that it ended and can name. A session whose owner cannot be read gets `corrupt_store` from `session.end`, and ends with its member. A revocation of its owner does not reach it either; the start after the repair ends it (§15.11 "After the repair").
  - **A broken ledger.** `principal revoke` refuses a ledger whose file is broken, whose tables, indexes or triggers are not the kernel's own, or that is damaged and needs an upgrade: no record in it can be trusted, so the kernel could not say what it had revoked. Nothing is revoked and nothing is recorded, and stderr says so. A kernel that is already running keeps serving such a ledger, so the principal keeps its access until that kernel is stopped. Stopping it stops every Swarm on it, and it may not start again until the ledger is repaired. To take the power from one agent only, `session.credential.revoke` on the running kernel still works.
  - **The epoch of a new session.** It is higher than every epoch that the member ever had. The record of the used ID (§14.3) keeps the epoch of the latest session, `last_epoch`. Every write that makes a session, and a `policy.commit` that plans a `create`, compares, in its transaction, this number, the current session and the latest one in `past_sessions`. With a current session, `last_epoch` is its epoch, and every past one is lower. Without one, `last_epoch` is the highest past epoch, or 0. If they do not agree, the write gets `corrupt_store` and changes nothing, and the log names the member and the three numbers. The number is never wrapped: after 2^53 − 1 the member gets no new session.
- **`session.end`** (driver: the owner, attached; operator: the owner of a pull-only session). Params: `swarm_id`, `session`, `reason` (`archived`, `exited`, `lost`), `operation_id`. Ends one session: its epoch is no longer current, and its credentials die. Use it when the native session is gone. An `archive` intent's `done`, by report or by evidence, ends the session it names in the same way, but only that exact session (`expected_session`, epoch included) and only while it is still current. When the member has since been bound again, the `done` settles the intent and ends nothing.
- **Pull-only sessions (`binding_kind` `none`).** A member can take part without a wake driver, by polling through the agent plane. **`session.open`** (operator; gated as `session.credential.issue`, §12.4). Params: `swarm_id`, `member_id`, `expected_session` (required: a `session_ref`, or `null` for "the member has no current session"), `credential?` (`{ceiling?, ttl_ms?}`), `operation_id`. The Swarm must be `kernel` (`not_kernel_authority`). The admission gate (§14.2) is the first check on the state of a `kernel` Swarm, after the replay and the gate for the grant, so a repeat of a call that committed before still gets its result, and a refusal uses up the grant (§12.4). **Which members.** A policy member, or a lineage member of the current generation that is `active`, or `admitted` before its admission deadline (now < deadline, kernel wall clock, in the call's transaction). Any other member, including an `admitted` one whose deadline has passed but whom the tick has not yet terminated, gets `forbidden` / `not_live`. **Compare-and-set.** In the call's transaction, `expected_session` must equal the member's current session exactly, absence included: a ref when there is none, `null` when there is one, or another ref all get `conflict` / `revision_mismatch`. **Open lifecycle work.** Every intent kind that ends in a bind counts: `create` and `reset`. Such an intent for the member that may have run (`dispatching`, `uncertain`, or `pending` with `outcome_unknown`) gets `conflict` / `member_busy`, and nothing changes. The operator settles it first (a gated `intent.resolve abandon`, §15.8), or waits for its bind, its report or its expiry. Every other open intent of these kinds for the member (`pending`, never leased since its last proven no-effect, §15.8) becomes `cancelled` / `superseded` in the open's transaction. It never ran, so it needs no `cleanup`. In one transaction the kernel:
  - binds a new session with binding `{kind: "none", handle: <session_id>}`, owned by the calling operator. Any previous session ends; if a driver owned it, an `archive` intent is issued to that driver as in §15.8;
  - makes the member `active` if it was `admitted`, as the first bind does (§14.3): `lineage_revision` rises once, and the admission deadline no longer applies, so the tick never ends the member as `never_bound`;
  - with `credential`, issues a credential for the new session as §15.3 does.

  **Result size.** §15.3 check 9 applies: the kernel encodes the complete fresh result, token included, before it commits. A result that would not fit the connection's `max_frame` gets `invalid_params`, and nothing is committed: the previous session, its credentials, the member's state and its intents stay exactly as they were, and the grant stays consumed (§12.4). The stored replay result is the fresh result without `token`, so it fits whenever the fresh one fit at the same `max_frame`.

  **Every bind checks its expectation.** The compare-and-set holds for every path that produces a session, each in its own transaction: `session.open` against `expected_session`; the bind that completes a `create` against absence (§15.8); the bind that completes a `reset` against the intent's `expected_session`, which must still be the member's current session (otherwise `conflict` / `intent_stale`, and the intent ends by §14.7 "Revocation").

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
  - **Removal and termination.** When the member is removed from the policy, terminated (any reason) or ends as `never_bound` while its current session is pull-only, that session ends in the same transaction, with its credentials. No `archive` intent is issued: no attachment could execute it, and nothing native exists. Its deliveries follow the §8 authorization-loss rule as for every ended member. No approval queues a delivery again whose sender ended: what is `uncertain` then is stranded (§15.9).
  - **A commit that removes a member reads every delivery of the Swarm.** A damaged row, also of a finished delivery, therefore stops the commit; it changes nothing and marks the Swarm (§15.11).
  - **Resets.** A pull-only session has no attachment, so the §15.8 rule "a same-kind reset waits for the owner" can never be met by a driver. `member.reset` of a member whose current session is pull-only gets `conflict` / `kind_change_gated` (§15.8), whatever launch an earlier driver session left behind. Only another `session.open` or a gated `policy.commit` plan with a `reset` entry naming a driver's `binding_kind` replaces it. So no token-only call moves a pull-only member onto a driver.
  - It cannot be `parent` or `actor` of a driver call, because only a driver attests those and no driver owns it. A pull-only member therefore cannot spawn or terminate.
- **A session ends.** Its epoch stops being current without a new epoch, which is the same state as a member whose session was revoked by a later bind, except that no later session exists. A `create` intent (§15.8) is the way back.
  - **Stale resets end with it.** In the transaction that ends a session (by `session.end`, `driver.detach` with `end_sessions`, an `archive` `done`, the revocation of its owner, removal or termination), every open `reset` intent whose `expected_session` is that session ends by the one rule of §14.7. One that may have run becomes `failed` / `superseded` with a `cleanup` pinned as §15.8 says. Any other becomes `cancelled` / `superseded`. Nothing waits for `intent.resolve` or expiry. What could not be read then is settled after the repair ("Damaged records" above). It is the rule of §14.7 "Revocation" for an `expected_session` that stops being current. The transaction that stores a new `reset` or `rebind` compares that its `expected_session` is still current, so none opens for a session that `principal revoke` ended while the request ran.
  - **End reasons.** The kernel records why each session ended, for `swarm.status` and the audit (`session.ended`): the `session.end` reasons `archived`, `exited` and `lost`, and the kernel's own `revoked` (the revocation of the driver or operator that owns the session), `terminated` and `authority_changed`. `terminated` is the end of a member's session by termination (`member.terminate`) or by its removal from the policy; it is internal and is not a `session.end` reason on the wire. `authority_changed` is the end of a session because the authority of its Swarm changed, which only an extension does; it is internal in the same way.

### 15.5 Creating a Swarm

**`swarm.create`** (operator; gated as `policy.commit` on a `kernel` Swarm, §12.4). Params: `operation_id`, `registration`, `policy` (§15.6, `format: 2` only), `plan?` (0–512 entries, only `create`; §14.8 rules with `binding_kind` per entry, §15.8). A `reset`, `archive` or `cleanup` entry gets `invalid_params`. The plan may name any subset of the policy members, each at most once; a member without an entry stays `admitted` with no session until a later plan entry gives it one. `parent_member_id` is refused as §14.5 refuses it on a `kernel` Swarm. `registration`: `{locator, team_id, title?, placement?}`. `locator` (where the Project is) and `team_id` (the client's own name for the team) are opaque and together the natural key of the Swarm on this node. `title` is 1–240 bytes, as `thread_title`. `placement` is an `opaque_ref` (§15.8), the Project location recorded as data.

**Gate.** `swarm.create` names no existing Swarm, so its grant is a **pre-creation grant**: an `operation` grant (§12.4) without `swarm_id`, bound to the operator principal, `node_id`, `kernel_instance_id`, the method `swarm.create`, the `operation_id` and the exact `request_digest`. It authorizes that one request and nothing else. A grant without `swarm_id` matches no other method, and the grant of every other method must name its Swarm. `operator approve` writes it from a request file that has no `swarm_id`. **The summary shows the authority the definition grants**, computed from the exact params that `request_digest` covers, with every omitted default written out: the natural key and the title; for every member its Role, its pool and its effective grants, each entry with its scope or "unscoped", or "default rules" with the capabilities they imply (§15.6); `contact_members` and `orchestrator_member_id` (display only); the pool caps and `expiry_minutes`; `spawn_policy` with every field, defaults included (§14.5: `auto_approve`, `max_generated_members`, `max_depth`, `allowed_pools`, `rate`, `out_of_policy`; an absent `spawn_policy` is shown as its defaults); and every plan entry with its member and `binding_kind`. A request file whose summary cannot be computed (an invalid policy) cannot be approved. The checks run in the order of §15.3: shape, replay, gate, then the steps below.

In one transaction:

0. **The operator is still live.** The kernel reads the calling operator's principal record again in this transaction. If it was revoked or rotated since the request authenticated (for example by an offline `principal revoke` between the grant's consumption and this commit), the call gets `unauthenticated`, nothing is created, no scope is published, and the connection closes as for a revoked principal (§12.2). The grant stays consumed.
1. A natural-key hit gets `conflict` / `swarm_exists` with `data.swarm_id`, the existing Swarm, when that Swarm is in the caller's scopes, and `not_found` without `data` otherwise. `swarm.create` never returns an existing Swarm as success, because its policy may differ.
2. The policy is validated as `policy.commit` validates it (§7.1, §14.5, §15.6).
3. Create `project_id` and `swarm_id` and the authority record with `authority: kernel` and `mode_revision` 0. Placement is recorded with `placement_revision` 1 when given, else 0. Add the Swarm to the scopes of the operator and of every live driver and observer created under it (as §12.2).
4. Commit policy revision 1, issue the plan's intents, and write the audit events.

Result: `{project_id, swarm_id, policy_revision: 1, lineage_revision: 0, intents}`. Idempotent per `operation_id` (§7.1).

The definition a human writes and the operator CLI reads is exactly `{registration, policy, plan?}`, `swarm_definition` in `policy.json`. `swarm.list` shows a Swarm made this way with `origin: "created"`.

### 15.6 The policy: pools, contacts and grants

`policy.format` is 2 (`policy.json` `policy`); every other value gets `invalid_params`.

- **Pools.** A pool is a named limit on how many members run at the same time. `concurrency` is `{pools: {<pool_id>: cap}, expiry_minutes}`. `pool_id` has the pattern `^[a-z][a-z0-9_-]{0,63}$`; at most 64 pools; cap 1–1,024. A member has an optional `pool`. A member without a pool, and a pool absent from `pools`, is uncapped. Every approval text that shows the pool of a member (`member.approve`, `policy.commit`) says when nothing limits it: `(none: uncapped)` without a pool, and `"<pool>" (no cap: uncapped)` for a pool without a cap. It goes by the caps that hold after the approval. Every approval text with a `spawn_policy` says the same for each pool in `allowed_pools`, so that a change which takes the cap from a pool that stays in the list shows there too. The kernel does not know whether a pool stands for a harness, an account or a model. The lease concurrency rule of §7.1 counts, for the pool of the recipient, the current sessions of every owner. A spawn names the child's `pool?`, and `spawn_policy.allowed_pools` lists the pools that it may name (§14.5).
  - **An omitted pool never sidesteps the allowlist.** A spawn without `pool` is outside `allowed_pools` whatever the list holds, empty or not. With `out_of_policy: refuse` it gets `spawn_refused` with the reason `pool`; with `propose` it becomes a proposal. Only an operator's approval admits a lineage member without a pool: that of its proposal. That member is then uncapped like every member without a pool, and the summary of the approval says so. `swarm.status` reports per pool.
- **The Orchestrator is optional and has no powers.** `orchestrator_member_id` may be absent. When present it must name a member, and it is recorded and returned for display only. No rule reads it.
- **`swarm.terminate`** (no scope) is the grant to terminate a generated member without being its ancestor: every link of the actor's chain holds it, and it reaches generated (lineage) members only; configured members leave only through `policy.commit`. Without it, the ancestor rule of §14.6 applies (the chain holds `swarm.spawn` and the actor is an ancestor).
- **`contact_members`** is an optional policy list (0–16 distinct members of the same policy; a duplicate, a name that is not a policy member, or a 17th entry gets `invalid_params`). It names configured members only, unlike `team.message` scopes, which may name future members. **The topology exception:** a generated member may message its direct parent and every `contact_members` entry while its chain is live and its own effective grants contain at least one explicit `team.message` grant (omitted grants do not count). The exception applies only to generated members. It only adds: a send that every link of the chain allows needs no exception, also to the parent or a contact, so a member with the default rules writes to them as to everybody else.
- **Grants.** The core capabilities are `team.message` (its scope is a list of member IDs or `"*"`), `swarm.spawn`, `swarm.terminate` (no scope), and `shell`, `web.search`, `web.fetch`, `files.read`, `files.write` (string scope). The last five are harness-enforced and kernel-recorded: the kernel only checks their presence, and the harness enforces them (§14.11 (b)). Every other capability is an **extension capability**: `{capability: "<namespace>:<name>", scope?: string_scope}` with `namespace` `^[a-z][a-z0-9-]{0,31}$` and `name` `^[a-z][a-z0-9._-]{0,63}$`. The kernel never interprets an extension capability. Its only checks are these:
  - **Presence.** Omitted grants (the default rules) imply every core capability except `swarm.spawn` and `swarm.terminate`, and never imply an extension capability. With explicit grants, a check is allowed by a grant of exactly that capability: unscoped, or with a scope that contains the asked string exactly.
  - **Delegation only narrows.** A requested grant is delegable through a link when the link holds the same capability, and either the link's grant is unscoped or the requested scope is a subset of it. **What the link holds is the union of its grants of that capability.** A link may list the same capability more than once, for example `team.message` scoped `[bob]` and again scoped `[carol]`. Then any unscoped one makes the link unscoped for that capability; otherwise the link's scope is the union of the scopes, and a requested scope is delegable when every value is in that union, whether one grant or several hold the values. An unscoped request needs an unscoped grant. The presence rule reads the same union, so delegation never gives a child more than the link could use itself. Extension capabilities follow the same rule, by exact capability name. A link with omitted grants delegates exactly what it implies: every core capability except `swarm.spawn` and `swarm.terminate`, unscoped, and no extension capability. Hence an explicit list of `team.message` (unscoped), `shell`, `web.search`, `web.fetch`, `files.read` and `files.write` is equivalent to omitted grants for presence and for delegation; adding `swarm.terminate` to that list is the explicit form of "default rules plus terminate". This rule applies at `member.spawn`, `member.approve` and credential ceilings (§15.3).
  - `capability.check` has no rule for a feature of one harness. `purpose` is an opaque recorded string of 1–64 bytes (`common.json` `purpose`). **Presence only.** The answer says whether the actor's chain holds the capability with the asked scope, together with a session's ceiling (§15.7). It does not say that a method the actor can call would accept the action: a session can hold a grant for an operation that its role cannot invoke, for example `swarm.spawn` (§15.3). Rule (a) of §14.11 is the exception, because it is `message.send`'s own decision.
- A Role may have any number of members, one included. A Role that exists only to give one member extra grants is an ordinary Role.
- `parent_member_id` stands in the schema for extensions only. On a `kernel` Swarm it is refused as in §14.5.

### 15.7 Ceilings

A credential's effective grants at a request are the intersection of the member's effective grants under the current revisions (§14.3) and the `ceiling`. The intersection is computed per check: an action is allowed only if both the member chain allows it (§14.3) and the ceiling allows it by the presence rule of §15.6. Here the ceiling counts as one more link with explicit grants. An absent ceiling adds no link. A ceiling never widens: a later narrowing of the member's grants applies at once, and a later widening is still capped by the ceiling. A ceiling equal to the member's grants is allowed. An absent ceiling follows the member, including a later widening of its grants. That is the meaning of "no ceiling", and an issuer that wants a fixed bound sets one.

**Topology exception under a ceiling.** The ceiling is matched against the target on its own. Some sends are allowed by the member's chain only through the topology exception of §15.6 (to the direct parent or to a `contact_members` entry). Such a send also needs the ceiling to allow `team.message` to that recipient by presence: an unscoped `team.message` entry, or one whose scope contains the recipient. A ceiling that leaves out the parent or the contact refuses the send. A ceiling may name them (§15.3 check 8); each send is decided anew, so a contact that a later policy takes out is refused although the ceiling still names it. `session.info` does not show the exception under `effective`. `ceiling: []` refuses every send. `capability.check` for `team.message` with a recipient scope runs the same kernel function as `message.send`, ceiling included, so the two always give the same answer.

### 15.8 Core intents and placement

- Every `create` and `reset` intent carries a `binding_kind`, which the plan entry, `member.spawn` or the approved launch supplies. It is leased only to an attachment that declared that kind, and the `session.bind` that completes it must use that kind (`conflict` / `intent_stale` otherwise). A `create` goes to whichever such attachment leases first. A `reset` whose `binding_kind` equals the expected session's kind goes only to that session's owner; it waits while the owner is detached, so a token-only `member.reset` can never move a member to another driver during a reconnect. A `reset` whose expected session is no longer current is leased to nobody (it is left over only after §15.4 "Damaged records"). A `reset` that names a different kind, which only a gated `policy.commit` plan can do, goes to any attachment that declared its kind, unless it is pinned (below), in which case it stays in its domain. When the new session's owner differs from the old session's owner, the kernel issues an `archive` intent for the old session, leased only to the old owner, in the bind's transaction.
- `archive` intents are leased only to the owner of the session they name. `cleanup` intents are leased only to the driver principal and kind that the intent they clean up was pinned to (below), because only that driver can know the native object under the `replay_key`. When that principal is revoked, they stay `pending` until a gated `intent.resolve abandon` or expiry. A `cleanup` never moves to another principal.
- **Unknown outcomes never cross domains.** Every intent lease records its **effect domain**: the leasing driver principal and the intent's `binding_kind`. An intent that may have run (`dispatching`, `uncertain`, or `pending` with `outcome_unknown`) is **pinned** to the effect domain of the lease that may have run it. The pin is stored with the intent, apart from its last lease. Every later lease of a pinned intent is in the same domain, so the domain cannot change while the pin holds, and no lease, report or evidence from another domain ever refers to that intent. A `driver.intent_report` on a pinned intent, live or settled, from a caller that cannot act in its domain now (another principal, the pinned principal without an attachment to the intent's Swarm, or through an attachment that does not declare the pinned kind) gets the same `not_found` as an unknown intent ID, field for field, with no state change and no audit; the report names no Swarm, so any other answer would tell a known ID from an unknown one. Callers in the domain meet the fencing of §14.7 and §15.4. An unpinned intent keeps `not_attached` for an unattached caller. While it is pinned:
  - only an attachment of that principal that declares that kind may lease it, report on it (`driver.intent_report`), or give `driver.reconcile` evidence for it. So a `create` that may have run no longer goes to whichever attachment leases first. A `reset` already goes only to its owner, which is the same principal;
  - the `cleanup` that the one rule of §14.7 issues for it is pinned to the same domain;
  - it waits while that principal is detached, or attached without declaring the kind. When the principal is revoked it waits for `intent.resolve abandon` or expiry (§14.7). On expiry it ends as `failed` / `expired`, and the pinned `cleanup` waits as every `cleanup` of a revoked principal does.

  **How a pinned intent ends.** Only in one of these ways:
  - (a) a report or evidence from its domain: `driver.intent_report` on its current lease, `driver.reconcile` evidence, or the `session.bind` that completes it, all from an attachment of the pinned principal that declares the kind;
  - (b) a gated `intent.resolve` with `action: abandon` (below);
  - (c) the kernel's own rules: expiry, and the revocation rules of §14.7 and §15.4 ("Stale resets end with it"), each by the one rule of §14.7, with any `cleanup` pinned to the same domain.

  **No transfer.** There is no way to move an intent that may have run to another domain. `intent.resolve` with `action: retry` returns an `uncertain` intent to `pending` in its own domain, with `outcome_unknown` kept (`accept_duplicate` as §14.7 requires); it never unpins. `accept_duplicate` never changes the domain. Recovery in another domain is always a **new** intent with a new `intent_id`, issued after the old one ended: a gated `policy.commit` plan with a `create` or `reset` entry, `member.reset` where §15.8 allows it, or `session.open`. Because the old and the new attempt never share an ID, no report or evidence from the new domain can settle or clear the old attempt.

  **`abandon`.** `intent.resolve` with `action: abandon` accepts every non-terminal intent (`pending`, `dispatching`, `uncertain`), pinned or not, of every kind, including a `cleanup` or `archive` that was never leased. It stays gated (§12.4) and keeps its `operation_id`. In one transaction the intent becomes `failed` with the settlement reason `abandoned`, and its open lease, if any, closes: a later `driver.intent_report` on it meets the terminal rule (`conflict`, with an audit event that records it as possible evidence of a native effect), and later evidence for it is ignored.

  - **Precedence.** For an abandoned intent this rule comes before §14.7's `stale_lease` check and before the terminal rule's "a matching outcome returns the state unchanged": a report from the authenticated last lessee on its last lease, whatever its outcome (a non-retryable refusal included, which would otherwise match `failed`), gets `conflict` and the audit event; a report on any other lease or from any other principal is answered as §14.7 says. Nothing reopens an abandoned intent. When a terminal report or bind commits before the `abandon`, the `abandon` meets a terminal intent and gets `conflict` / `intent_closed`. The audit event `intent.abandoned` names the intent, its kind, its member, its effect domain (principal and kind) when pinned, and whether it may have run; when it may have run, it records that the operator accepts the risk of a native leftover or a duplicate in that domain. `abandon` issues no `cleanup`. A `cleanup` that already exists for the same `replay_key` is a separate intent: it stays pinned to its domain until it ends there, expires, or is abandoned by its own gated `intent.resolve`. Dependents of an abandoned intent become `cancelled` / `dependency_failed` (§14.7). An abandoned `create` of a lineage member leaves the member `admitted` until a new `create` binds it or its admission deadline ends it as `never_bound` (§14.4).

  **Proven no effect.** The pin ends exactly when `outcome_unknown` is cleared, which §14.7 allows only for a retryable refusal from a lease in the pinned domain that declared `idempotent_lifecycle`, or when the intent ends. A `pending` intent without `outcome_unknown` is not pinned and routes by the rules above; its next lease records a new domain.
- **A `create` binds only into absence.** The bind that completes a `create` checks again, in its transaction, that the member has no current session. If it has one (for example a session opened by `session.open` since the issue), the bind gets `conflict` / `intent_stale`, and the intent ends by the one rule of §14.7: `failed` / `superseded`, with a pinned `cleanup` when it may have run.
- `member.reset` pins the approved launch (§14.8): `{launch_digest, prompt_digest, binding_kind}`. **A token-only reset never changes a member's kind:** when the pinned `binding_kind` differs from the kind of `expected_session`, which includes every pull-only session (kind `none`), the call gets `conflict` / `kind_change_gated` and issues nothing. A member's kind changes only through a gated `policy.commit` plan, or a gated `session.open`. Hence the "otherwise" branch of the `reset` routing rule above is reachable only from a gated plan or after the owner's revocation.
- **Proposals pin kind and pool.** The `binding_kind` and the `pool` of a proposal (§14.6) count in three places:
  - **Identity.** Under §14.6 rule 4, a pending proposal equals a request only if `binding_kind` is equal, and `pool` is equal in presence and in value.
  - **Digest.** Both are in the object hashed into `proposal_digest`. An absent `pool` is left out of the object, so "no pool" and every named pool give different digests.
  - **Approval.** They are immutable launch fields. `member.approve` admits the member with the proposal's `pool` and issues the `create` intent with the proposal's `binding_kind`, `launch_digest`, `prompt_digest` and `replay_key`. Nothing in the approval can change them, and an approval whose `proposal_digest` was computed for another kind or pool gets `digest_differs`.
- **Placement.** The authority record holds `placement`, an optional `opaque_ref` (1–128 bytes; the pattern is in `common.json`), with `placement_revision`. `create` and `reset` intents carry the placement current at issue and none when the Swarm has none. The kernel records and passes it on; it never interprets it.

### 15.9 Consumed, inbox and acknowledgement

- **Who produces `consumed`.** Only `message.ack` by a session principal of the recipient member. No driver report, reconcile evidence or operator action produces it. A driver's `handed_off` means "the harness accepted the prompt", not "the model read it". The kernel does not accept a capability `consumed` (§5).
- **Transitions to `consumed`:** from `queued` (the agent pulled before a wake), `dispatching` (the lease closes; a later `driver.report` follows the terminal rule below), `handed_off` and `uncertain` (the acknowledgement is the evidence that settles it). Not from `expired` or `failed`. A held delivery (§14.15) is released by it.
- **Terminal rule.** The acknowledgement closed the lease, so a late `driver.report` for a `consumed` delivery is not held to an open one. In this order: a driver that the delivery was not leased to gets `not_found`; a `lease_epoch` other than the last issued one gets `stale_lease`; `handed_off` returns `consumed` and changes nothing; anything else gets `conflict` and an audit event, as §7.1 does for other terminal states. A `driver.reconcile` entry for it is ignored, like every entry for a closed lease (§7.1), and the rest of the call proceeds. `delivery.resolve` on `consumed` gets `conflict`.
- `consumed` counts as terminal everywhere: queue limits, FIFO (the pair's next message becomes the head), retention and `swarm.status` counts.
- **`message.inbox`** (session). Params: `thread_id?`, `cursor?`, `limit?` (default 50, max 200), `max_bytes?` (at least 1). Returns the messages addressed to the member whose delivery is `queued`, `dispatching`, `handed_off` or `uncertain`, in local admission order, subject to the pre-delivery check below. A `handed_off` message that a rotation of a stolen token withdrew (§12.2) is left out. Each item carries the `message_record` and `{delivery_state, expires_at_ms}`.
  - **`message.inbox` is not a pure read.** Each call may write two things in its own transaction, with their audit events: the marks of the deliveries that it lists, where they are missing (`exposed`, and that the message is in history), and the settlements of the pre-delivery check below. It changes nothing else. A repeated call with the same params can therefore return fewer items than the previous one, but never a state that the previous call did not commit. The transaction requires that every delivery it marks or settles is still in the state the page was made on. When another process changed one in between, the kernel makes the page again, a few times at most; a call that never meets a stable state gets `conflict` and changes nothing. A call with nothing to write opens no transaction. Cursors follow §7.1, bound to the credential and the params. A cursor stays valid when its message is acknowledged or removed by retention. With `thread_id`, messages of other threads are neither listed, marked nor settled.
  - **Size.** Pages are bounded by encoded size as `message.list` is (§7.1): a result never exceeds the negotiated `max_frame`, holds fewer items than asked when the next one would not fit but at least one, and then carries `next_cursor`. `message.send` admits a message only if it fits both as the single item of a `driver.lease` result and as the single item of a `message.inbox` result. After `max_frame` was lowered by configuration, an item that no longer fits is skipped as `message.list` skips it, without its mark. It can still be acknowledged by ID. A `message.ack` result is at most 64 entries of fixed form.
  - **`max_bytes`** is for a client that passes on only so much text at once. It bounds the array `items` as the kernel encodes it, brackets and commas included, and nothing around it:
    - An item that would take the page above `max_bytes` ends it, and the page carries `next_cursor`. The first item of a page is always returned, also when it alone is larger.
    - No item is ever skipped for `max_bytes`. Only `max_frame` skips, as above, and it holds whatever `max_bytes` says.
    - Only the messages on the page become `exposed`.
    - A cursor stays valid when `max_bytes` or `limit` changes or is left out. The other params stay the same (§7.1).
- **Two marks of a delivery.** Both are stored, and neither is ever taken back.
  - **In history.** The message is in the recipient's history from the first time that it is leased (§7.1), listed by `message.inbox` or acknowledged. The kernel records this in that transaction. It says that the member can read the message there, and not that it did: a driver can give a lease back without having shown anything.
  - **`exposed`.** The kernel itself gave the message to its recipient: `message.inbox`, `message.get` or `message.list` returned it to a session credential of that member. The first such call writes the mark, with the audit event `message.exposed`, and commits it before it answers. A call that cannot write it fails and gives out no message. `message.list` marks the messages on its page in one transaction, and no others. A read by the sender, by an operator or by a driver with `viewer` marks nothing. A lease marks nothing either: what a driver did with it is in its report.
  - Every answer and event that gives the state of a delivery shows `exposed: true` on a `queued`, `expired` or `failed` one, whose state alone would not say that the recipient may have read the message. The message in a lease is `dispatching` and has no `exposed`. A read returns the delivery as it was before that read.
- **One pre-delivery check for both planes.** A `queued` delivery is checked at every lease and at every inbox listing, with the check that §7.1 applies at lease time:
  - **Deadline.** A `queued` delivery with now ≥ `expires_at_ms` at the time of the request is neither leased nor listed. The inbox does not wait for the timer; the timer settles it (§8). A delivery that the timer makes `uncertain` is listed again from then on. The same holds for a stranded `uncertain` delivery past its deadline ("Deduplication domain" below): the inbox no longer lists it, and the timer settles it as `expired`.
  - **Authorization**, at member level under the current policy: the sender and the recipient are members, the sender's grants allow the pair, and a generated sender's chain is active. While only a suspension (§15.4) of the sender's own session or of one above it stands in the way, the delivery waits: it is not returned and not settled. Any other delivery that fails is settled by the §8 authorization-loss rule in the transaction of that lease or inbox call (`expired`, or `uncertain` when `outcome_unknown` is set) and is not returned. A delivery that becomes `uncertain` this way is missing from that one answer and is listed again after it was settled.

  So a revocation before the message is in history cancels the pending delivery on both planes, whichever plane looks first, and `outcome_unknown` is kept as §8 requires. Deliveries in `dispatching`, `handed_off` or `uncertain` are in history: the inbox lists them without the check. `message.ack` does not check what is in history either (below); a lease or a listing that meets a `queued` delivery checks it again, also when it is in history.
- **History is not pending delivery.** `message.get` and `message.list` are the member's history and never run the pre-delivery check or change a state; the mark `exposed` is none. For a session principal, a message addressed to its member that is not in history yet is not there: `message.get` answers `not_found` and `message.list` omits it, so a revocation before that also keeps the body out of the member's history. A message stays in history whatever its delivery becomes later (`failed`, `expired`, abandoned). Messages the member sent are always in its history. The operator's reads and a driver's `viewer` reads keep the rules of §7.1 and §14.11.
- **FIFO and pull.** Per-pair FIFO (§7.1) orders push leasing only. `message.inbox` lists every unconsumed message in admission order, whatever its pair's head, and an agent may acknowledge in any order. A consumed delivery is terminal, so a lease never returns it. When a pair's head is consumed out of order, the next unconsumed message of the pair becomes the head. A message can be pushed by a driver and also appear in the inbox; the pushed envelope (`driver.lease` `message.message_id`) carries the `message_id` that the agent acknowledges. An acknowledgement while the delivery's lease is open closes that lease (above).
- **`message.ack`** (session). Params: `message_ids` (1–64, distinct; a duplicate gets `invalid_params`). One call is one transaction. Result: `{results: [{message_id, result}]}` in request order. Each ID is evaluated in order:
  1. Not addressed to the member, or unknown: `not_found` (indistinguishable).
  2. Deadline. A `queued` delivery whose deadline has been reached (now ≥ `expires_at_ms`, the time of the request) is first settled as the timer would settle it (§8): `expired`, or `uncertain` when `outcome_unknown` is set, with the timer's audit event. A stranded `uncertain` delivery whose deadline has been reached is settled as `expired`, with `outcome_unknown` kept ("Deduplication domain" below). Deadlines settle no other delivery, as in §8.
  3. Authorization, only for a delivery that is `queued` and not in history: the check of the pre-delivery rule above. If it fails, the delivery is settled by the §8 authorization-loss rule in the call's transaction and the ID gets `closed`. A delivery in history is not checked: the member can read the message there, and a later revocation does not take it back.
  4. `expired`, `failed`, or a withdrawn `handed_off` (§12.2): `closed` (the state stays). `consumed`: `already_consumed`. Otherwise (`queued`, `dispatching`, `handed_off`, `uncertain`): `consumed`, and this call moved it.

  The transaction requires the state that the IDs were evaluated on. When another process changed it in between, the kernel evaluates every ID again, a few times at most; a call that never meets a stable state gets `conflict` and changes nothing.

  Calls are idempotent by nature, and each change writes the audit event `message.consumed` with the `credential_id`. The acknowledging session need not be the session that a driver handed the message to: identity and FIFO are per member.
- **An acknowledgement during a handoff.** The driver may be handing the message over while the member acknowledges it: the handoff goes on, so the prompt can still reach the harness after the acknowledgement. An agent that pulled and acknowledged a message may therefore see it pushed once more, under the same `message_id`. From the acknowledgement of a `dispatching` delivery on, the session it was leased to counts as `running`, as after a `handed_off` report (§7.1), until the driver's next occupancy report for it. A driver whose report on a `consumed` delivery is answered `consumed` or `conflict` MUST then report the current occupancy of that session, because the kernel cannot know whether the prompt started a run.
- **What `consumed` proves.** That a valid credential of the recipient member acknowledged the ID, nothing more. It does not prove that the body was fetched or that a model read it. It also does not prove that a process other than the issuer acted: the driver or the operator that issued the credential holds the same power (§15.3), and a process of the same OS user can read a token (R1). **`failed` and abandoned deliveries close both planes:** a delivery that a driver's refusal or an operator's `abandon` made `failed` leaves the inbox, and `message.ack` answers `closed` for it. If it is in history, history still shows it.
- **Deduplication domain.** Every delivery lease records its **deduplication domain**: the leasing driver principal and the recipient session's binding `(kind, handle)` at lease time. A harness can recognise a repeated handoff by `delivery_id` only inside that domain. The domain is `(principal, kind, handle)`, not a session: a later session of the member that the same principal binds with the same kind and handle is in the same domain, for example after a reset onto the same native object. **The lease also records its recipient session** `(member, epoch)` at lease time, apart from the domain. Occupancy and concurrency accounting (§7.1 `driver.lease`) use that session only: a `dispatching` delivery occupies the session it was leased to, and the `running` hold after its `handed_off` report applies to that session, never to a later session of the member, also one in the same domain.
  - **Bound to its domain.** A delivery that may have been handed off is bound to the domain of the lease that may have handed it off: while it is `dispatching`, `uncertain`, or `queued` with `outcome_unknown`. The domain is stored with the delivery, apart from its last lease. A bound delivery is never leased into a different domain, by any path: not after a bind, a session end, a lease that lapses back to `queued`, a refusal, or an operator requeue. A `queued` delivery that is not bound (no `outcome_unknown`) has no domain, and its next lease records one.
  - **Proven no effect.** The binding ends exactly when `outcome_unknown` is cleared, which §7.1 allows only for a retryable refusal from a lease in the domain by a driver that declared `idempotent_deliver`, or when the delivery reaches a terminal state.
  - **Stranded.** A bound delivery whose domain differs from the recipient member's current session (another owner, another kind or another handle, a pull-only session, or no current session) can no longer be pushed. The kernel checks this at every transition that could otherwise make it leasable:
    - in the transaction that changes the recipient's current session (a bind, a `session.open`, or the end of the session), for every bound delivery of the recipient;
    - at every exit from `dispatching` that does not reach a terminal state (a lapse, a retryable refusal, `not_attempted` evidence, the revocation of §14.2), for that delivery, so a lease that was still open when the session changed is caught when it closes;
    - at `delivery.resolve` `requeue` (below).

    For the last two, the transaction that stores the change also compares that the recipient still has a session. If `principal revoke` ended it since the check, nothing is stored and the check runs again.

    A bound delivery found outside its domain becomes **stranded** in that transaction: it enters `uncertain` (or stays there) with the stranded mark and the reason `owner_changed` in its audit event, and `outcome_unknown` stays set. A `dispatching` delivery is not stranded while its lease is open; the check runs when the lease ends. The mark is permanent: a stranded delivery is never leased again, also not when the recipient later returns to the domain, because a requeue could repeat a handoff the harness cannot recognise. When `member.terminate` settles a delivery and the recipient's session cannot be read, the delivery counts as outside its domain (§15.11). This is intended, not a defect: a recipient that returns to the old domain still receives the message, but by pulling it (`message.inbox`, then `message.ack`), not by a push.
  - **The end of a sender strands too.** When a member ends in any way (§14.6, or a `policy.commit` that removes it), every delivery that it sent and that is `uncertain` afterwards becomes stranded in the same transaction. Its audit event `delivery.stranded` says `after member_end reason member_terminated`, once for each delivery. Its ID can name another member later, and nobody may bring back an old message in the name of that one. A lease that is still open stays open, and a late report for it still counts. Nothing changes for the recipient. A member that a policy takes over does not end.
  - **How a stranded delivery ends.** It stays visible to the recipient's session principals through `message.inbox` and is settled only by:
    - the recipient's `message.ack` → `consumed`;
    - evidence or a late `driver.report` from the principal of its domain, for its open lease (§15.4 "Who may give evidence", §7.1): `handed_off` or `failed`. A delivery stranded from `queued` has no open lease, so this way is closed for it;
    - its deadline (below);
    - a gated `delivery.resolve` with `action: abandon` → `failed`.
  - **The deadline settles a stranded delivery.** At its deadline (now ≥ `expires_at_ms`, by the timer of §8 or at the request that observes it), a stranded `uncertain` delivery becomes `expired`, with `outcome_unknown` kept set in the record, so the ledger still says that it may have been handed off. This is one of the three exceptions of §8 to its rules that `outcome_unknown` never leads to `expired` and that the deadline never settles an `uncertain` delivery. It applies only to stranded deliveries; an `uncertain` delivery in its domain keeps the §8 rule and waits for evidence or the operator. A stranded delivery whose open lease is still `dispatching` at its deadline is handled when that lease ends.
    - **Expiry first.** Every request that acts on a stranded `uncertain` delivery (`driver.report`, `driver.reconcile`, `delivery.resolve`, `message.ack`) past its deadline (now ≥ `expires_at_ms`, the time of the request) first settles it as `expired`, with the timer's audit event, in its own transaction, and then acts on the `expired` delivery: evidence and late reports for it are ignored or meet the terminal rule (§7.1), `delivery.resolve` gets `conflict`, and `message.ack` answers `closed`. The first request or timer pass that observes the deadline decides; evidence cannot win after the deadline.
    - **Queue and retention.** Stranding makes the delivery `uncertain`, so it no longer holds its pair's push FIFO: only a `queued` or `dispatching` delivery holds back later messages of its pair. Its `expired` settlement frees its place in the queue limits of §7.1 rule 6, and its retention as a terminal delivery starts then (§8). The idempotency window still runs from admission (§8) and is not shortened.
  - **No cross-domain requeue.** `delivery.resolve` with `action: requeue` is allowed only for a delivery that is not stranded and only while the recipient's current session is in the delivery's domain; otherwise it gets `conflict` / `owner_changed` and changes nothing. `accept_duplicate` follows §8 for the lease in that domain and never changes the domain. The pull plane is the recovery path for a stranded delivery: the agent pulls and acknowledges it.
  - A refusal in a new domain cannot clear an old domain's uncertainty, because a bound delivery is never leased in a new domain.
- **The stranded mark on the wire.** A stranded delivery carries `stranded: true` in the `delivery` object of the `message_record` and in the `message.state` params. The field is present whenever the mark is set, also in a terminal state, and absent otherwise. It names no owner and gives no reason. A client can use it to leave out "send again", because no requeue is possible.
- **Events.** `inbox.available` is a hint as in §9. It goes only to connections of credentials that are live at send time, of the recipient member. It has no params beyond `swarm_id`, and there is at most one per connection per 100 ms.
  - The kernel sends it when a delivery to the member becomes `queued`: at admission, and whenever a delivery returns to `queued`. It also sends it whenever a delivery goes from `queued` to `uncertain`, whatever caused the change (the timer, a lease, an inbox call, a session change that strands the delivery, a member that ended): an inbox answer may have left the delivery out just before, and it is listed again from now on. That delivery cannot be leased; `delivery.available` follows the rule of §7.1. A change from `queued` to `expired` sends no `inbox.available`. Whatever holds back a push does not hold it back: it is also sent while the member is `unavailable` or `probing` (§14.15), or has no driver.
  - It is not sent for messages that waited before the session connected, and a restart can lose it. An agent calls `message.inbox` once after it connects, and again on each hint.
  - `message.state` carries `consumed`. Session connections do not receive `message.state`.

### 15.10 Methods and roles

The table of the methods and their callers is in §7. What a role may do in a Swarm that the kernel does not decide for is in §14.2.

### 15.11 Limits and damaged records

The error reasons are in §14.13. The limits are constants, unless §8 names them as configurable:

| What | Limit |
|---|---|
| Members, lineage and proposals | §14.4 |
| Intents | 8 per member and 1,024 per Swarm; member additions and counted intents get `busy` while 512 exempt intents are open (§14.7); `depends_on` at most 2; `driver.intents` `max` at most 64 |
| `plan` of a `policy.commit` | 512 entries |
| Attachments | One attached connection per Swarm and Driver (§15.4); 16 attachment records per Swarm, stored, attached or not (§15.4); 8 binding kinds per attachment |
| Credentials | 4 per session and 1,024 per Swarm; `ttl_ms` 60,000–604,800,000; 4 connections per credential; 8,192 revoked or expired records per Swarm (§15.3) |
| Session connections | Together at most the authenticated connection cap minus 16 (§15.3) |
| Availability | One record per member; `retry_after_ms` at most 604,800,000; held messages until their hard end (24 hours from admission, or the deadline set at admission if that is later); 20 + 1 per minute `unavailable` reports per member (§14.15) |
| `message.ack` | 64 IDs |
| Policy | `contact_members` 16; extension capability names as §15.6; `purpose` 64 bytes |
| Approvals | 900 s (§12.4) |

**A message without a Swarm.** A row of `deliveries` that is not over and whose `swarm` is no Swarm of the ledger: the kernel that runs goes on, but no kernel starts with such a ledger. The log names the kind of the row, `delivery`. To repair it, stop the kernel and give the row the Swarm of its message, which has the same `delivery_id`:

```sql
UPDATE deliveries SET swarm =
    (SELECT m.swarm FROM messages AS m WHERE m.delivery_id = deliveries.delivery_id)
WHERE swarm NOT IN (SELECT swarm_id FROM swarms);
```

When the statement fails, the message is lost too: take both rows from a copy of the ledger.

**A damaged Swarm.** Damage of one Swarm's records stops that Swarm and no other. When the kernel reads a stored row that is unreadable or contradicts itself, it marks the Swarm the row belongs to and logs one line with the Swarm's ID and the kind of row, never its content. Only such a row sets the mark: not a missing row, not a failed or refused write, and nothing a request says.
- **Until the kernel restarts**, every request that acts in a marked Swarm gets `corrupt_store`, after the checks of role and scope, so a caller without the Swarm still gets `not_found`. The kernel settles, leases and prunes nothing of the Swarm and sends no event about it. The mark is in memory only: after a restart the Swarm is served again, unless the check at the start (below) finds the damage, until the damaged row is met again. Repair the ledger while the kernel is stopped.
- **What a running kernel notices.** What it does all the time reads only the deliveries that are not readably settled: `message.send`, `driver.lease`, `swarm.status`, `message.ack`, the timer, and what follows a change of `availability`. One whose state is unknown, or that has no end time, is not readably settled. So damage in a delivery that ended can stay unnoticed while the kernel runs. It gives nobody any power, and nobody is handed the message. The next read of all deliveries of the Swarm finds it: the start, a commit that removes a member, and the end of a member or of a session. A read of that one delivery finds it too, for example in a page of `message.list`, or before retention deletes it: then the Swarm is marked, and nothing of it is deleted.
- **How soon the timer notices damage in a Swarm that nobody uses.** The timer reads the authority, the policy and the members of a Swarm. It does so in the next pass when something is under way in the Swarm (a delivery at a driver, an intent, a proposal, an admitted member), and after every write that can end a member, by the kernel or by a command of the operator. The other Swarms take turns. So damage in them that no write announces can stay unnoticed for about 10 seconds, and longer only while a single pass takes several seconds itself. A generated member that only this damage leaves without its parent ends with the same delay. No deadline waits for the turn, and a request notices the damage in what it reads at once.

#### The check at the start

- **A kernel starts beside a broken value.** Before it serves, the kernel checks the whole ledger. These stop only what rests on them: a value that breaks a rule of its column, an unknown word in a column by whose words the kernel selects rows, and a value that contradicts another one in the ledger (the list after this one). The log gets one line for it, without the value, before the line that says that the kernel serves:
  - A row of a Swarm marks the Swarm. A row that names its Swarm through another row marks that row's Swarm.
  - A principal does not log in, and the credentials it issued are refused.
  - An audit row marks nothing. Nor does one in a list (below).
  - A stored operation answers `corrupt_store` to the request that repeats it, and is not carried out again. This needs the key: the principal, the method and the `operation_id`. Under a damaged key no request finds the operation, so a repeat is carried out as a new request. The log then has one line, when the principal has no valid form or the protocol has no such method.
  - An operator's passphrase verifies nothing, and an approval counts as not given.

  The check compares a value only with what the same ledger says elsewhere. These contradictions mark the Swarm, except for the last one:
  - A policy does not match its `policy_digest` (§7.1), or a pending proposal its `proposal_digest` (§14.6). `member.approve` compares the proposal again and gets `corrupt_store`.
  - A credential lasts longer than §15.3 allows, or a proposal longer than 24 hours. The deadline of an unsettled delivery, or its hard end (§14.15), is more than 7 days after its admission, the longest `expiry_minutes`.
  - The message counter of a Swarm and node is missing or stands below a number that it gave.
  - An attachment (§15.4) is of no driver principal that is stored and not revoked, or its `attach_epoch` is above the `driver_epoch` of the Swarm. The record of the attachment is part of the grant that gives the driver the Swarm, so a lost one takes the access away too.
  - A delivery or an intent names a lease with an `attach_epoch` above the `driver_epoch` of the Swarm. Or it names a live driver that has no grant of the Swarm, or one whose own `attach_epoch` is lower. A driver that has never attached (0) is not compared, because a repaired grant says that.

    **To repair a lost grant,** stop the kernel and every worker of the driver first. Then put the row back as one that has never attached: `attach_epoch` 0, `worker_generation` 0 and `kinds` empty. The next attach takes a number that nobody had. The driver then accepts any worker generation once, so an older worker that still runs could attach before the right one.
  - A Swarm has no authority record. Every request for it gets `corrupt_store`. Nobody can write that record from what the other rows say. Put it back from a copy of the ledger that was made after the last change of the authority: the start refuses an older record when anything in the ledger says that a later change happened. Its `driver_epoch` has to be at least the highest number that a grant, a delivery or an intent of the Swarm names; a larger one is always safe. The start compares them.
  - A row contradicts itself in a way that every read of it refuses: for example a decided proposal, a settled intent, a delivery in a terminal state or a terminated member without its time or its reason, or one of them that is not over and has it, or a session in `past_sessions` that does not say in exactly one way why it is over (ended with its reason, or replaced). Of the deliveries in a terminal state the check compares only the state and the time.
  - A credential, whatever its state, names another member than its session, or a driver issued it that is not the one of the session (§15.3).
  - A member that `member.approve` admitted has another parent, pool or list of grants than the approved proposal, for as long as the proposal is stored.
  - A generated member is `admitted` and has an activation time or epoch, or is `active` and lacks one of them.
  - A generated member has another parent, pool, list of grants, depth or admission time than the stored answer of its `member.spawn` or `member.approve`. The `create` intent in the answer says which Swarm it is about; once that intent is no longer stored, the ID, the generation and the admission time of the member say it, and a changed admission time is not found.
  - The spawns that count for the rate limit (§14.5) are not those of the members whose record says that their admission counts. One transaction writes both, and one ends both.
  - The parent of a generated member that has not ended and is not in the policy itself is neither in the policy nor in any lineage row of its Swarm, in a Swarm with authority `kernel`: either its name in the child is damaged, or its own row is lost. The member does not end for that. The Swarm is not served until somebody has repaired the row, while the kernel is stopped: set `parent_member_id` back to the right name. When the row of the parent is lost, change nothing in the child: end it with `member.terminate`, scope `remove`, which works beside the mark, and start the kernel again. If the log then names the spawn history, the spawn of the lost parent still counts for the rate: delete the row of that parent in `spawn_history`, with the kernel stopped. A parent that the list of who asked (§12.2) says nobody asked for is found only when no session names it either: only a policy brought it. The start ends its child. So it does with a child whose parent was changed to the name of a member that has ended ("After the repair").

    A running kernel does not look for a lost row. Until the next timer pass, the end of a member above the lost one does not reach those below it. That pass ends them with `ancestor_terminated` (§14.4), or marks the Swarm when nothing else names the parent either.
  - The epochs of the sessions of a member are not 1, 2 and so on up to `last_epoch`, each once and with the current session as the last (§15.4). Every new session takes the next number and nothing deletes one, so this finds a session row that is lost, stands in both tables or was added, and a changed epoch or `last_epoch`. Or one session ID is stored twice. The log names the member and the numbers.
  - One of the two indexes of `past_sessions` differs from the table, or a record of a used ID is not found by its key. The log names the index or the table. An index with fewer or more entries than its table has rows is damage of the file, and the kernel does not start.
  - A row names a member ID of which the Swarm has no record as a used one (§14.3). This compares settled rows too: the sender and the recipient of deliveries and lanes, the members of the policy, of sessions, intents, spawns and `lineage`, and the parents in `lineage` and in proposals. Either the name in the row is damaged, or the record is lost. The start adds no record, because nobody could say who asked for the member. The log names up to ten such IDs of a Swarm, each with a row that has it, and counts the others.

    **To repair it,** stop the kernel. Is the name wrong, correct it in **every** row that has it: work that was written after the damage, such as a `cleanup`, can repeat the wrong name. Is the name right, take its record from a copy of the ledger. Without a copy, write one that names every driver:

    ```sql
    INSERT INTO used_members (swarm_id, member_id, asked_by, restored, last_epoch)
    VALUES ('<swarm_id>', '<member_id>',
        (SELECT json_group_array(principal_id) FROM (SELECT principal_id FROM principals
            WHERE kind = 'driver' ORDER BY principal_id)), NULL,
        (SELECT coalesce(max(epoch), 0) FROM (
            SELECT swarm_id, member, epoch FROM sessions
            UNION ALL SELECT swarm_id, member, epoch FROM past_sessions)
         WHERE swarm_id = '<swarm_id>' AND member = '<member_id>'));
    ```

    Never write `[]` unless you know that no driver asked for the member: it says so, and a leaked token would leave the member its power (§12.2). When the member has others below it, their lists can now lack a driver, and the start marks the Swarm for that ("The list of who asked", below). Then write the same list for every generated member and every waiting proposal of the Swarm:

    ```sql
    UPDATE used_members SET asked_by =
        (SELECT json_group_array(principal_id) FROM (SELECT principal_id FROM principals
            WHERE kind = 'driver' ORDER BY principal_id))
    WHERE swarm_id = '<swarm_id>'
        AND member_id IN (SELECT member_id FROM lineage WHERE swarm_id = '<swarm_id>');
    UPDATE proposals SET asked_by =
        (SELECT json_group_array(principal_id) FROM (SELECT principal_id FROM principals
            WHERE kind = 'driver' ORDER BY principal_id))
    WHERE swarm_id = '<swarm_id>' AND state = 'pending';
    ```
  - The index of the open deliveries, `deliveries_open`, does not have exactly the open rows of its table. The kernel finds open deliveries by it, so a missing one would wait for ever and count for no limit. The start compares both directions, because a stale entry can stand in for a missing one. The log names the index. `REINDEX deliveries_open` on the stopped ledger repairs it. A stale entry that names no Swarm of the ledger refuses the start.
  - The list of who asked for a generated member that has not ended, in a Swarm with authority `kernel`, or for a pending proposal (§12.2), lacks a driver that is in the list of its parent. Or the list of any generated member lacks a driver of its approved proposal, or names nobody. After a `create` of the parent (§12.2), the list of the parent is not compared. A list of which nobody can say anything fits every member. A list that names another driver than the one that asked is not found. The list of a member that has ended is not compared with that of its parent. So the shortened list of a member that has ended is not found, and it costs this: when the token of the missing driver leaks, a message that this member had handed over stays in the inbox of its recipient.
  - An open `reset` names a stored session of its Swarm with another epoch than that session has. The timer pass compares it too.
  - A `pending` intent whose outcome is known, other than a `cleanup`, names a driver that it is pinned to (§15.8): it was leased before and may have run.
  - The `create` intent of a member that `member.approve` admitted has another launch digest, prompt digest or binding kind than the approved proposal, for as long as both are stored.
  - The `create` intent of a member that `member.approve` admitted names another member than the approved proposal with its `replay_key` and the time of the approval, for as long as both are stored.
  - The launch that `member.reset` would use (§14.8) has another launch or prompt digest than the last `create` or `reset` that a bind of the member completed, for as long as that intent is stored. The numbers of the intents say which was the last, never a clock, and retention removes none of them before an older one. Or a stored launch cannot be read: it may be the right one, and `member.reset` would then start another.
  - A delivery that is not terminal and its idempotency record name different Swarms, nodes or numbers; both Swarms are marked. Or the message of such a delivery is missing.
  - The sender, the recipient or the content of a delivery that is not terminal is not the one that was admitted: the idempotency record (§6) keeps the sender and a fingerprint of the rest. Once the sender has used the key again after the window, the record belongs to the newer message and says nothing about the older one.
  - A live driver or observer has a Swarm that its live operator does not have, or two live operators have the same Swarm (§12.2).
  - A principal is marked as revoked and still has a token, or is not marked and has none. It is damaged itself and marks no Swarm. `principal rotate` gives it no token, and revoking it again completes the revocation.

  No request and no failed read or write between the check and the first request undoes such a mark.

  **The start compares the rows with the log.** What ended would come back when a row, or a whole table, is older than the rest of the ledger. So the start compares every row that still gives something with the audit events that say it ended or was replaced. For each contradiction the log gets one line with the row and the number of the event. The last column is the way out; every repair of a row is made with the kernel stopped.

  | Row | An event contradicts it | What follows | Way out |
  |---|---|---|---|
  | a principal that is not revoked | `principal.rotated` more often than its epoch says | its token is refused; its Swarms go on for everybody else | `principal rotate` once more |
  | a principal that is not revoked | `principal.revoked` | its token is refused, and the Swarms that it has a grant of are marked | `principal revoke` once more |
  | the passphrase of an operator | a later `operator.passphrase.set`, `.changed` or `.recovered`, or a rotation or revocation of the operator after the last of them | it approves nothing | `principal rotate` of the operator, then `operator passphrase set`. `change` and `recover` would ask for the older secrets |
  | a live credential | `credential.revoked`, which `principal rotate --leaked` writes too, or `credential.expired` | this credential is refused | `session.credential.revoke` with its ID |
  | a grant | `driver.attached` with a higher `attach_epoch`, unless the row says 0 | the Swarm is marked | "To repair a lost grant", above |
  | a policy | the last `policy.committed` has a higher revision, or the same revision and another digest | the Swarm is marked | the row from a copy of the ledger; its `policy_digest` has to be the `digest` of that event |
  | a current session | `session.ended`; a `session.bound` or `session.opened` of the member with a higher epoch | the Swarm is marked | `session.end` works beside the mark. Then "To repair the sessions of a member", below |
  | a current session that is not suspended | `session.suspended` with no later `session.accepted` | the Swarm is marked | `session.end` works beside the mark |
  | a generated member that has not ended | `member.terminated` with its generation, unless a later event admits or imports a member with the same number | the Swarm is marked | `member.terminate`, scope `remove`, works beside the mark |
  | an open delivery | its last event that changed it leaves no such state, a `delivery.leased` has a higher `epoch`, or an event stranded it (§15.9) and the row does not say so | the Swarm is marked | set the state, its time, the lease and `stranded` as the events of the delivery say |
  | an open intent | an event that ended it, also `intent.reconcile` with the `state` `done` or `failed`, or more `intent.leased` than its `lease_epoch` | the Swarm is marked | set the state, its time and the lease as the events of the intent say |
  | a pending proposal | `member.approve`, `member.reject`, `member.proposal_expired` or `member.proposal_superseded` | the Swarm is marked | set the state and its time as the event says |

  Extensions add their own rows (`EXT-PASEO.md` §15.11). These rules hold for all of them:
  - Only a row that is there and an event that contradicts it count. So a row that retention removed is no contradiction, and an event that is lost hides one.
  - **First read the lines about events that cannot be read and about a gap.** Some events take an earlier one back: `session.accepted` a suspension, a new passphrase the end of the older one, `member.spawn` or `member.imported` the end of an earlier member with the same number, `delivery.resolved` the end of a delivery. When such an event is lost or cannot be read, a sound row looks older than the log. Then compare the row with a copy of the ledger before you correct it.
  - A policy that is lost although the log has a commit of it gets a line. So does a principal without a record that a grant, a session, a live credential or another principal names, and a delivery without its message or the other way round. None of these marks a Swarm: what needs the lost row gives nothing without it.
  - **An answer that is lost is not "not done".** When the log has more decisions of an operator by `member.approve` or `member.reject` than answers are stored, the log gets one line. `operation.lookup` then answers `corrupt_store` instead of `absent` for this operator and this method, after every start, unless the lost answer is put back.
  - An event that cannot be read gets a line with its number and says nothing. The log names ten of them and counts the others. A gap in the numbers of the events, or missing ones at the end, get one line with the first number that is missing; the comparison is incomplete then. Nobody can close such a gap, so this line comes back at every start. It asks for nothing.
  - The events of an open delivery are found by the index `audit_by_delivery`, and the start does not compare this index with its table. An entry that it lacks can hide a contradiction. It can also make a sound delivery look older, when it is that of the `delivery.resolved` of a requeue. So run `REINDEX audit_by_delivery` on the stopped ledger and start again before you correct a delivery, and after a repair of the audit table.
  - **Every command that opens the ledger compares too,** except `principal revoke`, which only takes power away. What gives nothing to a kernel gives nothing to a command: an older passphrase or recovery code is refused before the command asks for it and is not counted as an attempt, and an operator that was revoked approves nothing, gets no passphrase, no driver and no Swarm. No principal that was revoked gets a new token: `principal rotate` names `principal revoke`, which corrects the row. The refusal starts with `corrupt_store` or says that an integrity check failed. The commands that approve something or show one record say the lines about what they name on stderr. A Swarm that is marked stays marked for the commands that §12.3 "Beside damage" lists.
  - Every end of such a row has an event that names the row, with these exceptions. The open intents of a member that ended have none: the start ends an older one again. Once retention removed the member (§14.4), such an intent has expired and is not handed out. A credential that ended with its session, its member, its issuer or a hand-back has only a number in `credential.ended`: the end of that one refuses it. The event of the deadline of a delivery that was already `uncertain` fits the older row too: the next timer pass ends it again.
  - `driver.report` and `driver.reconcile` name the state that they leave in `state`. Earlier kernels did not, so in their events a start knows only that the driver has the delivery no longer: an older `uncertain` row is not found. Nothing hands it out again, unless an operator requeues it.
  - Kernels before this rule wrote only the number of the credentials that `principal rotate --leaked` ended, in `credential.ended`, and no event for the intents, the generations and the imports of a switch. In the ledger of such a kernel, an older row of what ended is not found. An imported member with the number of an earlier one that retention removed looks older although it is not: `member.terminate`, scope `remove`, ends it beside the mark.
  - Not compared at all: an older record of an outage (§14.15), so that a member that cannot work gets a message; and the number of failed attempts of a passphrase, so that somebody at this computer gets some more.
  - A delivery in a terminal state is not compared, because there may be very many. So an older row of a consumed message shows that message to its recipient as unread again. It hands nothing out a second time.

  The kernel does not start when
  - it cannot read what one of these comparisons needs, for example because the disk fails. A comparison that did not run is not a passed one, and nothing compares a message again before it is leased or shown. Only the comparisons that a later request repeats, those of a pending proposal, may fail; the log says so;
  - the check finds other damage of the file, such as a broken page;
  - the value belongs to nobody it can name;
  - an operator's passphrase names no operator that is stored and not revoked, while an operator that is not revoked has none. It may be the one of that operator, who would then count as one without a passphrase and could set a new one. If every such operator has one, the log gets one line. §12.4 "A passphrase of nobody" names the ways out. An operator whose record disagrees with its own passphrase stops no start (§12.4 "A lost passphrase"). A running kernel and the CLI compare this again when an operator seems to have no passphrase, and answer `corrupt_store`. `operator passphrase change` and `recover` and `swarm adopt` are the exception: they ask for the passphrase or the recovery code and then answer as for a wrong one (§12.4 "Backoff"), so they say nothing about the stored record;
  - the tables, indexes and triggers of the ledger are not, word for word, the ones that the kernel's own migrations make;
  - a row of a Swarm, sound or not, names no Swarm that the ledger has, itself or through another row. No request would find that row, and what it says, for example which worker is too old, would be lost. Two kinds of row are exempt. A grant without such a Swarm grants nothing and gives one line. An approval counts only for the kernel instance it was given to, so none is in force at a start, which deletes them. A damaged one marks no Swarm either, whatever Swarm it names, and gives one line;
  - the ledger has a Swarm but not the identity of its node, or a key among its own settings and counters that the kernel does not know. A kernel takes a new node identity only for a ledger without a Swarm;
  - one of its three counters (`admission_order`, `lease_order` and `suspension`) is missing. They are made with the tables. To repair it, put the row back with a value that is at least the largest number that the ledger has of its kind: for `admission_order` that of the deliveries and `restored` of the used IDs, for `lease_order` `position` of the lanes, for `suspension` `suspended` of the sessions. A larger one is always safe;
  - a counter stands below a number that it gave;
  - a damaged row number of the audit table leaves no numbers for new rows.

  **An upgrade needs a ledger without damage.** A ledger of an older schema is upgraded only when SQLite's own check finds nothing in it and every migration accepts its values. Otherwise the start fails, and the message names damage as the cause. Upgrades that were already completed stay. Contradictions of the list above do not stop an upgrade: the check of the same start finds them afterwards.

  **To repair the sessions of a member,** stop the kernel first and keep a copy of the ledger. Two cases have an exact repair, in the tables `sessions`, `past_sessions` and `used_members`:
  - A session is current and also over: an old state of `sessions` came back. The session is over. Delete the current row: `DELETE FROM sessions WHERE session_id = '<id>'`. When a request has ended it once more, `past_sessions` has two rows for it. Keep the earlier one: `DELETE FROM past_sessions WHERE session_id = '<id>' AND rowid <> (SELECT min(rowid) FROM past_sessions WHERE session_id = '<id>')`.
  - Only `last_epoch` is wrong, and the sessions of the member are 1, 2 and so on without a gap: `UPDATE used_members SET last_epoch = (SELECT max(epoch) FROM (SELECT epoch FROM sessions WHERE swarm_id = '<swarm>' AND member = '<member>' UNION ALL SELECT epoch FROM past_sessions WHERE swarm_id = '<swarm>' AND member = '<member>')) WHERE swarm_id = '<swarm>' AND member_id = '<member>'`. When `last_epoch` is higher than all of them, a session row may be lost instead. The events `session.bound` and `session.opened` in the audit log say which epochs the member had.

  An index that differs from a sound table is repaired with `REINDEX <index>`; a record that its key does not find, with `REINDEX used_members`.

  A credential without a ceiling (§15.3) and a generated member that follows the default rules say so in their records. A missing value there is damage and never means "no limit".

  What the check does not find: a value that was changed into another allowed one, where nothing in the ledger contradicts it or the check does not compare what does. Neither list below is complete. The first are, for example, the member of a session that never had a credential, and a grant that moved to another operator while its former operator has no driver or observer in that Swarm. The second are, for example,
  - the driver of a session that never had a credential, which the stored answer of `session.bind` repeats. The check reads only the answers of `member.spawn` and `member.approve`;
  - the content, the sender and the recipient of a message whose delivery is terminal, against its idempotency record, which normally is still stored;
  - the launch or prompt digest of an open `reset` intent, against the stored launch that `member.reset` copied it from;
  - a stored launch that was moved to another member;
  - an `attach_epoch` or `driver_epoch` that was lowered and that no lease and no grant contradicts, or a worker generation that was lowered;
  - an ID that was changed into the ID of another Swarm of the ledger, except where the list above names it. An intent, or a message whose delivery is terminal, can then stand in the wrong Swarm;
  - an index, other than `deliveries_open` and those of `past_sessions`, that differs from its table. The check itself reads the tables and no index. For a stopped kernel's ledger, SQLite's `PRAGMA integrity_check` compares the indexes with their tables; it takes about ten times as long. `REINDEX` on the stopped ledger repairs an index whose table is sound;
  - a record of a used ID that is lost while the kernel runs. Nothing writes it again, and nobody comes in below such a member. While the policy, the lineage or a session has the ID, a `member.spawn` or `member.approve` for it and a `policy.commit` that names it are refused with `corrupt_store` and mark the Swarm. The ID of a member that never had a session can be given again, before or after the next start, when no other place has it any more: a configured member that was removed, or a generated member whose lineage was pruned. Nothing reports this;
  - a whole ledger that is older ("A ledger that was put back from a copy", below), and any row that is older together with the events about it;
  - a grant from before the first attach of its driver, which looks the same as a repaired one, and an approval from `operator_grants` that was used up and is open again. It counts only for the kernel instance that it was given to, so no start leaves it in force;
  - a generated member, or its open `create`, `reset` or `rebind`, whose end the log has from before the last switch of its Swarm to the kernel (`EXT-PASEO.md` §14.9): the switch gives numbers of generations a second time;
  - a delivery that is `handed_off` although the recipient has acknowledged it, and an older time, reason or mark of a delivery whose state agrees with its events;
  - a lost row that nothing names any more: a session together with its number, a member of the lineage without members below it, an outage (§14.15), or an idempotency record, without which a repeat of the request is a new message;
  - while the kernel runs, damage in a session that is over. A request that needs exactly that session reads it and refuses; nothing else depends on it.

  Nothing that takes power away relies on an index: a revocation, `session.end`, `driver.detach`, `member.terminate`, and a commit of a policy look for the sessions, credentials, members, principals, scopes and leases that they end in the tables. Beside an index that lost a row, such a request ends the same as in a sound ledger, or it fails with an error and has ended nothing. An answer that something ended is never given while its row is still alive. The leases of an attachment that ended lapse in a later write; when that one fails, they are held by nobody and the timer tries again.

  Commands that need the kernel stopped refuse every ledger in which SQLite's own check finds anything, and so does every upgrade. The commands of §12.3 "Beside damage" accept what the start accepts. A running kernel does not search for damage: it meets a row only when it reads it.

#### A ledger that was put back from a copy

No start can notice this: the rows and the log are equally old, so they agree. Everything that ended since the copy was made is valid again: replaced and leaked tokens, revoked principals and credentials, older passphrases, ended sessions, members that were terminated, older policies, withdrawn grants. Numbers are given a second time (§15.17, "One kernel home is one node"). If `serve` has not run since the copy was made, repeating the offline commands is enough, as that rule says. Otherwise the copy is a last resort, and no list of commands makes it as safe as the ledger that was lost. The least to do, in this order:

1. **With the kernel stopped,** and with every driver and every agent stopped too:
   1. Revoke every principal that was revoked since, with `--leaked` where it was leaked.
   2. Rotate **every** other principal, with `--leaked` where a token may have leaked. This also ends the passphrases and approvals of the operators.
   3. Set a new passphrase for each operator.
   4. For a Swarm that belongs to an extension, do what the extension says of a copy (`EXT-PASEO.md` §15.11).
2. **Start the kernel, and before any driver attaches,** for each Swarm: commit the policy that is in force now, terminate each generated member that has ended since, and end every session that `session list` shows.
3. Then let the drivers attach and bind the sessions again. A recipient that acts on each `message_id` once can take a new message for an old one; tell the agents that their messages count anew.

#### Requests beside damage

- **To a caller without the Swarm a damaged row is one that does not exist**, also when the Swarm is marked already. A request that names the row by ID gets the answer for an unknown ID, sets no mark and logs nothing, whatever method it uses. A request that finds the Swarm by its natural key gets `not_found`, as for a sound one. A list passes the row over. So a request never marks, logs or changes anything for a Swarm that its caller has no access to, whether it names an ID or reads a list; only the kernel's own work, such as the timer pass, marks every damaged Swarm it meets.
- **A login marks no Swarm.** Nobody is authenticated yet, and a damaged row cannot show whether its token is still valid. A login that meets a damaged row is refused, whether it is the row of its token or one that this row rests on: its session, its issuer, its member's policy. The log gets one line for the kind of row, which names no Swarm. A request on a connection that logged in earlier marks the Swarm of the damaged row, as any other request does; an issuer belongs to no Swarm and gets a line only.
- **Something that every Swarm needs marks none**: a counter that the writes of all Swarms take, or a list over all Swarms that cannot be read on. Whoever needs it gets `corrupt_store`, and the log gets one line for the kind of row.
- **Two reads that go on.** `audit.list` and `credential.list` are for finding out what happened, so they are served in a marked Swarm too, after the checks of role and scope. What they meet marks no Swarm, is not logged, writes nothing and sends no event, in a marked Swarm or in another one: they show the row without the field that cannot be read. An entry of `credential.list` in a marked Swarm has `usable: false`. A credential whose `state` cannot be read is in the list only with `all`, and one without any `state` only in `credential show` (§12.3): the next start marks the Swarm of both, and its log names the Swarm and says that a credential is damaged. Two things make these reads fail: a ledger that cannot be read on, and a Swarm that two live operators have, where both get `corrupt_store`. No other method does this.
- **A missing row** that another row needs gives `corrupt_store` without a mark and without a log line, because nothing says which of the two is wrong. The one exception is the proof that a credential ended (below). A row that is itself readable and only says something no report has a place for, like a count of an unknown kind, is damage as well.
- A log line about damage that the kernel meets between two requests names no connection.
- **A count over all Swarms passes over what it cannot read.** A damaged number, or a row of a marked Swarm, adds nothing to it, and the request neither marks nor logs that Swarm.
- **Damage ends no credential**, with one exception: `principal rotate --leaked`, where a human says that a token was stolen (§12.2). The end of a session credential is final (§15.3), so the kernel records one only when the rows that prove it can be read: the policy as its digest was made of it, every lineage generation of the member, the credential itself, its session and its successor, and the authority record. A row that is not there proves nothing: a member is over because a terminated generation of it covers the credential, or because the same write ends that generation or takes the member out of the policy. A session that is over, because it has ended or because a newer session of its member can be read, proves the end of its credentials by itself. Otherwise the write fails with `corrupt_store`, and the credential works again after a repair. When a row of its own session or member is missing, the log names the Swarm and the credential, once for each credential, so that the operator can revoke it. A write that gives nobody anything, such as `session.end` or `member.terminate`, but never `policy.commit`, goes on instead: it records the ends that the rows prove and those of the sessions it ends, leaves the other credentials live and refused, and marks the Swarm. A credential whose issuer cannot be read stays as it is and is refused, unless its session is over or the same write ends its session or its member.
- **`policy.commit` ends no member past a lost session.** It gets `corrupt_store` and changes nothing when it removes a configured member for whom no open session is found, while the row of an open session does not say readably whose it is, names the member but no Swarm of the ledger, or names both and cannot be read otherwise. An example of the last is an epoch that is no number of the protocol. After the repair that session would act for the member again as soon as a policy uses the name. A pull-only session counts too. The first and the last case mark the Swarm. The second marks none and stops only a commit that removes this member. A session in `past_sessions` is no open session, whatever else its row says. A commit that removes nobody goes on.
- **Only `remove` and `stop_all` end a generated member past a lost session.** The session of an `active` member is lost when the member has no open session of its own and one of these holds: no row names its session (§14.6 "Native sessions left behind"); the row of an open session of the Swarm does not say readably whose it is; an open session row names the member but no Swarm of the ledger; an open session row names the member and the Swarm and cannot be read otherwise, for example its epoch. The last case also holds for a damaged row that an earlier holder of the name left. Every other end of such a member, as a target or below one, gets `corrupt_store` and changes nothing: `member.terminate` with the scope `one`, a `policy.commit` that removes its parent, the timer pass (§14.3), which tries again at the next one, and the settlement at a start, which leaves the Swarm out. All cases but the third mark the Swarm. `remove` and `stop_all` go on. They mark the Swarm in every case, so no policy can take the name over before the repair and the next start, which ends the session first ("After the repair"). A start before the repair does not serve the Swarm; a row that names no Swarm stops the start itself. A member whose session has ended, and one that was `admitted` and never bound, end as on a sound ledger.
- **What only removes power goes on**: `session.credential.revoke`, `session.end`, `driver.detach`, `member.terminate` with the scopes `remove` and `stop_all`, the expiry of session credentials and the closing of their connections. Such a request can still get `corrupt_store` when a record it needs itself is damaged; `session.credential.revoke` needs neither the policy nor the authority record. A damaged session row stops none of them, as long as it says readably whose it is (§15.4 "Damaged records"). One that does not stays open, and `member.terminate` names the member (§14.6). Neither does a policy or a lineage row that no longer names the member of the session, or names it as ended: `session.end` and `driver.detach` go by the session alone. So they also end a session that damage left open under the name of a later holder; that issues no intent and changes nothing of the later holder. `session.end`, `driver.detach` and `member.terminate` with these scopes also pass over deliveries, intents and proposals that cannot be read: such a row stays as it is and is settled after the repair ("After the repair" below). A `dispatching` delivery to or from a member that ends is settled also when the session of its recipient cannot be read: nothing shows then that the delivery is in its domain, so it is stranded (§15.9), whether or not the recipient itself ends. A session whose end cannot be read counts as open here too. It stays stranded after the repair and ends as §15.9 "How a stranded delivery ends" says. A damaged session that ends strands the bound deliveries of its member as a readable one does. So does the end of an `active` member with these scopes when no session of its own is found. `session.end` also ends a session whose own row can be read while another row of the member, which counts as the latest, cannot: unless the session was replaced, which gives `ended: false`. An unreadable lineage row or policy stops `member.terminate`, because nobody can say then which members are alive and who is below whom. In a running kernel, `stop_all` and `remove` do not end a member whose lineage row does not say readably to which Swarm it belongs: such a row marks no Swarm, nobody can act for the member, and the next start refuses the ledger. Nor does `remove` end a child whose row names another parent than the one that ends. After the repair such a child ends with its parent ("After the repair" below). `stop_all` leaves a policy that does not match its digest as it is, because a new revision would give the damage a digest of its own. It ends the members, the result keeps the old `policy_revision`, and the operator repeats the call after the repair to turn `auto_approve` off. A driver ends its own sessions in a marked Swarm without an attachment, because it cannot attach there. After a `driver.detach` from a marked Swarm, the leases of the attachment lapse only when the Swarm is served again.

#### After the repair

- **After the repair** nothing acts on what an end passed over. A marked Swarm is served again only after a restart, and every start settles these rows before the kernel serves its first request: for each Swarm with authority `kernel` that is not marked, in this order and in one transaction.
  1. **Members.** A generated member that has not ended, and whose parent is neither in the policy nor a generated member that has not ended, ends as `ancestor_terminated`, with everybody below it. This is a termination as §14.6 describes it, with its `archive` and `cleanup` intents (`origin: terminate`).
  2. **Sessions.** A current session ends with `terminated` when its own generation, the last one that was activated at its epoch or before, was terminated and the policy does not name the member. It ends with `revoked` when its owner is revoked. Its credentials end with it (§15.3). No `archive` follows: the rows do not say safely that the native session works for nobody else by now. The log names the member and the session, and so does the audit event `session.ended`. An owner or an issuer counts as revoked only when its own record says so and has no token: any other damage of that record is damage of no Swarm, and ends nothing.
  3. **Deliveries.** A `queued` or `dispatching` delivery whose sender or recipient is no member any more is settled as at the end of that member (§14.6). An `uncertain` one whose sender is no member any more is stranded (§15.9). A bound delivery is stranded (§15.9) when the latest session of its recipient has ended and has an epoch of at least that of the session it was leased for. Why that session ended does not matter.
  4. **Intents and proposals.** An open `create` or `reset` of a generation that was terminated or is not the latest of its member ends as at the end of the member: `failed` / `superseded` with a `cleanup` when it may have run, otherwise `cancelled` / `superseded`. So does one that was to replace a session which is no longer current (§15.4 "Stale resets end with it"). A `pending` proposal of a member whose latest generation was terminated becomes `superseded`. So does one that was made before the last `stop_all` of the Swarm. The order of the audit trail decides, not the time, and a proposal without its `member.spawn` event there counts as made before. A damaged event of these two kinds stops no start and only takes away: a `member.terminate` that cannot be read counts as a `stop_all` of its Swarm, a `member.spawn` that cannot be read names no proposal, and the log names the event by its number.

  The start goes by what the rows say and keeps no list of what was passed over. The audit event `swarm.left_over_settled` counts what it settled, next to the events of each change, and the log gets one line. A sound ledger holds nothing of the kind, except the members that `principal rotate --leaked` left to the kernel (§12.2), so the start writes nothing else in it. A read or write that fails for another reason than damage is tried once more. When a Swarm still cannot be settled, nothing of it is written, it is not served until a later start succeeds, and every other Swarm goes on. When the Swarms cannot be listed, the kernel does not start.

  Two traces may remain that a sound ledger does not have. The lease of an intent can lapse before the start settles it, so that its record has `outcome_unknown: true`. A `dispatching` delivery whose driver is gone is settled by the timer pass, as in every Swarm, and not by the start.

  Until the repair, an intent that cannot be read may stand for a native session that runs: a driver may have started an agent for a `create` that `member.terminate` passed over, and the answer of that request does not name the member. The `cleanup` that the start issues ends that agent. A session whose owner could not be read when its driver detached stays open, because no stored row says that it was to end. It ends with its member, with the revocation of its driver, or by `session.end`.

  The start asks whether a name is a member now, not who had it before, so nobody may get the name of an ended member while a damaged record waits for its repair. `member.spawn` and `member.approve` never give a used ID (§14.3). When a record of the used IDs of the Swarm cannot be read, they answer `corrupt_store` for every ID that is not known to be used. A `policy.commit` that gives a used ID (§14.8) is refused with `corrupt_store` exactly when a start would not serve the Swarm because of one of its unsettled sessions, deliveries, proposals, intents or lineage records, one of its past sessions, or epochs that do not agree (§15.4), and it marks the Swarm. A record is settled only when it has both the state and the time of its end: a settled state alone is a contradiction that a start finds, so such a record is unsettled here. So is a session that was replaced although its member has no later one. An unsettled record of these kinds, or any record of a used ID, that names no Swarm of the ledger stops such a commit in every Swarm and marks none. A record of used IDs of the Swarm that cannot be read counts as one of every ID: it refuses every commit that adds a member, with the same code and mark. Otherwise a commit that gives no used ID is not checked.

#### Principals, commands and the other Swarms

- **A principal whose own record cannot be read** gets `unauthenticated` on every request, whatever its role, and its connection closes. An idle connection closes with the next timer pass. It gets no events meanwhile. Nothing is marked as ended: after a repair the same token works again. The same holds for a session principal when its credential, or a record that the credential rests on, cannot be read. A read that fails for another reason than damage is not meant here: see §6 "Unread caller".
- A command that acts for an operator uses the one rule of §12.2 for who may act.
- **Every other Swarm is served as if the marked one had nothing to do.** The timer pass goes on past the damaged row with everything it does: deadlines, lapsed leases, availability, the expiry of credentials, lifecycle work and retention. `driver.lease` returns the deliveries of the other Swarms, in the same order as if nothing waited in the marked one. `driver.reconcile` and `driver.occupancy` ignore entries of a marked Swarm and list its sessions as stale.
- A row that does not say readably which Swarm it belongs to marks no Swarm and is logged once for its kind. Lists and the timer pass go on past it. A request that names the row by its ID gets `corrupt_store`, whoever asks, because the kernel cannot tell whether the caller has access to it. `session.end` and `session.credential.revoke` answer `not_found` when another column of the session, its owner or its epoch, already says that the session is not the one the caller may end. So does `swarm.create` when the stored Project of its locator cannot be read. A stored grant that names no Swarm grants nothing, and its principal keeps its other Swarms: it logs in and acts there as before. Whether another operator holds a Swarm cannot be answered while such a grant exists, because it may be the one that is asked for: `swarm adopt` (§12.6) then refuses with `corrupt_store`.
- A Swarm whose record is missing leases nothing, and it stops no other Swarm either; it is not marked.
- `swarm.list` of an operator never leaves out a Swarm of the caller silently, and no damaged one hides the others:
  - A Swarm that is marked, or whose record this call cannot read, has the entry `{"swarm_id", "damaged": true}`. The ID comes from the caller's own scopes, and nothing that is stored for the Swarm is shown. These entries come last, by ID, because the time of registration may be damaged too. They are in a list with `team_id` as well, because nobody can say whether they match. A Swarm that is marked while a client reads the pages can be in two of them.
  - Damage that nobody has met yet is not shown: the Swarm looks like a sound one.
  - `incomplete: true` in the result says that a stored scope of the caller names no Swarm that can be read. One Swarm may be missing then. `swarm-kernel principal list` (§12.3) names the principals with such a scope.

  The list of a driver or an observer has only IDs, so it names a damaged Swarm like every other one. It gets `corrupt_store` only when a stored scope of the caller names no Swarm that can be read, because nobody knows which one is missing.

### 15.12 The Paseo migration extension (`ext.paseo`)

This section is in `EXT-PASEO.md`.

### 15.13 Ledgers

The first ledger of protocol 0.4 has schema version 24.

- **Older ledgers are refused,** also one without a Swarm. `serve` and every command that opens the ledger fail with `ledger_incompatible` (exit status 1, `swarm-kernel: ledger_incompatible: …`) before they ask for a passphrase or change the ledger. The kernel neither upgrades nor deletes the ledger, and `ledger.sqlite3` and a `ledger.sqlite3-wal` with commits in it keep their exact bytes. The look can leave files without content of the ledger beside it: `lock`, an empty `ledger.sqlite3-wal` and SQLite's index `ledger.sqlite3-shm`. The kernel that wrote the ledger uses or replaces them. A command that does not open it (`version`) is unaffected. A command that needs a running kernel, such as `operator approve`, says `kernel_not_running` first, and one that needs a stopped kernel says `kernel_running` beside a running one.
- **What to do.** Use a new kernel home, with a new operator and new tokens. The text names the first 20 Swarms of the old ledger with their authority and counts the others. End the work of a Swarm that was made by `swarm.create` with the old kernel. What to do with a Swarm of the extension is in `EXT-PASEO.md` §15.13.
- **Version and tables are looked at together.** The tables, indexes and triggers of version 24 with another number are a damaged ledger, not an old one: the command says `corrupt_store` and how to set the number back. It does not advise a new home. Number 24 with other tables is refused as well: the ledger is damaged, or another build made it. The process that opens the ledger for writing looks again on the connection that writes, in a read transaction of its own before the first write, so a file that was exchanged in between is refused too.
- **An interrupted beginning.** A process can die at any moment while it makes the first ledger of a home. Nothing was stored yet, and the next command that opens the ledger for writing goes on: SQLite takes its own unfinished write back, and then the file is looked at as above. That is the only change that can come before the look.
- **Later versions.** From the first released kernel on, each change of the schema comes with an upgrade from every released version and a test that opens a ledger of it. A newer ledger than the binary's gets `ledger_newer` from the same commands.

### 15.14 Conformance vectors needed

This list is in `docs/vectors-needed.md` (§10).

### 15.15 Changes within 0.4

Clients of many harnesses use one kernel, and they are not updated at the same time. So a later 0.4 kernel may say more than this text, and a 0.4 client goes on working with it. "Later" means later than the first released kernel: what that kernel has belongs to 0.4 and needs no capability. A client MUST follow the third column from its first release.

| Change in a later 0.4 kernel | Rule | What a client does that does not know it |
|---|---|---|
| A new field in a result, an event or the `data` of an error | allowed, except in a closed object | ignores it |
| A new field that a client must understand to act rightly, or any new field in a closed object | belongs to a capability. To a connection without its echo the kernel refuses the call, or answers with a value that already means "stop". It may leave the field out only where not knowing it does no harm | is refused, or stops |
| An item of a list that such a client would misread | the kernel leaves it out only if not knowing it does no harm. Otherwise it refuses the read. `driver.lease` and `driver.intents` do not offer the work | is refused, or gets no such work |
| A new event | allowed. An event is never the only carrier of a fact: a read shows it too | ignores it |
| A new value of an enum in an answer | allowed where the schema has `x-unknown` | takes the meaning in `x-unknown` |
| A new state of a delivery or an intent that is not over | allowed, and `swarm.status` counts it in a counter that exists: `uncertain`, unless another one is more careful | sees in the counters that something is open |
| A limit in an answer that grows: more items, a longer text, a larger number, another pattern | belongs to a capability | is never sent more than the schema of its version allows |
| A new optional param, or a new value in a param | belongs to a capability | never sends it |
| A new method | belongs to a capability. An unknown method closes the connection (§4, `unknown_method`), so calling one is a poor way to find out | never calls it |
| A new value where the schema has a fixed value (`const`), or a new shape of a `oneOf` | belongs to a capability. Only the `state` of an availability can get one without it: it has the meaning in `availability_state` | is never sent one |
| A new `data.reason` | allowed | goes by `code`: the call was refused, and the client does not repeat it by itself |
| A new error `code`, a change of meaning, a new required param, a param that gets stricter; a method, an event, a field or a value that goes | needs a new protocol version | is refused in the handshake |
| What a role of today sends and gets in `hello` and `auth` | does not change: both come before the echo. A new role or a new form of a credential may come, because no client of today uses it | does not meet it |

**A `conflict` without a reason** as the answer to the `message.send` of a session has one meaning, also in a later 0.4 kernel: the `idempotency_key` belongs to a message with other content (§8). A client then knows that nothing was stored for this call, and may send the message once under a new key. So the kernel gives every other `conflict` there a reason. Otherwise a message could be stored twice.

**Values with several forms.** Some values have more than one form (`oneOf` or `anyOf` in the schemas). A new field must not make one form look like another:

- **In a result or an event**, a field that another form of the same value has counts as a new shape, so the kernel gives it to a form only for a capability. A field that no form has is allowed, as in the table. A client ignores a field only when no form of the value has it. Then it chooses a form that the rest fits exactly: the form has every field that is left, and every field that it requires is there. A client that ignored fields form by form would lose one without a word.
- **In the `data` of an error**, the `reason` tells the forms apart, and the `code` where there is no `reason`. So a reason may get a field that another reason has. A client chooses the form by `reason`, ignores the fields that this reason does not have, and never loses a `reason` that it knows because of them. `busy` with a `retry_after_ms` that can be read always means to wait, whatever `reason` says.

**A refusal comes before the effect.** The kernel refuses a call because of a capability before it changes anything, with `conflict` / `capability_required`. A committed call never gets a refusal that looks like "not done". When it is repeated on a connection that cannot read its whole answer, the kernel answers `conflict` / `already_committed`: the call with this `operation_id` or `idempotency_key` is done, and its answer has something that this connection did not declare. The client does not start the work again under another name. It reads the state, or connects with the capability. `operation.lookup` of such a call answers `already_committed` too, never `absent` or `capability_required`: the client asks whether the call is done, and it is. What an extension hides from a connection that did not declare it stays hidden. No kernel of today sends one of the two reasons.

**The kernel stays strict.** It refuses an unknown field and an unknown value in params. The client could rely on what it says there, for example on a restriction, and to ignore it would be unsafe.

**The handshake.** The proof in the answer to `hello` covers the fields that §5 names and no other. So a client ignores an unknown field there too, and a later kernel puts nothing into it that a client would rely on. The envelope of a frame (§4) gets no new field.

**The discovery file** (§11) gets no new member either. A client refuses a file with one, so any change to it gets a new `format`.

**Every role can declare capabilities.** A kernel ignores a name that it does not know and does not echo it (§5). For the role `session` there is none yet, and `session` clients follow the same rule: use a method, a param or a value of a capability only after the echo.

**Unknown values.** Beside each enum that an answer can have, the schema says in `x-unknown` what a client makes of a value that it does not know. It is always the careful side: a state that may not be over, a delivery that may have arrived, a member that gets no new work. A client never takes an unknown value for the end of something. Where the schema says to read, ask or report again, a client waits before it does so and stops after a limit of its own, because the value may be a final one that it does not know. The same enum in params has no such meaning: there the kernel refuses an unknown value. The enums of a policy and of a grant have none either, because both grow only by a capability.

**Closed objects.** A client hashes these objects, compares them or sends them back. If one had a field that the client does not know, the digest would be another one, or the field would be lost on the way back. They get no new field without a capability, and neither does anything inside them. A client may refuse an unknown field there. The schemas mark them with `x-closed`. `as_of` (§14.11) is compared too, but it is open: a new input of a decision raises a counter that it already has. A new object in an answer is open unless it is in this list or in that of `EXT-PASEO.md` §15.15:

- `policy`: a policy, in `policy.get` and `policy.commit`.
- `grant`: one grant, in a policy, a ceiling or a spawn.
- `session_ref`: a session with its generation.
- `driver_binding`: the kind and the handle of a session.
- `message_id`: the name of a message.
- `proposal`: a request for a member that waits for an operator. Its digest covers its fields (§14.6).

**A policy that is read, changed and written back.** A client that ignored a field of a policy would write the policy without it, and a restriction would be gone. So the kernel refuses `policy.get`, and every other answer with a policy, to a connection without the capability for a field in it. Such a connection cannot commit over such a policy either. One with the capability may remove the field. A policy has its own number, `format`; an older kernel refuses a policy with a field that it does not know as a whole.

**Unknown data of an error.** A client goes by the `code`, and shows nothing of data that it does not know: neither in a log nor to its user.

**Tests for clients.** `growth_proxy`, an example program of `crates/testkit`, stands between a client and a real kernel and adds what a later kernel could: an unknown field in every object that is not closed, an unknown event before some answers, and on request an unknown value of one enum, or the fields of the other forms in the `data` of an error. If the enum is the state of a delivery or an intent, `swarm.status` counts all open ones as `uncertain`. A client that keeps this section passes its own tests behind it.

### 15.16 What a client tells its user, and what it repeats

These are mistakes that a client makes easily, because each answer is right and says less than it seems to.

- **A pushed message stays in the inbox until it is acknowledged.** A session that gets its messages both ways sees such a message twice. It acknowledges what was pushed to it too, and follows `next_cursor` of `message.inbox` to the end.
- **A message that is `queued`, `expired` or `failed` may have arrived when `exposed` or `outcome_unknown` is true. Otherwise it was not delivered.** The rule is the same for the three states. With `outcome_unknown: true` an earlier attempt may have delivered the message, and with `exposed: true` the kernel gave it to its recipient (§15.9). A client says so, and does not offer to send the message again without that warning.
- **Every answer and every event that gives the state of a delivery also has the two marks,** `outcome_unknown` and `exposed`, as `message.get` would give them to an operator at that moment. Where a mark is an optional field, its absence says that it is not set. The repeated answer of an operation, `operation.lookup` and a hand-back record say what was true when they were first made. A client that wants to send a message again asks `message.get`.
- **"Not delivered" is true at the moment of the answer.** A message that a driver had leased and gave back stays in the history of its recipient (§15.9). When the recipient reads it there later, it gets the body. From then on `exposed` is set, and the recipient sees the state `expired` or `failed` beside the message. So a client that shows an agent its history always shows the state too: the sender may have sent the message again.
- **A driver shows an agent a message to its member only under a lease of that message, and then reports what became of it.** Reading with `viewer` (§14.11) is for the driver itself and leaves no mark. If its agent sees a message that way, or in an attempt that the driver then reports as not delivered, the kernel later calls the message `expired` or `failed` without `exposed`, and everyone takes it for undelivered.
- **`forbidden`** is not repeated: the rights have to change first. With the reason `not_live` the member or one above it has no current session, or the member has ended (§14.12). In the first case it helps to repeat the call after that has changed. In the second it never helps with this session. Only the operator can bring the member back (§14.3), and then it has a new session. So a client does not wait without a limit. `message.send` gives no reason: a plain `forbidden` from it can also mean that a member above the sender has no current session.
- **A suspended session** (§15.4) is not broken. Its own calls are refused, and its messages wait. Only a human ends the suspension, with `session accept` (§12.3). A client shows this and does not end the session.
- **`unauthenticated` in the middle of a request** takes nothing back: what the request had written before stays. A client repeats the request only with the same `operation_id` or `idempotency_key`, and with a valid credential.
- **A driver that leases an intent with a `lease_epoch` above 1** may not be the first one. Somebody had a lease of this intent before, and may have made a native object without being able to report it. The number never goes back, also after a `retry` of the intent.
- **An object under the `replay_key` is not proof that this driver made it.** Before a driver starts an object, it always looks for one with the `replay_key`, whatever the `lease_epoch` is. It takes over what it finds only with its own durable record of this work, and otherwise refuses, as §14.7 says ("An object that the Driver did not start"). The holder of a stolen driver token can have put it there.

### 15.17 Several devices

This version serves one device. Its shapes already fit several: no ID holds a path or a host, a `message_id` names the node where it began, and a session belongs to a principal and not to a connection: to a driver, or to an operator when it is pull-only (§15.4). These rules hold from now on, so that nothing that is stored or built today gets in the way:

- **One kernel home is one node.** Two copies of a home never run, on one device or on two. Both have the same `node_id`, accept the same tokens and count on from the same numbers. So a home that comes back from a copy after its kernel went on gives a `message_id`, a `lease_epoch` or an `attach_epoch` a second time. A recipient that acts on each `message_id` once then acknowledges a new message without acting on it, and nobody hears of it. A copy of a home is a way back only as long as `serve` has not run on the home since the copy was made. The copy undoes every offline command: an ended or replaced token, credential or passphrase works again in it. Repeat each command before the kernel starts, in the same order, and one with `--leaked` again with `--leaked`: a plain rotation leaves what the holder sent, started and asked for (§12.2). Use the kernel version that will serve the copy: a command of a newer one upgrades its ledger, and the older kernel then refuses it. A version that does not have `--leaked` cannot repeat such a command, and then the copy is no way back. A principal that was created since gets another ID, and every create or rotation gives another token, which the clients then need. `operator passphrase change` and `operator passphrase recover` ask for the secrets of the copy, the older ones. If nobody has them, use `principal rotate` of the operator and then `operator passphrase set` (§12.4). Once `serve` has run on the home, ended sessions, members and credentials and withdrawn grants would be back too, and no list of commands makes the copy safe.
- **One driver principal is one installation on one device.** Two devices with the same driver token look like one driver that connects again. A `driver.attach` with an equal or higher `worker_generation` ends the leases of the other device, and one with a lower number gets `stale_worker` (§15.4). Each device counts on its own, so one of the two may never attach.
- **Drivers of the same kind on two devices are not attached to one Swarm.** A `create` goes to any attached driver of its `binding_kind`. An agent would start on the wrong device, and nothing would say so.
- **`locator` is a name of the Project that the operator chooses,** with the same meaning on every device. The kernel compares it and never opens it. A path of this device is allowed only as long as the Project is used on one device.
- **`placement` follows the same rule.** The kernel passes it on and drivers read it, so it names the same place on every device.
- **Every time in an answer is of the clock of the kernel that holds the Swarm.** A client does not compare it with its own clock. A driver measures a lease by `lease_ttl_ms`, from the moment when it asked for it.
- **No param of the core has an absolute time of a client.**
- **The scope of a `files.*` grant is a text.** Only the harness knows which files it means, and on which device.

What several devices still need can come within 0.4 (§15.15): a target device for a `create`, a credential that is bound to a key, and the home node of a Swarm in `swarm.list`.
