# Swarm Kernel Protocol — Specification

- Version: **0.1-draft** (`MAJOR.MINOR` = `0.1`). Not yet stable: any change before 1.0 may break compatibility, but every change bumps MINOR and updates the vectors.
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
| `member_id` | Team definition member ID, `^[a-z0-9][a-z0-9-]{0,63}$` **TBD (kernel-dev: confirm against `shared/research-team.ts`)** | Unique within a swarm |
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
   - nesting deeper than 32 levels;
   - a non-object top level.
   Clients are not required to detect these (ADR 034150 §4).
5. Size limits on fields are measured in decoded UTF-8 bytes. **TBD (kernel-dev):** the `body` limit, and its relation to the plugin's 65,536 JS code-unit limit.

## 4. Envelope

The envelope is shaped like JSON-RPC 2.0, but the `jsonrpc` member is omitted.

- Request: `{"id": <uint>, "method": <string>, "params": <object>}`
- Response: `{"id": <uint>, "result": <object>}` or `{"id": <uint>, "error": {"code": <string>, "message": <string>, "data"?: <object>}}`
- Event, sent kernel → client only: `{"event": <string>, "params": <object>}`

Rules:

- `id` is unique per connection among the requests in flight.
- `params` and `result` MUST NOT contain credentials, except in `auth` params.
- Unknown members in `params` MUST be rejected (`invalid_params`) in 0.1.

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
   - `max_frame`;
   - `proof` = base64url(HMAC-SHA256(discovery_secret, transcript)).

   **TBD (kernel-dev):** the exact transcript encoding. It MUST bind both nonces, the selected version, the instance ID and the negotiated capabilities.

   If no common version exists, the kernel returns the error `unsupported_version` with `data.supported`.
3. The client verifies `proof`. If verification fails, the client MUST close the connection without sending anything else. If it succeeds, the client sends `auth` with params `{"token": <base64url 32 bytes>}`.
4. The kernel replies with the result `{principal, scopes}` or the error `unauthenticated`, then closes on error.

Additional rules:

- The handshake MUST complete within a deadline. **TBD (kernel-dev):** the default, a few seconds.
- The kernel caps concurrent unauthenticated connections.
- Any method other than `hello` or `auth` before authentication completes is a protocol error.
- In 0.1, the `Delegated` credential form is rejected with `unsupported_credential`.

## 6. Error codes

| Code | Meaning |
|------|---------|
| `protocol_error` | Framing or envelope violation; the connection is closed |
| `unsupported_version` | No common version; `data.supported` lists the versions the kernel supports |
| `unauthenticated` | Bad or missing credential |
| `unsupported_credential` | A reserved credential form was used |
| `forbidden` | Authorization denied; the message MUST NOT reveal whether the resource exists |
| `not_found` | The resource does not exist or is not visible to the caller (indistinguishable) |
| `invalid_params` | Schema violation |
| `conflict` | Idempotency key reused with a different request fingerprint, or a stale expected revision or epoch |
| `busy` | Backpressure; `data.retry_after_ms` |
| `stale_lease` | A driver report for a non-current `lease_epoch` |
| `corrupt_store` | Integrity failure detected; the operation is refused |
| `internal` | Unexpected kernel failure; no details are leaked |

## 7. Methods (0.1)

Each method lists the principals allowed to call it. Full schemas are in `schema/`. **TBD (kernel-dev)** for every method below.

| Method | Caller | Purpose |
|--------|--------|---------|
| `policy.commit` | operator | Commit a reviewed policy snapshot. Params: `swarm_id`, `expected_revision`, `digest`, `policy`, `operation_id`. Result: `revision`, or a `conflict` error |
| `policy.get` | operator | Read the current snapshot and its revision |
| `swarm.register` | operator | Create or look up `project_id` and `swarm_id`, and record the Project location (node plus opaque locator) |
| `session.bind` | driver | Register a member session: `swarm_id`, `member_id`, the driver binding, and the resulting `session_id` and `epoch`. Revokes the previous epoch |
| `message.send` | driver (attesting a session), session (reserved) | Admit a message. Params: `swarm_id`, `from`, `to`, `thread_id`, `thread_title?`, `reply_to?`, `summary`, `tag?`, `body`, `idempotency_key`. Result: `message_id`, `state: "admitted"` |
| `message.get` / `message.list` | operator, session (via attesting driver) | Read the messages visible to the caller (ADR 034151 §7); paginated by cursor |
| `driver.lease` | driver | Claim deliverable work. Result: a list of `{delivery_id, lease_epoch, message, recipient_binding}` |
| `driver.report` | driver | Report `{delivery_id, lease_epoch, outcome}`, where `outcome` is `handed_off`, `refused{retryable}` or `uncertain`; a report for an old epoch gets `stale_lease` |
| `driver.reconcile` | driver | After reconnecting, report per-delivery evidence plus session epochs and occupancy |
| `driver.occupancy` | driver | Report per-session occupancy: `running`, `awaiting_permission`, `initializing` or `idle` |

## 8. Delivery state machine

The states and allowed transitions are exactly those in ADR 034151 §3. Any other transition MUST be refused, and recorded as an internal error if the kernel itself attempted it.

Each delivery carries a persisted `outcome_unknown` flag.

- **Set:** when the delivery leaves `dispatching` without `handed_off` and without a definite refusal.
- **Cleared:** by a later definite `refused{retryable}` report.
- **Effect:** a `queued` delivery with `outcome_unknown = true` that passes its deadline, or loses authorization, MUST become `uncertain`, never `expired`.

Leaving `uncertain` is allowed only in these ways:

- driver reconcile evidence → `handed_off` or `failed`;
- operator abandon → `failed`;
- operator requeue → `queued`. When the driver lacks `idempotent_deliver`, the request MUST carry an explicit `accept_duplicate: true`, and the kernel MUST write an audit event. `consumed` is not reachable in 0.1. Lease, grace-period and reconcile rules are in ADR 034151 §5. **TBD (kernel-dev):** the grace-period default and the idempotency window default.

## 9. Events

| Event | Recipient | Params |
|-------|-----------|--------|
| `delivery.available` | driver | Hint that `driver.lease` has work; carries no message data |
| `message.state` | operator, the sender's driver | `{message_id, delivery_id, state}` |

## 10. Conformance vectors

Each vector is one JSON file under `vectors/<area>/`. It contains:

- `id`;
- `spec_section`;
- `applies_to`: `kernel`, `client` or `both`;
- `description`;
- `input`: a frame byte sequence as hex, or a sequence of frames, or a sequence of operations;
- `expected`: frames, error codes and the final state.

Vectors are owned by the verifier and derived from this specification and the threat model's V1-SEC criteria. Implementations MUST NOT edit vectors to make them pass.
