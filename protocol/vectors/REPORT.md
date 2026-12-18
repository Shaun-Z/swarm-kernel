> **Channel notice (verifier):** `team_send_message` (and `send_agent_prompt`) remain unavailable in this harness (`antigravity-cli` without "Share Paseo tools with Antigravity"); per Lead's `#37` instructions, this dated `REPORT` is placed in `kernel/protocol/vectors/REPORT.md` and the human has been notified in the verifier conversation.

## REPORT — 2026-12-08 (TASK P1-3, Complete Tranche 1 + Tranche 2, Reconciled with `1e1bd6c`, `#47`, `#49`)

- **Related Task**: `P1-3` (re: `#37`, `#41`, `#47`, `#49`, commit `1e1bd6c`, thread `p1-vectors`)
- **Owner**: `verifier` (Security Verifier)
- **Deliverables** (`kernel/protocol/vectors/`, uncommitted on local branch `com-kernel`):
  - `framing/*.json`: **22** vectors
  - `handshake/*.json`: **17** vectors (reconciled to `1e1bd6c` `SPEC §5` + `handshake.json`, incl. HMAC-SHA256 `proof` golden vector)
  - `errors/*.json`: **13** vectors (reconciled to `SPEC §4, §6` + `envelope.json` + `error.json`)
  - `state-machine/*.json`: **16** vectors (reconciled to `SPEC §7.1, §8` + `driver.json` + `delivery.json` + `#41`)
  - `policy/*.json`: **10** vectors (`policy.json`, `session.json`, `common.json`, `ADR 034149 §3`, `#49`)
  - `message/*.json`: **8** vectors (`message.json`, `common.json`, `SPEC §3.5, §7.1`, `#47`, `#49`)
  - `driver/*.json`: **8** vectors (`driver.json`, `delivery.json`, `events.json`, `SPEC §7.1, §8, §9`, `#47`, `#49`)
  - Total: **94 conformance vector JSON files** + this `REPORT.md` (**95 files** total)
- **Normative Sources Read**:
  - `kernel/protocol/SPEC.md` (`0.1-draft` at `1e1bd6c`)
  - All 10 committed JSON Schema 2020-12 files under `kernel/protocol/schema/` (`common.json`, `envelope.json`, `error.json`, `handshake.json`, `policy.json`, `session.json`, `message.json`, `driver.json`, `delivery.json`, `events.json` at `1e1bd6c`)
  - `.forge/adr/261208-034149`..`034153` (`b5db3c7` / `ac1e0c0`)
  - `kernel/docs/threat-model.md` (committed `c8d6745` baseline for `V1-SEC-01`–`V1-SEC-18` and `ATK-001`–`ATK-019`; pre-existing uncommitted `#30` edits untouched)

---

### Coverage Summary Across All 7 Areas (`#37` + `#41` + `1e1bd6c` + `V1-SEC`)

1. **`framing/` (22 vectors — `SPEC.md §3, §4`, `ADR 034150 §2, §4`)**
   - `valid-minimal-request`, `valid-utf8-multibyte-length` (`中文😀` = 10 UTF-8 bytes vs. 4 UTF-16 code units), `valid-surrogate-pair-escaped` (`\ud83d\ude00` positive control).
   - Length/pre-alloc guards: `length-zero` (`L=0`), `preauth-limit-exact` (`L=16384`), `preauth-limit-exceeded` (`L=16385`), `postauth-max-plus-one` (`L=1048577`), `postauth-negotiated-max-plus-one` (`max_frame=16384`, `L=16385`), `uint32-max-no-allocation` (`0xFFFFFFFF`), `truncated-header` (3 bytes + EOF), `truncated-payload` (`L=20`, 6 bytes + EOF).
   - I-JSON (`RFC 7493`) & structural bounds: `duplicate-keys-top-level`, `duplicate-keys-nested-escaped` (`"a"` vs. `"\u0061"`), `invalid-utf8` (`0xff 0xfe`), `lone-surrogate-raw` (`0xed 0xa0 0x80`), `lone-surrogate-escaped-high` (`\ud800`), `lone-surrogate-escaped-low` (`\udc00`), `nesting-depth-32-accepted`, `nesting-depth-33-rejected`, `non-object-top-level-array`, `non-object-top-level-primitive`, `trailing-garbage`.

2. **`handshake/` (17 vectors — `SPEC.md §1, §3, §4, §5, §6`, `handshake.json`, `common.json`)**
   - Golden transcript & auth: `valid-proof-and-auth` (verifies exact length-prefixed `swarm-kernel/hello-proof/1` transcript bytes, HMAC-SHA256 `proof = D9PEAyyCuqjqRl2Y-yaY9j52RYP75i8uf1ZtEG9uYUY`, bytewise-sorted accepted capability subset dropping `consumed`/`withdraw`/`future_unknown`, and bearer token authentication).
   - Mandatory order & client proof verification: `auth-before-hello`, `credential-in-hello-params`, `bad-proof-client-aborts`, `missing-proof-client-aborts`, `stale-instance-id-client-aborts` (valid HMAC over mismatched `inst_...` still rejected at check #1), `version-not-in-client-list-client-aborts` (`SPEC §5.2:118` check #2 even with valid HMAC), `max-frame-out-of-bounds-client-aborts` (`> 1048576` and `< 16384`).
   - Version negotiation, role checks, & encoding: `unsupported-version`, `unsupported-version-downgrade-0-0`, `method-before-hello`, `method-after-hello-before-auth`, `bad-token-unauthenticated` (`must_not_contain_secret: true`), `reserved-roles-session-observer-unauthenticated` (`SPEC §5:129`), `delegated-credential-unsupported` (`QUESTION-4a`), `invalid-role-rejected` (`peer_node` -> `invalid_params`), `non-canonical-base64url-rejected` (`=` padding, non-base64url alphabet, non-zero trailing pad bits).

3. **`errors/` (13 vectors — `SPEC.md §4, §5, §6`, `envelope.json`, `error.json`)**
   - `canonical-codes-envelope` (all 12 `SPEC §6` / `error.json` codes), `unknown-error-code-rejected` (`"unknown_error"` and `-32600`), `response-both-result-and-error`, `response-missing-result-and-error`, `invalid-envelope-id-and-params` (negative, string, `2^53`, array `params`, missing `method`, forbidden `"jsonrpc": "2.0"`), `unknown-params-member` (`invalid_params`), `duplicate-inflight-request-id`, `unsupported-version-missing-supported` (missing, non-array, empty `[]`), `busy-missing-retry-after`, `unexpected-data-field-rejected` (`error.json:35-38` forbids `data` on codes other than `unsupported_version` and `busy`), `not-found-indistinguishable`, `forbidden-no-existence-leak`, `corrupt-store-and-internal-no-leak`.

4. **`state-machine/` (16 vectors — `SPEC.md §7.1, §8`, `ADR 034151 §3, §4, §5`, `#41`)**
   - **64 / 64** coverage of the 8 × 8 transition matrix (`11` legal + `53` unconditionally illegal), updated to `1e1bd6c` wire payloads (`driver.report`, `driver.reconcile`, `delivery.resolve`, `accept_duplicate`, `60,000 ms` restart grace):
     - `valid-happy-path-handed-off`, `valid-retryable-refusal-then-expired`, `valid-nonretryable-refusal-failed`, `outcome-unknown-deadline-must-become-uncertain` (`#41`), `outcome-unknown-auth-loss-must-become-uncertain` (`#41` + control), `outcome-unknown-cleared-by-retryable-refusal`, `restart-grace-without-idempotent-deliver`, `uncertain-allowed-exits`, `uncertain-forbidden-exits` (missing/`false` `accept_duplicate` -> `conflict`, non-operator -> `forbidden`, `reconcile(not_attempted)` -> stays `uncertain`), `illegal-from-admitted`, `illegal-from-queued`, `illegal-from-dispatching`, `illegal-from-terminal-states` (24 cases), `illegal-consumed-unreachable` (15 cases), `stale-lease-epoch-fencing`, `clock-rollback-does-not-extend-deadline`.

5. **`policy/` (10 vectors — `policy.json`, `session.json`, `common.json`, `SPEC §2, §7.1`, `ADR 034149 §3`, `#49`)**
   - `swarm-register-idempotent-and-opaque-locator`, `policy-commit-valid-and-jcs-digest` (exact RFC 8785 JCS SHA-256 `policy_digest`), `policy-commit-revision-conflict-and-op-idempotency`, `policy-commit-validation-errors` (duplicate member/role, unknown role/orchestrator/parent, self-parent, cycle), `policy-commit-unknown-scope-member-kept` (`SPEC §7.1:202` + `#49`: kept initially matching nothing, then allows `alice -> future-helper` once rev 2 adds member `future-helper`), `policy-grants-omitted-vs-empty`, `policy-delegation-ancestor-chain-and-parent-exception`, `policy-out-of-scope-swarm-not-found`, `session-bind-epoch-increment-and-revocation`, `identifier-validation-and-no-trim` (Crockford `[0-7][0-9A-HJKMNP-TV-Z]{25}`, no whitespace trim, path traversal/NUL rejection, case preservation).

6. **`message/` (8 vectors — `message.json`, `common.json`, `SPEC §3.5, §7.1`, `#47`, `#49`)**
   - `send-valid-admit-and-seq` (sequential `origin_seq`, opaque forged tags in `body`), `send-field-utf8-byte-and-control-limits` (3-byte & 4-byte UTF-8 `x-maxUtf8Bytes` exact boundaries on `summary` 480B, `thread_title` 240B, and `body` 196,608B where `code_points <= maxLength`, C0/C1/U+0000 checks, client pre-send escaped frame overflow), `send-stale-or-unknown-session-and-self-send`, `send-idempotency-retry-and-conflict` (survives `from.epoch` bump; scoped to `(swarm, sender, idempotency_key)`), `send-reply-to-causal-and-cross-thread`, `send-queue-backpressure-busy`, `read-acl-member-operator-driver` (`viewer` rules, non-transitive citations, Orchestrator no default extra read), `list-ordering-filter-and-pagination` (`limit` 1..200, cursor binding).

7. **`driver/` (8 vectors — `driver.json`, `delivery.json`, `events.json`, `SPEC §7.1, §8, §9`, `#47`, `#49`)**
   - `lease-fifo-per-pair-and-no-thread-barrier`, `lease-concurrency-cap-and-occupancy` (`max` 1..64, stale session occupancy ignored -> `{}`), `lease-ttl-expiry-lapse-rule` (`120,000 ms` monotonic), `report-wrong-driver-and-outcome-validation` (`reason` exact 256 UTF-8 byte 3-byte+1/4-byte accept and 257B/258B/260B reject + control checks), `reconcile-evidence-and-stale-sessions` (all 6 table cells + `stale_sessions`), `reconcile-missing-queue-row-is-unknown` (`#49`: `"absent"` rejected with `invalid_params`; missing queue row after handoff must report `"unknown"` and become `uncertain` without returning to `queued`; only durable pre-handoff `"not_attempted"` clears `outcome_unknown`), `delivery-resolve-operator-guards`, `events-envelope-and-scoping` (`delivery.available`, `message.state` scoping, client-sent event -> `protocol_error` + close).

---

### Numbered `QUESTION`s for Lead (Remaining Ambiguities & `1e1bd6c` Schema/SPEC Conflicts)

*(Prior TBDs from `ac1e0c0` on `body` byte limits, `hello.proof` transcript encoding, grace period = `60,000 ms`, idempotency window = `7 days`, and `requeue` missing `accept_duplicate` = `conflict` were resolved in `1e1bd6c` and moved into conformance vectors above.)*

- **`QUESTION-1` (`SPEC.md §3.4:54` — Nesting depth 32/33 counting rule)**:
  Does nesting depth count the top-level `{` as level 1 (so root `{` -> `"params": {` -> 30 nested `[` = depth 32, and 31 nested `[` = depth 33), or root as depth 0? Also confirm objects `{}` and arrays `[]` count symmetrically. Vectors `framing/nesting-depth-32-accepted` and `framing/nesting-depth-33-rejected` use root = 1 and symmetric `{`/`[` counting.

- **`QUESTION-2` (`SPEC.md §3.3, §4, §6:138` & `envelope.json:44-52` — Error frame vs. silent close when no request `id` is parsed)**:
  When framing fails *before* a request `id` can be parsed (`L=0`, oversized `L` before allocation, truncated frame, invalid UTF-8, non-object `[1,2,3]`), `envelope.json:45-52` requires every `response_error` to have `id: uint53` (no `null` variant). Confirm that the kernel closes immediately without writing an error frame when no valid `id` exists.

- **`QUESTION-3` (`SPEC.md §3.3:50`, `§5.1–5.2`, `handshake.json` vs. `ADR 034150 §2, §4`)**:
  1. `SPEC.md §3.3:50` and `ADR 034150 §4:50` state `max_frame` can be negotiated downward during `hello`, yet neither `SPEC.md §5.1:88-92` nor `handshake.json:6-22` (`additionalProperties: false`) includes a client `max_frame` field in `hello.params`. Please add optional `max_frame` to `hello.params` (and transcript if intended) or clarify that only the server chooses `max_frame`.
  2. Minor doc alignment: `SPEC.md §5.2:94` and `handshake.json:26` agree on `version`, whereas `ADR 034150 §2:35` still says `chosen_version`. Handshake vectors now use `version`.

- **`QUESTION-4` (`handshake.json:37-44`, `SPEC.md §4, §5, §6` — `Delegated` auth schema conflict & handshake edge codes)**:
  1. **(Schema conflict)** `SPEC.md §5:132` requires rejecting the `Delegated` credential form with `unsupported_credential`, yet `handshake.json:37-44` defines `auth.params` as `{"required": ["token"], "additionalProperties": false}` with no `Delegated` variant! A schema validator running before handler logic would reject any `Delegated` payload with `invalid_params` instead of `unsupported_credential`. Please either add a reserved `Delegated` branch to `auth.params` (`oneOf`) or specify that reserved auth fields map to `unsupported_credential`.
  2. Clarify exact error codes for: `"token"` inside `hello.params` (`protocol_error` + close per `§4:81`/`§5:86` vs. `invalid_params` per `§4:82`), `"jsonrpc": "2.0"` at envelope top level (`protocol_error` per `envelope.json:33` vs. `invalid_params`), and whether `invalid_params` during `hello` closes the connection.

- **`QUESTION-5` (`driver.json:120-123` & `SPEC.md §7.1:267-271` vs. `SPEC.md §8:299` & `ADR 034151 §3:44` — Missing `failed` reconcile evidence & `recipient` field name)**:
  1. `SPEC.md §8:299` and `ADR 034151 §3:44` state *"driver reconcile evidence -> `handed_off` or `failed`"*, yet `SPEC.md §7.1:267-271` and `driver.json:122` only define `evidence: "handed_off" | "not_attempted" | "unknown"` (no `"failed"` variant). Should `driver.reconcile` add `"failed"` evidence (e.g., permanent session absence / harness permanent error) or should `SPEC.md §8:299` say `handed_off` only (with `failed` coming only from `driver.report` / `delivery.resolve(abandon)`)?
  2. Minor doc alignment: `SPEC.md §7:163` summarizes `driver.lease` items with `recipient_binding`, whereas `driver.json:51-60` uses `recipient: {member_id, session, binding}`. Vectors use `driver.json`'s `recipient` shape.

- **`QUESTION-6` (`SPEC.md §7.1:258, 261`, `§8:294, 307` & `ADR 034151 §3, §5` — Security CHALLENGE on clearing `outcome_unknown` & post-grace lease fencing)**:
  1. **(Security CHALLENGE — `#41` interaction)**: `SPEC.md §7.1:258` and `§8:294` clear `outcome_unknown = false` on any definite `refused{retryable: true}`. Consider a delivery on a **non-`idempotent_deliver`** driver: attempt 1 (`lease_epoch: 1`) went `dispatching -> uncertain (outcome_unknown=true)` after grace expiry; an operator ran `delivery.resolve(action: "requeue", accept_duplicate: true)` -> `queued (outcome_unknown=true)`; attempt 2 (`lease_epoch: 2`) returns `refused{retryable: true}`. Clearing `outcome_unknown` to `false` loses the uncertainty from **attempt 1**, so subsequent deadline expiry emits `expired` (*"确定从未交出"*) even though attempt 1 may already have delivered! (`SPEC.md §7.1:270` already wisely distinguishes `not_attempted` so `uncertain` does not revert.) Recommend clearing `outcome_unknown` on `refused{retryable}` **only** when the driver declared `idempotent_deliver` OR no prior delivery attempt ever happened (only `not_attempted` occurred).
  2. Confirm `SPEC.md §8:307` vs. `§7.1:255, 261`: when restart grace expires and moves a pre-restart `dispatching` lease (`lease_epoch = k`) to `queued` (`idempotent_deliver`) or `uncertain`, does `lease_epoch` advance/invalidate so a very late `driver.report(lease_epoch: k)` afterwards receives `stale_lease` rather than overwriting `uncertain`?

---

### Vector Runner Contract Summary

Every file in `kernel/protocol/vectors/<area>/*.json` follows `SPEC.md §10` with 6 top-level keys (`id`, `spec_section`, `applies_to`, `description`, `input`, `expected`):
- `framing/`: `{phase, max_frame, frame_hex, eof_after_bytes?}` -> `{accept, error_code, close_connection, reject_before_alloc?, decoded?}`. Malformed UTF-8/surrogates/duplicate keys sit strictly inside `frame_hex`.
- `handshake/`: `{context, steps[] | cases[]}` -> `{authenticated, error_code?, close_connection?, kernel_response?, client_frames_sent_after?, transcript_hex?, proof?, principal?, scopes?}`.
- `errors/`: `{responses | response | requests | request | next_request | probe_pair | scenarios}` -> envelope validity, `error_code`, `close_connection`, indistinguishability, zero secret/data leak.
- `state-machine/`: `{driver_capabilities?, initial_state?, operations? | steps? | cases? | transitions?}` -> state sequence, `outcome_unknown`, `lease_epoch`, `delivery_id`, `audit_event_written`, or refused transitions.
- `policy/`, `message/`, `driver/`: method call sequences (`method`, `params`, `caller_role`) & boundary tables matching `kernel/protocol/schema/*.json` (`1e1bd6c`).

---

### Verification Evidence (Observed After Final Edit)

- **Host**: `Linux sandbox 6.12.75+rpt-rpi-2712 #1 SMP PREEMPT Debian 1:6.12.75-1+rpt1~bookworm aarch64` (Note: `npm` is absent from default `PATH`; Rust/TS implementation vector runners & vitest `ajv` schema validation per `#49` arrive in downstream tasks).
- **Validator run** (`verify_p1_vectors.py` across all `kernel/protocol/vectors/*/*.json` and `kernel/protocol/schema/*.json`):
  - **94 / 94** JSON vectors passed strict UTF-8 & I-JSON (no duplicate keys, no lone surrogates) parsing, `SPEC.md §10` 6-key structure, unique `<area>-<stem>` IDs, and `V1-SEC` / `ATK` traceability.
  - All 10 `kernel/protocol/schema/*.json` files parsed cleanly; Crockford base32 IDs (`[0-7][0-9A-HJKMNP-TV-Z]{25}`), canonical `base64url32`, `sha256:` digests, `error.json` `data` restrictions, and `§3.5` 3-byte & 4-byte `x-maxUtf8Bytes` boundary inputs (`480/481/483/484`, `240/241/243/244`, `256/257/258/260`, `196608/196609`) verified.
  - Recomputed cryptographic vectors matched: `handshake/valid-proof-and-auth` HMAC-SHA256 `proof = D9PEAyyCuqjqRl2Y-yaY9j52RYP75i8uf1ZtEG9uYUY`; `policy/policy-commit-valid-and-jcs-digest` RFC 8785 JCS `policy_digest = sha256:8014be5bdc3a74838313611494a9fb9ada2c4dc22599aa8c856e3c780079fcef`.
  - Complete **64 / 64** 8 × 8 state-machine matrix (`11` legal + `53` unconditionally illegal), `#41` `outcome_unknown` rules, `#49` missing queue row -> `unknown` (`absent` rejected) & kept scope member activation, all 22 `framing/` byte/depth checks, and all 12 `SPEC §6` canonical error codes verified.

---

## REPORT — 2026-12-08 (TASK P1-3b, Tranche 3 — Reconciled with `39b6938`, `#53`)

- **Related Task**: `P1-3b` (`#53`, thread `p1-vectors`, rulings commit `39b6938` over `cd3c583`)
- **Owner**: `verifier` (Security Verifier)
- **Verification Status**: **Passed**
- **Scope**: Revised all vectors affected by Lead rulings `Q1`–`Q6` in `39b6938` (including additional pre-existing vector contradictions uncovered during audit), added the 5 new vectors requested in `#53`, and verified `SPEC.md` and `schema/*.json` remain untouched. Updated corpus: **99 conformance vector JSON files** + `REPORT.md` (**100 files** total: `framing` 22, `handshake` 17, `errors` 13, `state-machine` 17, `policy` 10, `message` 8, `driver` 12).

### Summary of Revised Vectors (`29` files updated)

1. **`Q5.1`, `Q6.1` (`driver.reconcile` `not_attempted` & `refused`, `outcome_unknown` retention)**
   - `driver/reconcile-evidence-and-stale-sessions.json`: Expanded from 6 to all **8** `(state, evidence)` table cells (`SPEC §7.1:272-277`), updated `dlv_2123...` (`dispatching` + `not_attempted`) so `outcome_unknown: true` remains `true`, and added `disp_not_att_false` (`outcome_unknown: false` stays `false`), `disp_refused` (`-> failed`), and `unc_refused` (`-> failed`).
   - `driver/reconcile-missing-queue-row-is-unknown.json` *(additional contradiction caught)*: Updated description to include `refused` in `schema/driver.json`; revised case 3 (`durable_pre_handoff_not_attempted_preserves_outcome_unknown_from_dispatching` at `lease_epoch: 2`) so `not_attempted` keeps `outcome_unknown: true`.
   - `state-machine/outcome-unknown-cleared-by-retryable-refusal.json`: Removed stale `QUESTION-6a` note and aligned description with `SPEC §7.1:262, §8:300` (`idempotent_deliver` required to clear `outcome_unknown`).

2. **`Q5.1`, `Q6.2` (`uncertain` exits & late `driver.report`)**
   - `state-machine/uncertain-allowed-exits.json`: Replaced `reconcile_failed_per_adr_034151` placeholder with real `driver.reconcile` (`evidence: "refused" -> "failed"`), added late `driver.report` exits (`handed_off -> handed_off`, `refused{retryable:false} -> failed`), and removed `QUESTION-5`.
   - `state-machine/uncertain-forbidden-exits.json` *(additional contradiction caught)*: Removed `plain_driver_report_handed_off_from_uncertain` (valid late reports for the lapsed epoch are now accepted per `Q6.2`); replaced with `stale_epoch_driver_report_handed_off_from_uncertain` (`stale_lease`) and `wrong_driver_report_handed_off_from_uncertain` (`not_found`).

3. **`Q4.1`, `Q4.2` (Pre-auth `protocol_error` + close & `auth.params` `oneOf`)**
   - `handshake/invalid-role-rejected.json`: Updated expected `error_code` from `invalid_params` to `protocol_error` with `close_connection: true`.
   - `handshake/non-canonical-base64url-rejected.json`: Updated expected `error_code` from `invalid_params` to `protocol_error` with `close_connection: true` (`SPEC §5:117,136`).
   - `handshake/delegated-credential-unsupported.json`: Rebuilt around `schema/handshake.json` `auth.params` `oneOf` (`{token}` | `{delegated: string 1..8192}`): tests well-formed `delegated` and max 8192-char `delegated` -> `unsupported_credential` + close, and schema violations (`""`, 8193 chars, both `token`+`delegated`, `{}`) -> `protocol_error` + close (`must_not_contain_secret: true`).
   - `handshake/credential-in-hello-params.json`: Removed stale `QUESTION-4b` note; aligned description with `SPEC §5:136`.

4. **`Q1`, `Q2` (`SPEC §3.4` depth counting & `SPEC §3.6` silent close when no valid request `id`)**
   - `errors/invalid-envelope-id-and-params.json`: Split into 5 missing/invalid `id` cases (`absent`, `null`, `-1`, `"1"`, `2^53`) expecting silent close (`response_written: false`, `client_local_error_code: "protocol_error"`) and 3 valid-`id` envelope-violation cases (`params: []`, missing `method`, `"jsonrpc": "2.0"`) expecting wire `protocol_error` on that `id` followed by close.
   - `driver/events-envelope-and-scoping.json` *(additional alignment)*: Updated `client_to_kernel_event_rejected` to `response_written: false`, `close_connection: true`, `client_local_error_code: "protocol_error"` because event frames carry no valid request `id`.
   - `framing/*.json`: Added `response_written: false` to all **17** rejected framing vectors (`SPEC §3.6`), and updated `framing/nesting-depth-32-accepted.json` description to cite `SPEC §3.4` (removing `QUESTION-1`).

### Summary of New Vectors Added (`5` files)

1. `state-machine/outcome-unknown-retained-non-idempotent-retryable-refusal.json`: Non-idempotent driver (`["ack"]`) attempt 1 -> `uncertain` (`outcome_unknown: true`) -> operator `requeue(accept_duplicate: true)` -> `queued` -> attempt 2 `refused{retryable: true}` retains `outcome_unknown: true` -> `deadline_elapsed` transitions to `uncertain` (forbidden: `expired`).
2. `driver/report-late-on-uncertain-outcomes.json`: Late `driver.report` for lapsed `lease_epoch` in `uncertain`: `handed_off -> handed_off`, `refused{retryable:false} -> failed`, `refused{retryable:true} -> uncertain` (not `queued`), `uncertain -> uncertain`.
3. `driver/report-on-queued-after-lapse-stale-lease.json`: After TTL lapse to `queued` (`idempotent_deliver`) or operator requeue to `queued` (non-idempotent), `driver.report` for the old `lease_epoch` returns `stale_lease` without altering `queued`; next `driver.lease` bumps `lease_epoch` to `2` while keeping epoch `1` fenced.
4. `driver/report-terminal-repeat-and-conflict.json`: On `handed_off` and `failed`, identical repeat `driver.report` returns `{state}` unchanged; conflicting `driver.report` returns `conflict`; wrong-driver `driver.report` still returns `not_found`.
5. `driver/reconcile-refused-from-dispatching-and-uncertain.json`: `driver.reconcile(evidence: "refused")` transitions both `dispatching` and `uncertain` (with current `lease_epoch`) to `failed` and returns both in `resolved`, while ignoring stale `lease_epoch`, `queued`, and `handed_off` entries.

### Numbered `QUESTION`s for Lead (`QUESTION-7`..`QUESTION-9`)

- **`QUESTION-7` (`SPEC.md §7.1:265` vs. `SPEC.md §8:305` — Minor doc alignment)**:
  `SPEC.md §8:305` still lists *"driver reconcile evidence -> `handed_off` or `failed`"* as the only driver path out of `uncertain`, without mentioning late `driver.report` for the lapsed lease (`SPEC.md §7.1:265`). Confirm `§8:305` should be read as including late `driver.report` (or update `§8:305` wording in a future doc pass).

- **`QUESTION-8` (`SPEC.md §7.1:259` — Terminal repeat `driver.report` identity & error precedence)**:
  1. For `refused{retryable: false}` (`-> failed`), does "identical to the one that produced the current terminal state" require byte-identical `outcome.reason` (presence and string equality), as tested in `driver/report-terminal-repeat-and-conflict.json`, or only `(kind, retryable)` equality?
  2. If a delivery became `handed_off` or `failed` via `driver.reconcile` or `delivery.resolve(abandon)` rather than `driver.report`, does a matching `driver.report` for that lease return the terminal state unchanged or `conflict`?
  3. On a terminal delivery, what is the precedence between `stale_lease` (an older `lease_epoch` than the terminal `lease_epoch`) and `conflict`? (Our new vector tests repeat/conflict at the terminal `lease_epoch` only.)

- **`QUESTION-9` (`SPEC.md §7.1:259` — Late `driver.report` after `queued` -> `uncertain` transition)**:
  When a lease (`lease_epoch: 1`) on an `idempotent_deliver` driver lapses back to `queued` (`outcome_unknown = true`), and `queued` later enters `uncertain` due to deadline expiry or authorization loss before a new lease is issued: `SPEC.md §7.1:259` allows `driver.report` only while `dispatching` or *"is `uncertain` because that lease lapsed"*. Confirm that a late `driver.report(lease_epoch: 1)` in that indirectly-reached `uncertain` state receives `stale_lease` (whereas `driver.reconcile` for `lease_epoch: 1` still sees current `lease_epoch == 1` — or should `lease_epoch` fencing also invalidate reconcile?).

### Verification Evidence (Observed After Final Edit)

- **Host**: agent host, `Linux 6.12.75+rpt-rpi-2712 #1 SMP PREEMPT Debian 1:6.12.75-1+rpt1~bookworm (2026-03-11) aarch64 GNU/Linux` (`Python 3.15.2`, `Node v26.14.0`, `ajv 8.20.0`).
- **Python strict I-JSON / structural / cryptographic validator**:
  - **99 / 99** vectors parsed cleanly as strict UTF-8 & I-JSON (no duplicate object keys, no lone surrogates), 6 required top-level keys (`SPEC §10`), unique `<area>-<stem>` IDs, valid Crockford base32 IDs (`[0-7][0-9A-HJKMNP-TV-Z]{25}`), **0** unresolved `QUESTION-` references in vector JSONs, **17 / 17** rejected framing vectors carrying `response_written: false`, golden `handshake/valid-proof-and-auth` HMAC-SHA256 `proof` verified, and `policy/policy-commit-valid-and-jcs-digest` JCS `policy_digest` verified.
- **Node `Ajv2020` JSON Schema 2020-12 validator across all 11 `kernel/protocol/schema/*.json` files**:
  - **92 / 92** assertions passed across all revised and newly added vectors (positive payloads passed `Ajv2020` cleanly; negative schema-violation payloads — `absent` reconcile evidence, `peer_node` role, non-canonical `base64url32`, `auth.params` empty / `8193`-char `delegated` / `{token, delegated}`, `token` in `hello.params`, malformed envelope `id` / `params` / `jsonrpc` — failed `Ajv2020` as expected).
- **Protected file check**: `git diff --stat -- kernel/protocol/SPEC.md kernel/protocol/schema/` returned empty (`0` changes to SPEC or schema).

---

## REPORT — 2026-12-08 (TASK P1-3b Addition, Discovery Vectors — Reconciled with `c17658c`, `#58`)

- **Related Task**: `P1-3b` addition (`#58`, thread `p1-vectors`, commit `c17658c` adding `SPEC §11` and `schema/discovery.json`)
- **Owner**: `verifier` (Security Verifier)
- **Verification Status**: **Passed**
- **Scope**: Added `kernel/protocol/vectors/discovery/` (**9** client-side vectors, all `applies_to: "client"`), covering every requirement in `#58` (`SPEC §11`, `schema/discovery.json`, `V1-SEC-02`, `V1-SEC-12`, `V1-SEC-15`, `V1-SEC-16`, `V1-SEC-17`, `V1-SEC-18`). Updated corpus: **108 conformance vector JSON files** + `REPORT.md` (**109 files** total: `framing` 22, `handshake` 17, `errors` 13, `state-machine` 17, `policy` 10, `message` 8, `driver` 12, `discovery` 9).

### Summary of New `discovery/` Vectors (`9` files, all `applies_to: "client"`)

1. `discovery/valid-file.json`: Valid owner-only (`0600` inside `0700` kernel home) format-1 discovery file (`<= 4096` bytes) with absolute unix socket path, Crockford `kernel_instance_id`, `pid`, and canonical 32-byte base64url `discovery_secret`; asserts acceptance and `must_not_log_secret`.
2. `discovery/unknown-format.json`: Unknown `format` values (`2`, `0`, `"1"`) MUST be treated as `kernel_unavailable: true` with `connect_attempted: false`.
3. `discovery/unknown-member.json`: Unknown top-level (`extra_field`) and unknown `endpoint` (`host`) members (`additionalProperties: false`) MUST be treated as `kernel_unavailable: true` with `connect_attempted: false`.
4. `discovery/named-pipe-unsupported-on-unix.json`: Schema-valid Windows `named_pipe` endpoint (`\\.\pipe\swarm-kernel-3f9c2a1b`) on Unix is unsupported and MUST be treated as `kernel_unavailable: true` with `connect_attempted: false`.
5. `discovery/relative-unix-path.json`: Relative unix paths (`swarm-kernel.sock`, `./swarm-kernel.sock`, `../other/swarm-kernel.sock`) and bare `"/"` MUST be refused as `kernel_unavailable: true` with `connect_attempted: false`.
6. `discovery/non-canonical-base64url-secret.json`: Non-canonical `discovery_secret` (`=` padding, `+`, `/`, non-zero trailing pad bits in 43rd char, wrong length 42) MUST be refused as `kernel_unavailable: true` without connecting or logging the secret.
7. `discovery/file-over-4096-bytes.json`: Exact 4096-byte valid JSON (padded with trailing ASCII spaces) is accepted, whereas 4097 bytes MUST be refused as `kernel_unavailable: true` with `connect_attempted: false`.
8. `discovery/stale-instance-id-proof-fails.json`: Stale `discovery.json` (`inst_0123...`, `VVV...U`, reused `pid: 4242`) against a restarted kernel (`inst_7123...`, `ZmZ...Y`) fails `hello` verification (both `kernel_instance_id` mismatch and HMAC-SHA256 `proof` mismatch); client closes immediately, sends zero further frames (no `auth`/token), and never logs `discovery_secret`.
9. `discovery/file-permissions-and-ownership.json`: Runner `setup_operations` (not file content) verify `0600` owned by current user succeeds while `0640`, `0620`, `0604`, `0601`, and foreign owner UID (`stat.uid != euid`) are refused as `kernel_unavailable: true` with `connect_attempted: false` and `must_not_log_secret: true`.

### Follow-up `QUESTION`s for Lead (`QUESTION-10`..`QUESTION-11`)

- **`QUESTION-10` (`SPEC.md §11` — Directory permissions & symlink handling on `discovery.json`)**:
  `SPEC §11` states permissions are owner-only (*"Unix 0600 in a 0700 kernel home"*) and requires refusing a file with group/other access or foreign owner. Confirm whether clients MUST also refuse a symlink at `<kernel home>/discovery.json` (`O_NOFOLLOW`) and/or a `<kernel home>` directory with group/other bits (`dir_mode & 0o077 != 0`), or whether file-only `fstat` (after `O_NOFOLLOW`) is the normative client check.

- **`QUESTION-11` (`schema/discovery.json:22, 31` — Control characters / NUL in `endpoint.path` & `endpoint.name`)**:
  Unlike `common.json`'s `locator` (`^[^\u0000-\u001F\u007F-\u009F]+$`), `discovery.json` constrains `endpoint.path` only to `^/` (len `2..1024`) and `endpoint.name` to `^\\\\\.\\pipe\\` (len `10..256`). Flagging as a minor schema hardening candidate (disallow NUL/C0/C1 control characters in `endpoint.path` and `endpoint.name`).

### Verification Evidence (Observed After Final Edit)

- **Host**: agent host, `Linux 6.12.75+rpt-rpi-2712 #1 SMP PREEMPT Debian 1:6.12.75-1+rpt1~bookworm (2026-03-11) aarch64 GNU/Linux` (`Python 3.15.2`, `Node v26.14.0`, `ajv 8.20.0`).
- **Python strict I-JSON / structural / cryptographic validator**:
  - **108 / 108** vectors parsed cleanly as strict UTF-8 & I-JSON (no duplicate object keys, no lone surrogates), 6 required top-level keys (`SPEC §10`), unique `<area>-<stem>` IDs, **9 / 9** `discovery/*.json` vectors marked `applies_to: "client"`, valid Crockford base32 IDs (`[0-7][0-9A-HJKMNP-TV-Z]{25}`), **0** unresolved `QUESTION-` references in vector JSONs, **17 / 17** rejected framing vectors carrying `response_written: false`, both `handshake/valid-proof-and-auth` and `discovery/stale-instance-id-proof-fails` HMAC-SHA256 transcripts/proofs verified (plus old secret non-verification), 4096/4097-byte padded JSON constructibility verified, and JCS `policy_digest` verified.
- **Node `Ajv2020` validator across `discovery.json` + `envelope.json` + `handshake.json` + `common.json`**:
  - **23 / 23** assertions passed across all 9 `discovery/` vectors: `valid-file`, `named-pipe-unsupported-on-unix`, `file-over-4096-bytes/base_valid_file`, `stale-instance-id-proof-fails` (`discovery_file` + both `hello` envelope/handshake frames), and `file-permissions-and-ownership/valid_file_content` passed cleanly; all 14 negative cases (`unknown-format` × 3, `unknown-member` × 2, `relative-unix-path` × 4, `non-canonical-base64url-secret` × 5) failed `urn:swarm-kernel:0.1:discovery` as expected.
- **Protected file check**: `git diff --stat -- kernel/protocol/SPEC.md kernel/protocol/schema/` returned empty (`0` changes to SPEC or schema).

---

## REPORT — 2026-12-08 (TASK P1-3b Follow-Up, Q8 & Q9 Vectors — Reconciled with `f0cf2f6`, `#60`)

- **Related Task**: `P1-3b` follow-up (`#60`, thread `p1-vectors`, rulings commit `f0cf2f6` over `be2f598`; paired with `#58` `discovery/` vectors above)
- **Owner**: `verifier` (Security Verifier)
- **Verification Status**: **Passed**
- **Scope**: Added the 2 new `driver/` conformance vectors requested in `#60` for `Q8` and `Q9`, verified together with the 9 client-side `discovery/` vectors from `#58` (`11` new uncommitted vector JSON files total). Updated corpus: **110 conformance vector JSON files** + `REPORT.md` (**111 files** total: `framing` 22, `handshake` 17, `errors` 13, `state-machine` 17, `policy` 10, `message` 8, `driver` 14, `discovery` 9).

### Summary of New `driver/` Vectors (`2` files, `applies_to: "kernel"`)

1. `driver/report-terminal-match-origins-reason-and-order.json` (`Q8`, `SPEC §7.1:259-261`):
   - `match_and_conflict_after_operator_abandon`: `delivery.resolve(abandon) -> failed` followed by `driver.report(refused{retryable:false})` (matching reason, different reason, and omitted reason) returns `{state: "failed"}` unchanged; `driver.report(handed_off)` gets `conflict` and writes an audit event.
   - `match_and_conflict_after_reconcile_handed_off`: `driver.reconcile(handed_off) -> handed_off` followed by `driver.report(handed_off)` returns `{state: "handed_off"}` unchanged; conflicting `driver.report(refused{retryable:false})` gets `conflict` and writes an audit event.
   - `report_failed_different_reason_still_matches`: `driver.report(refused{retryable:false, reason: "initial reason A"}) -> failed` followed by repeat `refused{retryable:false}` with `"different reason B"` or omitted `reason` returns `{state: "failed"}` unchanged (`reason` is not compared).
   - `check_order_not_found_then_stale_lease_then_terminal`: verifies strict precedence `not_found -> stale_lease -> terminal rule` on a `handed_off` delivery at `lease_epoch: 2`: wrong driver with stale epoch 1 gets `not_found`; owner with stale epoch 1 (matching or conflicting) gets `stale_lease`; owner with current epoch 2 gets `{state: "handed_off"}` on match and `conflict` + audit event on contradiction.
2. `driver/report-closed-lease-after-queued-to-uncertain.json` (`Q9`, `SPEC §7.1:260`):
   - `idempotent_lapse_to_queued_then_deadline_to_uncertain`: `idempotent_deliver` lease lapses `dispatching -> queued` (closing lease 1), `deadline_elapsed` moves `queued -> uncertain`, and late `driver.report(lease_epoch: 1)` (`handed_off` or `refused{retryable:false}`) returns `stale_lease`.
   - `idempotent_lapse_to_queued_then_auth_loss_to_uncertain`: restart grace lapse `dispatching -> queued` followed by `authorization_lost -> uncertain` keeps lease 1 closed, so `driver.report(lease_epoch: 1)` returns `stale_lease`.
   - `non_idempotent_requeue_then_deadline_to_uncertain_closes_lease`: direct `dispatching -> uncertain` lapse initially keeps lease 1 open, then `delivery.resolve(requeue, accept_duplicate: true) -> queued` closes lease 1; after `deadline_elapsed -> uncertain`, `driver.report(lease_epoch: 1)` returns `stale_lease`.

### Verification Evidence (Observed After Final Edit)

- **Host**: agent host, `Linux 6.12.75+rpt-rpi-2712 #1 SMP PREEMPT Debian 1:6.12.75-1+rpt1~bookworm (2026-03-11) aarch64 GNU/Linux` (`Python 3.15.2`, `Node v26.14.0`, `ajv 8.20.0`).
- **Python strict I-JSON / structural / cryptographic validator**:
  - **110 / 110** vectors parsed cleanly as strict UTF-8 & I-JSON (no duplicate object keys, no lone surrogates), 6 required top-level keys (`SPEC §10`), unique `<area>-<stem>` IDs, **9 / 9** `discovery/*.json` marked `applies_to: "client"`, **17 / 17** rejected framing vectors carrying `response_written: false`, valid Crockford base32 IDs (`[0-7][0-9A-HJKMNP-TV-Z]{25}`), **0** unresolved `QUESTION-` references in vector JSONs, golden handshake + stale discovery HMACs, 4096/4097-byte JSON padding, and JCS `policy_digest` verified.
- **Node `Ajv2020` validator across `kernel/protocol/schema/*.json`**:
  - **52 / 52** assertions passed across the 2 new Q8/Q9 `driver/` vectors (`driver.report.params`, `driver.report.result`, `driver.reconcile.params`, `delivery.resolve.params`) and all 9 `discovery/` vectors (`schema/discovery.json`, `envelope.json`, `handshake.json`).
- **Protected file check**: `git diff --stat -- kernel/protocol/SPEC.md kernel/protocol/schema/` returned empty (`0` changes to SPEC or schema).

---

## REPORT — 2026-12-08 (TASK P1-3d, discovery filesystem-safety + endpoint control characters)

- **Related Task**: `P1-3d` (Lead follow-up in `#68`; queued after P1-4, approved in `2e34942`; SPEC §11 QUESTION-10/11 rulings in `283f15f`)
- **Owner**: `verifier` (Security Verifier)
- **Verification Status**: **Passed**
- **Deliverables** (`kernel/protocol/vectors/`, uncommitted):
  - `discovery/filesystem-safety.json` — 7 cases: `0700` kernel home accepted; `0750` and `0701` refused; a symlinked `discovery.json` refused; a symlinked kernel home refused with and without a trailing separator; a non-regular (`mkdir`ed) `discovery.json` refused.
  - `discovery/endpoint-control-characters.json` — 6 cases: `U+0000`, `U+000A`, `U+001F`, `U+007F`, `U+0085`, `U+009F` inside a Unix `endpoint.path` each make the file unusable.
  - Corpus: **112 conformance vector JSON files** + `REPORT.md` (113 files): `framing` 22, `handshake` 17, `errors` 13, `state-machine` 17, `policy` 10, `message` 8, `driver` 14, `discovery` **11**.
- **Runner support** (test-only): `tests/kernel-client/discovery-vectors.ts` gains a generic `discovery-filesystem-safety` handler with the documented setup-operation vocabulary (`chmod_dir`, `write_file`, `remove`, `symlink`, `mkdir`), a `<kernel_home>` path token and an optional per-case `kernel_home` override; `rejectWithoutConnect` can now target an alternate home. The kernel runner already defers both vectors as client-only (no Rust change).
- **Verification Evidence** (after the final edit):
  - `npx tsc --noEmit` → exit 0.
  - `npx vitest run tests/kernel-client` → **203 passed / 203**; the 11 `discovery/` vectors all execute (generic content fallback and the new filesystem handler), and every rejected case asserts `kernel_unavailable`, zero connection attempts, no secret in the error or console.
  - `cargo test -p swarm-kernel-testkit --test vectors --locked` → **112 total, 59 passed, 0 failed, 0 known-divergent, 53 deferred** (the 2 new vectors are client-only).
  - Schema/Ajv coverage comes from `tests/kernel-client/schema.test.ts`: every `cases[].file_content` is validated as **invalid** against `schema/discovery.json` (C0/C1 path variants included).
  - Mutation checks (both reverted): weakening the client's `endpoint.path` control regex to NUL-only fails `discovery-endpoint-control-characters`; deleting the kernel-home `lstat`/owner/mode check fails `discovery-filesystem-safety`.
  - Protected file check: no changes to `kernel/protocol/SPEC.md` or `kernel/protocol/schema/` (only vectors, the test runner and this report).
- **Residual gaps**: the kernel-home owner-UID check is exercised for the discovery file (existing `file-permissions-and-ownership` vector) but not separately for the home directory (same `ownerOnly` predicate; mocking `lstat` would need a runner hook); FIFO/socket special files are represented by a directory, avoiding a blocking open; Windows named-pipe ACLs remain part of the platform-crate task.

---

## REPORT — 2026-12-08 (TASK P1-3e, explicit service fixtures + db5c607 vectors)

- **Related Task**: `P1-3e` (Lead `#97`/`#111`/`#115`; rulings `db5c607`, `11a5f6d`, `31510c8`; kernel-dev `#95`).
- **Owner**: `verifier`.
- **Status**: **Passed** (files uncommitted for Lead review).
- **Corpus**: **118** vectors = **59 executed** (framing 22, handshake 12, state-machine 17, driver 5, errors 3) + **37 service-layer** (policy 11, message 9, driver 13, errors 4) + **22 client-only** (discovery 11, handshake-abort 5, errors 6). `applies_to` audited: the 22 client-only are `client`; the 37 service are `kernel`/`both`; no value was wrong. The old "42 deferred" figure counted 11 client-only handshake/errors vectors as service-layer.

### Fixture convention (Lead `#111`/`#115`)

Every service vector carries one `input.fixture`; `cases[i].fixture` is a **shallow top-level-key override** (present key replaces, absent inherits).

- `policy`: `PolicyWire` snapshot or `null`; `policy_revision`: committed revision (0 with `null`).
- `operations[]` where operation-id idempotency needs the prior record: `{operation_id, method, params, result}`.
- `principals`: label → `{kind, id, scopes, capabilities?}`; steps reference `caller` (or inherit `input.caller`).
- `sessions[]`: `{member_id, session_id, epoch, driver_id}`.
- `messages[]`: `{message_id, from_member_id, to_member_id, thread_id, thread_title?, reply_to?, summary, tag?, body, admitted_at_utc_ms, idempotency_key?}`.
- `deliveries[]`: `{delivery_id, message_id, state, outcome_unknown, lease_epoch, lease_open, lease_holder, expires_at_utc_ms}` (plus `durable_nonretryable_refusal_record` where the vector needs it).
- `occupancy[]`: `{session_id, state}`.
- `clock`: `{now_utc_ms, monotonic_ms}`.
- `config`: `{per_sender, per_recipient, per_swarm, per_kernel, retry_after_ms, lease_ttl_ms?, restart_grace_ms?, window_days?}`; cap values are the SPEC §7.1 rule 6 limits.
- Step params may use `{"from": {"use_session_from": "<bind-step>"}}` to reference the session id returned by an earlier `session.bind` (used by the idempotency retry).

### Retrofit (31 service vectors) and key renames

- `policy/` (10): committed policy, revision, operation record, principals, and sessions moved into `fixture`; `input.policy` → `fixture.policy` (delegation, grants); `auth_scopes` → `principals.*.scopes`; `current_revision`/`initial_commit_operation_id`/`initial_policy_digest` → `fixture.policy_revision` + `fixture.operations`; register `caller` object → label.
- `message/` (8): `messages`/`committed_messages` moved to `fixture.messages`; `current_alice_session` → `fixture.sessions`; `queue_cap`/`queued_count_before` → `fixture.config` + `fixture.deliveries`; explicit `session.bind` step and `use_session_from` for the epoch-2 retry.
- `driver/` (9): `initial_deliveries`/`current_sessions`/`queued_messages` → `fixture.deliveries`/`fixture.sessions`/`fixture.messages`; `per_provider_codex_cap` → `fixture.policy.concurrency.per_provider.codex`; `driver_capabilities` → `principals.*.capabilities`; per-case `state`/`initial_state`/`lease_owner` → per-case `fixture.deliveries`.
- `errors/` (4): service state added (`policy`, `principals`, `sessions`, `messages`); connection-level vectors get a minimal explicit fixture.
- **SPEC correction**: `driver-lease-concurrency-cap-and-occupancy` assumed an occupied recipient consumes a cap slot. db5c607 says the opposite, so the step is now `lease_succeeds_while_occupied` (`lease_count: 1`); the vector then reports m1 `handed_off` before reporting bob idle, because a session that holds a dispatching delivery stays occupied (db5c607); blocking an idle recipient is covered by the new provider-cap vector.

### New db5c607 vectors (6)

- `policy-swarm-register-scope-and-foreign-natural-key` — register scope grant + `not_found` on a foreign natural key.
- `message-cross-driver-attestation-not-found` — cross-driver `from`/`viewer` → `not_found`, owning driver allowed.
- `driver-lease-provider-cap-and-occupancy` — uncapped provider, occupied recipient needs no slot, idle recipient blocked at cap; per-case `fixture` overrides.
- `driver-lease-round-robin-across-senders` — SPEC `31510c8` rule cited: least-recently-leased sender wins, never-leased = least recent, ties to the lowest `(origin_node, origin_seq)`. Case 1: a1 → c1 before a2; case 2: both never leased, carol's lower seq wins the tie.
- `driver-lease-authorization-loss-outcome-unknown` — policy revocation at lease time: `expired` without `outcome_unknown`, `uncertain` with it.
- `driver-reconcile-ignores-closed-lease` — closed-lease entries ignored; open dispatching lease resolved.

### Verification evidence

- All 118 files parse; IDs unique.
- `npx tsc --noEmit` → 0.
- `npx vitest run tests/kernel-client` → **209/209**; the schema test validates every fixture policy (and the per-case override policies) against `policy.json`, and the idempotency step uses a placeholder for the `use_session_from` session.
- `kernel/protocol/SPEC.md` and `schema/` untouched.
- Rust vector runner: all new/changed service vectors are deferred by area (they need `crates/server`); a `--locked` run is currently blocked by kernel-dev's P1-6 workspace lock update, so it will run at the P1-6 handoff. Expected counts then: 96 executed, 22 client-only deferred, 118 total.

### Retention (later tranche)

SPEC §8 `7a6a191`: default unlimited; configured pruning only for messages whose delivery has been terminal for N days; idempotency rows kept ≥7 days; sequence counters never pruned; pruned message → `not_found` from `message.get`/`reply_to`; one audit event per pass with counts/seq ranges, no content. Checklist invariant 12 is in `kernel/docs/verification/P1-7-checklist.md`; vectors are planned after the P1-7 store.

---

## REPORT — 2026-12-08 (TASK P1-3f, lease-selection rulings e2f9a6e)

- **Related Task**: `P1-3f` (Lead `#125`; SPEC §7.1 driver.lease at `e2f9a6e`).
- **Owner**: `verifier`.
- **Status**: **Passed** (files uncommitted for review).
- **Corpus**: **122** vectors = **59 executed** + **41 service-layer** (policy 11, message 9, driver 17, errors 4) + **22 client-only**. P1-6 target becomes **100 executed / 41 service / 22 client-only / 122 total**.

### Ruling-driven vector changes

1. **`driver-lease-concurrency-cap-and-occupancy`** — a session holding a `dispatching` delivery is occupied whatever the driver reports. New step order: lease m1 while bob is occupied → report bob `idle` while m1 is still dispatching → `lease_blocked_while_idle_dispatching` (`leases: []`) → report m1 `handed_off` → bob `idle` → dave leases m2. The vector asserts the idle report alone does not free the slot.
2. **`driver-lease-provider-cap-and-occupancy` / `occupied_codex_needs_no_slot`** — kept lane-isolated (dave-only) as the robust test of "occupied recipient needs no slot". Cross-recipient selection gets its own vector (below). Fixture convention, now explicit: local admission order is the `deliveries` array order, which within one swarm and origin equals `origin_seq` order.
3. **`driver-lease-round-robin-across-senders`** — description now cites the `e2f9a6e` tie-break: earliest head in local admission order (lowest `(origin_node, origin_seq)`); the data and tie-break case are unchanged.

### New vectors (3)

- **`driver-lease-handed-off-sets-occupancy-running`** — a `handed_off` report sets the recipient session's occupancy to `running` until the driver's next occupancy report; a second idle codex recipient stays blocked at cap 1 until then.
- **`driver-lease-cap-blocked-recipient-skipped`** — a cap-blocked recipient is skipped and does not block another recipient: bob (codex, cap filled by carol) is skipped; dave (claude, uncapped) is leased even though bob's head has the lower seq.
- **`driver-lease-member-level-recheck-after-rebind`** — the lease-time re-check is at member level: alice's session is rebound to epoch 2 after admission and her queued delivery still leases; after a policy commit removes alice from the members, the next delivery loses authorization and becomes `expired` (flag false).
- **`driver-lease-cross-recipient-oldest-admission`** — cross-recipient selection: each recipient contributes its round-robin candidate and the earliest in local admission order is selected, one at a time until `max`. Dave (seq 1) is older than Bob (seq 2), so `max: 1` returns dave, then bob after dave is handed off.

### Restart-grace convention (Lead #126)

A `dispatching` delivery in a fixture is a **live lease issued by the current process at `fixture.clock.monotonic_ms`**: its lease TTL runs from that instant and the restart grace does **not** apply. A vector that models a restart must say so with `fixture.restarted: true` (default absent/false); only then does the grace rule apply. Only `driver-reconcile-missing-queue-row-is-unknown` sets it, on the case whose op is `grace_period_60000ms_elapsed`; every other service fixture is a live lease: `driver-lease-ttl-expiry-lapse-rule` starts at monotonic 0 and ticks 120,000 ms (no grace), and the pure grace path is covered by `state-machine-restart-grace-without-idempotent-deliver` through its explicit restart op.

### Verification evidence

- 122 JSON files parse; IDs unique.
- `npx tsc --noEmit` 0; `npx vitest run tests/kernel-client` **212/212** (the schema test validates the new fixtures).
- No `SPEC.md`/`schema/` changes. Rust runner remains service-layer deferred; `--locked` run waits on kernel-dev's P1-6 lock update.

---

## REPORT — 2026-12-08 (TASK P1-3g, lease-capability + in-flight-cap vectors)

- **Related Task**: `P1-3g` (Lead `#160`; SPEC `4523b0d` §7.1 and `94024d0` §8).
- **Owner**: `verifier`.
- **Status**: **Passed** on the P1-6 rev-3 tree plus the uncommitted `4523b0d` fix; files uncommitted for review.
- **Corpus**: **124** = **102 executed** + **22 client-only deferred**; service-layer 43 (policy 11, message 9, driver 18, errors 5).

### Vectors

1. **`errors-inflight-cap-busy`** (SPEC §8 `94024d0`) — a connection allows 64 requests in flight; the 65th distinct request gets `busy` with `retry_after_ms` 1,000 and the connection stays open; its id is not added. Runs through a real `Connection` (64 distinct in-flight ids, then the 65th).
2. **`driver-lease-recorded-capability-governs-refusal`** (SPEC `4523b0d`) — the lease is taken without `idempotent_deliver` (fixture holder), the driver reconnects declaring it, and reports `refused{retryable:true}`. The recorded capability governs: the delivery returns to `queued` with `outcome_unknown` still true. Using the reporting connection's capability would clear the flag.
   - **Test-first dependency**: this vector fails on the committed `402e3c2` (`driver_report` used `traits(caller)`); it passes on the working tree with kernel-dev's uncommitted `leased_traits(&d)` fix (`driver.rs`). The vector and that fix must be committed together, or the vector held until the fix lands.
   - It is a step vector (`steps` + `step_expectations` + `delivery_states`); the generic adapter handles it.

### Runner (test-only)

`crates/testkit/src/vectors_service.rs` gains two match arms and the `inflight_cap` adapter (+58 lines): it sends every `inflight_request_ids` entry through `Connection::authenticated`, sends `next_request` as the 65th, and checks `busy`, `retry_after_ms` 1,000 and `close_connection=false`. The lease-capability vector uses the existing `steps_vector`.

### Verification evidence (on the clean P1-6 rev-3 tree with the `4523b0d` fix)

- Vector runner: **124 total, 102 passed, 0 failed, 22 deferred** (both new vectors pass; the lease vector passes with `leased_traits`).
- `npx tsc --noEmit` 0; `npx vitest run tests/kernel-client` **215/215** (schema validates both vectors).
- `cargo fmt` clean for `crates/testkit` after formatting the adapter; clippy clean for the testkit crate.
- The current working tree is mid-P1-7 (`crates/store`, `core/traits.rs`, `server` edits; the workspace does not currently build), so the full gate run is deferred to the P1-7 handoff; the P1-3g files are independent of that work.

---

## REPORT — 2026-12-08 (TASK P1-3h, response-size vector, pending P1-8)

- **Related Task**: `P1-3h` (Lead `#214`; SPEC `b8d2a19` §7 response-size rule).
- **Owner**: `verifier`.
- **Status**: **Pending** — the vector is written from SPEC; its service adapter needs P1-8's negotiated `max_frame` plumbing.
- **Vector**: `message/send-lease-result-exceeds-max-frame.json` (`applies_to: kernel`). The `message.send` request fits `max_frame: 16384`, but encoding the message as the single item of a `driver.lease` result does not; the kernel MUST answer `invalid_params` and admit nothing (no `origin_seq`, no audit). The vector carries `body_utf8_bytes`, a precomputed request, and `request_fits_max_frame`/`lease_result_exceeds_max_frame` preconditions for the adapter.
- **Current corpus**: **125** = **102 executed** + **23 deferred** (the new vector has no adapter yet; it is reported by id, never passed). Once kernel-dev adds `max_frame` to the service call and I add the test-only runner arm, the target is **125 = 103 executed + 22 client-only deferred** on both stores.
- **Not committed**: this vector and the note stay with the P1-8 tranche; the committed 914482c tree remains 124/102/22.
