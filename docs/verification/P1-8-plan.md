# P1-8 verification plan — binary, transport, kernel home and principals

Derived from `kernel/protocol/SPEC.md` through `865d532` (SPEC §12 rewrite after verifier CHALLENGE `#211`; response-size rule and the lowered-`max_frame` case, outbound queue and drain deadline; rulings `8dbf73e`, `8e872d5`, `70acd74`, `20fa43a`, `b7513bd`, `b8d2a19`, `865d532`), ADR 261208-034149 / 034150 / 034152 / 034153, and the P1-8 TASK (`#205`/`#206`, split A/B `#208`, design approval `#209`, rulings `#214`). Written before the P1-8 code exists; it does not describe kernel-dev's implementation. ADR 034150's 103-byte socket path and ADR 034152's kernel-home configuration wording are amended pending human confirmation; this plan follows the SPEC.

## 1. Scope and target

**A — principals, auth, transport, runtime.** Principal table with a v2 schema migration, token hashing and epochs, operator→driver scope fan-out, per-request epoch revalidation; tokio only for I/O and transport limits; all protocol state on one service thread; one strict decoder; runtime thread and signal handling.

**B — binary, CLI, lifecycle, real-binary tests.** `swarm-kernel` argument grammar and commands (§12.3), kernel home and file modes (§12.1), exclusive lock and stale-file cleanup, Unix socket and discovery lifecycle (§11), start-up refusals, clean shutdown, SIGKILL + restart, logging, and integration tests against the real binary.

Out of scope: multi-device/network transport, Windows named pipes (platform crate), the plugin's switch to kernel-primary, distribution/CI. The plugin-side binary-location rule (ADR 034152 §3) is P1-9/integration-dev work, not a Rust-binary test; this plan covers only the binary's own checks and records the location rule as pending the human.

## 2. Acceptance target

- Every **MUST** in SPEC §3, §5, §7 (response size), §8 (outbound queue, drain, unauth queue slot), §11, §12.1 and §12.3 has at least one test; the caps are enforced at their boundaries; no Critical/Major defect is open.
- Existing protocol state is unchanged: the 124 committed vectors stay green. P1-3h adds `message-send-lease-result-exceeds-max-frame`: while its service adapter is pending it is reported as deferred (125 total, 102 executed, 23 deferred); after P1-8 implements the rule and the adapter it must execute (125 total, 103 executed, 22 client-only deferred) on both stores.
- The four P1-9 live scenarios pass against the real binary, and the P1-8 real-binary integration tests pass on the host.
- No token, discovery secret, message body/summary/thread_title or auth params appear in logs, `status`, `principal list`, errors or `Debug` output.
- Start-up refusal, clean shutdown and SIGKILL leave no unowned files, no live socket with no lock holder, and no partial discovery.

## 3. Areas and checks

### 3.1 CLI grammar and output (§12.3, rulings `#214`)

- Table-driven: `swarm-kernel [--home <abs>] <command> [<subcommand>] [options]`; `--home` only before the command; `--home=/path`, a relative/empty/`~`-prefixed `--home`, a repeated option, a missing value, an unknown option/command/combo all fail non-zero with no JSON result and no side effects. `SWARM_KERNEL_HOME` must be absolute; an empty value is unset; no tilde expansion.
- Precedence: `--home` over `SWARM_KERNEL_HOME` over the per-user data directory (`$XDG_DATA_HOME/swarm-kernel` or `~/.local/share/swarm-kernel` on Linux; `~/Library/Application Support/swarm-kernel` on macOS).
- Every command prints exactly one JSON object on stdout with the specified members; diagnostics only on stderr; exit 0 only on full success. `serve` runs in the foreground and exits non-zero when another instance holds the lock.
- `principal create --kind operator|driver`, `--operator <op_id>` required only for driver; `principal rotate|revoke --id`; `principal list` in creation order; `status`; `version`.
- Token output: only create/rotate print a token; `--token-file` prints `{principal_id, token_file}` with an absolute path and no token; an existing path (including a symlink) fails without creating/rotating anything; 0600 create-new; no token on any error path or in `list`/`status`.
- `status` creates nothing; `version` never needs the home. An absent home/lock reports `running:false`; an invalid home exits non-zero.

### 3.2 Kernel home and files (§12.1, §11)

- Resolution and creation: `serve` and the token-creating commands create an absent home 0700; every command refuses a home that is not a real directory (no symlink), not owned by the effective uid, or with `mode & 0o077 != 0`. Absent-home behaviour of `principal`/`status` is explicit (create only for token creation/serve; status reports false; an invalid home errors).
- Files: `ledger.sqlite3` (+ `-wal`, `-shm`), `lock`, `discovery.json`, optional `config.json`, `logs/`, `run/` when used — all regular, owner-only, no symlinks; existing unsafe files refused (store already checks db/wal/shm).
- `config.json`: I-JSON `format: 1`; unknown format/member refuses start; invalid values refuse; a symlink or group/other-readable config refuses; CLI commands do not need it.
- v2 migration: a v1 ledger migrates to v2 (principals) without losing messages/deliveries/audit; a newer `user_version` refuses to open; a crash mid-migration leaves the v1 database intact and reopenable (store failpoint if available); migration happens only under the lock (3.3).

### 3.3 Lock, instance and stale files (§12.1, rulings `#214`)

- Property, not flag: `lock` is opened without following a symlink (the implementation may use `O_NOFOLLOW`, or `lstat` + open + same device/inode check); it is a regular 0600 owner file, created when absent, and the lock file is never unlinked. After acquiring, the path must still name the locked file (same device and inode) or `serve` exits.
- Exactly one process holds the lock per home; a second `serve` exits non-zero without touching any file. Only the lock holder may remove a stale socket/discovery, migrate, or write discovery.
- Stale cleanup after the lock: remove only this home's stale socket/discovery. A path that accepts a connection is a live listener (another home's collision or a foreign process): refuse to start, never remove it. Anything that cannot be proven stale is left alone.
- A failure after acquiring the lock removes only files this process created and releases the lock.
- `status`: `running` is true exactly when another process holds the lock, tested with a non-blocking lock attempt on an existing `lock` file; no creation. `versions` comes from the binary. `kernel_instance_id`/`pid` only when `running` and `discovery.json` passes the §11 checks. `status` connects to nothing, never prints the secret.
- CLI principal commands while `serve` runs: schema migration only under the lock. If the store has an older schema, the command takes the lock, migrates, proceeds; if `serve` holds the lock, it fails with a clear "stop the kernel to upgrade" message. Upgrades therefore never migrate under a live service.

### 3.4 Socket and discovery lifecycle (§11, §12.1)

- Directory: `$XDG_RUNTIME_DIR` on Linux when set, `$TMPDIR` on macOS when set, else `<home>/run/` (0700). The chosen directory must be absolute, a real directory (not a symlink), owned by the user, not group/other writable. A set variable that fails means **refuse to start**, never a silent fallback; an unset variable falls back to `<home>/run/`.
- Name: `swarm-kernel-<16 hex chars of SHA-256(kernel home path)>.sock`; final path ≤103 bytes, else refuse with a message naming the limit; the socket is 0600; peer uid equals the home owner (`SO_PEERCRED`/`getpeereid`), else close; PID for audit only.
- Before bind, a path that already exists is handled under the lock: a live listener → refuse to start without removing it; a stale socket → remove. The kernel never removes a socket it cannot prove stale.
- Discovery: written atomically (temp+rename) after listening; 0600; contents match `schema/discovery.json`; fresh instance/secret each start; removed first on clean shutdown; remains after SIGKILL and is replaced on restart. No partial file, no secret in logs.
- Client-side refusals (symlink/mode/owner/size/unknown members/proof) stay P1-9; here verify the producer side.

### 3.5 Principals, tokens, rotate and revoke (§12.2, rulings `#214`)

- Create operator: id `op_…`, scopes `[]`, epoch 1, token 32 random bytes; token hash stored, token never persisted/logged.
- Create driver under a non-revoked operator: id `drv_…`, parent recorded, starts with the operator's current scopes; a missing/revoked/non-operator id is refused.
- `swarm.register` adds the swarm to the operator and every **non-revoked** driver under it in the same transaction; open connections see the new scope on their next request.
- Rotate: same principal/kind/operator/scopes; new token and epoch +1 in one transaction; old token invalid at once; a revoked principal cannot be rotated; an unknown id is an error.
- Revoke: token invalid, epoch raised, scopes emptied in one transaction; revoking an operator revokes every driver under it in the same transaction; revocation is idempotent (revoking a revoked principal succeeds and changes nothing); an unknown id is an error.
- Per-request revalidation: a request already executing may finish; every later request on a connection whose principal was rotated/revoked gets `unauthenticated` and the connection closes.
- Every create/rotate/revoke writes a credential audit event in the same transaction: principal id, kind, action, `at` from the clock; never the token or hash.
- Token delivery: with `--token-file`, create exclusively (fail on existing, including symlink), owner-only, write+sync, then commit; commit failure removes the file; file failure commits nothing; a crash between leaves at most a never-valid token file. Without it, commit then print; if stdout fails, `create` revokes the just-created principal and exits non-zero; `rotate` exits non-zero and the recovery is another rotate (old token already invalid). No token on an error path.
- `principal list`: ids/kinds/operator/scopes/revoked in creation order; never tokens or hashes.

### 3.6 Transport limits and handshake (§3, §5, §7 response size, §8 caps)

- Raw-socket byte tests against the real binary:
  - `L=0` and `L=16385` before auth: reject before allocating, close; `L=16384` accepted; after auth, `max_frame` 16384..1048576 chosen by the kernel; `L>max_frame` closes; `L=1048577` rejected.
  - Duplicate keys, invalid UTF-8/lone surrogate, depth 32 accepted / 33 rejected, non-object top level, unknown envelope members: the documented close/`protocol_error` behavior.
  - `hello` schema, version negotiation, HMAC proof over the exact transcript (independent golden reproduction), sorted capabilities, canonical base64url.
  - Handshake deadline: configure a short value in the test home if `config.json` allows it; open a connection, send `hello`, send nothing; the kernel closes without a response at the deadline. No sleep-based synchronization: short configured deadline plus polling with a deadline.
  - Unauthenticated cap 16: 16 open handshakes; the 17th is closed immediately without reading. One queued/executing request per unauthenticated connection; a second request closes it. Freeing a slot admits the next.
  - Auth cap 64: 64 authenticated connections; the 65th gets `busy` as the `auth` error and is closed; one disconnect admits the next.
  - In-flight per connection 64: the 65th request gets `busy` with `retry_after_ms` and stays open; completing one admits the next.
  - Kernel request queue 1,024: fill with halted work; the 1,025th gets `busy` with `retry_after_ms`, consumes no seq/audit; on release a retry succeeds. `busy` encoding is shared with the service (design `#209`).
  - Id-rule parity over the real socket: a duplicate in-flight request id and a repeated id after completion behave exactly as the in-process service; responses echo the id; events carry no id.
  - **Response size** (§7, `b8d2a19` + `865d532`): no response exceeds `max_frame`. `message.list` and `driver.lease` return fewer items when the encoded result would not fit, but at least one; `message.list` then carries `next_cursor`. `message.send` rejects with `invalid_params` a message whose encoding as the single item of a `driver.lease` result would exceed `max_frame`, even when the send request itself fits; nothing is admitted, no seq/audit consumed. A stored message can still fail to fit only if `max_frame` was lowered by configuration after admission: `message.get` answers `internal` for it, `message.list` and `driver.lease` skip it and still return the other items, the delivery stays `queued` and expires at its deadline, and the connection stays open. Tests: exact fit / one byte over for a list and a lease, `next_cursor` present/absent, P1-3h vector, a positive control that a fitting message is admitted and later leased, and the lowered-`max_frame` scenario (admit under a larger value, restart/configure smaller, then `get` → `internal`, list/lease skip it and return the others, delivery expires, connection open).
  - **Outbound queue** (§8): 4 MiB of encoded frames per connection, never less than 2 × `max_frame`. An event that would exceed it is dropped (events are best-effort); a response that would exceed it closes the connection (client not reading). A single stored item that does not fit `max_frame` is **not** an outbound-queue case: it is handled by the §7 skip/`internal` rule above and never closes the connection. Boundary tests: fill with events, confirm drops and continued responses; a response at/over the limit closes only because the client is not reading.
- Every failure path: close, no response without an id, no allocated payload above the limit, no secret in the connection log.

### 3.7 Runtime thread, start-up refusal, shutdown and SIGKILL

- Single service thread owns protocol state; tokio does I/O only; a slow client cannot block the service thread; one strict decoder is the only JSON parser.
- Start-up order: check home → lock → open/migrate store → clean stale files → bind/listen → write discovery. Each refusal exits non-zero, releases the lock, leaves no discovery/socket and no partial temp file: unsafe home/dir, unsafe db/wal/shm, unsafe config, symlinked/replaced lock, socket dir unsafe, path >103, live listener collision, bind failure, migration failure, discovery write failure (make the path unwritable).
- Shutdown on SIGINT/SIGTERM: remove discovery first, stop accepting, let accepted requests finish up to 5,000 ms, answer still-queued requests at the deadline with `internal`, close connections, remove the socket only if it is the one this process created, close the store, release the lock last. Exit 0 only if everything drained, non-zero otherwise. A second signal exits immediately non-zero; the next start treats leftovers as stale.
- SIGKILL during admissions/leases: restart, verify committed state survived, new `kernel_instance_id`/secret, stale discovery/socket replaced after the lock; clients get `kernel_unavailable` before restart and reconnect after (P1-9 covers the client half).
- Repeated start/stop cycles leave no temp files or orphan sockets.

### 3.8 Logging and redaction (§12.1, ADR 034152 §3)

- Logs go to stderr and `logs/kernel.log`, owner-only, rotated at 8 MiB per file with 4 files kept; every rotated file is owner-only.
- Logs never contain tokens, token hashes, the discovery secret, `auth` params, or any message `body`, `summary` or `thread_title`; they contain identifiers, method names, error codes, lengths and timings. Grep the log set for an issued token, a secret, a known body/summary/thread_title and auth params: absent.
- CLI `stderr` never echoes a token or a `--token-file` path's contents; binary `Debug`/errors do not leak content beyond the local-operator context.

### 3.9 Plugin-side binary location (ADR 034152 §3, pending human confirmation)

Not testable from the Rust binary. Once integration-dev wires the launcher: only a human-configured absolute path outside any Project checkout/Workspace is started; `lstat` rejects a symlink, another owner, group/other-writable file or parent; an optional pinned SHA-256 mismatch refuses. Until the human confirms the rule, record it as pending and do not mark it Passed.

## 4. Test levels and evidence

- **Unit (kernel crates):** token hashing/epoch, CLI parser, home/path/socket-name derivation, discovery encoding, config parsing, migration, response-size accounting. Deterministic, injected clock/random, no sleep.
- **In-process integration:** lock/status, principal commands through the store, migration-under-lock, logging redaction, start-up refusal matrix, shutdown state machine with a manual clock where possible, response truncation at the service layer.
- **Real binary (`Command`/raw Unix socket):** the transport caps, handshake deadline, cap boundaries, id parity, response-size/outbound limits, SIGTERM/SIGINT/SIGKILL, discovery lifecycle, `status`/`version`/token commands, file modes. Use `CARGO_BIN_EXE_swarm-kernel` (no new dependency); temporary homes under the OS temp dir; raw `std::os::unix::net::UnixStream` with byte-level helpers.
- **P1-9 live suite:** `SWARM_KERNEL_BIN=/absolute/path npx vitest run tests/kernel-client/e2e.test.ts` — operator/driver auth, wrong token, registration/policy/bind/send/replay/handoff/read, crash/restart with stale discovery and persistence, rotation. Verifier re-runs; integration-dev's suite is the independent client.
- **Mutation checks** for security-critical tests: remove the peer-uid check, the unauth cap, the lock inode check, the token-file `create_new`/commit order, the response-size rejection, and show the corresponding test fails; restore byte-identically.
- **Commands:** `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`, vectors with `--nocapture`, plus the real-binary test target. Host `aarch64-unknown-linux-gnu` is Tested; core/proto/server Checked on the 7 cross targets; the binary/store runtime on macOS/Windows is Unverified (no C cross compiler for bundled SQLite, no Windows named pipes).
- **Evidence file:** `kernel/docs/verification/P1-8.md` with the command/platform table, a MUST→test table, cap boundary results, response-size/truncation results, refusal/shutdown/SIGKILL matrices, log-redaction greps, mutation results, defects (BUG_REPORT first) and unverified items.

## 5. P1-3h vector and adapter

`kernel/protocol/vectors/message/send-lease-result-exceeds-max-frame.json` is added now (`applies_to: kernel`, `max_frame: 16384`, a 15,900-byte body). It encodes the §7 rule: the request fits `max_frame`, the single-item lease result does not, and `message.send` must answer `invalid_params` with nothing admitted.

- Until the service carries `max_frame` and the runner has an adapter, the vector is reported as deferred, never passed: the suite is `125 total, 102 executed, 0 failed, 23 deferred`. This is a visible P1-3h gap, not a waiver.
- With P1-8, the service API takes the negotiated `max_frame` (per caller/connection), kernel-dev implements the rule, and I add the test-only runner arm (announced in the report) that builds the body, asserts the request fits and the lease result exceeds, sends, and checks `invalid_params`, zero seq and zero audit. Target: `125 total, 103 executed, 0 failed, 22 client-only deferred` on both stores.

## 6. Defect and coordination rules

- Write the tests from this plan before the implementation; when the code lands, add edge cases from the implementation, never weaken an existing test.
- A vector that contradicts SPEC goes to the Lead before any `KNOWN_DIVERGENT`; never edit a vector to match code.
- Report defects with a minimal reproduction; kernel-dev owns the fix; the verifier does not edit production code.
- Shared checkout: coordinate long builds; use `cargo check`/focused tests while iterating; never install/reload the production daemon.
- The §12 CHALLENGE (`#211`, accepted `#214`) is folded into this plan; the two ADR wording amendments (103-byte path, config in the kernel home) are pending human confirmation, and the binary-location rule remains pending the human.

## 7. Out of scope for P1-8

Windows named pipes and ACLs, macOS socket behaviour (Unverified), power-loss simulation, multi-device/network transport, the plugin's kernel-primary switch, distribution and CI. Those stay on the board or need the human.
