# Phase 3 Operator passphrase: design proposal (P3-0a)

> **Method names since H1-6.** This document uses the names of its time. The methods of the migration extension now have the prefix `paseo.` on the wire and in request files (`swarm.mode.begin` is `paseo.swarm.mode.begin`), and they need the `ext.paseo` capability: `protocol/SPEC.md` §15.12.

Status: proposal from `kernel-dev` for the Lead. It is input for SPEC §12 and ADR text and does not change the SPEC itself. No production code exists yet.

Decision being implemented: ADR 261208-201500, section "第三阶段的口令方案". Summary of that decision:

- The `swarm-kernel` CLI reads the passphrase without echo during host approval.
- Only an Argon2id hash is stored in the kernel home.
- After verification the kernel holds a short-lived operator session bound to the one approved operation.
- The audit records `token+passphrase`.
- The wire protocol stays unchanged: operators still authenticate with `auth{token}`.

Revision 2 aligns this proposal with the threat model's ATK-019 to ATK-025 (verifier #706, commit 26adfc9) and the Lead's backoff preference (#710). §7 holds the Lead's rulings. §8 maps each ATK entry to the section that addresses it.

Evidence levels in this document:

- **Measured**: observed on this host (Raspberry Pi, aarch64 Linux, 4 cores, 8 GB, with some background load).
- **Cross-checked**: `cargo check` succeeded for a target. Nothing was run on that target.
- **Proposed**: design not yet implemented.

## 1. Model in one paragraph

The approval stays a host-terminal step, as in phase 2. What changes is who checks it: the kernel, not the plugin.

1. The plugin prepares an operation and writes a request file into its private control directory. The file holds the exact kernel request, `{method, params}`, that it will send.
2. The human runs `swarm-kernel operator approve --request <file>` in a host terminal.
3. The CLI shows a summary built from the request itself, reads the passphrase without echo and verifies it against the stored Argon2id hash.
4. On success, in one store transaction, it writes a single-use **grant** (the "operator session" of the ADR) and its audit event. It then writes the plugin's phase-2 receipt file.
5. The plugin sends the unchanged request over its existing operator connection.
6. The kernel finds the matching grant by request digest and consumes it in the same transaction as the operation. It records `auth_method: "token+passphrase"`.

Nothing secret crosses plugin RPC or the socket. The plugin never holds a session secret, because the session is server-side state keyed by the request digest.

## 2. Proposed SPEC §12 text

### 2.1 Storage

New store tables, added in a schema migration (V5):

- `operator_passphrase`, one row per operator principal:
  - `principal_id`
  - `phc`: the Argon2id PHC string, about 100 bytes
  - `recovery_phc`: the Argon2id hash of the recovery code
  - `format`: the record format version, starting at `1`
  - `set_at`, `changed_at`
- The attempts, in the same row (until the task PASSPHRASE-COUNT one kernel-wide row, which the right passphrase of another operator set back):
  - `failures`: consecutive failed verifications
  - `last_attempt_at`: when it was booked, wall-clock milliseconds; the deadline follows from it
  - `booked`: the number of the last attempt; it never goes down
- `operator_grant`:
  - `grant_id`: `grt_` followed by 32 random bytes (256 bits) in hex
  - `principal_id`
  - `node_id`
  - `kernel_instance_id`
  - `kind`: `operation` or `read`
  - `method`
  - `swarm_id`
  - `operation_id`: null for `read`
  - `request_digest`: null for `read`
  - `issued_at`, `expires_at`
  - `consumed_at`: null until used

Where the hash lives (ATK-020 says "hash file"):

- The record is a row in `ledger.sqlite3`. That file is already `0600` inside the `0700` kernel home, outside any checkout.
- The format is versioned twice: by the `format` column and by the PHC string, which names the algorithm, version, parameters and salt.
- A store row gives one transaction across the hash, the backoff counter, grants and audit events. A separate file would need its own atomic-write and crash-recovery path and could drift from the audit log.
- If the verifier still prefers a separate `0600` file, the format can stay the same, as a JSON object holding `format` and `phc`.

The hash never leaves the store. No wire method or plugin RPC reads it. No command prints it, it is never logged, and it is excluded from `principal list`. Revoking or rotating the operator deletes its `operator_passphrase` row and all of its grants in the same transaction. Rotation therefore requires setting the passphrase again. That is deliberate: a rotated token means a new credential chain.

### 2.2 Commands

All commands run with or without `serve`, through store transactions, like `principal` (§12.2). The exception is `approve`, which needs a running kernel (§2.4).

| Command | Effect |
|---|---|
| `swarm-kernel operator passphrase set --id <op_id>` | Only when no passphrase exists for that operator. Reads the new passphrase twice without echo. Generates a recovery code and shows it once on the terminal, not on stdout. Writes the hash, the recovery hash and an audit event. Prints `{"principal_id", "passphrase_set": true}` |
| `swarm-kernel operator passphrase change --id <op_id>` | Reads the current passphrase, subject to backoff, then the new one twice. Replaces `phc`. Keeps the recovery code unless `--new-recovery-code` is given. Deletes all of that operator's unconsumed grants. Audited |
| `swarm-kernel operator passphrase recover --id <op_id>` | Reads the recovery code, subject to the same backoff, then a new passphrase twice. Replaces both hashes and issues a new recovery code. Deletes all of that operator's unconsumed grants. Audited as `recover` |
| `swarm-kernel operator passphrase status --id <op_id>` | Prints `{"principal_id", "passphrase_set", "failures", "set_at_ms"?, "changed_at_ms"?, "next_attempt_at_ms"?}`, using the counters of this operator. The two times are present only while a passphrase is set. Never prints a hash |
| `swarm-kernel operator approve --request <path>` | §2.4 |

Input rules:

- Passphrases and recovery codes are read only from the controlling terminal: `/dev/tty` on Unix and the console on Windows.
- They are never accepted from stdin, arguments or environment variables. Without a terminal the command fails with `no_terminal`.
- The check is a safeguard against accidental scripting, not a security boundary. A pseudo-terminal can be faked (ADR "未采用的方案").
- Passphrase length is 12 to 1024 bytes of UTF-8. It is not normalized. One trailing `\n` or `\r\n` is stripped.
- The buffer is zeroed after hashing. This is best effort: `Zeroizing<String>` if `zeroize` is approved (§3.4), otherwise a manual overwrite.
- On Linux, every command that reads a secret first marks itself non-dumpable (`prctl(PR_SET_DUMPABLE, 0)`). Same-UID ptrace attaches and `/proc/<pid>/mem` reads then fail unless the attacker has `CAP_SYS_PTRACE` (ATK-022). Making that call without our own `unsafe` needs `rustix` with its `process` feature (§4). Other platforms skip the call; this is documented as a gap.
- The command never retries automatically. One invocation is one attempt.
- The docs recommend `kernel.yama.ptrace_scope >= 2` on Linux, and OS isolation (ADR option C) as the only way to close terminal capture.

There is no token-only recovery. The operator token gives no way to reset or replace a passphrase; access to the kernel home does (see "Removing a passphrase"). No wire method or plugin RPC can do it either (ATK-024).

#### Removing a passphrase

There is no "remove passphrase" command. `principal rotate` does remove it, as a side effect: it deletes the operator's passphrase, recovery code and grants (§2.1), and replaces the token. The operator keeps its `principal_id` and its Swarms. Until it sets a passphrase again, it cannot get a grant. Methods that always need one are refused. On a never-switched `native` Swarm, the methods that need a grant only from operators with a passphrase run on the token alone, and their operations are recorded as `token` (SPEC §12.4). The audit log records the rotation and the new passphrase.

**Phase-3 evidence does not restart by itself.** The principal stays the same, so the kernel keeps trusting the baselines and windows from before the rotation. The human reviewing the evidence applies this rule:

- If the rotation replaced a lost or exposed passphrase, or the human cannot say why the operator was rotated: commit a new baseline, open a new window, and do not count earlier windows as phase-3 evidence.
- After a planned rotation where the old passphrase was never lost or exposed, earlier evidence stands.

The kernel does not enforce this rule. Anyone with access to the kernel home can rotate the operator and set a new passphrase (ruling R1). Both steps are audited, but no CLI command prints those audit events today.

To notice a rotation you did not make, look at `credential_epoch` in `principal list`, which rises by one with every rotation, and at `set_at_ms` in `operator passphrase status`, which is the time of the last `operator passphrase set`.

Rejected for now (Lead ruling #2080): enforcing the rule in the kernel by recording the credential epoch with each baseline and window and requiring a match. It would also restart evidence after every routine rotation.

Do not revoke an operator to remove its passphrase. `principal revoke` leaves every Swarm that operator registered without any operator, permanently, whether or not a switch transition is open. An operator made with `principal create` does not get those Swarms, and they cannot be downgraded, not even offline (SPEC §12.2). Revoke only when none of the operator's Swarms is needed any more. `principal revoke` prints how many Swarms it left without an operator and the first 100 of their IDs, but only after the fact: it does not ask first. `principal list` shows an operator's Swarms beforehand, under `scopes`.

#### A leaked token

SPEC §12.2 "A leaked token" has all steps, in order, and what a thief leaves behind. For an operator:

1. Rotate it with `principal rotate --leaked`. The old token stops working at once, and the credentials that it issued end.
2. Set a passphrase again with `operator passphrase set`, if the operator had one.
3. Do the same for each driver and observer under that operator whose token may also have leaked: rotate all of them first, then look at the suspended sessions of each driver with `session list` and accept those that you know with `session accept`, which takes the passphrase. Rotating the operator does not rotate them.
4. If the passphrase may have been exposed too, apply the evidence rule above.

A principal that is revoked already gets no new token. `principal revoke --leaked` ends for it what `principal rotate --leaked` would have ended (SPEC §12.2 (e)).

#### Recovery and its threat

- **Recovery code format:** 20 random bytes encoded as base32 in groups, for example `XXXX-XXXX-…`. It is shown once when the passphrase is set and stored only as an Argon2id hash.
- **Who can use it:** possession of the code plus a terminal session as the kernel-home owner.
- **Threat:** anyone who holds the code and can run the CLI as that user can set a new passphrase. The code must therefore be kept off the host, for example on paper or in a password manager.
- **Lost both the code and the passphrase:** the fallback is `principal rotate` and then `operator passphrase set`. Both are audited. That path needs nothing beyond OS access to the kernel home, which is already the SPEC's authority model (§12, ruling R1).
- **Not proposed: an OS-level recovery** such as "root may reset". The kernel cannot tell root apart from the owner in a portable way, and same-user access is already sufficient to rotate the operator and set a new passphrase.

### 2.3 Argon2id parameters

| m (MiB) | t | p | Time per hash (measured, release build) |
|---|---|---|---|
| 19 | 2 | 1 | ~48 ms |
| 46 | 1 | 1 | ~90 ms |
| 64 | 2 | 1 | 180–237 ms |
| 64 | 3 | 1 | 280–310 ms |
| 128 | 2 | 1 | ~430 ms |
| **128** | **3** | **1** | **590–630 ms** |
| 256 | 2 | 1 | 820–925 ms |

Proposal:

- **Default parameters:** `m = 131072 KiB, t = 3, p = 1`. This takes about 0.6 s on this Pi, under the 1 s budget with headroom for load, and is above the OWASP minimum (19 MiB, t = 2).
- **Why p = 1:** without the crate's `parallel` feature, lanes run sequentially. p > 1 would only add time.
- **Raising later:** the parameters are stored in the PHC string. A future release can raise them and rehash on the next successful verification. A stored hash with parameters below the floor (`m ≥ 65536, t ≥ 2`) is rejected as corrupt, so a weakened row written by someone else is not accepted silently.
- **Salt:** 16 bytes from `getrandom`.
- **Verification:** constant-time comparison, which the crate provides.
- **Deterministic format test:** a unit test hashes a fixed passphrase with a fixed salt and the default parameters, and compares the result with a pinned PHC string. A test-only constructor injects the salt; production always uses `getrandom`. If the verifier wants this as a conformance vector, it would live under `protocol/vectors/operator/`.
- **Memory:** 128 MiB per verification. Verification happens only in the CLI process, never in `serve`, so the kernel's memory footprint is unchanged.

### 2.4 Approval and grants (the operator session)

```text
swarm-kernel [--home H] operator approve --request <path> [--receipt <path>] [--ttl-seconds N]
```

Steps:

1. **Read the request file.** Read it without following a symlink. It must be owner-only and at most 64 KiB of I-JSON:
   - `format: 1`
   - `operator` (`op_…`)
   - `kind`: `operation` or `read`
   - `method`
   - `params`, which must contain `operation_id` when the kind is `operation`
   - `receipt`: the phase-2 receipt destination, or use `--receipt`

   Unknown members are rejected. The method must be in the gated list (§2.5) and match the kind.
2. **Check the kernel.** It must be running: use the `status` logic and discovery. Record its `node_id` and `kernel_instance_id`. If no kernel is running, fail with `kernel_not_running`.
3. **Show a summary.** Print it to the terminal: operator, method, swarm, operation ID, revisions and candidate digest. The summary is derived from `params` by the CLI, not from any text the plugin supplies. A member that writes a request file cannot relabel what the human approves.
4. **Verify the passphrase.** Apply backoff (§2.6), read the passphrase and verify it.
5. **Commit.** In one store transaction: check the operator is not revoked and the credential epoch is unchanged, insert the grant, reset `failures`, and append the `operator.grant.issued` audit event.
6. **Write the receipt.** Write the phase-2 receipt exclusively, owner-only: `{operationId, digest, grantId}`. If the receipt cannot be written, delete the grant in a second transaction and exit non-zero. If the process crashes between the two steps, the grant expires unused.
7. **Print** `{"grant_id", "expires_at"}`.

Grant contents and rules:

- **`request_digest`:** SHA-256 over the kernel's canonical JSON of `{"method": m, "params": p}`. Canonical means object keys sorted by UTF-16 code units, no insignificant whitespace, and numbers as they appear in I-JSON integers. SPEC needs a short canonicalization clause. Implementations must not call a general JCS library for floats, because the schema has none.
- **Lifetime:** `--ttl-seconds` defaults to 300 and is capped at 900. The kernel's wall clock compares `expires_at`. Both processes are on the same host. A clock step backwards can extend a grant by the size of the step, which is accepted and documented.
- **Single use (revised for ATK-023):** an `operation` grant is consumed in its own committed transaction before the operation runs. It stays consumed whatever the operation's outcome, including `invalid_params` or `conflict`. A failed operation therefore needs a fresh approval, and a held grant can never be retried later, after the state it was approved against has changed. Revision 1 rolled consumption back on failure; that is withdrawn. Retrying the same `operation_id` follows SPEC §7.1 idempotency: a replay of a committed operation returns the stored result and needs no grant.
- **Uniform deny:** a missing, mismatched, expired, already consumed or foreign-instance grant gets the same response, `forbidden` with `data.reason: "approval_required"` (ruling 3). It never says which check failed.
- **The grant ID is not a bearer secret:** nothing presents `grant_id` to the kernel. The kernel matches by `request_digest`, which binds the whole action tuple, because the params carry the Swarm, the revisions, the candidate digest and the operation ID. ATK-023 asks for a random 256-bit identifier stored hashed. The ID is 256-bit random, but it unlocks nothing, so storing it hashed adds nothing. If the verifier disagrees, the receipt can carry it and the store can keep a SHA-256 of it.
- **Read grants:** a `read` grant covers `{method set: shadow.report.*, shadow.stage.*; swarm}`, is multi-use and expires after at most 900 s. This matches the phase-2 "15 minutes after one confirmation".
- **Kernel restart:**
  - Grants carry `kernel_instance_id`, and `serve` deletes every grant from earlier instances at start, with an audit event carrying the count.
  - A restart therefore always needs fresh approval, as in phase 2, where prepared bindings live only in memory.
  - The table is persistent rather than in-memory because the CLI and `serve` are separate processes and the store is their only shared, owner-only channel. The alternative, an admin socket method for the CLI, would add a wire method that mints authority, so I do not propose it.
- **Node binding:** grants carry `node_id` and are valid only on that node.

### 2.5 Kernel enforcement

- **When gating applies (as amended by ruling 4):**
  - For a Swarm in `kernel_primary` or a later mode, and for the mode switch itself, every gated method needs a grant, whichever operator calls it. An operator without a passphrase cannot perform these operations (ATK-025).
  - For `off` and `shadow` Swarms, gating applies only to operators that have a passphrase row. Operators without one behave exactly as today, so tests, phase-2 deployments and automation are unchanged.
  - Token-only operations record `auth_method: "token"` and never count as phase-3 evidence.
- **Gated methods:** `swarm.register`, `policy.commit`, `delivery.resolve`, `shadow.window.open`, `shadow.window.close`, `shadow.window.discard`, the reads `shadow.report.*` and `shadow.stage.*`, and the future mode switch. SPEC §12.4 holds the current list. `member.terminate` with scope `remove` or `stop_all` was on it for `kernel_primary` Swarms and was removed by ADR 261212-193000 §3: the Operator token alone is enough, and the operation and its audit event record `auth_method: "token"`.
- **Check order:**
  1. Role authorization (§7).
  2. Grant lookup.
  3. Resource checks.

  Doing the lookup before resource checks means a missing grant reveals nothing about the resource.
- **No matching grant** (unexpired, unconsumed, same principal and node, current instance): the kernel answers with an error. Two options, for the Lead to choose:
  - (a) `forbidden` with `data.reason: "approval_required"`. This needs no new code but extends `forbidden` with data.
  - (b) A new error code `approval_required`, which needs a protocol minor version.

  I recommend (a): the connection stays open, and older clients still see `forbidden`.
- **Recording:** each gated commit records `auth_method` and `grant_id` on the committed row (baseline, window, policy revision), not only in the audit log. Evidence reports can then filter on it. If reports must expose this, it is a schema change for the Lead.

### 2.6 Backoff against guessing

- **Where it applies:** to every command that reads a passphrase or a recovery code (SPEC §12.4), with a count per operator in `operator_passphrase`. Each operator has another secret, so nobody gains from trying several.
- **Free attempts:** the first 3 consecutive failures have no delay.
- **Delay:** after failure n > 3, `next_attempt_at = now + min(2^(n-3) s, 60 s)`. The cap is 60 s per ruling 7. An attempt before then is refused without reading the passphrase (`backoff`, with the remaining time).
- **Uniform failure:** verification is constant-time. A wrong passphrase, a wrong recovery code, or a missing or corrupt hash row all produce the same message and the same audit event.
- **Audit:** every failure writes `operator.passphrase.failed` with the failure count.
- **No permanent lockout:** a lockout would let anyone who can run the CLI lock the human out. A process that guesses all the time still disturbs the human while it runs (SPEC §12.4 "Backoff").
- **Booked first:** after the prompt the attempt is booked as a failure and the deadline is checked again, in one transaction, before the secret is compared. The secret is compared with the hash that this transaction read, never with one that was stored later. Guesses at the same time, a killed process and one that was paused gain nothing.
- **Reset:** a right secret takes back its own attempt and the earlier ones, not a later one.

What backoff does **not** protect against: a same-user, unsandboxed process can read `ledger.sqlite3` and guess offline. At about 0.6 s per guess on one Pi core, that is roughly 6–7 guesses per second using all 4 cores. That rules out short or common passphrases, hence the 12-byte minimum; I suggest the docs recommend four or more random words. The same process could also insert grant rows directly. Both are R1, as stated in the ADR. The passphrase raises the bar for sandboxed members that cannot read the kernel home or the terminal, and it makes every approval attributable.

### 2.7 Audit events

All events record identifiers, never passphrases, recovery codes, hashes or salts.

| Event | Fields |
|---|---|
| `operator.passphrase.set` / `.changed` / `.recovered` | `principal_id`, time, `recovery_code_rotated` |
| `operator.passphrase.failed` | `principal_id`, time, `command` (`approve`/`change`/`recover`), `failures` |
| `operator.grant.issued` | `grant_id`, `principal_id`, `node_id`, `kind`, `method`, `swarm_id`, `operation_id`, `request_digest`, `expires_at` |
| `operator.grant.consumed` | `grant_id`, `request_id`, outcome |
| `operator.grant.purged` | `kernel_instance_id` of the new start, count |
| Existing gated operation events | gain `auth_method` (`token` / `token+passphrase`) and `grant_id` |

### 2.8 Plugin hand-off (no secret over RPC)

- **Request file:** the plugin writes it (the new part) and shows the human the command `swarm-kernel operator approve --request <file>`. It adds to the phase-2 `printf` receipt command and does not replace it: that command guards local steps that the kernel never sees, such as Apply itself.
- **Receipt:** the CLI writes it with the same `{operationId, digest}` plus `grantId`. The plugin's spent-record logic is unchanged.
- **Sending:** the plugin then sends exactly the `{method, params}` from the request file on its operator connection. It does not need `grantId` on the wire; that field is only for its own log and UI.
- **Detecting a bad receipt:** a forged receipt without a grant now fails at the kernel with `approval_required`, instead of being trusted by the plugin. That is the phase-3 improvement over phase 2.
- **Integration work** (`integration-dev`): write the request file with the exact params, keep `operation_id` stable between approval and send, and map `approval_required` to a re-approval prompt.

**Open, for after D2-6: one command when the Operator has a passphrase.** A new baseline takes three commands today: the `printf` receipt, then one approval each for `policy.commit` and `shadow.window.open`. One command would have to change three things. The plugin would write both kernel requests before Apply, so every value in them must be known by then, including the new policy revision and `observed_from`. One `operator approve` would cover both files with one passphrase entry and two grants. Its receipt would also start the local steps, which needs a rule for them, because that receipt proves nothing without a grant.

## 3. `argon2` crate evaluation

### 3.1 Identity

- `argon2` 0.6.0, RustCrypto, MIT OR Apache-2.0.
- `rust-version = 1.85`, below our pinned 1.100.1. Pure Rust with no build script that compiles native code.

### 3.2 Features

- Defaults are `alloc`, `getrandom` and `password-hash`.
- Proposed configuration: `default-features = false, features = ["alloc", "password-hash"]`. We generate salts with the `getrandom` 0.4 we already lock.
- Do not enable:
  - `parallel` (rayon, plus threads inside the CLI)
  - `rand_core`
  - `kdf`
  - `std`, which is not needed
- `zeroize` is optional (§3.4).

### 3.3 Lockfile delta

Measured in a scratch crate using the proposed features:

- New crates:
  - `argon2` 0.6.0
  - `password-hash` 0.6.1
  - `phc` 0.6.1
  - `blake2` 0.11.0
  - `base64ct` 1.8.3

  All are MIT OR Apache-2.0 with `rust-version` 1.85.
- Already locked at the same versions: `block-buffer`, `cfg-if`, `cmov`, `cpufeatures`, `crypto-common`, `ctutils`, `digest`, `getrandom`, `hybrid-array`, `libc`, `r-efi`, `typenum`.
- `cargo deny` licence policy: nothing new beyond MIT/Apache-2.0.

### 3.4 `unsafe` inside the crate

- Argon2 has internal `unsafe`:
  - `block.rs`: aligned `alloc_zeroed` and slice views.
  - `lib.rs`: the AVX2 compression path on x86_64, behind runtime feature detection.
  - `memory.rs`: `SegmentView` and an `unsafe impl Send`, always compiled.
- These are audited RustCrypto internals. Our crates keep `#![forbid(unsafe_code)]`, which a dependency does not affect.
- `zeroize` (RustCrypto, Apache-2.0 OR MIT, already widely depended on) would be one more small crate. It is optional, and I will list it separately if the Lead wants buffer zeroing done by the type system.

### 3.5 Cross-checks

`cargo check` of the scratch crate succeeded on all 7 targets (Cross-checked):

- `aarch64-apple-darwin`
- `aarch64-pc-windows-msvc`
- `aarch64-unknown-linux-musl`
- `x86_64-apple-darwin`
- `x86_64-pc-windows-msvc`
- `x86_64-unknown-linux-gnu`
- `x86_64-unknown-linux-musl`

Hashing was run only on `aarch64-unknown-linux-gnu` (Measured).

### 3.6 Placement

Only the `swarm-kernel` binary crate (`crates/kernel`) depends on `argon2`. `serve` never verifies passphrases, so the core, proto, server and transport crates stay free of it.

## 4. No-echo terminal input needs one more decision

The ADR requires reading without echo. The standard library cannot do this portably, so one of these needs the Lead's approval:

| Option | Licence / MSRV | Platforms | Notes |
|---|---|---|---|
| **`rpassword` 7.5.5** (recommended) | Apache-2.0, 1.85 | Unix + Windows; cross-checked on darwin, windows and musl | Deps `rtoolbox` 0.0.6 (Apache-2.0), `libc` and `windows-sys` 0.61.2, the last two already locked. Internal `unsafe` is FFI for termios and the console (about 20 sites, plus about 15 in `rtoolbox`). Widely used and small |
| `rustix` termios | Apache-2.0 / MIT | Unix only | Not in our lock. Windows would need a separate `windows-sys` console path written by us, which means more of our own code, all of it safe calls |
| `stty -echo` subprocess | none | Unix only | No dependency, but restoring echo on signals is fragile, and there is no Windows equivalent |

Licence note: `rpassword` and `rtoolbox` are Apache-2.0 only, not dual-licensed. That is compatible with our MIT/Apache tree, but the human may want to see it, since it adds a crate that is Apache-only.

### 4.1 Lock delta for ruling 2 (`rustix` + `zeroize`)

Measured in a scratch crate with this configuration:

```toml
[dependencies]
zeroize = { version = "1", default-features = false, features = ["alloc"] }

[target.'cfg(unix)'.dependencies]
rustix = { version = "1", default-features = false, features = ["std", "termios", "process"] }
```

Crates new to `kernel/Cargo.lock`:

| Crate | Licence | MSRV |
|---|---|---|
| `rustix` 1.1.6 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | 1.65 |
| `linux-raw-sys` 0.12.1 (Linux only) | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | 1.63 |
| `zeroize` 1.9.2 | Apache-2.0 OR MIT | 1.85 |

- `zeroize` with only `alloc` has no dependencies. It therefore meets ruling 2's condition, and `Zeroizing<String>` is available.
- `rustix` brings `bitflags` 2.13.2, `errno` 0.3.15, `libc` and `windows-sys`, all already locked at the same versions.
- `cargo check` passed with no errors or warnings on all 8 targets: the 7 in the cross-check list plus `aarch64-unknown-linux-gnu`. Windows compiles without `rustix`, so the passphrase commands there fail closed.
- `process` gives the safe `set_dumpable_behavior` (`PR_SET_DUMPABLE`) on Linux for ATK-022, so no FFI of our own is needed.
- `rustix` contains a large amount of internal `unsafe`, as expected for a syscall layer (raw syscalls on Linux, `libc` elsewhere). It is maintained by the Bytecode Alliance and used by `std`-adjacent crates such as `tempfile`. Our crates keep `#![forbid(unsafe_code)]`.
- Optional: enabling `argon2`'s `zeroize` feature would also zero argon2's internal memory blocks after hashing. It adds no crate beyond `zeroize` itself. This changes the approved `argon2` feature set, so it is the Lead's call.

Echo handling (as implemented, Lead ruling #1067 item 4): the reader turns `ECHO`, `ICANON` and `ISIG` off with `tcsetattr` on `/dev/tty` and reads bytes itself. Ctrl-C (0x03) and Ctrl-D arrive as input and cancel; there is no signal handler. A drop guard restores the saved attributes on every exit path, including cancel and errors. A kill by SIGKILL, or a SIGTERM/SIGHUP sent by another process while the prompt is open, can leave echo off; `stty sane` recovers the terminal, as documented in `crates/kernel/src/terminal.rs`.

## 5. Multi-device implications

- **Node-local credential:** the passphrase hash, recovery hash and grants live in the node's own store and are verified only by that node's CLI and kernel. Grants carry `node_id`. Nothing about the passphrase is replicated or sent over any transport.
- **Several devices:** with agents on device A and device B, and the Project on A, B or C, each node's kernel gates its own operator operations with its own operator principal and passphrase. An operation that touches swarm state owned by another node goes through that node's kernel and that node's approval. A remote approval protocol, such as a signed approval from device A accepted on device B, is a future multi-device design and is not reserved here beyond keeping `auth_method` an open enum.
- **Reserved values:** `auth_method` values are `token` and `token+passphrase`. A device-key or hardware-key method can be added later without changing what grants mean.

## 6. Decisions requested from the Lead

1. Approve the `argon2` 0.6 feature set in §3.2. The Lead already approved the crate itself.
2. Approve one no-echo option from §4. I recommend `rpassword` 7.5.5. Optionally approve `zeroize`.
3. Choose the error shape for a missing grant: `forbidden` + `data.reason` (recommended) or a new `approval_required` code.
4. Confirm the gated-method list (§2.5) and that gating applies only to operators that have a passphrase.
5. Decide whether evidence reports expose `auth_method` per baseline, which is a schema change.
6. Accept the grant table plus purge at start (§2.4) instead of an admin socket method.

## 7. Lead rulings (2026-12-09)

1. **argon2:** approved as evaluated: `argon2` 0.6 with `default-features = false`, features `alloc` and `password-hash`, salt from the existing `getrandom`, dependency limited to `crates/kernel`. The parameters above (m = 128 MiB, t = 3, p = 1; floor m ≥ 64 MiB, t ≥ 2) are accepted.
2. **No-echo reader:** use `rustix` with its `termios` feature (licence options include MIT, safe API) rather than the Apache-2.0-only `rpassword`, so the program adds no licence that differs from its own. Passphrase entry is Unix-only; on other platforms the passphrase commands fail closed with a clear reason (phase 3 is Linux-first, and the Windows `named_pipe` transport is still reserved). Use `zeroize` only if it adds no further dependencies; otherwise overwrite the buffers by hand. Report the final lock delta before adding anything.
3. **Missing grant:** option (a), `forbidden` with `data.reason: "approval_required"`.
4. **When gating applies:** an amendment to §2.5. For a Swarm in `kernel_primary` or a later mode, and for the mode switch itself, every gated method needs a grant whatever operator calls it. An operator without a passphrase cannot perform those operations at all. For `off` and `shadow` Swarms, gating applies only to operators that have a passphrase, as proposed. Otherwise a same-user process could create a fresh operator without a passphrase and bypass the gate. The gated list in §2.5 is confirmed, and the mode switch is added when it is specified.
5. **Reports:** yes. Window records and the phase-3 evidence views expose the baseline's `auth_method` (additive, in the phase-3 protocol revision).
6. **Grants:** accepted: a store table, purged at `serve` start, with no admin socket method.
7. **Backoff cap:** 60 s, not 900 s. Online guessing by a process that can run the CLI is already R1, so a long cap mainly delays the human. Keep the 3 free attempts, the doubling, the audit of every failure and no permanent lockout.
8. **Recovery code:** accepted as proposed; the docs tell the human to keep it off the host.

The SPEC §12 text and the phase-3 ADR are drafted from this proposal and these rulings.

## 8. Threat-model mapping (ATK-019 to ATK-025)

| Entry | Where this proposal addresses it | Remaining under R1 |
|---|---|---|
| ATK-019 passphrase bypass | §8.1 (pinned binary) | An owner-writable binary or launch path |
| ATK-020 offline brute force | §2.1 (store row, `0600` in `0700` home, never on the wire), §2.3 (parameters, floor, deterministic format test), 12-byte minimum | A same-UID reader of `ledger.sqlite3` guessing a weak passphrase |
| ATK-021 online guessing | §2.6 (a counter per operator, 3 free attempts, doubling to 60 s, constant-time, uniform failure, every failure audited, no lockout); one attempt per invocation | A same-UID process driving the CLI |
| ATK-022 terminal capture | §2.2 input rules (TTY only, echo off, never argv/env/stdin, zeroize, non-dumpable on Linux, Yama guidance) | Keyloggers, a ptrace-capable parent, a replaced CLI |
| ATK-023 session replay | §2.4 (digest binds the whole action, single use consumed before execution, ≤900 s, instance and node binding, uniform deny) | A captured live grant for the one approved action |
| ATK-024 recovery abuse | §2.2 (terminal-only, old passphrase or recovery code, same backoff, audited, no token-only or RPC path; otherwise only an audited `principal rotate` and a new passphrase) | A same-UID holder of the recovery code, or a same-UID process that rotates the operator |
| ATK-025 token-only evidence | §2.5 (ruling 4: `kernel_primary` and the mode switch always need a grant), §2.7 (`auth_method` on every gated event), ruling 5 (reports expose it) | A replaced binary or store forging the method |

### 8.1 Pinned binary (ATK-019)

- **Launch path:** the plugin launches `swarm-kernel` only from a path outside the Project checkout and outside any directory a member session can write. The phase-2 procedure already follows this pattern: build from a `git archive` into a `0700` directory, then `install -m 0700`.
- **Pinned hash:** the plugin records the binary's SHA-256 when the human approves the kernel configuration. It refuses to start a binary whose hash differs. That check is integration-dev's to implement.
- **Same pin for the CLI:** the approval command the plugin shows the human uses the same absolute path. The human can compare the hash shown in the UI with `sha256sum` on the terminal.
- **Residual:** a same-UID process that can write that directory can still replace the binary, and the pin check only moves the race. This is the ATK-019 residual under R1; OS isolation is the only fix.

## 9. Lead rulings on revision 2 (2026-12-09)

- **Dependency delta approved exactly as measured:** `rustix` 1.1.6 as a `cfg(unix)` dependency with `default-features = false` and features `std`, `termios` and `process`; `linux-raw-sys` 0.12.1 (Linux, through rustix); `zeroize` 1.9.2 with `default-features = false` and `alloc`. The crates' own code may contain `unsafe`; ours keeps `forbid(unsafe_code)`. No other additions without a new approval.
- **argon2 `zeroize` feature:** enabled, because it adds no crate beyond the approved `zeroize`.
- **Kernel-wide backoff counter:** accepted. Replaced by one per operator (PASSPHRASE-COUNT, Lead #1487).
- **Grant consumed in its own transaction before the operation, and kept consumed on failure:** accepted. A failed operation needs a new approval.
- **Hashing `grant_id`:** not required, because the ID is never presented or used for matching. Matching is by request digest.
