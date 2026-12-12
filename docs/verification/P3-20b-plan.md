# P3-20b verification plan — revocation inventory, credential epochs and passphrase times

Status: **verified Passed** at the HANDOFF #2111 scope on the frozen candidate
at `/tmp/p320b` (`fe02418` plus the 16 files in `/tmp/p320b-sha256.txt`) on
2026-12-11; see §4. Item 10 (the in-transaction `swarm.register` check) is
approved (Lead #2118, rulings #2091/#2093), and the candidate passed
kernel-dev's gate (21/21, 471 passed / 0 failed / 2 ignored) and the verifier's
independent gate (same counts). It is the verifier's case list for P3-20b,
derived from kernel-dev's output shapes and acceptance list (#2090) and the
Lead's ruling #2099, not an implementation. No crate, wire schema, migration,
dependency or vector directive changes.

## 0. Output contract

Additive only; existing members keep their names and meaning.

- `principal revoke --id <id>` prints
  `{principal_id, revoked: true, orphaned_swarm_count, orphaned_swarms}`.
  The count is complete; the list holds the first 100 IDs in ID order. Both
  fields are always present, including `0` and `[]`.
- `principal list` entries additionally carry `credential_epoch`, starting at 1
  and rising by one on each rotation and on the revocation.
- `operator passphrase status --id <op_id>` additionally carries `set_at_ms`
  and `changed_at_ms`, present only while a passphrase is set.
- `swarm.register` re-checks the registering operator in its own transaction:
  a revoked or missing operator is `unauthenticated` and writes nothing; a
  rotation between the credential check and the transaction does not refuse it.

## 1. Cases

### 1.1 Revoke inventory (acceptance 1–4)

1. **Zero, one, many.** Revoke an operator with no Swarms -> `0` and `[]`; with
   one Swarm -> `1` and that ID; with 101 -> count `101` and exactly the first
   100 IDs. Assert ID order bytewise/lexicographic and the documented cap
   (100; pin the constant). Both fields are present in every case.
2. **Drivers and observers.** Revoking a driver or observer -> `0` and `[]`,
   even though it shares the operator's scopes; the operator's own Swarms are
   not orphaned. Revoking an operator still revokes its drivers and observers
   (existing rule), and their epochs rise.
3. **Second revoke.** Revoking the same principal again -> `0` and `[]`,
   succeeds, and changes nothing: the same epoch, no new grants deleted, no new
   audit event, no state change.
4. **Shared Swarm.** A Swarm that another live operator also has in scope is
   not listed when the first operator is revoked; it is listed when the last
   live operator is revoked. Only a test fixture can create this state today.
   A Swarm inside both an operator's and its driver's scopes is not orphaned by
   revoking the driver.

### 1.2 Atomicity, prompts and output failure (acceptance 5–6)

5. **No prompt and unwritable output.** `principal revoke` exits 0 with no
   controlling terminal and stdin closed; it reads no passphrase, token or
   recovery code. On Linux, revoke with stdout on `/dev/full` -> exit 0 and the
   principal is revoked; the diagnostic is best-effort. Revoke with stdout
   **and** stderr on `/dev/full` -> exit 0, no panic, and the principal is still
   revoked. This changes the old exit-1 behaviour and is asserted explicitly.
   On other platforms the `/dev/full` case is unverified.
6. **One transaction.** The orphan list is read in the same transaction as the
   revocation. Inject a fault before the commit: no revocation, no epoch
   change, no grants removed and no audit event; the Swarms remain owned. After
   a successful commit, the list matches the rows the transaction saw. The
   concurrent-register race is covered by 1.6.

### 1.3 Credential epochs (acceptance 7)

- Epochs start at 1 for every new principal.
- A rotation raises the epoch by one for the rotated principal only; other
  principals keep theirs. The old token stops working; the new token works.
- A revocation raises the epoch of the revoked operator and of each driver and
  observer revoked with it; a second revoke does not raise it again.
- `principal list` shows the epoch for every entry and never a token or hash.
- A revocation of another operator leaves this operator's epoch unchanged.

### 1.4 Passphrase timestamps (acceptance 8)

- `operator passphrase set`: `set_at_ms` and `changed_at_ms` are both present,
  equal, and set from the same clock read; no backoff applies.
- `operator passphrase change` and `operator passphrase recover`: `set_at_ms`
  stays fixed, `changed_at_ms` moves forward (use an injected clock where the
  store allows, otherwise assert ordering and presence); another operator's
  times do not move.
- `principal rotate` deletes the passphrase record; status shows
  `passphrase_set: false` and no times. The next `set` starts both times again.
- Status fields are absent, not zero, before the first `set` and after a
  rotation. `failures` and `next_attempt_at_ms` keep their existing behaviour.

### 1.5 No secrets in output (acceptance 9)

Scan stdout and stderr of `principal list`, `principal revoke` and `operator
passphrase status`, including their error paths, and any token file they might
create:

- no 64-hex bearer token, no `sha256:` token hash, no `$argon2` PHC string, no
  base32 recovery code, no salt;
- `principal revoke` and `operator passphrase status` create no token file;
- a failed revoke (unknown or already missing principal) prints no secret;
- the new fields are IDs, counts, booleans and millisecond timestamps only.

### 1.6 `swarm.register` in-transaction race (acceptance 10)

- **Revoked.** Revoke the operator after the request's credential was checked
  but before the register transaction; the transaction sees the revoked row ->
  `unauthenticated`, and nothing is written: no swarm row, authority record,
  grant, audit event or operation/replay row. The connection closes as for any
  request of a revoked principal.
- **Missing.** An operator with no stored row -> `unauthenticated`, nothing
  written.
- **Rotation.** Rotate the operator in the same window; the row still exists
  and is not revoked, so the store-level register succeeds and writes. On the
  wire, a request carrying the pre-rotation credential epoch is
  `unauthenticated` by the existing epoch check, and a fresh connection with
  the new epoch succeeds. A rotation is never treated as a revocation, and the
  operator's Swarms are not orphaned.
- **Replay.** A register operation that committed before the revocation is not
  replayed to the old connection; the request is `unauthenticated`.
- **Completeness.** A register can no longer commit after the revoke
  transaction without a live operator, so the revoke list cannot miss a Swarm
  created by that race.

## 2. Cross-cutting

- Existing output members, exit codes and ordering are unchanged; only the new
  members appear. `principal create` and `principal rotate` still print the
  token exactly as before.
- The internal signature change (`PrincipalStore::revoke_principal` ->
  `Option<Revocation>`, `auth::revoke_principal` -> `Revocation`) must not
  change wire, schema or vector-runner directives; a store migration is absent.
- No new crate or npm package; no network service; no native build step.
- Determinism: injected clocks at the store layer where the exact value
  matters; no sleeps to synchronize. The passphrase commands use the existing
  disposable terminal/PTY fixture, no human and no real secret. Revoke uses no
  prompt.
- Platform: aarch64 Linux. Passphrase commands are Unix-only; the `/dev/full`
  cases are Linux-only. Other platforms stay unverified.

## 3. Commands and evidence

Run from `kernel/`: `cargo fmt --all --check`,
`cargo clippy --workspace --all-targets --locked -- -D warnings`,
`cargo test --workspace --locked`, plus focused runs for the store, server,
`operator_cli`, `e2e` and any new case. Record the platform, the toolchain
version, the exact commands, the output and the timestamps. The candidate is
frozen and hashed before the verifier runs; no Paseo daemon is used.

## 4. Verification run (2026-12-11)

Independent snapshot `/tmp/p320b-verify.9SfIEKwn/tree` = `/tmp/p320b`
(`fe02418` + the 16 files in `/tmp/p320b-sha256.txt`); 16/16 SHA-256 values
matched before and after, `git diff --check` was clean, and it held exactly the
16 modified files with no untracked file. The full gate
`/tmp/opencode/p320b-v-gate.sh` (touch every kernel source, hash check,
`fmt --check`, `clippy --workspace --all-targets --locked -- -D warnings`,
`test --workspace --locked --no-fail-fast`, release hygiene with a separate
target directory, 7-target cross clippy for core/proto and the server lib, hash
check) finished **21/21 steps exit 0** in 21 m 49 s (20:52:40–21:14:29 -07:00),
log `/tmp/opencode/p320b-v-gate.log` (SHA-256 `1f52c2af…b635105`): **471 passed
/ 0 failed / 2 ignored**, the two known ignored tests (a timing measurement and
the SIGKILL child). The compile lines name the verifier snapshot. The pinned
`kernel/target/release/swarm-kernel` stayed `66537b27…6424`; no Paseo daemon and
no other process was used.

**Negative control.** On the verifier snapshot only, the SQLite in-transaction
register check was replaced with `let _ = revoked;`:
`sqlite::swarm_register_refuses_an_operator_revoked_meanwhile` failed while
`memory::…` passed (1 passed / 1 failed, exit 101,
`/tmp/opencode/p320b-v-refutation.log`). The file was restored byte-for-byte
(16/16 hashes) and the focused test passed again, 2/2 in 13.83 s.

**Manual CLI checks** on a throwaway home with the built debug binary
(`/tmp/opencode/p320b-v-cli.log`, SHA-256 `24b65588…11dde`): epochs start at 1;
a rotation moves only that principal (1 → 2); a revocation moves the operator
and each live driver under it (both 1 → 2), while a principal already revoked
is not moved again; a second revocation leaves the epoch unchanged; revoke under
`setsid` with stdin closed and no controlling terminal exits 0 with `0` and
`[]`; stdout and stderr on `/dev/full` still exit 0 and leave the principal
revoked; an unknown principal exits 1; `principal list` and `principal revoke`
contain no token, hash or salt. The suite covers the second-revoke audit no-op,
the 101-Swarm cap and order, the shared-Swarm case, the `/dev/full` path, epochs
on rotation, the passphrase times and the register race.

**Gaps.** The revocation epoch and the live-driver cascade are manual checks,
not suite cases; another operator's passphrase times are not asserted; no
fault-injection case arms `PRINCIPAL_COMMIT` for revoke (the list is read inside
the `BEGIN IMMEDIATE` transaction); the true "credential check passed, then the
revocation commits, then replay" interleaving is the accepted #2093 limit (the
test uses no credential epoch); a rotation between the credential check and the
transaction is covered at store level only; an unparseable stored Swarm ID is
counted but not named, untested; only aarch64 Linux is Tested, and the 7 cross
targets are Checked for core/proto and the server lib only.

Verdict: **Passed at the HANDOFF #2111 scope**, no defects found.

## 5. Verdict

Passed at the declared handoff scope when every acceptance item is met, no
output leaks a token/hash/salt, revoke succeeds without writable output, the
list and revocation share one transaction, the register race is closed, and the
output is additive with no migration or wire change. A plan case without an
automated test may be verified by a run or by construction, but it stays listed
as a non-blocking gap unless the Lead waives it.
