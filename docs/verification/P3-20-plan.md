# P3-20 option E verification plan — offline `swarm adopt`

Status: **plan only** (2026-12-12), from ADR 261212-104500 §2, Lead
#2624/#2626/#2637 and `kernel/docs/phase3-swarm-adopt.md` (approved; ATK-044 is
in the threat model). One full kernel gate with P3-21/P3-27/P3-28 and the
plugin patches. Unix only; no wire method, operation or receipt. Schema
additions: `authority.json` gains `adopt_record`, `error.json` gains
`operator_live`, and `swarm.mode.get` gains optional `last_handback`.

## 0. Scope

`swarm-kernel swarm adopt --operator <op> --swarm <swarm>` gives an orphaned
Swarm to another live operator. It needs the kernel stopped, is one interactive
command (state preview, passphrase, one transaction, record), and only ever
aborts an open transition. The new invariant: at any time at most one live
operator has a Swarm in its scopes.

## 1. Lock, preview and refusals

- `kernel_running` when `serve` holds the instance lock; the command holds it
  from the first read to exit, and a concurrent `serve` start fails while it
  does.
- The pre-checks run before the passphrase: unknown/revoked/rotated adopter,
  unknown Swarm, another live operator (`conflict` / `operator_live`), no
  passphrase/backoff/no terminal, a state mismatch, a damaged store. A run that
  cannot succeed costs no passphrase attempt.
- An adopter that already has the Swarm: says so, exits 0, `adopted: false`, no
  passphrase.
- With two live operators (a damaged store, or the test-only `seed_scope`),
  nobody can adopt, not even one of the two.
- The preview names the Swarm and team title, the adopter and the earlier
  operator when known, authority and all revisions, `driver_epoch`, the open
  transition to close, and the Drivers and Observers that will get the Swarm.

## 2. The transaction

- In one transaction: the adopter is not revoked and its epoch is unchanged
  since the passphrase; no live operator has the Swarm; authority, revisions,
  `driver_epoch` and the transition match the preview; the Swarm is added to the
  adopter and every live Driver and Observer under it, as `swarm.register` does;
  an open `fencing_in` or `draining_out` becomes `aborted` /
  `operator_adopted` (effect of `swarm.mode.abort`); the attempt counter resets;
  `swarm.adopted` carries both operators when known, `offline: true` and
  `auth_method: token+passphrase`.
- No authority, revision, `driver_epoch`, policy, lineage, session, delivery,
  intent or registration changes; no grant or operation row; no revoked
  principal is revived.
- `previous_operator` is part of a check since DAMAGE-CONTAIN step 3. Nobody
  adopts a Swarm unless its last operator by the audit is the adopter or can be
  read as revoked, without any grant (SPEC §12.6).

## 3. The invariant

- At most one live operator per Swarm after any sequence of `register`,
  `create` (Driver/Observer), `rotate`, `revoke` and `adopt`:
  `swarm.register` adds only on a new insert; a natural-key hit outside the
  caller's scopes is `not_found` and adds no scope; a new operator gets nothing;
  a new Driver/Observer copies its operator; adoption checks in the transaction.
- A negative test with two live operators seeded through the test-only
  `seed_scope` shows `operator_live`; production never reaches that state.
- Revoking the earlier operator revokes its Drivers and Observers; sessions stay
  with the revoked Driver, so the plugin's recovery premise holds.

## 4. The open prompt

- After the preview and before the transaction, `principal revoke` and
  `principal rotate` need no lock. A revoked adopter, a rotated adopter, or any
  changed compared value (`driver_epoch`, authority, revisions, the transition)
  makes the transaction refuse, with nothing granted and nothing closed; a second
  run then succeeds.
- A wrong passphrase writes `operator.passphrase.failed` (`command: "swarm
  adopt"`) and counts for the shared backoff.

## 5. Crash, repeat and records

- Before the commit: a repeat asks again; after it: the operator already has the
  Swarm (`adopted: false`). A crash after the definition of the decision but
  before the end is the same state answer; nothing is replayed.
- If stdout fails after the commit, the adoption stands, the command says so on
  stderr and exits 0 (as `principal revoke`).
- The record's shape is `adopt_record`; `closed_transition` only when one was
  open; `granted` only on a new adoption; `adopted: false` omits the
  previous-operator, granted, transition and timestamp fields.

## 6. P3-28 — `last_transition` ordered by the stored `mode_revision`

`swarm.mode.get`'s `last_transition` is chosen by the stored `mode_revision`,
never by time. One case per store in which the clock steps back between two
switches: the newer revision wins, not the later timestamp.

## 7. Wire, schemas and plugin

- **Schema additions:** `authority.json` gains `adopt_record`;
  `error.json` gains `operator_live`; `swarm.mode.get` gains optional
  `last_handback {handback_id, handback_digest}`. It is present exactly when
  `authority` is `native` and `mode_revision` is above 0, chosen by
  `mode_revision` and never by time; when it is required but missing the answer
  is `corrupt_store`. Test online, offline, switched back to kernel, never
  switched, and a clock that steps back.
- No `swarm.adopt` method exists; `operator approve` refuses it;
  `operation.lookup` is unchanged. Conformance vectors: **Partly** (CLI tests),
  as ATK-044 records.
- **Recovery:** adopt, start `serve`, then an ordinary online hand-back under the
  new operator and Driver, then a new switch with the same agents. Messages
  queued to the old sessions end `expired` at the drain deadline. kernel-dev
  covers it in the testkit; integration-dev in `handback-wire`.
- `principal revoke` prints the `swarm adopt` hint on stderr only when a Swarm
  actually lost its operator; stdout stays byte-identical.
- The plugin relies on the invariant: when a non-beginning operator can read the
  Swarm, the process that could commit the earlier operator's requests is gone
  and the restarted kernel refuses that operator. Test the recovery path with an
  adopted operator (owner changed, fence closed, restart).
- Off and Shadow and activation stay as they are.

## 8. Evidence

CLI and store tests for every refusal, the transaction, the record and the
crash/repeat; the invariant sequence plus the seeded two-operator negative and
the damaged-store case; the open-prompt revoke/rotate/value-change cases; the
schemas and both `last_handback`/`last_transition` clock cases; the audit and
`auth_method`; the revoke hint; the plugin recovery test. Old code does not have
the command; the new tests fail. Wire shapes are additive; no protocol version,
no new crate.

## 9. Verdict

Passed when the command is refused in every listed case in order (including two
live operators in a damaged store), the transaction grants exactly the adopter
and its live Drivers/Observers and only aborts an open transition, the
single-live-operator invariant holds (including the seeded negative), the
open-prompt revoke/rotate/value changes refuse with nothing written, a
crash/repeat gives the same state and archives nothing twice, the record and
audit match, the schemas and both `last_handback`/`last_transition` clock cases
pass, the revoke hint keeps stdout identical, the wire has no `swarm.adopt`, and
the plugin recovery relies on the invariant safely.
