# P3-20 option E: `swarm adopt`

Status: approved by the Lead with changes (#2624), which are included below. The code and SPEC change follow as their own patch after P3-21.
Basis: ADR `.forge/adr/261212-104500-*.md` §2, the design in #2069 §3, SPEC §12.2 to §12.5 and §14.9 at d92b4dc.

## Summary

- `swarm-kernel swarm adopt` gives a Swarm that has no live operator to another live operator. The kernel must be stopped, and the adopter enters their passphrase at the terminal.
- It is one interactive command. It shows the current state, asks for the passphrase, and commits only if the store still has the state it showed.
- One transaction grants the scope, aborts an open switch and writes the audit events. The authority and all revisions stay the same.
- No request file, receipt, `operation_id`, store migration, wire method or new crate. `operation.lookup` is unchanged.

## 1. SPEC §12.2 and §12.3

§12.3, new row:

| Command | Effect |
|---|---|
| `swarm-kernel swarm adopt --operator <op_id> --swarm <swarm_id>` | 0.3. Gives a Swarm without a live operator to this operator (§12.6). Needs the kernel stopped. Prints the adoption record |

It is Unix-only, as `swarm downgrade`. §12.4 adds it to the commands that the backoff applies to.

§12.2, "Revoking an operator orphans its Swarms", no longer says "no command or method gives it to another operator" and "permanently". New text:

> After `principal revoke`, every Swarm that operator had in its scopes has no operator. Until another operator adopts it offline (§12.6), nothing can change its policy, switch it, close an open transition or downgrade it.

§12.2, new invariant:

> **At any time at most one live operator has a Swarm in its scopes.** An operator gets a Swarm only by registering it as new (§7.1) or by adopting it when no live operator has it (§12.6).

### Why the invariant holds

Checked in the code at d92b4dc. Three statements in production code add a scope:

| Place | Who gets the Swarm |
|---|---|
| `register_swarm` (`store/src/lib.rs:1280`) | The registering operator and its live Drivers and Observers, only if this transaction inserted the Swarm as new |
| `create_principal` (`store/src/lib.rs:1755`) | A new Driver or Observer, from its live operator. A new operator gets nothing |
| `swarm adopt` (new) | The adopter and its live Drivers and Observers, only after the check that no live operator has the Swarm |

`swarm.register` on an existing key outside the caller's scopes answers `not_found`, and rotation keeps the same principal. The only other writer is `seed_scope`, which exists for test fixtures only.

**What follows for the plugin.** Adoption needs `serve` stopped and the earlier operator revoked. So when an operator that did not begin a transition can read the Swarm, the process that could have committed the earlier operator's requests is gone, and the restarted kernel refuses that operator.

## 2. New SPEC §12.6 "Offline adoption"

> ADR 261212-104500 §2. For a Swarm whose operator is revoked. A lost token or passphrase is not a reason to adopt: rotate the operator instead (§12.2).
>
> The command:
>
> 1. Takes the instance lock (§12.1) and keeps it until it exits. If `serve` holds it, the command fails with `kernel_running`.
> 2. Reads the current state and runs every check of step 4. A run that cannot succeed therefore costs no passphrase attempt. If the named operator already has the Swarm, the command says so, changes nothing and exits 0 without asking for a passphrase.
> 3. Shows on the terminal: the Swarm and its team title, the adopter and the earlier operator if known, the authority, `mode_revision`, `policy_revision`, `lineage_revision`, `placement_revision` and `driver_epoch`, the open transition that will be aborted, and the Drivers and Observers that will get the Swarm. It then applies the backoff and verifies the adopter's passphrase against the store. A wrong passphrase writes `operator.passphrase.failed` with `command: "swarm adopt"`.
> 4. In one store transaction:
>    - checks the adopter: not revoked, and its credential epoch unchanged since the passphrase was read;
>    - checks that no live operator has the Swarm in its scopes;
>    - compares the authority, the revisions, `driver_epoch` and the open transition (or its absence) with the values it showed;
>    - adds the Swarm to the scopes of the adopter and of every live Driver and Observer created under it, as `swarm.register` does (§12.2);
>    - closes an open transition, `fencing_in` or `draining_out`, as `aborted` with reason `operator_adopted`, audited as `swarm.mode.abort`. The effect is that of `swarm.mode.abort` (§14.9): the authority stays, and a `draining_out` Swarm admits again once a Driver attaches;
>    - resets the passphrase attempt counter and writes the audit event `swarm.adopted`.
> 5. Prints the adoption record.
>
> It changes no authority, revision, `driver_epoch`, policy, lineage, session, delivery, intent or registration, and no revoked principal. It writes no grant row and no operation record.
>
> **After a crash or a lost reply,** the state is the answer: run the same command again. Either nothing was committed and it asks again, or the operator already has the Swarm.
>
> **Sessions.** Sessions stay bound to the Driver that bound them (§7.1). When that Driver was revoked with its operator, no other Driver can attest or lease for them. On a `native` Swarm the new Driver binds again. On a `kernel` Swarm, a member becomes reachable again only through a lifecycle intent that the new Driver completes, or through a downgrade (§12.5) and a new switch, whose commit imports the sessions.

The `principal` commands need no lock, so another terminal can still revoke or rotate the adopter while the passphrase prompt is open. Step 4 checks this again.

### Adoption record

Printed once on stdout (`authority.json` `adopt_record`, not a wire result):

```json
{"format": 1, "adopted": true, "swarm_id": "sw_…", "operator": "op_…",
 "previous_operator": "op_…", "granted": ["drv_…", "obs_…"],
 "authority": "kernel", "mode_revision": 3, "policy_revision": 7,
 "lineage_revision": 4, "placement_revision": 1, "driver_epoch": 9,
 "closed_transition": {"transition_id": "trn_…", "to": "native",
                       "phase": "draining_out", "operation_id": "…"},
 "adopted_at_ms": 1765500000000}
```

- `closed_transition` is present only if a transition was open. Its `operation_id` is the one of the begin.
- When the operator already has the Swarm, the record has `adopted: false` and the current state, without `previous_operator`, `granted`, `closed_transition` and `adopted_at_ms`.
- The audit event `swarm.adopted` keeps the same facts, plus `offline: true` and `auth_method: "token+passphrase"`.
- If stdout cannot be written after the commit, the adoption stands. The command says so on stderr and exits 0, as `principal revoke`.

**`previous_operator`** is the operator in the last `swarm.adopted` audit event of the Swarm, otherwise the principal of the stored `swarm.register` operation that created it. The kernel deletes neither today. It is information only and never part of a check. If neither can be read, the record and the event leave it out.

### Refusals

Checked in this order. Every refusal exits non-zero.

| Case | Answer |
|---|---|
| `serve` is running | `kernel_running` |
| Adopter unknown or revoked, or rotated since the passphrase was read | `forbidden` |
| Unknown Swarm | `not_found` |
| Another live operator has the Swarm | `conflict` / `operator_live` (new reason) |
| Adopter has no passphrase, wrong passphrase, backoff, no terminal | As in §12.5 |
| The store no longer has the state that was shown | `conflict` / `revision_mismatch` |
| Damaged store | `corrupt_store`, at any step |

A refusal changes nothing, except that a wrong passphrase writes its audit event and counts for the backoff.

## 3. SPEC §14.9, closing rule

The sentence "Only the operator that began a transition may settle, commit or abort it" gets this addition:

> The offline commands are the only exceptions: `swarm downgrade` closes an open `draining_out` transition (§12.5), and `swarm adopt` closes an open transition in either phase when no live operator has the Swarm (§12.6). Both close it as `aborted`, never as committed.

"Recovery" keeps its rule that the kernel never ends a transition on its own: both commands are human decisions with a passphrase.

An adopter never continues the old transition. Its manifest, barrier evidence and grant belong to the earlier operator's approval, so the adopter begins a new one through the normal gated path.

## 4. What the plugin relies on

For integration-dev; not part of the kernel change. Today every step after `requested` requires the operator that began (`server/primary/transition.ts`, `fence-store.ts` `foreign_operator`), so a fence from before the adoption stays closed.

1. The plugin connects as the current operator and reads `swarm.mode.get`. A successful read by an operator that is not the one in the fence proves the adoption (§1, invariant).
2. Then it decides from the record:

| `swarm.mode.get` | Meaning |
|---|---|
| No open transition, `authority` and `mode_revision` as saved at begin | The old begin was aborted or never arrived. The plugin may finish its local cancel and bind the fence to the current operator |
| The last committed transition has the begin's `operation_id` | The old switch had committed before the adoption. The plugin reconciles that commit |
| An open transition | The current operator began it. It is not the plugin's old one |
| Anything else | Admission stays closed |

This also works after several adoptions. The plugin needs a new Driver and Observer under the current operator. `worker_generation` must still be at least the kernel's stored value, so the host keeps its counter. An open Shadow window still names the revoked Observer; opening a new window closes it (§13.3).

## 5. Recovery in practice

For the docs:

1. Stop `serve`.
2. `principal create --kind operator`, then `operator passphrase set`.
3. `principal create --kind driver --operator …`, and the same for an observer.
4. `swarm adopt`.
5. For a `kernel` Swarm: `swarm downgrade` while the kernel is still stopped. The adoption record shows the revisions its request needs.
6. Start `serve`, let the plugin finish the hand-back, and switch again when wanted.

The sessions are not moved to another Driver, because the kernel cannot check that it really holds those native sessions.

## 6. Threat entry ATK-044

Draft for the verifier, who owns the catalogue:

> #### `ATK-044`: Taking over a Swarm with `swarm adopt`
> - **Risk**: High.
> - **Attacker Model(s)**: `A1`, `A3` (runs the CLI), `A4` (plugin invoking the CLI), operator error.
> - **Affected Asset(s)**: Policy authority, operator credentials, audit trail.
> - **Description**: An attacker uses the adoption to take a Swarm from a working operator, to gain it with a token alone, or to abort or complete a switch that another human approved.
> - **Preconditions**: Adoption is allowed while a live operator has the Swarm; a wire method or plugin RPC can adopt; the passphrase or the state comparison is skipped; the audit omits one of the two operators.
> - **Impact**: Unapproved change of who controls policy, switch and downgrade; a switch aborted without a trace; two live operators for one Swarm, which breaks the plugin's recovery rule.
> - **Proposed Mitigation / Residual**: The kernel is stopped and the instance lock is held from the first read to the exit. The adopter enters the passphrase at the terminal, with the shared backoff. Adoption is refused while any live operator has the Swarm, checked again in the transaction. The transaction compares authority, revisions, `driver_epoch` and transition with what the human saw. The transition is only ever aborted, never committed or continued. The authority is unchanged. The audit names both operators when the earlier one is known. Residual (`R1`): a same-user process that can write the kernel home could already create or rotate an operator. The passphrase proves that the adopter is present, not that the earlier operator agrees. A same-user attacker can also revoke the operator first and then adopt; both steps are audited.
> - **Conformance Vector Testable**: **Partly** (CLI tests; on the wire, no method `swarm.adopt` exists and `operator approve` refuses it).
> - **Closing Evidence**: Refused with a live operator, also one that adopted the Swarm before this command took the lock; refused for a wrong passphrase, without a terminal and with a running kernel; refused when the adopter is revoked or rotated, or any compared value changes, while the prompt is open; both transition phases aborted with the authority unchanged; a crash before and after the commit, each followed by a second run; a later revocation of the adopter reports the Swarm as orphaned again; at most one live operator per Swarm after any sequence of register, create, rotate, revoke and adopt.
> - **Multi-Device Impact**: Local to the node that holds the kernel home; no remote adoption.

Cross-references: ATK-024 (a new credential does not by itself give access to old Swarms) and ATK-036 (a second way to abort a switch, still with a passphrase).

## Decisions (Lead, #2624)

1. One interactive command; no `--prepare` and no request file.
2. No `operation_id`, stored operation or receipt; `operation.lookup` is unchanged.
3. The invariant of §1 is stated in the SPEC and tested. The plugin relies on it.
4. The new reason `operator_live`.
5. Sessions stay with the revoked Driver; the docs recommend adopt, downgrade, switch.
