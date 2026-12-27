# The Paseo migration extension (`ext.paseo`)

This file belongs to `SPEC.md`, the core of the protocol, and holds everything that exists only to run and migrate Swarms of the Paseo plugin. A section keeps the number that it had in `SPEC.md`, and no number is used for anything else, so `§13` means this file and `§14.2` means `SPEC.md` wherever they are cited.

| Section | Content |
|---|---|
| §15.12 | What the extension is, and what a client without it sees. Read this first |
| §12.5 | Offline downgrade: `swarm downgrade`, `swarm downgrade prepare`, `swarm receipt show` and `swarm receipt consume` |
| §13 | Shadow comparison |
| §14.9 | The switch between `native` and `kernel` authority |
| §14.10 | The downgrade and the hand-back record |
| Additions | What the extension adds to rules of the core, by section |

The keywords MUST, MUST NOT, SHOULD and MAY are used as in `SPEC.md`.

### 15.12 The Paseo migration extension (`ext.paseo`)

Everything here exists to run and migrate Swarms of the Paseo plugin. The kernel implements it, and a client uses it only after the `ext.paseo` echo (§5). Methods have the prefix `paseo.`, and the schemas are in `schema/ext-paseo.json`. No core rule reads extension state, and no extension method acts on a Swarm made by `swarm.create` (`conflict` / `not_extension_swarm`).

| Part | Methods and names | Where |
|---|---|---|
| Swarms with the authority `native`, registered by the plugin | `paseo.swarm.register` makes one (`origin: registered`) with the `registration` `{project_ref, workspace_ref, team_title}`; `native_mode`; `policy.commit` and `policy.get` on such a Swarm, with the echo, with `parent_member_id` allowed only here, and gated as §12.4 says for managed `native` Swarms | §14.2 |
| The switch | `paseo.swarm.mode.*` | §14.9 |
| The hand-back and the offline downgrade | `paseo.swarm.handback.*`; `swarm downgrade`, `swarm receipt`. A commit `to: native` revokes every attachment, which is why the Swarm-level `driver_epoch` exists | §14.10, §12.5 |
| The shadow comparison, `stage-flow.md`, the role `observer` | `paseo.shadow.*` | §13 |
| The placement of a session, the publication and the Workspace of a plan | `paseo.placement.change`; the intent kinds `publish`, `workspace` and `rebind`; `publication` and `workspace` of a plan. The placement `{project_ref, workspace_ref}` is the extension's form of the core `opaque_ref`: the extension stores the pair and sets the core `placement` to its digest | §14.7, §14.8 |

**The bindings of a switch.** At commit `to: kernel`, `bindings` entries carry `{member_id, driver_id, binding}` with `binding.kind: "paseo"`. `driver_id` follows §14.9: one of begin's `drivers`, a live driver principal under the operator that began, else `invalid_params`. It need not be attached, since no attachment exists on a `native` Swarm. It owns the imported session and acts on it only once its attachment declares `paseo` (§15.4). The bindings obey §15.4 `binding_in_use`: two entries with the same `driver_id` and `(kind, handle)`, or an entry equal to the binding of a session that stays current with the same owner, get `conflict` / `binding_in_use` before any effect.

**No method writes new registration refs.** The operator CLI lists Swarms (`swarm.list`) and shows their recorded refs. The plugin keeps its binding to a `swarm_id` in its own control record and rebuilds that record from the human's choice of `swarm_id`, which needs no kernel write. If a later Paseo recovery needs the kernel to record new refs, that is a new extension method, proposed with its client.

**Without the echo** (§5): every `paseo.*` method gets `forbidden`. `policy.commit` and `policy.get` on a `native` Swarm get `conflict` / `not_kernel_authority`. Results leave out extension fields instead of failing: `swarm.list` omits a registered Swarm's `{project_ref, workspace_ref, team_title}` and `registration_revision` and keeps `authority` and `origin`. Other core results follow the rules below. Extension data in the params of a core method gets `invalid_params`, before anything is read from the ledger, so the answer does not depend on the state.

The names of the extension's methods without the prefix are unknown methods. `hello` with the role `observer` and without the echo gets `forbidden` before `auth`.

**Order of checks** for a `paseo.*` method: the method is known in this session; the role may call it, and the connection has the echo (`forbidden` for both, before the params are read, so the answer does not depend on them); the params; the Swarm is in the scopes; the Swarm was not made by `swarm.create` (`not_extension_swarm`); and then the operation replay, the passphrase grant and the method, as §12.4 and §14 order them. Where §12.4 asks for a grant before it looks for the Swarm, `approval_required` is also the answer for a Swarm outside the scopes and for one that does not exist.

**Stored names.** A ledger keeps the method name of each stored operation. Audit events keep their kinds (`swarm.registered`, `shadow.window.opened` and so on). The request digest of a grant covers the method name (§12.4).

**Extension data in core methods.** Some core methods can carry extension data in their input or result:
- `policy.commit` plans with `publication` or `workspace`;
- the intent kinds `publish`, `workspace` and `rebind` in `driver.intents`, `driver.intent_report`, `driver.reconcile` and `intent.list`;
- the placement pair `{project_ref, workspace_ref}`: `paseo_placement` of an intent and of the authority record, and `placement` in the `done` report of a `workspace` intent;
- the `swarm.list` refs.

**Names.** A core field has one type, whatever the connection declared. So a field that the extension adds to a core object, and whose name the core uses too, has the prefix `paseo_`. The other extension fields keep their names.

**The digest of a placement.** For a registered Swarm the core `placement` (§15.8) is `sha256:` and the hex SHA-256 of the canonical JSON (RFC 8785) of `{"project_ref", "workspace_ref"}`. The kernel stores the pair and computes the digest when it shows it. An intent holds the pair of its issue. When a `workspace` intent is `done`, the intents that waited for it get the new pair. The digest is not a secret: whoever knows a pair can compare it. The same pair has the same digest in every Swarm, so two Swarms at one place can be seen to be there without knowing the pair. A stored pair that cannot be read is damage of that record (§15.11), with and without the echo, and the answer does not name the field.

**Kinds of the extension's intents.** `publication` and `workspace` name a `binding_kind`, never `none` (`invalid_params`). A `rebind` has the kind of its expected session. A pull-only session (`none`, §15.4) has no native object to move, and no driver declares its kind: a `paseo.placement.change` that names one in `rebind` gets `conflict` / `kind_change_gated`, as `member.reset` does for this session, and the whole call changes nothing. Such an intent is leased only to an attachment that declared the kind, on a connection with the echo, and it is pinned like every intent (§15.8). The echo belongs to the connection, so the kernel checks it at each lease and does not store it.

They carry it only when the Swarm's `origin` is `registered` and the connection has the `ext.paseo` echo. Otherwise an input with extension data gets `invalid_params`: without the echo before anything is read, on a created Swarm after the scopes and before any other check. The params of `driver.intent_report` name no Swarm, so there the refusal for a created Swarm follows the check that the intent exists and that the caller may act on it (`not_found`). A role `session` connection never has the echo.

**What a connection without the echo sees.** The answers and events are those of a Swarm that never used the extension, except for the named exceptions below and for the changes of core records named below. In particular:
- **Fields.** `mode_revision` is absent from `as_of` and from the result of `driver.attach`. The authority record has no `native_mode`, `mode_revision`, `paseo_placement` or `transition`, and an entry of `swarm.list` no `registration`, `registration_revision`, `native_mode` or `mode_revision`. An intent has no `paseo_placement`, `project_ref` or `publication_digest`, and its `depends_on` leaves out hidden intents. `origin: restore` is shown as `apply`.
- **Hidden intents.** Intents of the kinds `publish`, `workspace` and `rebind` are hidden, and so is every intent with `origin: placement`: the `cleanup` that follows an intent of these kinds has this origin, whatever ended the intent, and no intent of the core has it. `driver.intents` never leases a hidden intent, and `intent.list` and `swarm.status` leave them out; they take no place in a page. A call that names one gets the answer for an ID that never existed: `driver.intent_report` `not_found`, `session.bind` `conflict` / `intent_stale`, `driver.reconcile` no entry. `intent.resolve` answers as for an unknown ID, to a repeat too: `approval_required` to an operator with a passphrase, with or without an approval, and `not_found` to one without. An approval for this request stays open for a connection with the echo. A hidden `cleanup` is leased only to a connection with the echo that fulfils its pin (§15.8). So when its Driver comes back without the echo, the native object stays until the Driver returns with the echo or the `cleanup` ends. Only a `pending` intent expires. A hidden `rebind` or `cleanup` that is `uncertain` holds its member until an operator connection with the echo finds it in `intent.list` and ends it with `intent.resolve`. Any client can ask for the echo; it needs no Paseo. The summary that a human reads before an approval of `session.open` or `intent.resolve` (§12.4) does name hidden intents: a local program shows it, and it has no connection that could have the echo.
- **A replaced session.** A hidden `rebind` that is done gives its member another session, and the old one is no longer current. Whoever still names it gets the answers for every replaced session, for example `revision_mismatch` from `member.reset`.
- **Hints.** `lifecycle.available` is sent only when the driver could lease an intent that it sees.
- **Stored results.** The kernel stores the whole result of an operation and filters it when it answers. So the repeat of an `operation_id` and `operation.lookup` show what the asking connection may see, whichever connection made the request. `operation.lookup` of a `paseo.*` operation is `absent`, and so is that of an `intent.resolve` of a hidden intent. The `intents` of a result (`member.terminate`, `policy.commit`) leave out the hidden ones, in the first answer too. The kernel records with the result which of it is hidden. This record is in no answer, and a result whose record cannot be read is a damaged row (§15.11), with and without the echo. A result without the record is one. `params_digest` covers the params as they were sent. A `session.bind` that completed a hidden `rebind` is the exception: its repeat and its lookup give the result to every connection. It names only sessions, and a driver that lost the reply has to learn that its session is the current one.
- **Cursors.** A cursor holds no count and no row number of hidden rows. The position of `intent.list` is the ID of the last intent of the page. When the asking connection cannot see an intent with this ID in this Swarm, because it never existed, retention deleted it, it belongs to another Swarm or it is hidden, the answer is one and the same `invalid_params`. The client then starts again at the first page; no row is skipped or repeated silently.

**What a switch or a done `rebind` changes in the core.** These are changes of core records, and every connection sees the records as they are. A switch away from `kernel` ends the open deliveries (`expired`, or `uncertain` when one may have been handed over), the sessions with their credentials, and what the kernel knew of the availability and occupancy of the members. The switch back ends each generated member that it does not import. One that it imports begins a new generation: it has the grants, the pool and the times that the switch gives it, and with a binding it is `active` (§14.9). Each member that the switch back binds has a session, also one that had none before. The begin of a switch away ends every waiting proposal, also if the switch is aborted. A done hidden `rebind` gives the kernel core work of its own: an `archive` for the old owner of the session, and a `cleanup` for a core `reset` that it replaced and that may have run. It also gives the member another session, and the credentials of the old one stop working. The new session belongs to the driver that completed the `rebind`, as a session that a switch binds belongs to the driver that the commit names. No other driver gets the member's deliveries or its `reset`, or can act for this session: a call that names it gets `not_found`, `driver.reconcile` lists it in `stale_sessions`, and `driver.occupancy` and `driver.detach` pass over it. A delivery that waited and may have been handed over to the old session becomes `uncertain` (§15.9). Whoever names a core intent that one of these changes ended gets the answers for every ended intent, for example `conflict` from `driver.intent_report`.

**Named exceptions.** In these places the history of the extension shows, because the kernel would otherwise accept work that collides, or give a value that is not true. None of them gives the kind, the ID or the number of hidden intents, in any field, text or event. All that a client may read from a reason is that something else holds this member or key or has ended the work, and from a counter that something changed. `Where` lists every method or event in whose answer the name can differ; `as_of` and `message_id` stand for these objects in any answer and event, and an answer of `operation.lookup` counts as one of the method that it names.

| Name | Where | Why it stays |
|---|---|---|
| `driver_epoch` | `as_of`, `swarm.status`, `driver.attach` | It fences attachments. A switch that takes the authority away raises it |
| `attach_epoch` | `as_of`, `swarm.status`, `driver.attach`, `driver.lease`, `driver.intents`, `intent.list` | The `driver_epoch` that an attach gave (§15.4) |
| `placement_revision` | `as_of`, `swarm.status` | It counts changes of the core `placement`, and the extension can change that too |
| `epoch` | `session.info`, `session.bind`, `driver.lease`, `driver.intents`, `driver.reconcile`, `driver.detach`, `intent.list`, `swarm.status` | A switch ends the sessions, a hidden `rebind` replaces one, and an epoch is never used twice. The same number stands in the answer to a session that authenticates. A client needs the true value to name a session |
| `replay_key` | `driver.intents`, `intent.list` | Only for the `archive` that the kernel issues itself, whose key ends with the `epoch` of the session. The key of a `cleanup` or of another intent never differs |
| `actor_epoch` | `capability.check` | The `epoch` of the session that was asked about |
| `generation` | `lineage.get`, `swarm.status`, `member.terminate`, `driver.intents`, `intent.list` | A member that a switch imports gets the next generation of its ID, and no generation is used twice |
| `lineage_revision` | `as_of`, `lineage.get`, `swarm.list`, `swarm.status`, `policy.commit`, `member.spawn`, `member.approve`, `member.terminate` | It counts changes of the generated members, and a switch ends and imports them |
| `policy_revision` | `as_of`, `swarm.list`, `swarm.status`, `lineage.get`, `member.terminate` | Every switch to `kernel` commits a policy. A client needs the true value as `expected_revision` |
| `revision` | `policy.get`, `policy.commit` | The number of `policy_revision` |
| `origin_seq` | `message_id` | A switch takes over the last message number of the host, so numbers can have gaps. No number is used twice, and a client must not take a gap for a lost message |
| `transition_in_progress` | `message.send`, `policy.commit`, `member.spawn`, `member.approve`, `member.reset`, `session.bind`, `driver.attach` | The core admits no new work while a switch is open, and no attachment while one toward `kernel` is (§14.2) |
| `member_busy` | `policy.commit` | A plan does not touch a member that has an open intent (§14.8), and a hidden `rebind` or its `cleanup` is one. An operator connection with the echo can end one that does not end by itself |
| `replay_key_in_use` | `policy.commit`, `member.spawn`, `member.approve`, `member.reset` | A `replay_key` names one native object, whichever intent uses it |
| `busy` | `policy.commit`, `member.spawn`, `member.approve`, `member.reset` | The limits of open intents (§14.7) count hidden ones, because the kernel stores and serves all of them |
| `pending` | `intent.list`, `swarm.status` | The `state` of a core intent that waits for a hidden one: for the `publish` or `workspace` of its plan, or while a `rebind` of its member or its `cleanup` runs. `driver.intents` does not lease it before that has ended, and no `depends_on` says so. The same goes for a core intent that is not leased while a switch drains (§14.9). `swarm.status` counts it as `pending` for that time, and not as `dispatching` or `uncertain` |
| `placement` | `swarm.status`, `intent.list`, `driver.intents` | The opaque `placement` of the core. For a registered Swarm it is the digest of the pair, so it shows that the Project location is another one, and not which |
| `dependency_failed` | `intent.list` | The `reason` of an intent when the hidden intent that it waited for failed or was cancelled, so that it can never run |
| `superseded` | `intent.list` | The `reason` of a core `reset` that waited for or had started on a session which a hidden `rebind` replaced, or of a core `archive` of an agent to which a hidden `rebind` bound a member |
| `switch_abandoned` | `intent.list` | The `reason` of a core intent that a switch ended |
| `downgraded` | `intent.list` | The `reason` of a core intent that an offline downgrade (§12.5) ended |
| `expired` | `intent.list` | The `reason` of an intent that waited for a hidden one until its own time was over |
| `state` | `message.list`, `message.get`, `message.state`, `swarm.status`, `member.proposals` | See above: a switch ends deliveries and proposals, and a done `rebind` can make a delivery `uncertain`. `swarm.status` counts the open deliveries |
| `stranded` | `message.list`, `message.get`, `message.state` | A delivery that became `uncertain` in this way waits for its old session, which has ended (§15.9) |
| `exposed` | `message.list`, `message.get`, `message.state` | It stands only beside some values of `state` (§15.9). So a delivery whose `state` differs for one of the reasons above can have it or lack it |
| `owner` | `swarm.status` | The driver that completed a hidden `rebind` has the member's session |
| `proposal_closed` | `member.approve`, `member.reject` | The begin of a switch ended the proposal |
| `owner_changed` | `delivery.resolve` | A delivery that may have been handed over is not given to the session that a switch or a hidden `rebind` made |
| `not_found` | `message.send`, `message.get`, `message.list`, `member.spawn`, `member.terminate`, `capability.check`, `driver.availability`, `session.credential.issue`, `session.credential.revoke`, `session.end` | The session belongs to another driver: the one that completed a hidden `rebind`, or that the commit of a switch named |
| `launch_unknown` | `member.reset` | A switch to `kernel` deletes the approved launches (§14.9), so no member has one before its next `create` or `reset` completes |
| `operation_conflict` | `intent.resolve` | The caller used this `operation_id` for a hidden intent |

A created Swarm never holds extension data.

**What the schemas say.** `error.json` has every reason with the shape of its data. `session.open` has two exact results:
- fresh: `session`, `revoked?`, and with `credential` the complete tuple `credential_id`, `token`, `expires_at_ms`, `ceiling?`;
- replay: `session`, `revoked?`, `credential_id?`, `expires_at_ms?`, `ceiling?`, `credential_withheld: true`, and never `token`.

Where the echo changes a shape, the core file refers to `ext-paseo.json` for the second one. The tests of the kernel load every schema, resolve every reference, and compare with the schemas every answer and event that the kernel gives in them, and the params of every call that succeeds.

**Effect domain of extension intents without a session.** `publish` and `workspace` intents name no session, so no session supplies their `binding_kind`. In the extension each such plan entry carries an explicit `binding_kind` (a kind other than `none`), recorded with the intent. They are leased only to an attachment that declared that kind and has the `ext.paseo` echo, and they are pinned like every intent (§15.8): the effect domain is (leasing principal, that kind). An entry without it gets `invalid_params`.

**Created Swarms never switch.** `origin: registered` is a precondition of every switch and hand-back: the `paseo.swarm.mode.*` and `paseo.swarm.handback.*` methods, and the offline `swarm downgrade` (§12.5). It is checked before the operation replay lookup, before any passphrase is asked for, and before any effect. On the wire the answer is `conflict` / `not_extension_swarm`; in the CLI it is `not_extension_swarm`, with exit status 1 and nothing written. The CLI commands (§12.3) are covered as follows:
- `swarm downgrade prepare` refuses a created Swarm before it writes a request file.
- `swarm downgrade` refuses it right after reading the request file: before the replay lookup, before it asks for the passphrase, and before any write.
- `swarm receipt consume` and `swarm receipt show` need no rule of their own: a created Swarm never gets a hand-back record, so they answer as for an unknown receipt.
- `swarm show` and `swarm adopt` stay available for created Swarms; adopting one never enables a switch. A created Swarm has no native host to return to. When its sessions are lost, recovery goes as `SPEC.md` §12.6 says.

### 12.5 Offline downgrade

| Command | Effect |
|---|---|
| `swarm-kernel swarm downgrade prepare --swarm <swarm_id> --native-mode <off\|shadow> --operation-id <op> --out <path>` | Writes the request file for `swarm downgrade` with the current revisions (§12.5). Needs the kernel stopped. Changes nothing in the ledger and asks for no passphrase. Prints a summary |
| `swarm-kernel swarm downgrade --request <path> --receipt <path>` | Offline downgrade (§12.5). Needs the kernel stopped. Prints the hand-back record (§14.10) |
| `swarm-kernel swarm receipt show --receipt-id <id>` | Prints a hand-back record (§14.10) and its consumption state without consuming it. Changes nothing (§12.5) |
| `swarm-kernel swarm receipt consume --receipt-id <id> --swarm <swarm_id> --operation-id <op> --digest <d> --consumer-operation-id <c>` | Consumes a hand-back record once per consumer operation and prints it (§12.5) |

The form of the commands is that of `SPEC.md` §12.3. `swarm downgrade` and `swarm downgrade prepare` are Unix-only and fail closed elsewhere. `swarm receipt show` and `swarm receipt consume` read no secret and work on every platform.

When the kernel cannot answer, the human stops `serve` and runs `swarm downgrade`. The kernel-home lock proves only that `serve` is stopped, not that the Driver stopped, so the plugin must already have stopped and drained its own Driver path for the Swarm before using the receipt.

**Transaction.** The command:

1. Takes the instance lock (§12.1). If `serve` holds it, it fails with `kernel_running`: an online downgrade uses `swarm.mode.begin` instead.
2. Reads the request file (as in §12.4, `kind: "operation"`, `method: "swarm.downgrade"`, params as below; `--receipt` is required and a `receipt` in the file must name the same path). It then looks up an earlier run of the same `operation_id` (below) and runs the compare-and-set of step 3 as a pre-check, so a stale request fails with `conflict` before any passphrase attempt (the revisions are readable to the home's owner anyway, R1). Only then does it show the summary, apply backoff and verify the passphrase of `operator` directly against the store. This is the offline counterpart of `operator approve`; no grant row is written, and the audit records `auth_method: "token+passphrase"` with `offline: true`. A wrong passphrase writes `operator.passphrase.failed` with `command: "swarm downgrade"`. The operator must not be revoked (an unknown or revoked operator gets `forbidden`) and must have the Swarm in its stored scopes (else `not_found`). (The token is not needed: the request is not sent over a socket, and the passphrase is the stronger credential.)
3. In one store transaction:
   - compares and swaps: the Swarm's `authority` must be `kernel`, and `mode_revision`, `policy_revision`, `lineage_revision`, `placement_revision` and `driver_epoch` must equal the request's expected values; otherwise nothing changes. A Swarm that is already `native`, including one with an open `fencing_in` transition, gets `conflict` / `already_in_mode`; a differing revision or epoch gets `conflict` / `revision_mismatch`. The operator is checked again in the same transaction: not revoked, credential epoch unchanged since the passphrase was read;
   - closes an open `draining_out` transition (an online downgrade that could not finish) as `aborted` with reason `offline_downgrade`, audited as `swarm.mode.abort`; its manifest stays as it was;
   - closes admission and leasing for the Swarm, revokes the attachment and advances `driver_epoch` (§14.2); every lease and report of the earlier epoch is invalid when `serve` restarts;
   - settles every non-terminal delivery of the Swarm by the §8 authorization-loss rule, reason `downgraded`: `queued` → `expired` (`uncertain` when `outcome_unknown`); `dispatching` → `uncertain`; `uncertain` stays. A kernel-made settlement never takes `queued` to `failed`. No delivery is handed to the native path;
   - settles every non-terminal lifecycle intent (§14.7): `pending` → `failed` `downgraded`; `dispatching` → `uncertain`; `uncertain` stays;
   - ends every open session of the Swarm and strands its bound deliveries (§14.9 "The earlier period ends");
   - closes pending spawn proposals as `superseded`;
   - ends every availability record of the Swarm (§14.15);
   - sets `authority: native` with the requested `native_mode` (`off` or `shadow`) and raises `mode_revision`;
   - writes the audit events and the **hand-back record** of §14.10 (`offline: true`), whose `handback_id` is the receipt ID. Its `deliveries` and `intents` are every item that was non-terminal at the downgrade, with that state as `before`; `settled` counts the deliveries and intents it settled; `last_origin_seq` is read in this transaction, as online. The audit event is the online commit's `swarm.mode.commit`, with `offline: true`, `auth_method: "token+passphrase"` and no `grant_id`.
4. Writes the receipt file exclusively (never following or replacing an existing path), owner-only: `{"format": 1, "receipt_id", "swarm_id", "operation_id", "handback_digest"}`. If writing fails, the command exits non-zero naming the receipt ID; the committed downgrade stands, and a re-run of the same request or `swarm receipt show` recovers it.

**Caps.** The §14.10 caps hold for the offline record by construction. The configuration refuses a per-Swarm queue limit above 4,096 (§7.1 `message.send` rule 6), and admission counts every non-terminal delivery (`queued`, `dispatching`, `uncertain`) against it, so the record holds at most 4,096 deliveries. It holds only open intents, at most 1,791, and at most 1,791 lineage records (§14.10). If a damaged store exceeds a cap, or a lineage record the hand-back carries has grants above 8,192 bytes, the command refuses with `invalid_params` giving the counts (or naming the member and generation) before the passphrase, and nothing changes. `handback_digest` is streamed over the stored items, as online.

**Request params** (`swarm.downgrade`, `schema/ext-paseo.json` `downgrade_request`; not a wire method, and `operator approve` refuses it): `swarm_id`, `operation_id`, `native_mode` (`off` | `shadow`), `expected_mode_revision`, `expected_policy_revision`, `expected_lineage_revision`, `expected_placement_revision`, `expected_driver_epoch`. Unknown members are rejected. A run is keyed by (`operator`, `swarm.downgrade`, `operation_id`). The same `operation_id` with the same request digest re-run after a commit prints the stored record without asking for the passphrase, writes the receipt file only when its path is free, and changes nothing else; with another request digest it fails with `conflict` / `operation_conflict`.

**Preparing the request**. The compare-and-set needs five exact values, and `driver_epoch` rises with every Driver connection. Nobody outside the store can know them after a crash. `swarm downgrade prepare` reads them and writes the request file, so that a human whose kernel cannot start always has a valid request. It decides nothing: `swarm downgrade` repeats every check, asks for the passphrase and compares the same five values.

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
- **Another schema:** the command refuses and names the way on. A ledger from before protocol 0.4 is never upgraded (§15.13). An older one of 0.4 is upgraded by `swarm-kernel principal list` with the kernel stopped (§12.3); then run `prepare` again. A newer schema needs the newer binary.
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

**Output.** `swarm downgrade`, `swarm receipt show` and `swarm receipt consume` print one object, `handback_record` in `schema/ext-paseo.json`: `{"format": 1, "handback": {header, policy, lineage, intents, deliveries}, "handback_digest", "consumed": null | {consumed_at_ms, consumer_operation_id}}`. The items are exactly the `swarm.handback.get` part items. Before printing, the CLI recomputes `handback_digest` from the stored rows; a mismatch fails with `corrupt_store`.

**Consumption.** The plugin never trusts the receipt file alone. The pinned CLI needs no secret for these steps, and they accept the record of any downgrade, online or offline:

- `swarm receipt show --receipt-id <id>` prints the whole hand-back record (§14.10) and its consumption state. It changes nothing (**Reading without a kernel**, below) and works with `serve` stopped or running. It has no `--swarm`: it prints the record of any Swarm in the ledger, so the caller compares `header.swarm_id`.
- `swarm receipt consume --receipt-id <id> --swarm <swarm_id> --operation-id <downgrade op> --digest <handback_digest> --consumer-operation-id <c>` runs the `swarm.handback.consume` transaction (§14.10) under the store's lock. `--operation-id` names the downgrade: the offline `operation_id`, or for an online record the `operation_id` of the `swarm.mode.begin` that opened its transition. The first consume records `c`; a retry with the same `c` prints the same result again and writes no second row or audit event, so a reply lost after the commit is recovered by retrying the same consume. Another `c` fails with `conflict` / `already_consumed`; an unknown ID or another Swarm with `not_found`; another operation with `conflict` / `operation_conflict`; another digest with `conflict` / `digest_differs`. Each failure exits non-zero and changes nothing. It works with `serve` stopped or running (beside `serve` the store is opened without migrating).
- The CLI records the reserved consumer `local:cli` in the consumption and in the `swarm.handback.consumed` audit event. It can never parse as a principal ID. Idempotency is keyed on `consumer_operation_id` alone, across the CLI and the wire: a CLI consume with the `c` of an earlier wire consume returns that consumption, and the reverse.
- The plugin aligns its policy, lineage, pending archives and Stop All policy with the record before it re-enables any native path, so that a stale saved configuration cannot revive retired members. The offline transaction never starts a Driver effect.

**Reading without a kernel.** A program that finishes an offline downgrade while the kernel cannot run needs more than the record: the record says what the downgrade wrote, not what holds now. `swarm show` (`SPEC.md` §12.3) gives the current state. On a managed native Swarm its `mode.last_handback` names the record for `swarm receipt show`, so nobody needs the receipt file to find it.

`swarm receipt show` reads by the rules of `swarm show` in `SPEC.md` §12.3 (access, what stays unchanged, refusals), with these differences:

- **Lock.** It takes the instance lock when it is free and reads beside `serve` otherwise, so it never fails with `kernel_running`.
- **Size.** The output of `swarm receipt show` and `swarm receipt consume` is at most 25,165,824 bytes (24 MiB): the items of §14.10, one policy and the envelope. A reader may refuse more.
- `not_found` means that the ledger has no such record.

`swarm receipt consume` and `swarm downgrade` upgrade an older ledger of 0.4 themselves. `swarm receipt consume` keeps its messages; a refusal by the record starts with `not_found`, `conflict` or `corrupt_store` in the same form.

**Order for a program.** With the kernel stopped and its own Driver path drained:

1. `swarm show`: `mode.record.authority` is `native`, no transition is open, and `mode.last_handback` gives the ID and the digest.
2. `swarm receipt show` with this ID: `handback_digest` is the same, `header.swarm_id` is the Swarm, and `revisions.mode_revision.after` is the `mode_revision` of step 1.
3. `swarm receipt consume` with this digest.
4. `swarm show` again: `mode` and `policy` equal step 1. Only then may the program act on the record.

The second look is needed because each command releases the lock when it exits. In between somebody can start `serve` and switch the Swarm back to `kernel` or commit another policy. The consume does not notice that: it is bound to the immutable record, not to the current state. Consuming changes neither `mode` nor `policy`, so any difference in step 4 means that someone else changed the Swarm; the program then starts again with step 1, and a repeated consume with the same `consumer_operation_id` is harmless. The second look narrows this gap and does not close it: a change after step 4 is found only by the program's own checks when it next talks to a kernel.

**After restart.** `serve` honours the committed authority record: the Swarm is `native`, every kernel-primary method for it is refused (§14.2), and nothing settled by the downgrade is replayed. A store whose integrity cannot be verified makes the command fail (`corrupt_store`) and changes nothing. Tampering with the store by a same-user process is the R1 residual.

## 13. Shadow comparison

The design of the plugin's side is in `docs/phase2-shadow-design.md`. The schemas are in `schema/ext-paseo.json`.

**Names.** The methods of this section belong to the migration extension. On the wire each has the prefix `paseo.`: where this section writes `shadow.submit`, the method is `paseo.shadow.submit`. They need the `ext.paseo` echo (§15.12).

### 13.1 Availability

- The methods of this section and the role `observer` need a session with the `ext.paseo` echo (§15.12).
- A client that needs shadow treats a session without the echo as "shadow unavailable". It never infers support from the discovery file alone; the negotiated, proof-bound capabilities decide.

### 13.2 Observer principals

- A new principal kind with identifier prefix `obs_`. It is created only under an operator, like a driver (§12.2): `swarm-kernel principal create --kind observer --operator <op_id>`; rotate, revoke and list work as for drivers, and revoking the operator revokes its observers.
- It starts with its operator's scopes, and `swarm.register` by its operator adds the new swarm to it in the same transaction, as for drivers.
- The `auth` result for an observer is `{principal: {kind: "observer", id, operator}}`. `operator` is the `op_…` it was created under. Clients verify the parent link from this result.
- An observer may call only `shadow.submit`, `shadow.gap` and `swarm.list`, which gives it the IDs of its Swarms (§14.2). Every other method gets `forbidden`. An observer principal may hold at most 4 authenticated connections at a time; further ones are closed after `auth` with `busy`.
- §12.2 and §12.3 apply to observers as to drivers: `principal create --kind observer --operator <op_id>`, rotate, revoke and list; `principal list` shows `kind: "observer"` and its `operator`. It never admits a message, binds a session, leases, reports, reconciles, commits policy or reads messages, comparisons or reports.

### 13.3 Comparison windows

- A comparison window is the interval in which observations for one swarm are accepted. Only an operator opens and closes it.
- `shadow.window.open` (operator). Params: `swarm_id`, `observer` (the `obs_…` principal allowed to submit to this window; it must be created under this operator and not revoked), `operation_id`, `policy_revision` (the committed revision the window compares against; it must be current, else `conflict`), `control_revision` and `mode_revision` (unsigned integers recorded as given; the plugin's host control record), `trust` (the closed object defined in `schema/ext-paseo.json`: enumerated host-trust values and booleans only, no free text; recorded as given). Optional `scope` (`{project_ref, workspace_ref}`, opaque references): the Project and Workspace placement the window protects, supplied by the operator with the same trust as the policy baseline; it is the kernel's own reference for the `feed` and `status` evaluators and is returned in the window record. Optional `observed_from` (UTC ms, at most 600,000 ms before the open): observations captured from that instant are accepted, so the Apply that produced the window's baseline can be paired. Recorded and audited with the window. Result: `window_id` (`win_` + base32 of 128 random bits), `opened_at`. At most one window per swarm is open; opening another closes the previous one in the same transaction.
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
  - `data` is an object holding the comparator inputs for that fact or stage, defined per kind in `schema/ext-paseo.json`. It carries identifiers, member IDs, counts, digests and lengths. It MUST NOT carry message `body`, `summary`, `thread_title` or any credential; "members" here means JSON object members: a `data` member the schema does not define makes the whole call `invalid_params` (the schema is closed; this is the first check of the order below). Swarm member IDs inside `data` that the referenced policy does not know are not a protocol error: the observation is recorded and its comparison shows the difference (for example `mismatch`, or `incomplete` with `member_missing`), because that disagreement is evidence. Encoded size of one observation: at most 16 KiB.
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
- Simulated decisions use a separate, simulated sequence namespace: per window and (swarm, origin node), starting at 1 (every observation is from the kernel's own node, so the origin is that node's `node_id`; multi-device adds an origin field later), assigned to send stages the kernel decides `allow`. The comparator checks that the native aliases (`#N`) of a window are unique and increasing, and reports `mismatch` with `alias_reused` or `alias_not_monotone` otherwise. A shadow observation never creates a message, delivery, lease, session or idempotency row, never consumes an `origin_seq`, and never shares a transaction with delivery state.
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
- **Evaluators.** Sends, drain, expiry, spawn, spawn approval, terminate, model guide and agent events are evaluated with the core rules. For every operation, the kernel evaluates the decision stages (the stages where the native path decides: `submit`, `enqueue`, `drain`, `expiry`); stages that only report a native effect (`handoff`, `outcome`, including the outcome of agent open, turn and archive) are `recorded_only`. An `expiry` stage carries a required `trigger`: `deadline` (the native deadline passed) is evaluated with the expiry rule; `authorization` (the native path withdrew the item because its authorization, liveness or placement no longer holds) is `recorded_only`: a drain's failed re-check is paired at that drain stage, where `member_level_lease_authorization` applies, and a whole-placement withdrawal is described by its placement facts. The exception is an effect stage the kernel can check against its own state: the `outcome` of `apply` is evaluated by comparing the reported policy digest with the digest the kernel committed, so it is paired. `apply` compares candidate validation and the committed policy digest. `reset`, `reconnect` and `restore` check that the target member exists in the referenced policy and that the placement change is consistent with the recorded facts. `feed` and `status` outcomes are evaluated, an exception to the effect-stage rule like `apply`, because the kernel holds its own reference (the window `scope` and the policy):
  - Both: a window without `scope` gives `incomplete` / `scope_baseline_missing`; a missing `project_ref` or `workspace_ref` gives `incomplete` naming it; a `reconnect` or `restore` with Workspace scope recorded earlier in capture order gives `incomplete` / `scope_changed` (the plugin opens a new window to rebaseline). Otherwise the kernel allows exactly when both references equal the window `scope`, else denies with `scope_mismatch`. A `member_id` that is not a policy member is denied with `unknown_member`. `rows`, `source`, wake and the plugin's own `placement` report are observed effects, never compared.
  - `status`, when the scope decision is allow and `pool_counts` is present: the provider set must equal the policy's `pools` keys together with the providers of policy members whose latest `session_bound` fact before the stage is live (the native set counts only live Swarm sessions) (`provider_set_differs`); a reported provider outside that set is accepted only when `running` is 0, `queued` is above 0 and no `cap` is given, because native waiting items name their provider even after its sessions ended, and its row takes no further part in the comparison; if a live `session_bound` fact names a member that is not in the window's policy, the stage is `incomplete` / `policy_stale` (the plugin opens a new window to rebaseline); each `cap` must equal the policy cap (`cap_differs`); `running` per provider must equal the policy members of that provider whose latest occupancy fact before the stage is `running` or `awaiting_permission` (not `initializing`: the native `running` count) and whose latest `session_bound` fact matches (`running_differs`). If any live-bound member of a provider has no occupancy fact, the stage is `incomplete` / `facts_missing`, never a partial pairing. When native allows and the kernel denies `feed` or `status`, the classification code is the kernel cause (`scope_mismatch`, `unknown_member`). `queued` is an observed effect. Without `pool_counts`, only the scope is paired and the stage is `incomplete` naming `pool_counts`.
  - Both evaluators are required before any window can support a phase-3 switch.
- `spawn` applies `spawn_policy` (§14.5) after authorization, whose denial is final. With `out_of_policy: propose` an authorized spawn is `allow`, as before. With `refuse` any reason is `deny` with the first reason as cause, otherwise `allow`. The provider is the stage's; the depth and the number of generated members come from the window's policy together with the simulated lineage, never from the stage's `depth`, and a member counts until it is terminated; the rate uses `spawned_in_window`. When an input is missing, the decision stays `allow`, so the simulated lineage keeps following the native member, and the comparison is `incomplete` naming it: `spawn_policy_missing` (the window's policy has none), `provider`, `spawned_in_window` (only with a `rate`), or `spawn_request_unknown` (`new_member_id` is already a generated child of the same parent: native re-opens it for an identical request and refuses any other, and the stage does not say which it was).
- `spawn_approval` sees a pending proposal only if its spawn was captured earlier (same run: lower ordinal; otherwise earlier `observed_at`); otherwise `incomplete` / `proposal_missing`.
- Generated lineage. The policy a window compares against may contain generated members with `parent_member_id` (§7.2); the plugin's baseline projection includes the generated members that are live and verified at Apply. Within a window the kernel keeps a simulated lineage overlay, never written to the committed policy: when it decided a `spawn_approval` (or an automatic `spawn`) `allow` and a later `session_bound` fact binds that attempt's `new_member_id`, the overlay gains that member with its parent, its depth and the requested grants narrowed by the parent's effective grants; a terminate `outcome` that the kernel allowed removes the target and its recorded descendants. Authorization of later stages in the window uses the policy together with the overlay, including the ancestor-chain check. An actor, sender, recipient, parent or target that is in neither but has a live `session_bound` fact makes the stage `incomplete` / `lineage_unknown`, never a deny or a mismatch.
- Stage `data` carries what an independent evaluation needs, not only the native outcome: for sends and drains the endpoint binding state (`matched`, `missing`, `foreign`, `mismatch`, `unchecked`) and occupancy and reservation facts; for a drain, `running` and `reserved` partition the native occupied count, and `prior_state` (`queued` or `sending`) says whether the item already holds a slot: a `sending` retry is evaluated as allow after authorization, with no cap or FIFO check (§7: a dispatching lease keeps its hold). `prior_state` is required: protocol 0.2 is a draft with no released producer, so a drain stage without it is invalid (`invalid_params`); for spawn the normalized requested and delegable grant lists (at most 32 each); for reconnect and restore a list of 0 to 64 placement changes; for handoff whether Paseo was called; for terminate the cascade targets (at most 64, with a truncation flag). Fields the plugin could not determine are omitted and listed in an `unavailable` array; the comparison is then `incomplete` with those names. Exact shapes are in `schema/ext-paseo.json`.

### 13.6 Reports

- `shadow.report` (operator). Params: `swarm_id`, `window_id?`. Result: per (`operation`, `stage`): counts per classification and per `code`, plus `missing`, `late`, `expired` and `dropped` counts with reasons, the window's revisions and `trust`, and the gap list. Zero eligible pairs for a class is reported as `no_evidence`, never as zero mismatches. Every (operation, stage) pair of the §13.8 table is listed in every report, with `no_evidence` where nothing was classified, so an operation that was never observed stays visible instead of vanishing.
  - `late`: `recorded_at − observed_at` above the late threshold (default 60,000 ms).
  - `missing`: a stage implied by earlier stages of the same attempt that has not arrived by the attempt's native deadline plus the late threshold, or, for stages without a native deadline, by the stage horizon (default 300,000 ms) plus the late threshold.
  - `expired`: an observation whose `observed_at` was older than the stage horizon when it arrived; it is stored but not paired.
- `shadow.windows` (operator). Params: `swarm_id`, `cursor?`, `limit?`. Result: windows newest first with `window_id`, state (`open`, `closed`, `discarded`), `observer`, revisions, `trust`, `baseline_trusted`, `control_rollback`, the open/close/discard `operation_id`s and times. Lets the plugin recover receipts after a lost reply. Each window record, here and in `shadow.report`, also carries `auth_method` (`token` or `token+passphrase`), the method recorded for its `shadow.window.open` operation (§14.11). Cursors of both methods are bound to the params and the principal (§7.1).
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

### 14.9 Switch (online)

The switch moves one Swarm between `native` and `kernel` authority. Every switch is a human decision, gated by a `token+passphrase` grant on `swarm.mode.begin` (both directions, ATK-036). One transition per Swarm may be open. The plugin's host-side steps (closing native admission, quiescing workers, the old-path drain and its journal) are in the contract of the integration (`docs/phase3-plugin-contracts.md`); this section defines the kernel side.

**Settlement manifest.** The set of old-path items to settle is frozen when the transition begins and is bound by digest:

- `to: kernel`: the host's manifest of native old-path items (`{item_ref, kind}` entries), supplied at begin as `manifest_digest` and `manifest_count`. `manifest_digest` = `"sha256:"` + hex(SHA-256(C(list))) with C as in §12.4 and `list` the entries sorted by `item_ref` bytewise.
- `to: native`: the kernel freezes, at begin, the Swarm's non-terminal deliveries (`queued`, `dispatching`, `uncertain`; entry `{item_ref: delivery_id, kind: message}`) and intents (`pending`, `dispatching`, `uncertain`; `{item_ref: intent_id, kind: intent}`), each with its state then; that set is the manifest, and its digest (as above) and count are returned by begin. Only items in it can be leased during the drain (`driver.lease`, `driver.intents`), and `session.bind` completes only a manifest intent (else `conflict` / `transition_in_progress`). `member.terminate` and Stop All stay allowed: their archive and cleanup intents are outside the manifest, are never leased, and settle at commit.

**`swarm.mode.begin`** (operator; gated). Params:

- `swarm_id`, `operation_id`, `to` (`kernel` | `native`), `native_mode` (with `to: native`), `expected_mode_revision`, `expected_policy_revision`, `drain_timeout_ms` (1,000–3,600,000; the plugin's default is 60,000);
- `host`: `{control_revision, worker_ref, barrier}`, recorded as given: the plugin's control-record revision, an opaque reference to the worker performing the switch, and the barrier evidence `{closed_at_ms, last_admission_ms?, workers_quiesced}` (`workers_quiesced` a boolean; the kernel records but cannot verify it);
- with `to: kernel` also: `expected_lineage_revision`, `expected_placement_revision`, `expected_driver_epoch`; `manifest_digest`, `manifest_count` (0–16,384); `placement`; `import` (the `member_id`s of every policy member with `parent_member_id`; it must equal that set exactly, else `conflict` / `import_mismatch`); `parentless_generated` (the plugin's declaration of live generated members without a recorded parent; it must be empty, else `conflict` / `parentless_member`; the policy cannot express this, so the check rests on the plugin's declaration, R1/A4); `resulting_policy_digest` (the digest of the current policy with the imported members removed; recomputed by the kernel, `conflict` / `digest_differs`); `confirmed_differences` (0–5 distinct codes from the closed set of §13.5 expected-difference codes: `member_level_lease_authorization`, `label_routing_recovery`, `manual_approval_pending`, `round_robin_order`, `native_provider_block`; a duplicate or any other code gets `invalid_params`, because a confirmation the kernel cannot name is not a confirmation; adding a code needs a SPEC change. The human confirmed each as a behaviour change; recorded and audited, never compared with shadow data); `drivers` (0–16 distinct `driver_id`s, at least one when `import` is non-empty, else `invalid_params`: the Drivers that may own the sessions the commit binds; each must be a live, non-revoked Driver created under the beginning operator, else `invalid_params`); `last_native_seq` (integer, 0 to 2^40: the highest number the host assigned to a message of the Swarm on its native path, 0 when there is none; see **Message numbers** below);
- with `to: native` every one of the fields of the last point is refused with `invalid_params`. A spawn or an attach changes the lineage revision and the driver epoch at any time on a `kernel` Swarm, and the `done` of an approved `workspace` intent changes the placement revision. The switch does not depend on them: it settles what is open at the call. The transition records all three as they are then;
- the grant digest covers all of these, so the human's approval binds the manifest, revisions, barrier evidence, import, confirmations and `last_native_seq`.

Checks, in order: no open transition (`conflict` / `transition_in_progress`), every expected value that the request names equal (`conflict` / `revision_mismatch`), direction valid (`conflict` / `already_in_mode`); then, with `to: kernel`, that the Swarm can leave `native` (**What stops a switch to `kernel`**, below), the `drivers` (`invalid_params`), `digest_differs` when the Swarm has no committed policy, `import_mismatch`, `parentless_member`, an imported chain deeper than the §14.4 cap (`conflict` / `depth_exceeded`), an imported member whose grants exceed 8,192 bytes (`invalid_params`), the §14.4 caps on the membership the commit would create (`busy`: more than 256 imported members, or more than 512 kept policy members plus imported members; every earlier generation is retired, so the imports are the only live lineage members), and `digest_differs` on the recomputed resulting policy. Before it reads the policy, here and at the commit, the kernel compares it with its stored `policy_digest`; a difference is damage of the Swarm (`corrupt_store`, §15.11). `drain_timeout_ms` is recorded only with `to: kernel`. Effects, in one transaction:

- `to: kernel`: phase `fencing_in`. The kernel changes nothing else; a `native` Swarm has no attachment.
- `to: native`: phase `draining_out`. Admission closes (§14.2 gate), pending proposals become `superseded`, the manifest is frozen, and the attached Driver keeps leasing and settling manifest items until they are settled or `drain_deadline_ms` passes. The audit event gives the numbers of open messages, intents, generated members, sessions and superseded proposals at the call.

Result: `{transition_id, phase, drain_deadline_ms, manifest_digest, manifest_count, driver_epoch}`, `transition_id` = `trn_` + base32 of 128 random bits.

**Message numbers**. A host shows messages by number (`#N`), and on one node `origin_seq` is that number, so it must stay unique in the Swarm across a switch and back.

- The host gives `last_native_seq` at begin. It must have closed its native admission first, so that its highest number no longer changes. The kernel assigns no number either while the transition is open: `message.send` is an admission, which the §14.2 gate refuses.
- The commit toward `kernel` sets the counter of (Swarm, this kernel's own node) to the higher of its own value and `last_native_seq`, in the commit's transaction. The next admitted message gets that number plus 1. The counter never goes down, so numbers of an earlier kernel period are not used again either.
- No other step of a switch changes the counter: not begin, an abort (the one of `swarm adopt`, §12.6, included), a refused or failed commit, or a repeated commit with the same `operation_id`. The audit event of the commit names both the given number (`last_native_seq`) and the counter after it (`message_counter`).
- **Scope.** Counters stay separate per (Swarm, origin node). `last_native_seq` belongs to the host that gives up its native ledger and goes only to the counter of the node of the kernel it switches to. It is not a number for the whole Swarm, and no other node's counter is read or changed. Uniqueness of `#N` across several nodes is a question for the multi-device stage; `message_id` is unique there already.
- A stored transition to `kernel` without its `last_native_seq` is damaged (§15.11). It is never treated as 0.

Only the operator that began a transition may settle, commit or abort it: any other operator gets `forbidden`; an unknown transition, or one of a Swarm outside the caller's scopes, gets `not_found`. The offline commands are the only exceptions: `swarm downgrade` closes an open `draining_out` transition (§12.5), and `swarm adopt` closes an open transition in either phase when no live operator has the Swarm (§12.6). Both close it as `aborted`, never as committed.

**`swarm.mode.settle`** (operator; the principal that began the transition; not gated; `fencing_in` only). Params: `transition_id`, `operation_id`, `items` (1–256): `{item_ref, kind, disposition}` with `item_ref` an opaque reference, `kind` (`message`, `spawn_proposal`, `spawn_reservation`, `archive_batch`, `session_reservation`, `other`, `intent`) and `disposition` (`delivered`, `abandoned`, `left_native`, `uncertain`, `superseded`, `cleaned`). Records the host's settlement of old-path items (ADR §6.3; human decision Q4-A: deliver before cutover, abandon visibly what cannot be delivered by the deadline; only provably unattempted work may be retired, in-flight outcomes stay `uncertain`). Idempotent per (transition, `item_ref`): the same content is a duplicate, other content `conflict` / `operation_conflict`. At most 16,384 items per transition (`busy` beyond). Result: `{recorded, duplicates, total}`. Nothing recorded here is ever replayed by the kernel.

**What stops a switch to `kernel`.** `begin` asks this, so that the host does not stop its Driver for a commit that will refuse. The commit asks again in its transaction, and then the transition stays open. Either answer changes nothing:

- `corrupt_store`: the Swarm was never under the kernel by its authority record, and has rows or numbers that only a kernel with the authority writes (§15.11).
- `corrupt_store`: a message that is not over names no Swarm of the ledger, whichever Swarm is to be switched. Nobody can say that it is of another one. A hand-back passes over it, and a repair after the switch would bring it back in the new period. It marks no Swarm. §15.11 names the repair.
- `conflict` / `open_deliveries`: messages from before a hand-back are still `queued` or `dispatching`. `data.count` is their number and `data.expires_at_ms` the latest time at which one of them ends. A hand-back settles every message that it can read, so these are ones that it passed over and that were repaired since. The timer ends them at their deadline in a `native` Swarm too, and the switch works after that. §15.11 names the way for an operator who does not want to wait.

An open session does not stop the switch: the commit ends it ("The earlier period ends"). A session gives power and has no deadline, while a message gives no power and ends by itself.

**`swarm.mode.commit`** (operator; the principal that began; not gated). Params: `transition_id`, `operation_id`, and with `to: kernel` `bindings` (0–512 `{member_id, driver_id, binding}`: the verified live native sessions to import; `driver_id` names one of begin's `drivers`, which owns the new session, and must still be a live Driver under the operator that began, else `invalid_params` (a Driver revoked since begin never receives sessions: the kernel refuses whenever identity is uncertain); a member bound twice is `invalid_params`). In one transaction:

- re-check what must be unchanged since begin (else `conflict` / `revision_mismatch`; the transition stays open). With `to: kernel` that is `mode_revision`, `policy_revision`, `lineage_revision` and `placement_revision`. With `to: native`, `mode_revision` and the committed policy's plugin definition digest (`digest`, recorded at begin) are compared. `placement_revision` may advance: `placement.change` is refused while a switch is open (§14.2), so only the `done` of a `workspace` intent that was approved before raises it, and the drain waits for that report. `policy_revision` and `lineage_revision` may advance too: changes made during a drain only narrow authority (`member.terminate`, Stop All, `never_bound`), and termination must always complete. Stop All raises `policy_revision` but keeps the plugin digest, so a changed digest means a policy change slipped past the admission gate: a defect, refused with `conflict` / `revision_mismatch` while the transition stays open. The hand-back records all four revisions before and after;
- `to: kernel`:
  - the recorded settlement must match the manifest: the digest over the recorded `{item_ref, kind}` entries equals `manifest_digest` and every entry has a disposition; otherwise `conflict` / `settlement_incomplete`;
  - commit a new policy revision without the imported members; its digest must equal `resulting_policy_digest`; it records the begin grant's `auth_method` and `grant_id`;
  - retire every non-terminated lineage generation recorded before the switch, earlier generations of imported members included: state `terminated`, reason `switch_retired`. Retirement writes lineage records only and issues no archive or cleanup intent: the sessions of an earlier kernel period were handed to the native host at the downgrade, which owns their cleanup, and an intent the kernel issued for them could act on a session it no longer controls. A stale session never becomes live again;
  - end every intent still open, whatever its kind and state, as `failed` / `switch_abandoned`, with `outcome_unknown` kept and without a `cleanup`: every one is of an earlier kernel period, its hand-back record gave it to the native host, and no Driver may act on it again. Its `replay_key` is free, a later `intent.resolve` gets `conflict` / `intent_closed`, and `settled` and the audit event count it. An abort changes no intent;
  - no delivery is `queued` or `dispatching` here (**What stops a switch to `kernel`**). One that is `uncertain` stays so, also when its sender or recipient is not a member after this commit;
  - end the earlier period (below). This comes after the settlements and before the bindings;
  - import each imported member into the lineage as the next generation of its ID, also when the ID was used before (it is the same member, with its history and its mail, §14.3): `grants` = its Role's grants, `depth` from its chain, `pool` from the policy, `parent_member_id` as recorded. A Role without `grants` imports as a lineage member without `grants` (stored as absent, omitted on the wire): it keeps the default rules and every authorization answer it had under the policy; the kernel never expands default rules into a list. Spawned members always carry an explicit list;
  - bind every `bindings` entry as a new session, also when it names the native object of a session that ended here. Only two entries of the commit with one driver and one binding get `conflict` / `binding_in_use`. An imported member with a binding is `active`, with its session owned by the binding's `driver_id`; one without is `admitted` with its admission deadline counted from the commit. When that passes, it ends with every generated member below it, also one that has a binding here (§14.3). A binding for a member outside the new policy and the import gets `invalid_params` / `binding_unknown`;
  - delete the approved launch of every member of the Swarm (§14.8 `member.reset`): it was approved for an earlier `kernel` period. An abort deletes none;
  - close any open shadow window of the Swarm (reason `switched`);
  - raise the message counter of the kernel's own node to `last_native_seq` when it is lower (**Message numbers**);
- `to: native`:
  - before `drain_deadline_ms`, `conflict` / `drain_pending` while any manifest item is `queued`, `pending` or `dispatching`, except a `queued` delivery whose recipient is `unavailable` (§14.15): it cannot be delivered now, so the commit does not wait for it and settles it as below (`expired`, or `uncertain` when `outcome_unknown`). The state stored at the commit decides: `probing` is no exception, with or without an open probe, and a wait whose end has come is `unavailable` until the timer pass has changed it. Before the human approves the switch, the host SHOULD show how many messages this can end: `swarm.status` has the number per member (`availability.held`), for `unavailable` and `probing` members. `drain_deadline_ms` is persisted kernel wall-clock time and survives restarts; a backward wall-clock jump can only extend the drain, never shorten it below the granted `drain_timeout_ms`;
  - otherwise, deliveries by the §8 authorization-loss rule with reason `switch_abandoned`: `queued` → `expired` (`uncertain` when `outcome_unknown`), never `failed`; `dispatching` → `uncertain`; intents `pending` → `failed` / `switch_abandoned`, `dispatching` → `uncertain` (`outcome_unknown`, reason `switch_abandoned`); `uncertain` items stay as they are; nothing is handed to the native path. This covers the manifest and the termination intents issued during the drain;
  - end every availability record of the Swarm (§14.15);
  - lineage is not terminated; a later switch to `kernel` retires it (`switch_retired`);
  - end the earlier period (below), after the settlements;
  - write the hand-back record (§14.10);
- set `authority` and `native_mode`, raise `mode_revision`, set `placement` (`to: kernel`; `placement_revision` + 1), revoke any attachment and advance `driver_epoch` (§14.2), close the transition, and write the audit events (mode, revisions, `transition_id`, manifest digest, barrier evidence, `confirmed_differences`, settlement counts, `auth_method`, and the message numbers: `last_native_seq` and `message_counter` with `to: kernel`, `last_origin_seq` with `to: native`).

**The earlier period ends.** A session belongs to one period of authority of its Swarm. The commit in either direction, a first switch included, and the offline downgrade (§12.5) do the following in their own transaction:

- **Sessions.** Every open session of the Swarm ends, whoever owns it and whether or not its member stays. Its credentials end with it (§15.3), and the stored end reason is `authority_changed`. No intent is issued: the native session is the host's. After a switch, exactly the sessions that the commit bound are current. A member without a binding has no session until a `create` or a `session.open` gives it one.
- **Deliveries.** Every bound delivery that is still open is stranded (§15.9), also when its recipient's session had ended before, and also when the commit binds the same native session again. The hand-back record gave these deliveries to the native host, which may have sent them again in a way that the harness cannot recognise as a repeat. The recipient can still read and acknowledge them, and they end as §15.9 "How a stranded delivery ends" says. `settled` and the hand-back record show the settlements of the change and neither the mark nor its reason.
- **Damage.** When a session row of the Swarm that is not readably over cannot be read, the change gets `corrupt_store`, changes nothing and marks the Swarm (§15.11). Otherwise a session could stay open unseen and act again in a later period. An open row that names no Swarm of the ledger may be of this Swarm too. It marks no Swarm, and what it stops depends on the direction:
  - **Toward `kernel`** any such row gets `corrupt_store`, whatever else of it can be read. This commit is the last write that could end its session. So one such row stops this switch for every Swarm until the repair. The next start refuses the ledger because of it anyway (§15.11).
  - **A hand-back**, online or offline, gets `corrupt_store` only when the row names a member of the policy or a live generated member of the Swarm. It stays usable as the way out beside any other row. Nothing acts on what it passes over while the Swarm is `native`, and the next switch refuses beside the row, or ends the session after the repair.
- **Cost.** It grows with the stored sessions times the sessions that end, because each end looks at the table and not at an index (§15.11). Measured with 10,000 stored sessions (release build, x86_64 Linux): about 45 ms, and 1.1 ms more for each session that ends, so 0.9 s for 767.

Result: `{mode_revision, policy_revision, lineage_revision, driver_epoch, sessions: [{member_id, session}], settled: [{kind, state, reason, count}], handback_digest?}` (`handback_digest` with `to: native`).

**`swarm.mode.abort`** (operator; the principal that began; not gated). Params: `transition_id`, `operation_id`, `reason`. Closes an open transition without changing authority; `draining_out` reopens admission. Audited. A committed or aborted transition gets `conflict` / `transition_closed`.

**`swarm.mode.manifest`** (operator with the Swarm in its scopes, not only the one that began; not gated; no message content). Reads the frozen settlement manifest of an open transition, so a host can follow the drain and prove it saw the whole manifest. Drivers get `forbidden` (`driver.lease`, `driver.intents` and `driver.reconcile` already cover them). Params: `swarm_id`, `transition_id`, `cursor?`, `limit?` (1–256, default 256). Result: `transition_id`, `to`, `phase`, `manifest_digest` and `manifest_count` (begin's values, from the stored begin result, never recomputed), `recorded?`, `items`, `next_cursor?`, `as_of` (§14.11):

- `to: native`: `items` are manifest entries `{item_ref, kind (message | intent), state_at_begin, outcome_unknown_at_begin, state, outcome_unknown, reason?}`. `state_at_begin` and `outcome_unknown_at_begin` are the frozen values; `state` and `outcome_unknown` are the delivery's or intent's current values, read in the page's transaction. `kind: message` carries delivery states, `kind: intent` intent states. `reason` is an intent's settlement reason when it has one; message entries carry none.
- `to: kernel`: the kernel never saw the host's list, so `items` are the settlements recorded so far with `swarm.mode.settle`, `{item_ref, kind, disposition, recorded_at_ms}`, and `recorded` is the number of settlement rows. The read shows every row and filters nothing, including a row for an item outside begin's manifest, so `recorded` can exceed `manifest_count`. Such a transition cannot commit: the commit requires the settled `{item_ref, kind}` set to have begin's count and digest, else `conflict` / `settlement_incomplete`. A settle that repeats an item with different content gets `conflict` / `operation_conflict` and the read keeps the first row. The host compares `recorded` and the rows with `manifest_count` and its own journal.
- **Order and paging.** Items are ordered by `item_ref` ascending, bytewise. At most `limit` per page, fewer when the encoded result would exceed `max_frame` (at least one); `next_cursor` is present only when more items remain. The cursor is bound to (`swarm_id`, `transition_id`, principal) and not to `limit`, as in §7.1; a cursor whose binding does not match this method, transition, Swarm and principal, or whose position is malformed, gets `invalid_params`. A caller can construct its own position (§7.1); that only moves its own page start. A cursor whose position is at or after the last item gets an empty page with no `next_cursor`, never `invalid_params`. `to: kernel` pages are not a snapshot: a row settled after a cursor was issued appears on later pages only if its `item_ref` sorts after the cursor's position, and a page can end with a `next_cursor` whose next page is empty; a host that needs every row re-reads from the first page.
- **Completeness proof** (`to: native`). The frozen rows never change while the transition is open, so the pages, in order, are exactly the frozen set sorted by `item_ref`, whatever the states do between pages. A client that takes from every page's items exactly the objects `{item_ref, kind}`, with every other page field excluded, sorts the list bytewise by `item_ref`, and computes `"sha256:"` + hex(SHA-256(C(list))) with C as in §12.4 gets begin's `manifest_digest`, proving it saw the whole manifest with nothing missing or added. Pages are separate transactions: a client that needs one consistent view of current states re-reads after the last page, as for every paged read.
- **Errors.** A Swarm outside the caller's scopes, an unknown transition or one of another Swarm: `not_found`. A committed or aborted transition: `conflict` / `transition_closed`, with no items (after a downgrade the hand-back record is the record; after an abort the items are ordinary kernel state again). `limit` outside 1–256, or a cursor with a non-matching binding or a malformed position: `invalid_params`. The method is not kernel-only: a `to: kernel` transition is open while the Swarm is still `native`.
- **Work bound.** Per page: one point read of the transition and one of its stored begin result, one range read of at most 256 manifest or settlement rows on the existing primary key (`transition_id`, `item_ref`), and for `to: native` one point read per item of its delivery or intent. So a `to: native` page reads at most 2 + 2 × page size rows (514), a `to: kernel` page at most 2 + page size (258) plus one count of the transition's settlement rows (an aggregate over at most 16,384 keys of the primary key, for `recorded`). A revoked or unauthenticated caller is refused by the session layer (`unauthenticated`) before the method runs. The largest manifests read fully in 23 pages (5,887 items, `to: native`) or 64 pages (16,384, `to: kernel`).

**Recovery.** Every step is one transaction and idempotent per `operation_id`; `operation.lookup` (§14.2) tells a host whether a step committed. A transition stays open until committed or aborted: the kernel never times it out or completes it on its own (the offline commands above are human decisions with a passphrase), so a crash between the host fence and the kernel commit leaves admission closed until the host reconciles with the original `operation_id` (`swarm.mode.get` returns the open transition). The kernel never imports shadow tables, observations or simulated lineage.

### 14.10 Downgrade and the hand-back record

A downgrade is `swarm.mode.begin` with `to: native` followed by `swarm.mode.commit` when the kernel answers, or the offline transaction of §12.5 when it does not. Both settle kernel work without replay, end every session of the Swarm (§14.9 "The earlier period ends"), advance `driver_epoch` and leave the lineage recorded. Kernel-primary evidence ends at the downgrade's `mode_revision`. The Swarm becomes a managed native Swarm (§14.2).

**Hand-back record.** Each downgrade commits one immutable record the plugin uses to align its native mirror before it re-enables any native path. It carries no message content and no prompt text:

- identity: `handback_id` (`hbk_` + base32 of 128 random bits), `node_id`, `kernel_version`, `swarm_id`, `transition_id` (online) or the offline `operation_id`, `offline` (boolean), the time;
- revisions: `mode_revision`, `policy_revision`, `lineage_revision`, `placement_revision` and `driver_epoch`, before and after;
- `policy`: the complete committed policy (including `concurrency` and `spawn_policy`, hence Stop All's auto-admission state) and its `policy_digest`;
- `lineage`: every non-terminated lineage member, plus every generation that an `intents` entry references (with its state, so retired generations are explicit);
- `intents`: every intent that was non-terminal when the downgrade began, and every intent issued during the drain (termination `archive`, and `cleanup`) that was still non-terminal at the commit, in issue order, with `intent_id`, `kind`, `member_id`, `generation?`, `expected_session?`, `binding?`, `replay_key`, the state before and after, `reason` and `outcome_unknown` (at most 2,815, below);
- `deliveries`: every delivery that was non-terminal when the downgrade began, with `delivery_id`, `message_id`, `from_member_id`, `to_member_id`, the state before and after, `reason`, `outcome_unknown` and `exposed` (at most 4,096: the per-Swarm queue limit);
- `settled`: counts per (kind, state, reason);
- `last_origin_seq`: the highest number of the kernel's own node in this Swarm, whether it admitted a message under it or took it over from the host at a switch (§14.9 message numbers), 0 when there is none. It is exact in the transaction that writes the record, online and offline. The host continues its native numbers after it. It says nothing about other nodes' counters;
- `handback_digest` = `"sha256:"` + hex(SHA-256(C(r))) over every field above (C as in §12.4), where `r` = `{header, policy, lineage, intents, deliveries}` and `header` is the `handback_header` without `handback_digest` and `consumed`. Consumption fields are not part of it. The kernel stores the record once, as one row per item (the header, the policy and each `lineage`, `intents` and `deliveries` entry, each in its canonical form), and serves every page from those rows. It computes `handback_digest` by streaming over the items in `C` member order, which hashes exactly the bytes of C(r) without building it whole, and verifies it again from the rows when the record is consumed. A begin toward `native` refuses with `invalid_params`, naming the member and generation, when the grants of a lineage record the hand-back can carry exceed the 8,192-byte cap (possible only in stores written before the cap); nothing is frozen. Those records are the non-terminated ones and the terminated generations that an open intent names; other terminated generations are never handed back and are not checked.
- `state.before` of a manifest item is its state when the transition began; of an intent issued during the drain, its state just before the commit settled it. A delivery's `reason` is present only when the commit settled it. Its `exposed` follows the rule of §15.9 for `state.after`: it is `true` when that state is `queued`, `expired` or `failed` and the recipient may have read the message, and absent otherwise. So a host that has only this record does not call a message undelivered that its recipient may have read (§15.16). `intents` holds at most 2,815 entries: the intents frozen at begin and the archives issued during the drain together number at most 1,791 (open intents plus live lineage members at begin), and each of at most 1,024 frozen counted intents may add one `cleanup` that replaces it (that intent then appears twice: failed, and its cleanup). An intent is replaced at most once, so the cap holds however many such intents one member has. `lineage` holds at most 1,791. An offline record holds only open intents, at most 1,791. These hold by construction (§14.7); a begin toward `native` whose open deliveries exceed 4,096, or whose open intents plus live lineage members exceed 1,791, refuses with `invalid_params` giving the counts and freezes nothing, and a commit that would exceed a cap refuses the same way; neither is reachable without a damaged store. The largest record is at most 20,219,203 bytes of canonical items (about 19.3 MiB), mostly lineage grants.

**Reading and consuming.**

- **`swarm.handback.get`** (operator with the Swarm in its scopes, not only the one that began; not gated). Params: `swarm_id`, `handback_id`, `part` (`header`, `policy`, `lineage`, `intents`, `deliveries`), `cursor?`. Each page carries `handback_digest` and exactly the property named by `part`, and no other part (a `oneOf` per part in `schema/authority.json`). `header` and `policy` are single-page and never return `next_cursor`. `lineage`, `intents` and `deliveries` are always arrays, empty when there is nothing, paginated within `max_frame` like `message.list`, with `next_cursor` present only when more remains. A cursor is bound to (`swarm_id`, `handback_id`, `part`, principal) as in §7.1; a cursor whose binding does not match, or whose position is malformed, gets `invalid_params`. A client treats a page whose part differs from the request as `protocol_error`. The offline CLI prints the same record (§12.5).
- **`swarm.handback.consume`** (operator with the Swarm in its scopes; not gated; audited with the consuming principal). Params: `swarm_id`, `handback_id`, `handback_digest`, `consumer_operation_id`. In one transaction: if the record is unconsumed, mark it consumed by `consumer_operation_id`; if it was consumed by the same `consumer_operation_id`, return the same result again (a lost reply is recovered by retrying the same consume); if it was consumed by another, `conflict` / `already_consumed`; a different digest gets `conflict` / `digest_differs`. The kernel gives that answer only for a sound record: when the stored digest is not the one of the items, the answer is `corrupt_store` (§15.11). Result: `{handback_id, handback_digest, consumed_at_ms, consumer_operation_id}`. The CLI's `swarm receipt consume` has the same semantics.
- A stored record without its `last_origin_seq` is damaged (§15.11). It is never read as 0, because a host that took 0 would reuse numbers.
- A later switch back to `kernel` is a new gated transition. The lineage is not re-imported automatically: the plugin re-projects the hand-back lineage into the policy it submits, and the switch imports from the policy (§14.9).

## Additions to sections of the core

What stands here holds beside the rule of the core with the same number.

**§5 Handshake and authentication**

- `operator`, `driver` and `observer` may declare `ext.paseo`, and a kernel that implements the extension echoes it. Every `paseo.*` method, the `observer` role and every extension field need the echo; without it they get `forbidden` (methods) or `invalid_params` (fields).
- `paseo.shadow.report` has no pages: an empty window's report takes less than 10 KB and the largest possible one less than 800 KB, so a kernel with a smaller `max_frame` may answer it `internal` (§7.1).

**§7 Methods**

- The methods are in §12.5 to §15.12 of this file, and their schemas in `ext-paseo.json`. An operator calls them, unless their section names another caller.
- `paseo.swarm.register`: the natural key is (this node, `locator`, `team_id`). The same key returns the existing IDs with `created: false`; when that Swarm is outside the caller's scopes, the call gets `not_found`. `locator` is opaque and never interpreted by the core. The call is exempt from the scope check, as `swarm.create` is.
- `policy.commit` and `policy.get` on a `native` Swarm need the echo of `ext.paseo`; without it they get `conflict` / `not_kernel_authority`.
- **Sizes and pages.** `paseo.swarm.handback.get` with `part: policy` follows the rule of `policy.get` for a policy that no longer fits; the other parts are unaffected. `paseo.shadow.windows` follows the rule of `message.list`. The cursor rule of §7.1 also covers `paseo.shadow.windows`, `paseo.shadow.stages`, `paseo.swarm.handback.get` and `paseo.swarm.mode.manifest`.
- **Sender rebound.** The native path expires a queued message when either member was rebound to a different agent. The kernel does not (§7.1, `driver.lease`): this is an intended difference, and a comparison lists it as expected.

**§12.2 Principals and tokens**

- When an operator registers a Swarm (`paseo.swarm.register`), the Swarm is added to the scopes of the operator and of every non-revoked driver and observer created under it, in the same transaction. So an operator also gets a Swarm by registering it as new. No Swarm is registered for an operator after its revocation or rotation committed.
- Until another operator adopts an orphaned Swarm, nothing can switch it, close an open transition or downgrade it.
- **After a leaked token of a driver** ("Then, in this order"): an operator sets the placement with `paseo.placement.change`. Instead of ending a member whose session nobody can replace, you can hand the Swarm back and switch again (§14.9): name only agents that you know in the bindings.
- **(b) A driver's token, Swarm with authority `native`.** The same as (a), with the differences below. Where the Swarm was switched before and is `native` again (`mode_revision` above 0), nothing is open, because the kernel refuses everything that a driver would do there (§14.2). What the holder did before the hand-back is in the hand-back record (§14.10) and with the native host.
  - A sound ledger has no open session in a `native` Swarm. Where one is found, somebody changed the ledger, or a session row was repaired after the Swarm had left `kernel` authority. `principal rotate --leaked` suspends it too, names these Swarms (`native_suspended`, `SPEC.md` §12.3) and says that none of these sessions is to be accepted before somebody has looked at the ledger. An accepted one could do nothing: a `native` Swarm takes no request of a session, and the next switch to `kernel` ends every open session.
  - `ends_with_parent` names only members of `kernel` Swarms.
  - An open switch goes on.
- **`rebind`, `publish` and `workspace` after a leaked token.** A `rebind` ends by the same rules as a `reset`, and has to be issued again, if you still want it. The `cleanup` for it closes no agent that a current session has, so the agent of a `rebind` goes on. It does not replace the agent, so it is no way to replace a suspended session. A `publish` ends only when it waits for work that ends or that the driver ever leased: it is `cancelled` when it is `pending` and no lease may have run (`outcome_unknown` is not set), else `failed`, and there is no `cleanup`. A `workspace` waits for nothing, so it goes on. A placement that the driver reported is one from a `workspace` intent (§14.7). `intent.list` shows a `publish` or `workspace` as `done` that the holder reported and never did. After a false `workspace` the Swarm has the `placement` that the holder named, and later work goes there.
- **Which members count, on a `native` Swarm and after a switch.** Beside the table in `SPEC.md` §12.2:

  | How the ID came into the Swarm | Its list |
  |---|---|
  | A `policy.commit` on a `native` Swarm that names a new ID and gives it a parent | The list of the parent |
  | A used ID that a switch imports | It keeps the list that it has |
  | A used ID that a `policy.commit` on a `native` Swarm puts below a parent | Its own list, and that of the parent now. When the parent gets a longer list by the same policy, that one counts |

  A switch to `kernel` clears no ID, because it cannot say whether the agent is a new one. So a member that the driver once asked for and that got a new agent while the Swarm was `native` is suspended when the token of that driver leaks, and a human who knows it accepts it.

  A member that got such a `create` stays free when a later `native` policy gives it a parent. A member of the policy that no driver ever asked for has nothing to be freed from, and the ledger does not note its `create`: when a `native` policy puts it below a member that counts, it counts too.

  **One case the lists do not show:** the native host started a member below one that the driver asked for, and no policy ever named it with that parent, for example because the host made it a member of its own first. The kernel then has it as one that nobody asked for.

- **A changed policy** of a `native` Swarm that was never switched (operator without a passphrase; anywhere else it takes the passphrase): `policy.get` shows the revision and the content, and not who committed it.
- **A leaked token of an operator:** the holder can also have committed a switch that the human had begun (`paseo.swarm.mode.get`: `last_transition`) or aborted it (then no switch is open, and nothing else shows it).
- A switch can import a member without a session above one that has one (§14.9).

**§12.4 Operator passphrase and grants**

- **Names.** On the wire, and as `method` in a request file and in a grant, each method of the extension has the prefix `paseo.` (§15.12). `swarm.downgrade` is no wire method and has no prefix. `swarm downgrade` asks for the passphrase, so the rules of "Backoff" and of a replaced secret hold for it.
- **More gated methods:**

  | Swarm authority (§14.2) | Gated methods | Applies to |
  |---|---|---|
  | Any | `swarm.mode.begin` (both directions) | Every operator |
  | `kernel` | `placement.change` | Every operator, as for the methods of the core |
  | `native` | `session.credential.issue` | Every operator |
  | Managed `native` (`mode_revision` > 0, §14.2) | `policy.commit`, `delivery.resolve`, `intent.resolve`; the shadow methods as for never-switched `native` | Every operator, as for `kernel` |
  | Never-switched `native` | `swarm.register`, `policy.commit`, `delivery.resolve`, `intent.resolve`, `shadow.window.open`, `shadow.window.close`, `shadow.window.discard`; reads `shadow.report`, `shadow.windows`, `shadow.stages` | Only operators that have a passphrase |

  A `native` Swarm refuses `session.credential.issue` and `intent.resolve` with `conflict` / `not_kernel_authority` (§14.2). It does so after the gate, so the refused call uses up its approval.

  `placement.change` is a method for the authority `kernel` only. On a `native` Swarm it gets `conflict` / `not_kernel_authority` before the gate, so it neither works there nor uses up an approval.

  Not gated are `swarm.mode.settle`, `swarm.mode.commit` and `swarm.mode.abort` (bound to a gated `swarm.mode.begin`, §14.9), `swarm.handback.consume` (bound by digest to a committed downgrade, §14.10), and the reads `swarm.mode.get`, `swarm.mode.manifest` and `swarm.handback.get`.
- **The read set** of a read grant is `shadow.report`, `shadow.windows` and `shadow.stages`.
- **The switch and what is open.** `swarm.mode.begin` with `to: native` names no value that a member or a driver can change (§14.9), so no agent can end its approval: `mode_revision` changes only when a switch or a downgrade commits, and `policy_revision` only with a `policy.commit` or a Stop All, and each of them is an operator's call. What is open changes until the call, and the approval is not bound to it: the summary gives the numbers of the moment and says that everything that is open at the call is settled the same way. With `to: kernel` the request fixes everything else that the summary shows: on a `native` Swarm only an operator changes the policy, and nobody spawns.
- **A `policy.commit` across a hand-back:** an approval does not end with the period. A `policy.commit` that was approved on `kernel` can still be used within its 5 minutes after a hand-back. On `native` it then changes the policy only; a request with a `plan` is refused there (`invalid_params`, §14.8).
- **Check order beside damage.** Two more cases need the Swarm first. A request that names a comparison window gets `corrupt_store` when that window cannot be read. A Swarm that looks never switched needs no grant from an operator without a passphrase, so the kernel first looks for a committed switch or a hand-back record of it. If it finds one, the record of the Swarm is damaged: the answer is `corrupt_store`, and the Swarm is marked (§15.11).
- **Recording.** The committed record is also that of a window or a transition. Only `token+passphrase` counts as evidence for a switch. Window records and the views of this evidence return `auth_method`.
- **Evidence after a rotation.** Rotating an operator deletes its passphrase, recovery code and grants but keeps its principal, and `baseline_trusted` (§13) compares principals, not credential epochs. The kernel therefore keeps trusting the baselines and windows from before the rotation. The human reviewing the evidence applies this rule: if the rotation replaced a lost or exposed passphrase, or the human cannot say why the operator was rotated, commit a new baseline, open a new window and do not count earlier windows as evidence. After a planned rotation where the old passphrase was never lost or exposed, earlier evidence stands. The kernel does not enforce this rule.
- **After the rotation of an operator** the command also says that until the operator has a passphrase its requests on never-switched `native` Swarms need no approval. A passphrase that is lost in the ledger is not "none": the gated requests of its operator get `corrupt_store` on these Swarms too.
- **What the summary of a `policy.commit` shows** besides: the publication and the workspace of the plan. That of a `session.open` also names an open `rebind` of the member.
- **What the summary of a `swarm.mode.begin` shows.** Before anything else the CLI checks that the Swarm can switch at all (a created one never does, §15.12), and makes the checks of §14.9 that rest on the ledger. A request that one of them refuses now is not approved, and the message gives the reason. Two cases are refused only by the call itself, as for every gated method: an operator without access to the Swarm gets `not_found`, and the grant is consumed; an `operation_id` that was used before with other params gets `operation_conflict`, and the grant is not consumed.
  
  - **`to: native`**: the numbers of open messages, intents, pending proposals, generated members and sessions now, and what happens to everything that is open at the call.
  - **`to: kernel`**, all of it as the commit will make it:
    - the policy that the kernel enforces from then on, in full, as for `swarm.create`: an operator without a passphrase could commit it on a never-switched `native` Swarm without any approval;
    - every member that is imported, with its parent, depth, pool and effective grants. When a generation of an earlier `kernel` period had its ID, also the number of the last one, how it ended, its pool when the import names another one or none, and how many messages `message.inbox` will show the member. An imported member that gets no session ends after its admission deadline, with every generated member below it (§14.3): the text says so, and names for each imported member those below it;
    - every confirmed difference, with one sentence on what it changes;
    - every listed driver, and that each may be given any member: the commit names the bindings, and it needs no approval. Until then whoever holds the operator's token chooses them;
    - what an earlier period left open, and the shadow window that the commit closes. These can still change and are not bound.

**§14.2 Swarm authority record, lookup and Driver attachment**

- **More fields of the record**, shown by `paseo.swarm.mode.get`:

  | Field | Meaning |
  |---|---|
  | `authority: native` | Paseo decides (the plugin's mode `off` or `shadow`). `kernel` is the plugin's `kernel_primary` |
  | `native_mode` | `off` or `shadow`, as last recorded by a switch; informational. The kernel does not track off↔shadow changes |
  | `mode_revision` | Unsigned; 0 for a Swarm that was never switched; +1 per committed switch or downgrade. A revision above 0 marks a **managed** Swarm |
  | `transition` | Absent, or the open switch (§14.9) |
  | `driver_epoch` | Also advanced by every switch commit and every downgrade (online or offline) |

  Newly registered Swarms start `native`, `off`, revision 0.
- **Native Swarms**, whether the kernel had them before or never: the native path decides, so such a Swarm gets no session, message or lease from the kernel. The refused methods are `session.bind`, `session.open`, `session.end`, `message.send`, `message.get` and `message.list` with `viewer` (§14.11), `session.credential.issue`, `driver.attach`, `driver.report`, `driver.intents`, `driver.availability`, `driver.detach`, `capability.check`, `swarm.status`, `lineage.get`, `intent.list`, `intent.resolve` and `member.*`. `driver.lease` returns nothing of such a Swarm. `driver.intent_report` gets `not_found` for an intent that is pinned to a driver (§15.8), and else `not_kernel_authority`. A retained Driver credential therefore cannot open a parallel kernel path after a rollback. Of the operator's reads only `message.get`, `message.list`, `swarm.list` and `operation.lookup` stay available (token-only), beside the reads of the extension (shadow reads as §12.4), and so does `delivery.resolve` for work the downgrade left `uncertain`. `intent.resolve` is refused because the native host owns the sessions its open intents name, and the next switch to `kernel` ends those intents (§14.9).
- **`paseo.swarm.mode.get`** (operator, driver). Params: `swarm_id`. Result: the record, plus `policy_revision`, `lineage_revision` and the last committed transition (`transition_id`, `operation_id`, `from`, `to`, `committed_at_ms`, `auth_method`): the one that began at the highest `mode_revision`, whatever the wall clock did since. An offline downgrade is not a transition (§12.5), so it leaves this field unchanged. On a managed native Swarm the result also has `last_handback` `{handback_id, handback_digest}`: the hand-back record (§14.10) that made the Swarm `native`, online or offline. It is the one whose `mode_revision.after` is the Swarm's `mode_revision`. When that record is lost or cannot be read, the result has `handback_damaged: true` instead, and never both: the authority is certain, but which messages were not delivered is not (§15.11). Neither field is there on a `kernel` Swarm and on a `native` one with `mode_revision` 0. That one was never under the kernel: every committed switch raises the revision, and an aborted one does not. Reading and consuming the record stay operator methods. Not gated; no message content.
  - **The number beside a lost record.** Together with `handback_damaged: true`, and never without it, the result can have `last_origin_seq`: the number that the lost record would give (§14.10). Each hand-back keeps it once more beside its record, in the same transaction. The kernel gives it only when it is certain: that copy is of this hand-back and of the kernel's own node, the message counter says the same, and no stored message of the node has a higher number.
  - **Without a certain number a host must not continue its native message numbers.** It does not guess one, for example from the highest number it knows: a number would be used twice. This holds when `last_origin_seq` is missing beside `handback_damaged`, and when the answer is `corrupt_store`. A counter that the check at the start finds damaged marks the Swarm (§15.11), so after a restart the second case can follow the first.
    - **One exception:** a host that has its own copy of the lost record may go on with the `last_origin_seq` in it. It must have checked the whole copy against the `handback_digest` that it got before the record was lost. The kernel must say `native` with `handback_damaged`, and its `mode_revision` must be the `mode_revision.after` of the copy. When the kernel also gives a `last_origin_seq`, the higher one counts. The exception does not hold beside `corrupt_store`.
  - **A host never goes back.** When it knows a higher `mode_revision` or a higher message number of the Swarm than the kernel gives, it takes neither from the kernel, and it does not act on the authority in that answer. The kernel then has an older ledger, for example a copy that was put back as a whole. Everything in it agrees, so the kernel cannot see that it is old. A human has to decide.
- **Registration refs.** `swarm.register` takes an optional `registration`: `{project_ref, workspace_ref, team_title}` (opaque Paseo Project and Workspace references and the human-readable team title, 1–240 bytes as `thread_title`; no paths). They are recorded with the Swarm and never interpreted. Swarms registered without them simply lack them; `swarm.list` then leaves them out, and a client shows them as unknown and never infers them. A natural-key hit does not change recorded refs.
- **`swarm.list`** with the echo also has `registration?`, `registration_revision`, `native_mode` and `mode_revision` in each entry for an operator. A matching title is no proof that a Swarm belongs to a host, and `paseo.swarm.register` is never used for recovery. The echo adds nothing for a driver or an observer, and an observer always has it (§13.1).
- **`operation.lookup`**: the result is filtered as §15.12 says for a connection without the echo.
- **`driver.attach`**: with the echo the result also has `mode_revision`. It is accepted while no transition is open, and also during a `draining_out` transition (§14.9) under the unchanged rules for the `worker_generation`. During `fencing_in` it gets `conflict` / `transition_in_progress`. During `draining_out`, the frozen manifest belongs to the transition and is kept across attachments: an attachment accepted then, like the one it supersedes, may lease only manifest items (§14.9).
- **Revocation.** A switch commit and a downgrade supersede the attachment too. So a wedged but connected attached worker cannot block a switch: the commit revokes its attachment and lapses its leases.
- **Admission gate.** While a transition is open (§14.9), these new admissions get `conflict` / `transition_in_progress`: `message.send`, `member.spawn`, `member.approve`, `policy.commit`, `member.reset`, `paseo.placement.change` and `session.open`.

**§14.3 Effective membership and member state**

- Shadow facts and observations are never read for the state of a member (§14.12).
- A switch does not change to whom an ID belongs: a member that it imports under a used ID is the member that had the ID before (§14.9). The host knows no used IDs while the Swarm is `native`, so an ID that the host gave to somebody else there also imports as the same member.
- `session.bind` can also complete a `rebind` intent. The switch imports existing sessions through the `bindings` of `paseo.swarm.mode.commit` instead (§14.9).

**§14.4 Lineage**

- Only a switch import makes a later `generation` of a `member_id`, and only the import of a Role without `grants` makes a member without them (§14.9). An import also raises `lineage_revision`.
- A switch can import a member with a session below one without a session (§14.9). When the upper one ends as `never_bound`, the lower one ends with it.
- The caps on the grants of a member also hold for the import of `paseo.swarm.mode.begin` with `to: kernel` (`invalid_params`). They keep every hand-back lineage item within one page (§14.10).

**§14.5 `spawn_policy`**

- The kernel enforces it only while the authority is `kernel`. On a `native` Swarm a policy may have members with `parent_member_id` (§15.12).

**§14.6 Member methods**

- The begin of a switch away closes every pending proposal as `superseded` (§14.9).
- The revision that a `stop_all` commits keeps the committer of the one it replaces, so a token-only call never makes an untrusted baseline trusted (§13).
- A hand-back can leave a session row whose member can be read but is no member of the Swarm (§14.9). Such a row names nobody in `unarchived_members`.
- **Deliveries on a `native` Swarm.** A `policy.commit` changes no delivery there: what waits is checked at the next lease (§7.1) or ends at its deadline, and a switch to `kernel` settles what is still open (§14.9).

**§14.7 Lifecycle intents**

- **More kinds.** `rebind` (move a session's placement, §14.8), `publish` (write the Project configuration and prompt files whose canonical manifest has `publication_digest`; the Driver reads the authorized content from its own reviewed draft and refuses if the digest differs) and `workspace` (create, replay-keyed, the native Workspace a Restore needs; its `done` report carries the resulting `placement`).
- **More fields.** `placement` also stands in a `rebind`, whose `expected_session` is the session that it moves. `project_ref` (`workspace`) is the Project reference to create in, `publication_digest` belongs to `publish`. `member_id` is absent for `publish` and `workspace`. `origin` can also be `restore` or `placement`.
- **Dependencies.** A `workspace` intent's `done` sets the Swarm's `placement` and raises `placement_revision` in the same transaction; dependents then carry that placement.
- **An object that the Driver did not start.** The rule holds for a `workspace` too. A `rebind` acts on the agent of `expected_session`, and when the harness has to make a new object for it, the rule holds. A `publish` writes the content of the approved digest again and takes over nothing.
- **A `rebind` is like a `create` or a `reset`** wherever §14.7 names these two: it becomes `done` only through the `session.bind` that names it, the one rule, the revocation rule and the rule of `idempotent_lifecycle` hold for it, and it gets a `cleanup` with the `origin` `placement`.
- **Reports.** `publish` and `workspace` become `done` through `driver.intent_report`, a `workspace` only with its `placement` in the outcome: `{"kind": "done", "placement"?}`. A `publish` also becomes `done` through the evidence of `driver.reconcile`; `done` for a `workspace` is ignored there and audited, because the report with the `placement` is missing.
- **The switch.** When the Swarm returns to `kernel`, every open intent becomes `failed` (§14.9). During a `draining_out` transition only intents in its frozen manifest are leased, and their evidence counts as at other times.
- **Caps.** `paseo.placement.change` is one of the operations that answer `busy` while 512 exempt intents are open. A switch to `kernel` is not refused for it: its commit ends every open intent before it imports (§14.9). Nor is the drain. The derivation of the bound is next to `MAX_HANDBACK_INTENTS` in the kernel source.

**§14.8 Apply plan, reset and placement**

- **More fields of `policy.commit`**, optional beside `plan`:
  - `publication`: `{publication_digest, binding_kind, replay_key}`. Apply's write of the Project configuration and prompt files becomes a `publish` intent; every `create` and `reset` of the plan depends on it, so no session reads files that were not published under the approved digest. The digest is over the canonical manifest of `{path, sha256}` pairs the plugin will write (paths stay inside the plugin; the kernel sees only the digest).
  - `workspace`: `{project_ref, binding_kind, replay_key}` (Restore only). Creates a `workspace` intent; every member intent of the plan and the `publish` intent depend on it. The plan's intents then carry `origin: restore`, and such a plan may not contain `archive` or `reset` entries (`invalid_params` / `plan_invalid`).
- **A removal on a `native` Swarm** ends the current session of the member in the commit's transaction, with its credentials and the end reason `terminated`. No `archive` is issued, because the native session is the host's. The open deliveries of the member settle as on a `kernel` Swarm (§14.6). A sound ledger has neither such a session nor a `queued` or `dispatching` delivery in a `native` Swarm, so this changes something only where the ledger was changed or repaired. The generated members below the removed one stay, unlike on a `kernel` Swarm: after a hand-back they are the host's, and the next switch retires them (§14.9). So a member that comes back starts without a session there too, and gets one only after a switch to `kernel`. The commit is refused with `corrupt_store` when the member has no session and an open session row does not say whose it is, as on a `kernel` Swarm. An earlier kernel left the session open; the summary of `operator approve` shows it.
- The rule for a used ID that the policy gives again also holds on a `native` Swarm. `plan` is refused there (`invalid_params`).
- The `workspace` and `publish` intents name no member and are not in `intents` of the result: a Driver learns them only through `driver.intents` (and an operator through `intent.list`), like every other intent it executes.
- Restore of a `kernel` Swarm is a `policy.commit` whose plan carries `workspace`, `publication` and `create` entries; a Restore the plugin cannot express this way is unavailable on a `kernel` Swarm. Load and Git import write only drafts and publish nothing until such a commit.
- **`member.reset`** gets `conflict` / `launch_unknown` for every member after a switch to `kernel`, which deletes the launches of earlier periods (§14.9).
- **Placement.** The authority record holds `placement` (`{project_ref, workspace_ref}`, opaque references as in §13.3 `scope`) and `placement_revision`, first set by the switch commit (§14.9). Beside it the ledger keeps **who set it**: an operator, a switch, or a driver with the `workspace` intent that it reported. An intent gets that together with the placement. It is not on the wire; `principal rotate --leaked` needs it (§12.2). **`paseo.placement.change`** (operator; gated). Params: `swarm_id`, `expected_placement_revision`, `placement`, `rebind` (0–512 `{member_id, expected_session, replay_key}`), `operation_id`. Commits the new placement and revision and one `rebind` intent per entry; each completes through `session.bind` with a new epoch. Work leased to the old epochs follows §7.1; nothing is resent into the new placement by the kernel. Result: `{placement_revision, intents}`.

**§14.11 Checks, status, provenance and who sees which messages**

- With the echo `as_of` also has `mode_revision`. The result of `paseo.swarm.mode.manifest` carries `as_of` too.
- `capability.check`: the plugin uses it for model-guide reads and proposals, with the `purpose` `model_guide.read` and `model_guide.propose`. The human's guide review stays host-local.
- The rules on who sees which messages hold on a managed `native` Swarm as well. The operator's reads are the plugin's Feed. A driver's read with `viewer` is refused there like a driver write.

**§14.12 Authority separation and fail-closed rules**

- **No shadow input.** No authoritative decision reads shadow windows, observations, comparisons, the simulated lineage or Observer facts, and no shadow evaluator code path decides for a `kernel` Swarm. An observer calling any method of this section except `swarm.list` gets `forbidden`. No contrary Observer fact can enter for a `kernel` Swarm: `shadow.window.open`, `shadow.submit` and `shadow.gap` on a `kernel` Swarm get `conflict` / `not_native`, also for a window still recorded as open. `shadow.window.close` adds no facts and stays allowed. Outside the shadow module, the only reads of shadow state are the window lookups that gate the switch itself (`swarm.mode.set`, `operator approve` and the switch's open-window check), never a decision for a `kernel` Swarm; a server test guards this list.
- `capability.check`, `driver.lease` and the other decisions never read what the plugin reports for a comparison (`cap`, `running`, `position`, `reserved`). Each `incomplete` cause of a comparison (§13.5) has its refusal in the kernel: `facts_missing` the missing session, `lineage_unknown` the missing member, `proposal_missing` the missing proposal, `baseline_missing` the missing policy, `evaluator_unavailable` the answer `internal`. `snapshot_drift` and `policy_stale` cannot happen, and neither can `scope_*`: the placement comes from the authority record (§14.8).
- `handed_off` means that Paseo accepted the prompt. The native bypass of Paseo is `send_agent_prompt` with its lifecycle tools; detecting it is a concern of the plugin (ATK-035).

**§14.13 Error reasons**

| Code | Reasons that only the extension gives |
|---|---|
| `conflict` | `not_native`, `not_extension_swarm`, `transition_closed`, `already_in_mode`, `import_mismatch`, `parentless_member`, `settlement_incomplete`, `drain_pending`, `already_consumed`, `open_deliveries` (`paseo.swarm.mode.begin` and `.commit` with `to: kernel`, §14.9; `data` has `count` and `expires_at_ms`) |
| `invalid_params` | `binding_unknown` |

An intent can also end with the `reason` `switch_abandoned` or `downgraded`.

**§14.15 Member availability**

- `driver.availability` stays allowed during `draining_out` (§14.9).
- A `rebind` gives the member a new session like a reset: `probing`, with no probe open.
- When the Swarm becomes `native` (§14.9, §12.5), the record is deleted and the deliveries are settled there. The audit event `member.available` then has the cause `switched` or `downgraded`.

**§15.4 Bindings, drivers and session ownership**

- An operator names a driver for imported sessions by its `driver_id` in the commit of a switch (§15.12). A third-party driver that declares `paseo` receives imported sessions only when that commit names it.
- `driver_epoch` also rises with the events that revoke every attachment. Only the compare-and-set of the extension (§15.12) uses `driver_epoch`. `paseo.swarm.mode.get` shows the Swarm's highest `worker_generation`.
- `principal rotate --leaked` suspends the current sessions of the driver in a `native` Swarm as well (§12.2 above).
- The session that a `rebind` makes is suspended too, whichever driver completes it: it is the same agent. One that a `create` or `reset`, `session.open` or the commit of a switch makes is not.
- **`session.open`** on a registered Swarm needs the `ext.paseo` echo (`forbidden`, before the gate, so no grant is spent; §15.12). While a switch away from `kernel` is open, the call gets `conflict` / `transition_in_progress`: it would take a member from its driver in the middle of the drain. A `rebind` counts as open lifecycle work like a `create` or a `reset`.
- **A bind that completes a `rebind`** is compared with the intent's `expected_session` like one that completes a `reset`. A pull-only session is never the target of a `rebind`: the extension issues no `rebind` for a member whose current session is pull-only (`paseo.placement.change` gets `conflict` / `kind_change_gated` and changes nothing, §15.12), and a pending `rebind` whose `expected_session` was replaced ends by the same rule.
- The end reason `authority_changed` is the end of a session by a switch or a hand-back (§14.9 "The earlier period ends").

**§15.5 Creating a Swarm**

- `paseo.swarm.register` (§15.12) has the same natural key and is the only way to make a `native` Swarm. `swarm.list` shows such a Swarm with `origin: "registered"`.

**§15.6 The policy: pools, contacts and grants**

- The approval text of a switch to `kernel` shows the pool of a member in the same way. Such an approval also admits a lineage member without a pool, when the switch imports it (§14.9).
- The extension capabilities of the plugin are `paseo:read`, whose scope strings are the tool names the plugin defines, and `paseo:swarm.propose`. The Orchestrator gets neither by itself: they are granted explicitly.
- The delegation rule applies at the import too. Parentless members exist only in imports, which refuse them (`parentless_member`).
- `parent_member_id` is allowed in the policy of a `native` Swarm.

**§15.9 Consumed, inbox and acknowledgement**

- A hand-back leaves out a `consumed` delivery like every other one that is over.
- A change of the Swarm's authority strands every bound delivery of the Swarm in its transaction, whatever its domain (§14.9 "The earlier period ends"). It settles the `dispatching` deliveries first, which ends their leases, and strands them in the same transaction.

**§15.11 Limits and damaged records**

- **Limits.** `bindings` and `rebind` at most 512 entries; `import` and `parentless_generated` at most 256; `confirmed_differences` at most 5 (a closed set); settlement items at most 256 per call and 16,384 per transition; hand-back `intents` at most 2,815, `lineage` at most 1,791 and `deliveries` at most 4,096; one open transition per Swarm; `drain_timeout_ms` 1,000–3,600,000; `last_native_seq` at most 2^40, far above any real ledger (a host beyond it cannot switch).
- **A message without a Swarm** also stops every switch to `kernel` (`corrupt_store`, §14.9). After the repair that §15.11 describes, the message is one from before the hand-back, as in the next point.
- **Messages that stop a switch to `kernel`** (`open_deliveries`, §14.9). They are `queued` or `dispatching` rows of `deliveries` in a `native` Swarm, from before a hand-back that passed over them. They end by themselves at their deadline, `data.expires_at_ms` at the latest. An operator who does not want to wait ends a `queued` one with `delivery.resolve` and `cancel` (§7.1). Only for one that `cancel` refuses, because it is `dispatching`: with the kernel stopped, set `expires_at` of these rows to a time that has passed, and `hard_end` to the same value where it is not NULL. The next timer pass ends them by the normal rule (§8): `queued` becomes `expired`, or `uncertain` where `outcome_unknown` is set. None is sent.
- **A damaged hand-back record** marks no Swarm, because nothing decides with it who may send: the authority record says that, and it has checks of its own. The log names the Swarm and says that the record is not shown.
  - It is damaged when a row of it cannot be read, when its items are not the ones that its `handback_digest` was made of, or when it is stored under another Swarm, `transition_id` or `handback_id` than its header names. The log names both Swarms in the last case. The start checks all of this. When a request for the record meets damage while the kernel runs, the kernel makes the same check of this record, and from then on says of it what it would say after a restart. Damage that no request has met can stay unseen until the next start.
  - `paseo.swarm.handback.get`, `paseo.swarm.handback.consume`, `swarm receipt show` and `swarm receipt consume` of this record get `corrupt_store`. Every other record of the Swarm stays readable.
  - `paseo.swarm.mode.get` and `swarm show` say `handback_damaged: true` when it is the record of the last hand-back, and give its `last_origin_seq` when that is certain without the record (§14.2). The copy of the number that is kept for this marks no Swarm either when it is damaged.
  - A new switch to `kernel` does not ask for it, so a human can still approve one. A client does not take `handback_damaged` for an empty list: some messages from before the hand-back may not have been delivered, and nobody can say which.
  - The authority of a Swarm has to follow from its switches and offline hand-backs. When a damaged record hides what an offline hand-back left, the start accepts `native` with a higher `mode_revision` than those that it can read. It never accepts `kernel` that way. When the whole row of an offline hand-back is lost, the authority contradicts the ledger, and the Swarm is marked. `paseo.swarm.mode.get` then gets `corrupt_store` and not `handback_damaged`.
  - The number that a hand-back keeps beside its record (§14.2) says at which `mode_revision` it was. A Swarm whose own `mode_revision` is lower is marked, and so is one that is `kernel` at the same one: its authority is from before that hand-back, for example from an old copy, and another host has the Swarm. The number only refuses. It never makes an authority right that the rest does not explain, and one that cannot be read marks nothing.
  - **What nobody can find:** the authority was put back from before an offline hand-back, and both the record of that hand-back and the number beside it are lost or damaged. Such a ledger says nowhere that the Swarm left the kernel.
- **What the check at the start also compares.** These mark the Swarm too:
  - What the migration extension keeps beside a Swarm or an intent (§15.12) is not there although the row of the kernel says that it is, or the other way round. A registered Swarm has a row in `paseo_swarms` and a created one has none; an intent says with `has_part` whether it has one in `paseo_intents`. Not only the start compares them: each request that reads both gets `corrupt_store`. Otherwise a lost row would read as a Swarm that nobody ever switched, which needs no approval (§12.4), or as work without a place. A part that names another Swarm marks both at the start. One that belongs to no intent is found only by the start. Put the row back from a copy of the ledger. Without a copy, set `has_part` to 0 for an intent that has ended; nothing is carried out by it any more. Delete a part that belongs to no intent.
  - A committed switch (§14.8) has the time of its commit and no other has it; an open one has no closing time, and a closed one has it. The direction and the deadline of an open switch are the ones that its `paseo.swarm.mode.begin` asked for. In every phase, so are its Swarm, its `operation_id` and the four revisions it began at; if the Swarm differs, both Swarms are marked.
  - The manifest of an open switch to `native` does not have the `manifest_digest` and `manifest_count` that its `paseo.swarm.mode.begin` answered. `paseo.swarm.mode.commit` compares them again and gets `corrupt_store`.
  - The authority or the `mode_revision` of a Swarm is not what its last change left: a committed switch or an offline downgrade (§12.5), each of which raises the revision by one. The revision says which was the last, never a clock. A Swarm without either has revision 0 and the authority of its origin: `native` when it was registered, `kernel` when it was created.
  - A placement was set by a driver (§14.8), but the `workspace` intent that this names, as long as it is stored, is not one of the Swarm that this driver reported as `done`. Or it is recorded who set a placement, and there is none.
  - A registered Swarm that is `native` with `mode_revision` 0, so one that was never under the kernel, has a row in `sessions`, `credentials`, `availability`, `lanes`, `seqs`, `messages`, `deliveries`, `idempotency`, `lineage`, `member_launch`, `spawn_history`, `proposals`, `intents`, `paseo_intents`, `paseo_handbacks` or `paseo_handed_back`, whatever its state; or its `driver_epoch`, `worker_generation`, `lineage_revision` or `placement_revision` is not 0, it has a placement, or a grant for it has an `attach_epoch` other than 0. No kernel writes any of these, so the ledger was changed, or the record of a switch was lost. The log names the tables. Put the ledger back from a copy. Without a copy, only a human who is sure that the Swarm was never under the kernel removes them. First revoke the principals that the rows name, or rotate them with `--leaked`: both work beside the mark. A rotation without `--leaked` ends no session. Then, with the kernel stopped:

    ```sql
    DELETE FROM idempotency WHERE swarm = '<swarm_id>';
    DELETE FROM deliveries WHERE swarm = '<swarm_id>';
    DELETE FROM messages WHERE swarm = '<swarm_id>';
    DELETE FROM lanes WHERE swarm = '<swarm_id>';
    DELETE FROM seqs WHERE swarm = '<swarm_id>';
    DELETE FROM availability WHERE swarm_id = '<swarm_id>';
    DELETE FROM credentials WHERE swarm_id = '<swarm_id>';
    DELETE FROM sessions WHERE swarm_id = '<swarm_id>';
    DELETE FROM member_launch WHERE swarm_id = '<swarm_id>';
    DELETE FROM spawn_history WHERE swarm_id = '<swarm_id>';
    DELETE FROM lineage WHERE swarm_id = '<swarm_id>';
    DELETE FROM proposals WHERE swarm_id = '<swarm_id>';
    DELETE FROM paseo_intents WHERE swarm_id = '<swarm_id>';
    DELETE FROM intents WHERE swarm_id = '<swarm_id>';
    DELETE FROM paseo_handbacks WHERE swarm_id = '<swarm_id>';
    DELETE FROM paseo_handed_back WHERE swarm_id = '<swarm_id>';
    UPDATE swarm_authority SET driver_epoch = 0, worker_generation = 0, lineage_revision = 0,
        placement_revision = 0 WHERE swarm_id = '<swarm_id>';
    UPDATE paseo_swarms SET placement_project = '', placement_workspace = '', placed_by = ''
        WHERE swarm_id = '<swarm_id>';
    UPDATE grants SET attach_epoch = 0, worker_generation = 0, kinds = ''
        WHERE swarm_id = '<swarm_id>';
    ```
  - A closed comparison window has no time or no reason, or an open one has it. The same in a consumed hand-back is damage of that record only.
- **Who asked for a member** (§12.2). The list of who asked is compared with that of the parent also for a member that a switch brought. That it lacks a driver of an approved proposal, or names nobody, is compared only for a member that no switch brought. In a `native` Swarm no list is compared with that of the parent, because a parent can get a longer list while the Swarm is `native`. That is also why the list of a member that has ended is not compared with that of its parent.
- A parent that only a policy brought has a lineage row only while a switch had imported it.
- A lost authority record cannot be written from what the other rows say, because a wrong authority or `mode_revision` could take away the approval (§12.4).
- An open `rebind` is compared, and settled after the repair, like a `reset`.
- The comparison of the manifest of an open switch may fail at the start, as that of a pending proposal, because `paseo.swarm.mode.commit` repeats it. Of the stored answers, the check also reads that of an open `paseo.swarm.mode.begin`.
- The passphrase of an operator that seems to have none matters more here: without a passphrase an operator acts on a `native` Swarm without an approval (§12.4). `swarm downgrade` asks for the passphrase and then answers as for a wrong one, like `swarm adopt`.
- **Reads and writes.** A switch and a downgrade read all deliveries of the Swarm, and so notice damage in one that ended. The commit of a switch looks for what it ends in the tables, never by an index. For the store limit of §13.4, one window adds at most what a full window may hold. The timer pass closes comparison windows beside a damaged Swarm as it does everything else. `paseo.swarm.register` answers `not_found` like `swarm.create` when the stored Project of its locator cannot be read.
- **After the repair,** a session whose generation a switch retired (`switch_retired`), or whose generation ended before the last switch to `kernel`, is left alone (§14.9).
- **A command on one Swarm reads no other.** `swarm downgrade`, `swarm downgrade prepare` and `swarm receipt consume` run beside a damaged Swarm, as long as the ledger passes the check at the start. `swarm downgrade prepare` refuses with `corrupt_store` while a stored grant names no Swarm, like `swarm adopt`.

**§15.13 Ledgers**

- A Swarm that is under a kernel whose ledger this one refuses goes back to its host first, with the kernel that wrote the ledger (§12.5). Keep that kernel and its home until the host has consumed the hand-back record, because this kernel cannot show it.

**§15.15 Changes within 0.4**

- **Closed objects** of the extension, beside those of the core. A `policy` also stands in a hand-back.

- `lineage_record`: a generated member in a hand-back.
- `paseo_binding`: a binding of the extension.
- `paseo_placement`: the placement of a Swarm of the extension.
- `manifest_entry`: an item that a switch still has to settle.
- `handback_header`: the header of a hand-back.
- `handback_intent`: an intent in a hand-back.
- `handback_delivery`: a delivery in a hand-back.
- `trust`: what an operator says about the host of a comparison window.
- `window_scope`: what a comparison window protects.
- `native`: what the native path decided.
- `capture`: the place of an observation in its run.

**§15.17 Several devices**

- A copy of a kernel home is no way back after a `swarm downgrade` either. The copy still says `kernel`, and two sides would own one Swarm. To repeat the downgrade in the copy does not help: it makes another hand-back, with another `receipt_id` and digest.

**§12.6 Offline adoption**

- **An open switch.** Step 3 also shows the open transition that will be aborted, and step 4 also compares it, or its absence, with what was shown. Step 4 closes an open transition, `fencing_in` or `draining_out`, as `aborted` with reason `operator_adopted`, audited as `swarm.mode.abort`. The effect is that of `swarm.mode.abort` (§14.9): the authority stays, and a `draining_out` Swarm admits again once a Driver attaches.
- **Output.** `closed_transition` is `{"transition_id", "to", "phase", "operation_id"}` and present only if a transition was open; its `operation_id` is the one of the begin.
- **`previous_operator`** of a Swarm that was never adopted is the actor of its `swarm.registered` event, which retention never removes either.
- **Sessions.** A member whose session ended with the revocation is also reached again through a hand-back and a new switch, whose commit binds the sessions to the new Driver. The recommended recovery is the ordinary online hand-back (§14.9): start `serve`, attach the new Driver, and let the new operator begin and commit the transition to `native`. It needs nothing from the revoked Driver: what is still queued for its sessions keeps the drain open until the deadline, and the commit then settles it. The offline downgrade (§12.5) is for a kernel that cannot run.
