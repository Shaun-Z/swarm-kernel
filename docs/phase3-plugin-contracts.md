# Phase 3 plugin contracts

> **Method names since H1-6.** This document uses the names of its time. The methods of the migration extension now have the prefix `paseo.` on the wire and in request files (`swarm.mode.begin` is `paseo.swarm.mode.begin`), and they need the `ext.paseo` capability: `protocol/SPEC.md` §15.12.

Design for the Paseo plugin as the kernel-primary Driver. The accepted ADR
selects one passphrase approval per manual spawn approval, gated rollback
including offline, detection-only for native bypass, and drain-before-cutover.
New kernel-primary work is refused during outages. There is no local admission
queue. Off and Shadow keep the phase-2 path outside an explicit transition.
Shadow comparisons never supply authoritative state. The examples below name
local states and records, rather than prescribing wire enum names.
[Accepted ADR](https://github.com/Shaun-Z/paseo-agent-swarm/blob/main/.forge/adr/261209-140000-kernel-phase3-kernel-primary.md) ·
[Switch inventory](phase3-switch-inventory.md) ·
[Member lifecycle](phase3-member-lifecycle.md)

Everything new is design only. Existing plugin behavior and entry points are
from code reading. In this document, **needs SPEC** identifies a dependency
for P3-3. The drain budget is 60 seconds (#944). The sole attached Driver
connection per Swarm is the execution permit (#970). The phase-2 protected
control storage platform remains the starting assumption (Linux with procfs).

## 1. Per-Swarm execution permit

**State machine.** A provisioned worker starts by claiming its host-local
`worker_generation`. To drive a kernel-primary Swarm it calls
`driver.attach` on its authenticated 0.3 connection with the Swarm,
`expected_mode_revision`, `worker_generation` and `operation_id`. The kernel
binds the Swarm's sole attachment to that connection and returns
`driver_epoch` and `mode_revision`.
The attachment is the cross-worker execution permit. New attachment, switch
commit or offline downgrade advances `driver_epoch` and lapses the old leases.
A lower generation gets an audited `conflict / stale_worker`. The same
generation may reattach on reconnect. A higher generation supersedes the
current attachment. Leasing, reporting and completing a bind require the
attached connection. Requests on another or superseded connection can get
`not_attached` or `attachment_revoked`. Old-epoch reports get
`epoch_advanced`. A Workspace move changes a checked placement revision
under the same stable Swarm identity.

Within an attached worker, serialize Swarm effects in one in-process gate.
Claim work, enter the gate and recheck current mode, local fence, worker
generation, attachment and exact claim/binding before crossing the native
boundary. Hold the gate through the effect and durable result recording.
Never move a claim to a new socket. The existing nested create hook can read
its published reservation without reentering the gate or authorizing a bind.
Direct send admission, timers, callbacks and open/turn/archive hooks may
wake the Driver through this gate. Primary Feed and status are reads with
no native queue wake. Read-only UI can observe a transition while the effect
gate is occupied. Order multi-Swarm gates by stable key. Do not hold the
global control-index update lock while waiting for an effect gate.
[Current local locks](../../server/research-team.ts#L42) ·
[Timer/cleanup](../../server/team-messenger.ts#L661) ·
[Open-hook lock constraint](../../server/team-environment.ts#L91)

**Transitions.** Begin closes ordinary admission on the authority being
fenced. While `draining_out`, a Driver may reattach and lease only work
in the frozen settlement manifest before its deadline. Switch commit
revokes the attachment and advances `driver_epoch` even if the Driver
connection remains open. Old contexts cannot start another effect. Carry
any unresolved native call into settlement as may-have-run.
On promotion, stable Off/Shadow remain kernel-independent until the
durable host barrier closes their admissions. The host then permits only
enumerated old-path settlement within the accepted deadline. The new
Driver attaches after commit. Yielding, quiescence and unresolved native
effects are enforced by the host gate and journal. A live, unfenced old
worker blocks readiness even if its lease has lapsed.

**Durable worker counter.** Keep an owner-only generation namespace per
Paseo daemon installation under the protected control root, outside
checkouts and independent of a Workspace, credentials, or an individual
kernel connection. Store the counter as an append-only sequence of claimed
integer generation slots. The installed worker claims its generation once
at startup, before any attach; a worker on a never-provisioned Off host
does not create these files and claims its first slot if it provisions
the host. Allocate the next generation by taking one greater than the
largest committed or reserved slot and publishing the new numbered slot
exclusively through the protected file adapter. On an existence collision,
read the top again and retry allocation. Sync the record and its directory
before using that number. A crash after reservation may leave a gap.
Never reuse a slot, rewrite a counter downward or delete the high-water
evidence during worker lifetime. A later compaction must explicitly
preserve that invariant. Surface allocation/corruption failure as blocked;
a lost or rolled-back counter never silently starts at 1 for an existing
installation. The kernel's persisted highest accepted generation adds a
second guard against rollback.

A worker retains its startup generation in memory, including across
reconnects. It cannot refresh the number by reading the counter or
allocate a newer one to retry an attach. On live takeover, a newer
generation becomes authoritative only after accepted attachment. Check
the host journal for unresolved old work before allowing conflicting new
effects. The counter is scoped to the single daemon installation in
Phase 3. Handing the Swarm to another installation needs a separately
authorized ownership transfer with monotonic continuity.

**Effect journal and recovery.** The host fence and effect journal remain
durable. Record the worker generation, Driver epoch, mode/placement
revisions, operation and claim identity, native handle, expected binding
and request key. Persist a conservative may-have-run marker before crossing
the boundary. Record positive evidence or definite refusals against the
same key. A socket close invalidates local effect contexts. A reconnect
must attach again where allowed and cannot revive an old lease. A request
already submitted to Paseo may outlive the socket or worker. Use native
evidence and the original request ID, or preserve the uncertain outcome.
Do not start a new effect from a stale or disconnected context. If an
unresolved native placement mutation could reach a replacement binding,
remain blocked until the host can prove quiescence. When the kernel stops
no Driver can obtain a valid attachment. Keep the host barrier and
journal for offline settlement; kernel-home lock acquisition proves server
exclusion and gives no proof of a native effect's outcome.

**needs SPEC:** Equal-generation reconnect and operation replay must let
the plugin distinguish an earlier attach receipt from a valid binding on
the current socket.

**Tests:** Start two workers concurrently and show their allocated
generations are distinct even with an exclusive-create collision. Kill
during slot allocation and confirm the next worker never reuses a
published generation. Attach both workers in order, verify old leases
lapse and a late report or stale re-attach after reload fails. Test socket
disconnect and worker kill with a previously submitted Paseo request,
reattach at the current worker generation, settlement-only leases from
the frozen manifest during `draining_out`, and commit/downgrade revocation
with a wedged connection. Check `not_attached`, `attachment_revoked`,
`stale_worker` and `epoch_advanced` at their respective boundaries.
Prove the in-process gate serializes effects and terminal journal writes.
Stop the kernel and check zero new Driver effects. Retain checks for
reentrant open on create, stale tool closures, legacy wake fences and
unresolved receipt recovery.

## 2. Local fence record and recovery

**State machine.** `stable → requested → blocking → settling →
awaiting kernel receipt → reconciling → stable`. A failed preflight leaves
the stable state intact. Once blocking persists, either finish that operation
or use a separately authorized, reconciled decision to change course.
Unknown kernel commit outcome enters recovery and holds admission closed.
The kernel's stable mode is authoritative. The host fence controls readiness
to start effects, so a committed primary mode can still be blocked locally.

**Durable records.** In protected daemon storage retain installation and pinned
kernel Node/home, stable Project/Swarm identity, source and target modes,
operation ID, expected control/mode/Driver/worker/placement and policy
revisions, reviewed policy/lineage and expected-difference digests, barrier
time, settlement deadline, worker quiescence proof, and bounded disposition
records plus a manifest digest. Save received kernel receipt, verified
resulting revisions and local reconciliation progress. Commit checkpoint
records with compare-and-swap and atomic owner-only replacement, with a
monotonic high-water mark. Preserve enough history to reject replay and
explain a interrupted transition. Scope receipts and manifests to stable
Swarm identity even after a Workspace move.

**Failure and recovery.**

| Starting point | Plugin action |
| --- | --- |
| Local fence closed, kernel reply lost | Look up original operation ID. If committed and digests/revisions match, record its receipt and finish reconciliation before reopening. If absent, keep blocked and resume that exact authorized plan only when the approval is still valid. Otherwise require fresh approval. If conflicting or unreachable, stay blocked. |
| Kernel committed, local receipt or final mark missing | Reconcile the committed record and original dispositions. Never rerun an effect because its local receipt is absent. Republish the mode only after verified reconciliation. |
| Corrupt or rolled-back control record | Reject cached mode and writes. Query the pinned kernel and repair from verified state, retaining a blocked phase when the fence proof is missing. No label, checkout or title-based recovery. |
| Local marker and index both absent after restart | On a provisioned host, block all kernel-authority scopes pending explicit Operator reconciliation. If recovery cannot tell whether a local scope is one of them, keep the scope unavailable as well. The absence of both files is not evidence of a virgin scope. There is no new bootstrap anchor. |

**Lost-record reconciliation.** The plugin or CLI authenticates to the pinned
kernel with an existing authorized Operator credential and lists the bounded
read-only `swarm.list` candidates. Display the registered Paseo Project and
Workspace refs, Team title, registration time, mode and revisions alongside
the kernel `swarm_id`. Show any unavailable scope metadata as unknown,
including for old enrolments, which retain their existing registration
identifiers. These fields support human review. A title, checkout file ID
or singleton result cannot select a mapping.

The human chooses the candidate and reviews the explicit mapping between
its kernel `swarm_id` and the local installation, Project, Workspace and
Swarm scope. Use the existing terminal token+passphrase approval flow
for `swarm.reconcile`. Submit `swarm_id`, the pinned kernel's `node_id`,
the opaque daemon and plugin `installation_ref`,
`expected_registration_revision`, `expected_mode_revision`, `host_scope`
(opaque `project_ref`, `workspace_ref` and optional `team_title`) and
`operation_id`. The grant binds all of these fields. The kernel checks
the node and revisions before it
audits the mapping, advances `registration_revision` and leaves authority
unchanged. On a lost reply, look up the original operation and verify its
parameter digest before using the receipt. Re-read `swarm.mode.get` and
rebuild the local control record from the approved mapping, receipt and
current authority. Keep the host blocked until
the mapping and recreated record are verified. If no authorized Operator
credential is available, the list is ambiguous to the human, or the
approval/receipt disagrees with the live scope, remain blocked. Never
fall back to `swarm.register` or automatically match a candidate.

**needs SPEC:** Bounded per-item disposition proof with pagination or
digest verification for transition recovery.

**Tests:** Kill after the local barrier, after the kernel transaction, and
after the local receipt before ready. Recover with the original ID and no
extra effects. Exercise corrupt index, stale watermark, foreign scope and
both local records missing with a fresh worker and a stopped kernel. With
an authenticated kernel, test a singleton and several list results without
human approval, a candidate without legacy display metadata, a mismatched
approved scope, node or installation, a stale revision, and a lost reconciliation reply after
commit. Only audited token+passphrase reconciliation can restore a known
mapping. Assert no fall-through to Off and no call to `swarm.register`.

## 3. Drain-before-cutover and item dispositions

**State machine.** Freeze the old admission set after the barrier. Include any
direct send already admitted, old Workspace queues covered by the scope, and
already-issued lifecycle work. Disable ordinary wakes. Settle only entries
enumerated in the frozen set and track them to terminal disposition. Use the
legacy outbox's existing checks for unchanged old-authority delivery.

The accepted drain budget is **60 seconds** from the first known answer to
begin, not from the admission barrier: the human approves begin while the
native path is already closed. The cutoff is the smallest of those 60 seconds,
the kernel's `drain_deadline_ms`, the expiry of the approved plan and the
item's own deadline. Compute the absolute cutoff once, persist it before the
first effect, and use a monotonic timer while active. If the reply to begin
was lost, the period is at most what is left until `drain_deadline_ms`; if
nothing is left, every waiting item is given up.
A restart cannot grant another drain period. On recovery, continue only with
a demonstrably valid remaining budget. At cutoff, abandon proven unattempted
work, record uncertain results, and stop starting old effects. Work with an
unfenced worker or unresolved placement collision still blocks the cutover.
[Native drain state](../../server/provider-queue.ts#L102) ·
[Native receipt handling](../../server/team-messenger.ts#L397)

| Item as the barrier closes | Old-authority disposition and durable evidence |
| --- | --- |
| Queued and proven unattempted | Drain within the bounded window with the original native key. If it expires or cannot start by cutoff, explicitly retire with reason and timestamp. Do not import it into the kernel queue. |
| Direct pending or outbox sending | Finish an already-issued call or reconcile by original delivery ID. If it may have run and evidence is inconclusive, preserve uncertain. An empty Paseo inbox is insufficient evidence of no attempt. |
| Accepted by Paseo | Keep the observed native acceptance and reference. It remains a native handoff, even if the recipient has yet to process it. Retain that provenance. |
| Already uncertain | Keep the uncertainty and evidence considered. No delivery attempt under either new authority. A later receipt can clarify history without reopening admission. |
| Pending native spawn proposals | Mark retired for cutover in the protected settlement record. Leave any old Project proposal file as read-only legacy history and disable old approval RPC effects. Resubmit through `member.spawn` with a new kernel request ID and review the new digest. Never carry an old approval across. |
| Reserved, incomplete sessions | Verify native reserved ID, launch, receipt and ancestry. Finish a valid native admission within the approved preparation, or reconcile and clean the reservation. The switch from Paseo does not repair one: it is refused with `spawn_unfinished` while a session of an unapproved reservation runs. Do not bind a replacement just because labels match. Parentless live legacy members block cutover until terminated or explicitly re-approved with lineage. Show imported members with a current verified binding as active and the rest of the approved lineage as admitted with the kernel deadline. |

**Durable records.** Store safe item references, source Workspace/revision and
authority, original delivery/operation/reservation ID, attempt status,
proof reference, terminal disposition and time, and reason. Preserve audit
entries and old ledger history. Use pagination and limits for settlement lists
without omitting unresolved items from completeness checks.

**Failure and recovery.** Check the frozen set and reconcile each item by its
original ID after a crash. Continue only enumerated settlement work.
List abandoned items to authorized Operators with reference, kind, time
and reason. List uncertain items independently so users can see which may
already have taken effect. Never order a resend for uncertain work.

**needs SPEC:** fence acknowledgement and settlement manifest limits,
reason vocabulary and representation of an incomplete/abandoned handoff,
deadline fields, and the lineage migration preview/commit result.

**Tests:** Queue drains to handoff, queued cutoff abandons, an already accepted
recipient turn survives the switch, ambiguous native send stays uncertain,
old proposal approval is rejected, and interrupted reservation resolves
only against its original ID. Check the operator list and totals after
lost reply and restart. Exercise clock changes without extending the budget.

## 4. Gated downgrade and offline receipt consumption

**State machine.** `primary → blocking → old Driver fenced → committed
downgrade → host reconciliation → native ready`. Online rollback uses the
same fence discipline as promotion. Offline rollback first closes host
admission and fences the Driver, then the pinned CLI takes the existing
kernel-home lock. The CLI verifies the scoped Operator's terminal passphrase
against the protected store, checks revisions, settles kernel deliveries and
intents and commits downgrade, audit and receipt in one transaction. The
lock proves that `serve` is excluded. No new Driver effect can proceed
without a valid attachment while the kernel is stopped. Neither the home
lock nor loss of attachment settles an already-submitted Paseo effect. The CLI releases the
lock only after its durable result exists, and a restarted kernel honors
the committed mode.
[Offline contract](https://github.com/Shaun-Z/paseo-agent-swarm/blob/main/.forge/adr/261209-140000-kernel-phase3-kernel-primary.md#L185) ·
[Kernel-home lock](../crates/kernel/src/home.rs#L212)

**Durable records.** The approval plan includes the exact operation ID,
target mode, Node/installation/Swarm, prior and next revisions, operator
credential revision, and a settlement manifest commitment. The plugin
persists its host barrier, proof of stopped/fenced workers, and a consumption
operation ID before verification. It invokes the pinned CLI with exact
home and operation, without passing the passphrase, receipt secrets or
token material in argv, environment, logs or plugin RPCs. The receipt file
is a hint. Require authenticated evidence at the CLI/store boundary that
the operation committed. Bind consumption to this installation and local
fence. Use a durable spend and allow an idempotent retry only for the same
consumer operation and input. Retain progress for a crash after spend.

Before local native readiness, reconcile from an authoritative snapshot
fixed to the downgrade revisions:

- Terminal kernel messages retain their outcomes. Retire queued work as
  specified by the rollback settlement. Preserve ambiguous in-flight
  delivery and intent outcomes. Never construct native outbox entries
  from them. Reconcile epoch and native receipt evidence before releasing
  the local barrier.
- Reconcile the approved configured policy, generated lineage, generation,
  live placement and native receipts. Keep archived or revoked generations
  retired in the native layer. Finish safe pending archive work through
  its fenced disposition or remain blocked if it could revive authority.
  Rebuild only verified bindings. Keep unbound/admitted entries visible
  without claiming a native session exists.
- Materialize the reviewed effective native mirror, including Stop All's
  disabled auto-admission and updated concurrency. Do not resurrect a
  stale checkout policy, pending proposal or stale launch reservation.
  If returning to Shadow, require a fresh approved comparison baseline
  and window before treating observations as current evidence.

**Failure and recovery.** An invalid, stale, foreign, replayed or unverifiable
receipt leaves the barrier closed. A crash after store commit can recover
and republish the receipt by original operation ID. A crash after spend
continues only the same local reconciliation. Rerun each idempotent step
against its original key and expected generation. If the store is corrupt,
the home lock is busy, the CLI cannot be verified, or quiescence/placement
cannot be proved, remain blocked. Same-UID store tampering is the accepted
R1 residual. A receipt file or a disconnected socket does not prove a
passphrase was verified.

**needs SPEC:** offline CLI request and terminal approval contract, safe
machine-readable read/consume with same-operation replay and distinct
foreign/stale outcomes, settlement semantics for kernel claimed intents
and delivery classes, authoritative hand-back snapshot including retired
members and pending native cleanup. Clarify which principal can inspect
the receipt and whether verification/consumption happens in one CLI call.

**Tests:** Kill during settlement and between store commit, receipt
publication, consume and host publication. Verify a second consume with
different parameters fails, previous receipts never unlock a new
generation and a busy home lock refuses. Test a stopped kernel with a
still-running Driver, late archive after replacement, stale saved Stop
All settings and missing authoritative snapshot. Check that a returning
kernel cannot admit under the old mode.

## 5. Feed view proof, pages, export and caches

**State machine.** `no proof → scoped Operator view or current-member
attestation → filtered pages → expired/revoked/unavailable`. The kernel
accepts the scoped Operator **token** for `message.get` and
`message.list`. Feed does not require a kernel read grant or terminal
passphrase approval. Kernel read grants retain only the
`shadow_diagnostics` purpose. The plugin verifies the UI operator
before using its token and binds an expiring view continuation to that
operator and Swarm. Keep the continuation in memory, require it on each
plugin Feed call, and drop it on unmount, identity/scope change, expiry
or revocation. This is a plugin-side caller proof. A generic RPC cannot
bootstrap it by supplying a Workspace ID or cursor.

Member viewing uses the authenticated Driver's attestation of the
current `viewer` session and epoch. The kernel filters to that member's
messages. An Operator reads everything in the Operator's authorized
Swarm, so the plugin never uses an Operator request as a substitute
for a Driver-attested member query.
[Existing Diagnostics proof](../../server/shadow/operator.ts#L291) ·
[Kernel read ACL](../protocol/SPEC.md#L239)

**Durable records and cache boundaries.** Kernel owns authoritative history
and provenance. Do not persist proof material or client Feed pages to local
drafts, export settings or query persistence. In-memory cache keys include
authenticated viewer/continuation and credential generation, Swarm, mode
and view revisions, filters and cursor chain. Store the reported `as_of`
provenance per page. Reset pages when their authorization scope changes;
a cursor cannot migrate between
viewers. Server authorizes every page, reread, and export, including resumed
or paged export. Use the common protected-path guard and an approved
access-controlled destination. Export only the filtered projection,
preserve provenance, and publish atomically after validating the view
through completion.

The existing client combines native timeline and ledger data. In primary,
show Paseo timeline/history in a separate native pane under Paseo's own
permissions. It may show a lower bound of bypass traffic, with no authority
to fill missing kernel messages, edits, citations or delivery outcomes.
Do not reveal inaccessible reference metadata through preview or export.
[Current Feed projection](../../client/ResearchTeam.tsx#L118) ·
[Native reads](../../client/useTeamHistory.ts#L79)

**Failure and recovery.** On expired/revoked proof or identity change,
clear the Feed result and any pagination/export buffers. On kernel outage,
show unavailable and a last-confirmed status timestamp. Do not expose
cached content when its proof cannot be revalidated. A lost page can be
retried only in the same valid view. New proof starts a new page chain.

**needs SPEC:** §14.11 Operator token scope and Driver-attested member
viewer validation, cursor binding, canonical message/ref and `as_of`
provenance, and authoritative status projection. Specify the error for
revoked or invalid viewers and the cursor behavior after member epoch
changes. Export reuses the same page authorization; the plugin's
continuation lifecycle is local.

**Tests:** Agent invokes generic RPC with forged IDs; Operator proof from a
different Swarm; member read of peer-only thread; scope/cursor substitution;
expiry during page and export; revoked credential with stale query cache;
outage with native history still present; content or unreadable cite never
leaks through merged UI or unauthorized export.

## 6. Model guide review and isolated draft staging

### Guide read, proposal and host review

**State machine.** `request → capability check → current revision recheck
→ read/propose`. Managed guide read and propose require Driver-attested
epoch and a fresh, audited `capability.check` using the current
policy/lineage revision. Recheck before returning private guide data or
publishing a proposal. No durable grant is inferred from a previous check.
Keep provider catalog validation and Project-side rendering local.
Respect the existing default Role, `paseo.read` and ancestor semantics.

`proposal → host review prepared → receipt spent → effect recorded`.
The Operator review remains a Project file operation. Bind a single-use
host receipt to action, operation ID, daemon/installation, Project/
Workspace/Swarm, placement/control revision, proposal and reviewed
result/baseline digests and expiry. Use the protected host approval proof
with a continuation, spend before writes, and apply under the Project
lock. Reject a generic RPC carrying a Workspace and proposal ID without
that proof. Preserve the existing baseline/diff and partial-write recovery
checks. A Project proposal record or old approval marker supplies no
authority.
[Current proposal](../../server/model-guide.ts#L184) ·
[Review writes](../../server/model-guide.ts#L295) ·
[Host receipt spend](../../server/shadow/approvals.ts#L46)

**Durable records.** Protect prepared receipt bindings, spent record and
the effect journal outside agent-writable checkout state. Link proposal
digest, baseline and result digest to the host journal. Publish Project
proposal/guide and its review record separately as materialized data.
Project-writable proposal bytes are rechecked against the digest.

**Failure and recovery.** Refuse guide reads/proposals on kernel outage.
Host-only guide review can proceed during an outage while scope,
receipt, baseline and host fence remain verifiable. It cannot change
communication policy or create kernel work. If approval crashes after
a possible write, inspect the original protected journal and result digest,
finalize the same operation or require a new review. Never accept a modified
proposal on a spent receipt. A host revision conflict or in-progress
transition blocks new host-side effects until settled.

**needs SPEC:** capability names, allowed scope and current session/epoch,
policy and lineage revision tuple, negative reasons and rules for revision
recheck including concurrent policy changes. Keep audit payload redacted.

**Tests:** Guide read/propose denied after epoch or grant revocation;
kernel outage blocks tools but a current host review succeeds; replay,
foreign scope, stale digest, fake RPC origin, partial apply after receipt
spend, and no policy or delivery mutation from guide approval.

### Load and Git import

**State machine.** `preview → isolated staged draft → approved Apply
snapshot → publish via intent`. In primary save draft artifacts only.
Stage file content, paths, draft configuration, intended destinations,
prompt/reference provenance, and imported record metadata outside active
launch/read paths. Preview shows current staged and active revisions
with conflicts. Existing native paths may currently write active
definition and imported prompt/record files. Replace that use in primary
with a staging path. Discard does not touch active files.
[Load](../../server/research-team.ts#L551) ·
[Git import](../../server/git-team.ts#L173)

**Durable records.** Owner-only protected data keyed by install, Swarm
and draft ID. Immutable content manifest with digest per artifact and
aggregate digest, source provenance, and expected preimage digest per
destination. Apply captures an immutable snapshot of that manifest;
later edits create a new revision. Bound bytes and items, and retain
parts referenced by pending Apply or recovery. Paths project into the
approved Project/package only after destination validation.

**Failure and recovery.** Verify source/destination identity and digest
at Stage and before Apply publication, including absent-file preimages.
Reject aliases, symlinks and stale revisions. Failed Stage leaves active
files byte-identical. A partially published, authorized plan keeps its
journal at the original operation ID. Resume only matching writes; flag
conflict rather than overwrite user edits. If staged draft handling is
available during outage, classify it as non-authoritative editing only.
Apply remains unavailable.

**needs SPEC:** Apply/staging manifest digest and canonicalization rules,
expected policy revision and scope, and intent claim/result fields for
approved publication. Draft bytes and host-local pathnames stay with
the Driver unless an approved wire contract requires them.

**Tests:** Load/Git with mixed definition, prompt and shared record updates
produce no active file diff or hook effects before approved Apply; denied
mixed-path import, lost staging reply, concurrent edit, stale digest,
crash after partial publication, discard of an unrelated draft.

## 7. Driver execution of an atomic Apply plan

**State machine.** `draft → reviewed candidate → terminal-approved plan →
kernel committed or prepared/blocked → claimed intent → executing →
verified/failed/uncertain → reconciled`. Validate candidate and materialize
an immutable launch/prompt bundle before review. The terminal approval
covers the exact policy revision and plan, not an editor's current state
at consume time. The kernel commits the policy and plan together, or
retains a prepared state that blocks execution/admission until the plan
is durably recovered. A successful commit acknowledges authorization
while the UI shows native effects in progress.

Standalone Reset is a token-only, audited Operator action. Call
`member.reset` with `swarm_id`, `member_id`, `expected_session`,
`replay_key` and `operation_id`. The reset intent uses the launch and
prompt digests from the last completed create or reset for that member
generation, recorded when its bind completed. Keep the approved content
bundle available by digest for Driver execution. Show Reset unavailable
on `conflict / launch_unknown`, which includes imported sessions with
no approved launch. Use a gated `policy.commit` plan with a reset entry
for new or changed digests.

The attached Driver claims the appropriate work, enters the in-process
Swarm effect gate, and verifies the plan, claim and current Driver
epoch, placement/member generation and expected native binding before
every effect. Serialize Project writes under the Project lock in the
agreed order. Use the authorized content bundle,
provider/Profile launch snapshot and capability requirements. Native
session or Workspace create uses the original reservation and request key;
reset retries do not generate another UUID. Archive addresses the exact
approved generation, never a label match. Publish a binding only after
native setup verification. Handle nested interactive open as the
read of its current reservation through the nested hook path in §1.
[Current Apply](../../server/research-team.ts#L474) ·
[Native archive/create](../../server/research-team.ts#L421) ·
[Generated startup](../../server/generated-members.ts#L132)

**Durable records.** Keep the approved draft/launch/prompt manifest and
digest, original operation ID and expected policy/placement revisions.
Journal each intent's ID, bound Driver/claim epoch, expiry, target member
generation and native reservation, idempotency key, expected preimages,
receipt and resulting binding digest. Record attempt before the effect
and evidence after. Keep plan references until the kernel has settled all
intent outcomes. The local record is Driver evidence. The kernel owns
the authoritative operation/intent status.

**Failure and recovery.** An original-ID query handles lost commit or
claim/report replies. A stale or expired claim has no authority to start
another effect. A known already-created session may be adopted only after
checking the exact reservation, launch and current generation. A missing
reply after a possible native call requires reconciliation. If the evidence
cannot settle it, retain uncertainty and pause dependent work. On
revocation fence relevant intents before replacing/archiving bindings.
Revalidate publish/claim authority after process restart. An incomplete
plan or unresolved dependency must never reopen legacy create/reset or
silently accept a new Apply with different content.

**needs SPEC:** atomic policy+plan operation or prepared recovery, intent
dependencies and claim/report/get/reconcile shapes, durable digest
canonicalization, Driver generation and stale evidence rules, bind/result
atomicity or recoverable ordering, and when new admissions may resume.
Specify what prevents an intent claim or delayed binding after rollback.

**Tests:** Kill the plugin before/after policy commit, plan publication,
Project writes, native create, bind and report. Lose a create receipt and
verify no duplicate session. Retry a reset with the stable key and verify
the old archive does not target the new epoch. Check that Reset uses the
last bound launch even after a draft edit, refuses an imported session with
no approved launch, and requires gated Apply for changed digests.
Test stale policy/launch
digest, drifted preimage, lost report, revoked/expired claim, incomplete
provider startup and Switch/Stop All while an Apply intent is in flight.

## 8. Operator surface, outage state and documentation copy

**State machine.** Render verified Off/Shadow/Primary, cutover requested,
blocking, settling, awaiting receipt, reconciling and ready. Expose a
blocked reason including Driver cannot be fenced, mismatch, receipt
recovery or unavailable store. Display mode and health separately.
In primary show ready, unavailable or reconciling for Driver and kernel
state. Pending work represents an admitted kernel action or an explicitly
reviewed transition, not a local fallback queue. A lost response can
display outcome unknown and offer refresh/reconcile by original ID.

**Durable records.** Use the verified fence, settlement dispositions and
kernel receipt for UI state. Show mode and control revision, settlement
deadline, abandoned and uncertain lists, last verified status/time, and
Driver connectivity. UI ephemeral state contains the scoped proof or
review continuation only. Trigger terminal approval using the exact
prepared action, then poll/query its receipt without echoing credentials.
Do not render cached privileged reports after scope/credential change.

**Failure and recovery.** Outage refuses managed send, proposal, Apply and
lifecycle operations before any new native effect. Pause claims. Keep
native conversation UI and separately labelled diagnostics available where
authorized. Host-only guide review has the limited exception in §6. Do not
prompt the member to use native fallback. An explicitly authorized online
or offline rollback follows §4. Keep authenticated status and unclassified
native bypass detection in separate UI categories, and display the counts
as a lower bound where only partial coverage is visible. Destroy,
promotion and migration are disabled while primary.

**needs SPEC:** mode/transition and Driver health status fields, typed
unavailable/not-ready/uncertain/refused/revision-conflict reasons and
settlement item references. Map typed results to stable localized keys.
Never render raw kernel diagnostics to members.

**Tests:** Pending switch, timeout and abandoned list, unknown distinction,
wrong receipt, lost connection and stale status, partial Apply/rollback,
boot with both records missing, and translation key/placeholder parity.
Ensure all managed controls with no current intent stay disabled after
an outage or reload.

### Proposed translation keys

The keys and draft strings below are for `shared/messages.ts` during
implementation. Preserve placeholders across all four locales.

| Key | en | ko | ja | zh |
| --- | --- | --- | --- | --- |
| `primary.mode` | Kernel-primary | 커널 우선 | カーネル優先 | Kernel 主导 |
| `primary.switchReview` | Review the mode change | 모드 변경 검토 | モード変更を確認 | 审阅模式切换 |
| `primary.blocking` | Swarm actions are paused for the mode change. | 모드를 변경하는 동안 스웜 작업이 일시 중지됩니다. | モード変更のため Swarm の操作を一時停止しています。 | 切换模式期间，Swarm 操作已暂停。 |
| `primary.settling` | Finishing work on the previous path until {{time}}. | {{time}}까지 이전 경로의 작업을 마무리합니다. | {{time}} まで以前の経路の処理を完了します。 | 正在处理旧路径的待办工作，截止时间为 {{time}}。 |
| `primary.fenceBlocked` | The previous Driver has not been fenced. Swarm actions remain paused. | 이전 드라이버가 아직 차단되지 않았습니다. 스웜 작업은 계속 일시 중지됩니다. | 以前のドライバーをまだ遮断できていません。Swarm の操作は引き続き一時停止中です。 | 尚未隔离旧驱动，Swarm 操作仍暂停。 |
| `primary.awaitingReceipt` | Waiting for the kernel receipt. | 커널 영수증을 기다리는 중입니다. | カーネルの処理記録を待っています。 | 正在等待 Kernel 回执。 |
| `primary.reconciling` | Verifying session and delivery state. | 세션과 전달 상태를 확인하는 중입니다. | セッションと配信の状態を確認しています。 | 正在核对会话和投递状态。 |
| `primary.ready` | Swarm actions are ready. | 스웜 작업을 실행할 수 있습니다. | Swarm の操作を実行できます。 | Swarm 操作已就绪。 |
| `primary.abandoned` | Work abandoned during the switch | 전환 중 폐기된 작업 | 切り替え時に破棄された処理 | 切换期间已作废的工作 |
| `primary.uncertain` | Work with an unknown outcome | 결과를 확인할 수 없는 작업 | 結果を確認できない処理 | 结果不明的工作 |
| `primary.abandonDeadline` | The drain deadline passed before delivery started. | 전달이 시작되기 전에 처리 기한이 지났습니다. | 配信を開始する前に処理期限が過ぎました。 | 尚未开始投递，清空队列的期限已到。 |
| `primary.proposalRetired` | This proposal was retired at cutover. Submit it again for review. | 전환 시 이 제안이 폐기되었습니다. 검토를 위해 다시 제출하세요. | 切り替え時にこの提案は破棄されました。確認のため再提出してください。 | 此提案已在切换时作废。请重新提交审核。 |
| `primary.unavailable` | Kernel unavailable. New managed actions are paused. | 커널을 사용할 수 없어 새 관리 작업이 일시 중지됩니다. | カーネルを利用できないため、新しい管理操作を一時停止しています。 | Kernel 不可用，新的托管操作已暂停。 |
| `primary.driverHealth` | Driver connection: {{state}} | 드라이버 연결: {{state}} | ドライバー接続: {{state}} | 驱动连接：{{state}} |
| `primary.lastVerified` | Last verified at {{time}} | 마지막 확인: {{time}} | 最終確認: {{time}} | 最后核对时间：{{time}} |
| `primary.revision` | Mode revision {{revision}} | 모드 리비전 {{revision}} | モードのリビジョン {{revision}} | 模式修订 {{revision}} |
| `primary.offlineRollback` | Start offline rollback review | 오프라인 롤백 검토 시작 | オフラインのロールバック確認を開始 | 开始审阅离线回退 |
| `primary.feedViewExpired` | Feed access expired. Open a new view. | 피드 접근이 만료되었습니다. 새 보기를 열어 주세요. | フィードの閲覧権限が期限切れです。新しいビューを開いてください。 | Feed 查看权限已过期，请重新打开视图。 |
| `primary.nativeHistory` | Paseo history | Paseo 기록 | Paseo の履歴 | Paseo 历史 |
| `primary.applyPending` | Policy committed. Waiting for session changes. | 정책이 커밋되었습니다. 세션 변경을 기다리는 중입니다. | ポリシーを確定しました。セッションの変更を待っています。 | 策略已提交，正在等待会话变更。 |
| `primary.stagedDraft` | Changes staged for Apply | 적용을 위해 준비된 변경사항 | 適用待ちの変更 | 已暂存，等待应用 |
| `primary.disabledInMode` | This action is unavailable in kernel-primary mode. | 커널 우선 모드에서는 이 작업을 사용할 수 없습니다. | カーネル優先モードではこの操作を利用できません。 | Kernel 主导模式下无法执行此操作。 |

### Draft README Limitations addition

> Kernel-primary is opt-in per Swarm and requires Operator passphrase
> approval for each switch. It stops admitting new managed work during an
> outage. The plugin preserves possibly accepted work for reconciliation
> and never switches to native delivery automatically. Rollback requires
> separate approval and settlement. The switch review lists expired or
> abandoned work and shows uncertain outcomes separately.
>
> Paseo remains the session Driver. Handoff means Paseo accepted the
> prompt. The kernel relies on the Driver's session identity and occupancy
> reports. A compromised or faulty Driver can misreport identity or
> capacity. Native `send_agent_prompt`, native lifecycle, provider
> subagents and other host channels remain outside kernel enforcement.
> Their detected traffic is a lower bound. An unsandboxed member running
> as the same OS user may tamper with local driver or store state. Managed
> kernel-primary provisioning initially uses the Linux protected-host
> adapter. Off remains the default.

### Draft OVERVIEW changes

> An Operator may enable Shadow to compare decisions or explicitly
> switch a reviewed Swarm to kernel-primary. In kernel-primary the
> kernel authorizes and queues managed messages, and the Paseo Driver
> hands them off to bound sessions. The Feed shows kernel-authorized
> history separately from Paseo conversation history. During an outage,
> managed actions pause and the plugin shows the last verified status.
> Draft imports stay isolated until approved Apply. Destroy, promotion
> and migration are unavailable while the Swarm is kernel-primary.
>
> Native tools remain subject to Paseo and the provider. The plugin
> reports observed bypass traffic separately. Paseo handoff does not
> certify model consumption.

## 9. Test changes and new files

Default Off and Shadow expectations remain in place. Extend existing tests
with explicit mode fixtures only where the feature changes the entry point.
Appoint one fake Driver recorder across the fixtures so assertions see
exact native requests, files, notices and queue mutations. The test plan
below is prospective.

| Existing tests | Change or preserved coverage |
| --- | --- |
| `tests/shadow/native-equivalence.test.ts`, `tests/shadow/drain.test.ts`, `tests/task-051-queue.test.ts` | Preserve existing Off/Shadow results. Add assertions that primary Feed/status/hooks cannot wake the old queue outside the bounded settlement lane, and that direct and capped submits reach the same kernel admission seam. |
| `tests/shadow/control.test.ts`, `tests/shadow/operator.test.ts`, `tests/shadow/approvals.test.ts` | Add primary scope/receipt fixtures. Keep prior marker, path and mode behavior for genuinely unprovisioned Off. Verify that Shadow receipts cannot authorize primary actions. |
| `tests/task-020-phase1-apply.test.ts`, `tests/task-037-spawn.test.ts`, `tests/task-046-workspace-rename.test.ts`, `tests/task-060-spawn-parent.test.ts` | Preserve native helpers and failure cases, add primary dispatch expectations at public RPC/tool boundary. Reuse native creation, grant and placement fixtures for operation identity checks. |
| `tests/shadow/verifier-contracts.test.ts`, `tests/kernel-client/`, `tests/messages.test.ts` | Extend the opted-in 0.3 wire and translation checks once schemas land. Preserve 0.1/0.2 behavior. Check each translated key and placeholder set. |

| Proposed new test file | Evidence |
| --- | --- |
| `tests/primary/fence.test.ts` | Two workers, atomic generation allocation, stale re-attach after reload, kill/disconnect, attachment replacement, stale epoch, settlement-only leasing, all wake entry points and missing control state. Repeat the attachment checks with the real kernel in E2E. |
| `tests/primary/settlement.test.ts` | Controlled clock, frozen old admissions, all item dispositions, bounded deadline and restart, explicit user-visible lists and counts. |
| `tests/primary/downgrade.test.ts` | Fake pinned CLI/store contract, consume idempotency, crash points, stale/foreign receipt, fence and authoritative mirror recovery. |
| `tests/primary/feed-proof.test.tsx` | RPC and UI proof expiry/revocation, cursor and export authorization, cache isolation, native timeline separation. |
| `tests/primary/staging.test.ts` | Guide single-use receipt, stale capabilities, outage exception, isolated imports and partial publication. |
| `tests/primary/apply-intent.test.ts` | Kernel plan and Driver effect faults, stable launch keys and generation fencing for Apply/reset/restore/reconnect/spawn/terminate. |
| `tests/primary/operator-panel.test.tsx` | Transition and outage states, review/receipt flow, abandonment and uncertainty, no fallback, unsupported operations. |
| `tests/primary/live.e2e.test.ts` | Opt-in throwaway dev-session evidence with a pinned kernel build: Phase-2 parity before transition, full switch and rollback, independent SIGKILL cases and native-bypass report. No production daemon. |

Future implementation gates are typecheck, focused and announced serial
full npm tests with complete saved output, Rust/schema evidence from P3-3,
and a coordinated throwaway dev-daemon live run. P3-4 changes documentation
only.
