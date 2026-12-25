# Kernel-primary switch-point inventory

Current behavior is from reading the plugin at `ab35995`. There were no
daemon runs. In Off, plugin-owned operations use Paseo and native storage.
In Shadow, those operations keep the same authority and side effects. The
Observer copies bounded facts and stages to a comparison window. An approved
Shadow Apply also commits a comparison baseline after the native effect.
The current protected mode record supports `off` and `shadow`. Shadow facts,
observations and the comparison ledger carry no authority into phase 3.
[Mode record](../../server/shadow/control-store.ts#L20) ·
[Observer-only boundary](phase2-shadow-design.md#4-observation-path) ·
[Shadow Apply](../../server/shadow/operator.ts#L163)

In this inventory, **existing** methods are in SPEC §7. **Draft** methods
are from kernel-dev's member-lifecycle proposal. **Required seam** means
the effect must be gated or disabled until the ADR defines authorization,
idempotency and recovery. These are design inputs. Nothing here implies a
new method already exists, or settles a human decision.
[Existing methods](../protocol/SPEC.md#7-methods-01) ·
[Member-lifecycle draft and Lead rulings](phase3-member-lifecycle.md#8-lead-rulings-on-7-2026-12-09) ·
[SessionDriver ADR](https://github.com/Shaun-Z/paseo-agent-swarm/blob/main/.forge/adr/261208-034152-kernel-session-driver-project-and-operations.md#1-会话驱动接口sessiondriver)

## Messaging and delivery

### `team_send_message` · direct and capped

- **Off.** `execute` resolves the saved Swarm and checks sender, recipient
  and grant. The uncapped path can use documented label-based routing when
  runtime bindings need repair. It reserves a legacy sequence, writes a
  pending ledger entry, calls Paseo `send`, and writes the outcome. The
  capped path saves an outbox item with a native deadline and immediately
  tries the drain. Paseo queue acceptance is the strongest handoff result.
  **Shadow** copies submit, enqueue, handoff and outcome as applicable,
  with native routing, writes and replies preserved.
  [Entry](../../server/team-messenger.ts#L228) ·
  [Sender check](../../server/team-messenger.ts#L170) ·
  [Capped path](../../server/team-messenger.ts#L355) ·
  [Direct path](../../server/team-messenger.ts#L395)
- **Kernel-primary.** Select authority before native routing or a ledger
  write. Both branches use existing `message.send`: the Driver attests
  the calling live session and epoch from a protected binding, then sends
  the logical recipient, thread, cite, content and a stable idempotency
  key. The kernel admits, resolves or denies against committed policy and
  lineage. Return the durable message ID and state. The Paseo send occurs
  later through a fenced lease, using the bound recipient and stable
  delivery ID. This removes the uncapped direct-send shortcut and the
  checkout label recovery route for managed sends.
  [Admission](../protocol/SPEC.md#L223) · [Driver contract](../protocol/SPEC.md#L249)
- **Native and in flight.** Paseo still receives the rendered prompt.
  Direct native sends and user prompts can still reach the same inbox.
  At cutover account for sends before their pending write, after that
  write, and after the external call but before its receipt is recorded.
  Use the legacy delivery ID for evidence. A missing result or inbox item
  is insufficient to replay. The tool and Feed show admitted/queued,
  handed off or uncertain as distinct states. An unavailable kernel
  refuses new managed sends. A lost reply after a possible commit calls
  for lookup or retry of the **same** operation, with the same request key,
  never a new native send.
  [Native paths](communication-inventory.md#paseo-native-communication-and-management)

### Provider outbox, drain, expiry and wake entry points

- **Off.** The outbox is keyed by Project/Swarm/Workspace. A drain checks
  deadline, grant, live binding, per-provider cap and queue position. It
  saves `sending` and its reservation before Paseo `send`, then retains
  native evidence and writes the result. A deadline can expire a queued
  item or make a `sending` item uncertain. The immediate capped branch,
  timer, open/turn/archive hooks, Feed/status and concurrency updates can
  cause work. Native projections also write Feed expiry markers, sender
  timeline rows and notifications. **Shadow** copies each drain/expiry
  attempt, occupancy and reservation facts, and persistence outcomes.
  [Outbox and expiry](../../server/provider-queue.ts#L31) ·
  [Native claim](../../server/provider-queue.ts#L184) ·
  [Rechecks and Paseo send](../../server/team-messenger.ts#L578) ·
  [Timer and hooks](../../server/team-messenger.ts#L618) ·
  [Expiry notices](../../server/team-messenger.ts#L538)
- **Kernel-primary.** Use existing `driver.occupancy`, `driver.lease`,
  `driver.report` and `driver.reconcile`. The kernel controls eligibility,
  ordering, expiry, grants and reservations. The Driver verifies the
  current mode/worker fence, lease and bound Paseo recipient before the
  external call. It sends with the stable delivery ID and reports
  acceptance, definite refusal or uncertainty on the same lease epoch.
  The Driver declares `idempotent_deliver` only with evidence that Paseo
  deduplicates across the supported retry/restart boundary.
  `delivery.available` is a wake hint. Reconnect refreshes epochs,
  occupancy and durable/native receipt evidence before new work. UI or
  notifications can project kernel state, keyed by stable event/delivery
  identity, without resuming legacy expiry. Paseo still owns provider
  turn behavior and its inbox after handoff.
  [Wire methods and events](../protocol/SPEC.md#7-methods-01) ·
  [Unknown-outcome rules](../protocol/SPEC.md#L285)
- **Settlement and UI.** Stop new legacy items and all wake sources at the
  fence. Either drain proven queued items under the old authority before
  commit, or explicitly retire those unattempted items with an audited
  reason. A `sending` item needs evidence or an uncertain disposition.
  Keep delivered reservations and pending notices as history or settle
  them before opening the new lane. Leave accepted Paseo work in Paseo
  with its provenance. If the kernel is down, pause new claims and show
  stale/unavailable queue and occupancy status. A held lease without a
  verified effect remains subject to kernel lapse and reconciliation.
  [ATK-026–028](threat-model.md#atk-026-switch-point-double-delivery-or-loss-in-flight-work-and-rollback)

## Generated members

### Spawn, manual approval and rejection

- **Off.** The spawn tool verifies the invoking session and live ancestry,
  checks delegated grants, and decides auto-admission versus a pending
  proposal using native policy and counts. Approval checks the stored
  proposal hash, re-authorizes the request, and verifies provider-specific
  acknowledgements and startup. The host receipt and reserved native agent
  ID support retry and cleanup. **Shadow** copies the native decision,
  approval stage and verified post-admission bind without creating kernel
  lineage or affecting the result.
  [Spawn tool and checks](../../server/swarm-spawn.ts#L542) ·
  [Propose or admit](../../server/swarm-spawn.ts#L264) ·
  [Manual approval](../../server/swarm-spawn.ts#L341) ·
  [Driver startup work](../../server/generated-members.ts#L132)
- **Kernel-primary.** Draft `member.spawn` attests the parent epoch and
  submits the member, provider, grants, reviewed request digest and
  operation ID. The kernel checks live lineage and decides proposed versus
  admitted. Draft `member.approve` uses the kernel proposal ID/digest,
  current authority and approval proof if required. Draft `member.reject`
  and `member.proposals` handle rejection/listing. An admitted member still
  needs a Driver create tied to its generation and operation, provider
  startup verification, and existing `session.bind` before it is active.
  Prompt text and Profile launch details remain Driver-side and must match
  the authorized digest, including on recovery. Native resources are
  materialized only on a current fenced intent. A receipt alone cannot
  activate a member.
  Draft member methods refuse Off and Shadow calls under the Lead's rulings.
  [Draft methods](phase3-member-lifecycle.md#3-wire-shapes) ·
  [Bind semantics](phase3-member-lifecycle.md#42-sessionbind)
- **Settlement and UI.** Freeze native proposal decisions and pending
  receipt writes. Before cutover, finish admitted launches and verify
  bindings, or retire/clean up uncommitted reservations; ambiguous native
  creates must reconcile by reserved ID and current generation. Pending
  proposals can be decided under the old authority before the fence or
  marked superseded and resubmitted for kernel review. An import would
  require a separate reviewed protocol and cannot preserve an unverified
  approval. The draft imports live verified lineage at cutover; live
  parentless historical members must be terminated or explicitly
  re-approved with lineage first. UI distinguishes pending review,
  admitted/initializing, active and failed/uncertain. During outage
  managed new requests and approvals stop. Native provider subagents or
  Paseo `create_agent` may still work without becoming Swarm members.
  [Draft migration](phase3-member-lifecycle.md#52-migration-sketch)

### Terminate, Remove and Stop All

- **Off.** The member tool enforces Orchestrator/ancestor authorization and
  protects configured members. The UI Remove and Stop All call managed
  RPCs. The plugin finds the descendants, archives deepest first, records
  successes and prunes receipts/runtime. Stop All also disables native
  auto-approval. **Shadow** copies actor, target, cascade and outcomes.
  [Tool](../../server/swarm-spawn.ts#L559) ·
  [Cascade and writes](../../server/swarm-spawn.ts#L433) ·
  [Operator routes](../../server/swarm-spawn.ts#L517)
- **Kernel-primary.** Draft `member.terminate` uses a Driver-attested
  actor for `one` and Operator authority for `remove` and `stop_all`.
  The kernel derives the cascade, revokes epochs, supersedes pending
  descendant work, and applies delivery settlement rules. The Driver
  archives only the named member **generations** using the corresponding
  native handles. Archive errors leave a revoked session with pending or
  uncertain native cleanup. The draft's `stop_all` does not specify
  disabling auto-admission. Preserve that behavior through a kernel
  policy operation coupled to Stop All, or obtain an explicit product
  ruling before enabling the action. A checkout-only toggle has no
  authority.
  [Terminate draft](phase3-member-lifecycle.md#34-memberterminate) ·
  [Delivery disposition](phase3-member-lifecycle.md#43-deliveries-on-termination)
- **Settlement and UI.** Finish or reconcile existing archive batches,
  partial mirror writes and concurrent approvals under the old fence.
  Distinguish kernel revocation from native archive success in the UI.
  Outage blocks new managed termination and Stop All. Paseo cancel/archive
  remains available where host permissions allow, but conveys no kernel
  decision; Driver observes resulting liveness loss separately.

## Apply, Reset, Restore and Reconnect

| Seam | Off and Shadow today | Kernel-primary requirement, in-flight settlement and UI |
| --- | --- | --- |
| **Apply** | Native Apply validates the definition and prompts, writes the draft/policy mirror, creates or reuses sessions and persists runtime placement. Ordinary Shadow Apply follows that route and can invalidate baseline trust. Host-approved Shadow Apply executes native first, then `policy.commit` and opens a comparison window. [Apply](../../server/research-team.ts#L474) · [Native creates](../../server/research-team.ts#L421) · [Shadow commit](../../server/shadow/operator.ts#L232) | Existing `policy.commit` is the approved policy boundary, with expected revision, digest and operation ID. A **required seam** authorizes durable create/archive/rebind effects against that revision before the Driver touches those resources. Policy commit alone gives no execution receipt. Preserve prompt/profile validation and native filesystem duties behind the intent; `session.bind` publishes verified resulting placements. Settle a pending Shadow baseline/window receipt and partial native creates, archives or writes before switching. UI shows policy revision, pending Driver effects and partial failures. Outage blocks authoritative Apply before new native effects. |
| **Reset** | Native Reset calls the Apply helper for a member and archives/recreates the session. It currently generates a fresh UUID for reset creation. Shadow captures the old/new placement and emits a bound fact. [Reset](../../server/research-team.ts#L603) · [Archive/create](../../server/research-team.ts#L435) | **Required reset intent** with expected old epoch, target generation and stable operation/create key across retries. Fence delivery to the old binding, settle existing claims or retain uncertainty, then create, verify and `session.bind` the replacement epoch. A stale retry may not archive the new session. UI shows replacing/unbound versus ready. Committed messages keep their kernel queue identities and wait as policy permits; outage blocks new resets. Native archive/cancel can still change the live session without replacing the authoritative epoch. |
| **Restore** | Resolves the saved definition and calls Apply from Project scope, possibly recreating Workspace/sessions. Shadow captures placement changes and updates its local placement; an old window may report `scope_changed`. [Restore](../../server/team-directory.ts#L175) · [Workspace create](../../server/research-team.ts#L375) | **Required restore intent** quoting committed policy and registered Project/placement, with a replay-safe Workspace reservation and per-member lifecycle operations. Reconcile partially created Workspaces, agents and runtime rows before adoption; verify placement and bind each resulting session. Restore of a checkout definition cannot silently reapply policy or lineage. UI distinguishes missing Workspace, restoring and partial placement; outage stops new restore work. |
| **Reconnect** | Checks the destination in the same Project checkout, updates the saved Workspace name and the runtime `workspaceId` with existing agent IDs. Shadow records placement changes and scope drift. This is separate from a Driver IPC reconnect. [Reconnect](../../server/team-directory.ts#L133) | **Required placement intent** with expected old placement revision and explicit new Workspace. Revoke or replace the old authority/epochs where bindings change; existing `driver.reconcile` and `session.bind` validate the result. A rewritten Workspace ID does not move native sessions. Old Workspace work and issued leases must be settled or visibly left uncertain, with no resend into the destination. UI shows which bindings are still in the old Workspace and which are ready in the new one. Outage blocks the placement change. |

Native Project, Workspace and session controls still act on their host
objects. Their results are facts the Driver reconciles. For any managed
lifecycle without a current intent, or for a Driver that cannot verify the
effect, the corresponding plugin action must be unavailable in primary.
The same fence covers `research.spawn-policy.set` and concurrency edits
as policy edits, plus plugin-owned Destroy, promotion/migration and
Load/Git import. Destroy archives and removes files. Migration can create
a Workspace and archive agents. Load/Git import can remain draft writes
only if they cannot change authority or protected placement. Check both
source and destination Swarms for migration, including Project-scoped
entry points. Direct checkout edits can remain visible as drift but confer
no authority.
[RPC registrations](../../index.server.ts#L53) · [Spawn policy](../../server/swarm-spawn.ts#L375) ·
[Concurrency](../../server/team-messenger.ts#L752) · [Destroy](../../server/team-delete.ts#L132) ·
[Migration](../../server/member-migration.ts#L148) · [Promotion](../../server/member-promotion.ts#L145) ·
[Load](../../server/research-team.ts#L551) · [Git import](../../server/git-team.ts#L153)

## Model guide, Feed and status

| Seam | Off and Shadow today | Kernel-primary requirement, in-flight settlement and UI |
| --- | --- | --- |
| **Model guide read, propose and review** | Current actor/ancestry and Role grants guard the read and proposal. Native proposal writes a create-only request with baselines; review verifies proposal/diff, writes an approval intent, guide YAML and review receipt, or rejects. Shadow records the guide reads, proposals and review outcomes. [Tools](../../server/model-guide.ts#L145) · [Proposal](../../server/model-guide.ts#L184) · [Review](../../server/model-guide.ts#L295) | **Required kernel guide authorization/proposal and approval seam** or disable the managed action. There is no existing guide method in §7 and the member methods do not cover it. Authorize current actor/epoch and guide capability. Bind approval to reviewed proposal and current baseline. The Driver keeps catalog checks and replay-safe YAML/receipt writes. Settle pending review/approval markers by digest or require resubmission, especially when YAML changed before receipt. UI shows stale, pending, applied or unavailable. Native provider/model discovery and host-writable guide edits are outside the managed guide flow. |
| **Feed** | RPC merges structured ledger and outbox status, includes generated events, and wakes pending work. Client merges native timeline pages with known IDs. Shadow copies projection count and scope. [Feed RPC](../../server/team-messenger.ts#L112) · [Client projection](../../client/ResearchTeam.tsx#L118) | Existing `message.list` / `message.get` under authorized viewer scope for the kernel ledger. Server validates viewer/Swarm before using a privileged credential. Use canonical message refs; legacy aliases and native timeline rows require separate provenance and visibility checks. Freeze the legacy Feed at cutover as history; native panes cannot fill kernel entries or wake outbox work. During outage show kernel Feed unavailable or clearly stale, with last-confirmed time. Native history remains available under Paseo access control. |
| **Status** | `research.read` resolves live Paseo sessions and the legacy outbox. It calls concurrency projection, which can wake the queue. Shadow copies per-provider counts, occupancy and placement. [Read](../../server/research-team.ts#L201) · [Status wake/projection](../../server/team-messenger.ts#L731) | Combine Driver-reported occupancy and authenticated placement with kernel lifecycle and queue state. Draft `lineage.get` covers generated members. **Required kernel status read** for configured binding and authoritative queue/cap aggregate. `driver.occupancy` writes facts and returns no such aggregate. Pending reservations and native inbox work get separate provenance; avoid counting them twice. On outage retain native session visibility labelled as such, and show kernel status unavailable/stale. Never substitute the legacy outbox. |

## Session open, environment and lifecycle hooks

- **Off.** The open hook wakes the queue and refreshes environment and
  tools on interactive opens, resolving labels, configured members,
  runtime and host-generated receipts. Pi/Codex provisional create has
  provider-specific dormant-tool wiring. **Shadow** also records open and
  verified bind facts, then turn/archive facts and wake outcomes. Recovery
  runs on native metadata under both modes.
  [Registration](../../index.server.ts#L47) ·
  [Open checks](../../server/team-environment.ts#L45) ·
  [Generated create and env](../../server/team-environment.ts#L77) ·
  [Tool replacement](../../server/team-environment.ts#L140) ·
  [Turn/archive](../../server/team-messenger.ts#L685)
- **Kernel-primary.** Resolve the authoritative member from the protected
  Driver binding (or a currently authorized create reservation).
  `session.bind` runs only after verified Driver placement, never from
  labels or a hook alone. Hooks report current-epoch occupancy/liveness;
  lifecycle invalidation needs an explicit authorized binding operation
  where current SPEC has no hook method. Existing session-scoped tool
  closures must check the current fence at invocation. Keep ordinary
  `PASEO_TEAM_*` path env and profile setup where safe, without tokens or
  implied authority, and revise integration-generated instructions to
  omit native fallback. Unknown/provisional sessions have no callable
  managed tools. An unavailable kernel leaves native viewing available
  and prevents managed calls/binds. The pre-registration create hook
  must not acquire a lock held by its own Apply/create caller.
  [Tool prompt](../../server/team-messenger.ts#L130) ·
  [Storage env names](../../shared/team-storage.ts#L6)
- **Switch settlement.** Inventory currently open sessions, cached tool
  closures, callbacks and launch reservations before switching. Bind only
  verified sessions and retire stale reservations from the old generation.
  Delayed turns/archive hooks can degrade freshness or alert to a native
  change. They cannot register a new epoch or restart legacy drain work.

## Authority fence and outage decisions for the ADR

1. **Barrier and receipts.** Every plugin-owned effect above must share
   one durable per-Swarm transition, keyed to stable identity and spanning
   old and destination Workspaces. Persist old/new authority, operation
   ID, expected mode/worker and placement revisions, admissions barrier
   and per-item settlement before reporting fence completion. Recheck
   authority immediately before external effects. The current Project
   lock is a worker-local promise map, and the native queue/feed locks and
   timers are separate. These alone cannot fence another or stale worker.
   Quiesce/revoke old workers and leases, including send closures and
   callbacks; settle calls already beyond the external boundary. Proof is
   about plugin-owned admissions, not all Paseo traffic. If the host
   cannot prove a stale worker stopped or was fenced, keep the switch
   incomplete. [Current lock](../../server/research-team.ts#L42) ·
   [ATK-027](threat-model.md#atk-027-stale-plugin-worker-or-native-delivery-after-the-switch)
2. **Transition recovery.** A crash between local fence and kernel commit
   leaves admission blocked until the original operation receipt is
   reconciled. A corrupt or missing control record for a previously
   protected Swarm must preserve the blocked/primary disposition; it
   cannot be mistaken for first-time Off. A permitted downgrade is a new
   audited, approved fence that settles kernel claims and legacy ownership.
   Never replay work with an unknown result or import Shadow simulations.
   Drain-before-cutover versus audited retirement is the in-flight product
   decision. The proposed ADR review also requires the human to confirm
   each Shadow expected-difference code for this Swarm. If downgrade is
   approved as an outage escape hatch, the ADR still needs to identify
   what can prove kernel arrest and authorize the fence when the kernel
   itself cannot answer. [Phase-3 ADR draft §6, §10](https://github.com/Shaun-Z/paseo-agent-swarm/blob/main/.forge/adr/261209-140000-kernel-phase3-kernel-primary.md) ·
   [ATK-026](threat-model.md#atk-026-switch-point-double-delivery-or-loss-in-flight-work-and-rollback) ·
   [ATK-028](threat-model.md#atk-028-switch-fence-proof-and-rollback-replay)
3. **Visibility and outages.** Show mode, transition/revision, old work
   dispositions, driver connectivity and last verified state separately.
   The current panel displays Shadow mode and connection health. Extend
   it with translated transition, settlement and outage states.
   [Current panel](../../client/ShadowPanel.tsx#L94)
   The fail-closed default returns typed unavailable/not-ready on new
   managed actions, pauses claims, and never changes mode automatically.
   A disconnected client cannot promise rejection when the kernel might
   already have committed. Show unknown/pending and reconcile by original
   operation ID. The draft ADR uses hard rejection for new work. The
   bounded local queue discussed in ATK-033 would require a separate
   product decision. Operator proof for cutover and downgrade follows the
   phase-3 grant design. [ATK-033](threat-model.md#atk-033-kernel-primary-outage-fail-closed-dos-and-forced-fallback) ·
   [ATK-036](threat-model.md#atk-036-operator-passphrase-gating-of-the-switch-and-downgrade)
4. **Native boundary.** Outside this fence are native `send_agent_prompt`,
   direct user/SDK/CLI sends, native create/finish/error/permission
   callbacks, native lifecycle and label updates, provider subagents,
   other MCP/connectors, shell and shared files where exposed. These can
   add work and change occupancy. Native events and timelines give a
   best-effort lower bound, with provenance separate from kernel ledger
   and gate evidence. The plugin can harden its own tools and request
   provider restrictions. Exclusive admission across native paths needs
   Paseo/harness mediation and host isolation. [Native inventory](communication-inventory.md#paseo-native-communication-and-management) ·
   [ATK-035](threat-model.md#atk-035-native-send_agent_prompt-bypass-remains-in-phase-3)

**Open protocol seams for the phase-3 ADR:** mode/fence receipt and recovery;
fenced placement and lifecycle intents with observable results;
Stop All's auto-admission policy change; model-guide authority; scoped Feed
viewer identity and status projection. The inventory assumes no mutating
escape hatch while any of those contracts is missing.

## First effect-gate and retention wiring acceptance draft

Schedule after P3-9b and P3-10. The first integration must exercise the
existing fence, effect journal, and retention through the same managed
entry point while preserving the existing Off and Shadow paths.

- **Read the current spawn policy.** Use `policy.get` and read its
  `spawn_policy` when projecting or reconciling admission. Stop All can
  advance the kernel policy revision while keeping the previous plugin
  digest (#1189). Test that a Stop All revision with the same digest
  disables automatic admission and that a cached pre-Stop All policy
  cannot admit new work.
- **Verify placement against the kernel.** Document why
  `record.revisions.placement > claim.placementRevision` treats the
  durable fence revision as a floor. The execution gate subsequently
  checks the exact current kernel placement before invoking the native
  adapter. In the wired path, test that a claim older than the floor is
  refused before the native effect, and that a claim newer than the
  floor proceeds only when the kernel confirms that exact revision.
  [Effect gate](../../server/primary/effect-gate.ts)
- **Keep pending release evidence through compaction.** Start with a
  pending marker and its exact release receipt and owner claim. Inject
  owner and receipt removal failures separately while compaction cleans
  up eligible completed journals. Assert that compaction makes no unlink
  attempt for the pending marker, its receipt, or its owner. After a fresh
  restart, verify replay remains blocked and the pending evidence is
  byte-identical. Exercise the supported release path, then confirm
  compaction converges and the operation stays replay-blocked.
  [P3-15c plan item 6](verification/P3-15c-plan.md)
- **Resolve the platform support before enabling wiring.** For the
  Linux-first rollout, verify availability of the required procfs
  process identity and host-local protected storage before managed
  admission. A Project on another device does not change where the
  fence lives. Propose a typed unavailable state for unsupported hosts
  or unavailable identity, with Off and Shadow retaining their existing
  platform rules. Exercise one unsupported or unprovable identity case,
  including a previously protected Swarm, to prove no native fallback
  or managed effect occurs. Enabling non-Linux requires reviewed
  equivalent host identity and quiescence proof.
  [Release implementation](../../server/primary/effect-release.ts)
- **Validate offline downgrade at the CLI boundary.** Stop the plugin's
  own Driver path and verify it is quiesced before invoking the offline
  downgrade. If quiescence cannot be established, refuse the downgrade.
  Validate the request written for `swarm downgrade` against
  `downgrade_request`, the receipt file against `downgrade_receipt`, and
  the record returned by `swarm downgrade` or `swarm receipt` against
  `handback_record` before accepting it as hand-back evidence.
  [CLI schemas](../protocol/schema/ext-paseo.json)
- **Restart a listing after a stale cursor is refused.** Once the plugin
  pins a kernel release, retry a page request once without the cursor
  when it returns `invalid_params` and the request carried a non-empty
  cursor. Keep the same scope and filters, replace the old page with the
  restarted listing, and show a notice in English, Korean, Japanese,
  and Simplified Chinese. A failure on the cursorless request remains
  visible to the user.
- **Treat capability rate limits as a refusal.** A `capability.check`
  response of `busy` means the action is refused and the caller can try
  later. Measure the real `capability.check` call rate in the live wiring
  run before revisiting `capability_check_burst` and
  `capability_check_per_minute`.

Carry forward the P3-15b operational limits when deciding readiness.
Migration must publish a ready tombstone index before an older fence
admits effects. Recovery must receive the actual startup
`WorkerGeneration` and use a trusted host-exclusive adapter for approved
takeover. Record release owner-chain growth and orphan claim cleanup as
operational limits until addressed. The synthetic 100,000-key test
establishes bounded read I/O, while filesystem scale and platform claims
need their own evidence.
[P3-15b verification plan](verification/P3-15b-plan.md)

### Slice C manual terminal check

Use a disposable kernel home and a throwaway Project on the development
daemon at `~/.paseo-dev`, loopback port 6768, only after the Lead grants a
dev-daemon slot. Use the pinned executable and a fixture Operator. Keep the
passphrase in the terminal.

1. Prepare a gated transition for the fixture Swarm. In a real terminal,
   check that a request before approval returns `approval_required`. Review
   the CLI summary, enter the passphrase, and retry the exact request.
2. For offline hand-back, close admission, stop the plugin's Driver and
   verify its quiescence. Stop the temporary kernel server, then run the
   pinned `swarm-kernel --home <temporary-home> swarm downgrade --request
   <request-file> --receipt <receipt-file>` command in that terminal. Verify
   that a kernel still holding the home lock refuses the offline command.
3. Recover the same receipt through the pinned CLI. Verify that a retry
   with the original consumer operation ID returns the original result and
   a different consumer operation ID is refused. Keep native admission
   closed until the host mirror has reconciled.

The opt-in test uses a pseudo-terminal with synthetic credentials. Record
the human terminal result separately. Leave the production daemon untouched.
