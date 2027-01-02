# D2: from the merged switch code to the first switched Swarm

> **Method names since H1-6.** This document uses the names of its time. The methods of the migration extension now have the prefix `paseo.` on the wire and in request files (`swarm.mode.begin` is `paseo.swarm.mode.begin`), and they need the `ext.paseo` capability: `protocol/SPEC.md` §15.12.

**Status: accepted (2026-12-12, ADR 261212-193000).** Messages first (Q5), the recommended options of Q1a, Q1b and Q2, and Remove and Stop All without a passphrase (P3-29). The recommended options of Q7, Q9 and Q10 (decided 2026-12-13, by the human). The recommended options of Q3 and Q4 (decided 2026-12-14, by the human). The consents of Q6 are given check by check; 8a to 8c still need theirs. No Swarm is approved for a switch.

Design note for P3-16 D2, on `com-kernel` 106d22b. It proposes slices; nothing here is implemented. ADR 261209-140000, 261211-040000, 261212-104500 and 261212-193000 are fixed inputs.

Evidence labels: **read** = read in code, not run. **assumed** = expected, not checked. Paseo daemon facts were read in the installed daemon **0.21.0** and compared with the published packages 0.19.0, 0.19.3, 0.20.0 and 0.20.3 (§3). Paseo `.js` paths below are relative to its `dist/server/server/` directory, shortened to the file name where it is unique.

## 1. Main finding: a switched Swarm has no working day yet

D1 can switch a Swarm to the kernel and back. Nothing exists for the time in between (read):

- `MessageExecutor.runNext` requires a `DrainPermit` (`server/primary/message-executor.ts:40`), so messages are delivered only during a hand-back.
- Outside a drain, `IntentExecutor` runs only for one Reset (`server/primary/managed.ts:71`).
- Every native entry refuses while the fence is set (`assertNativeOwned`, `server/shadow/native-guard.ts:65`). That is correct, but no kernel entry takes over: `team_send_message`, spawn, terminate, Stop All, Apply, settings, Feed, status and the model guide would all stop.
- Reset would be refused right after a switch. `server/primary/reset.ts:13` uses `member.reset`, and SPEC §14.8 answers `launch_unknown` for a session that the switch imported. The first Reset of such a member must be a `reset` entry in a gated `policy.commit`.

The collected list does not contain this work. It is the largest part of D2.

## 2. Decision: switch messages first

Two stages. Stage 1 is the smallest Swarm that can work a day under the kernel. Every other managed action is refused with one clear sentence: "Hand this Swarm back to Paseo first." Going back stays possible, so no action is lost, only slower.

| | Stage 1 (first switch) | Stage 2 (later, one slice at a time) |
| --- | --- | --- |
| Through the kernel | messages, Feed, status, remove, terminate, Stop All, hand-back | spawn, Apply, spawn and concurrency settings, Reset, Restore, Reconnect, model guide |
| Refused with the hand-back hint | everything in the next column | Destroy, promotion, migration (ADR 261209-140000 §6.5) |
| Intents the Driver must execute | `archive`, `cleanup` | `create`, `reset`, `rebind`, `publish`, `workspace` |

Stage 1 accepts a Swarm only if every imported generated member has a live session. Otherwise the kernel would end that member as `never_bound` after 15 minutes, and stage 1 cannot create its session.

**Stage 1 narrows an accepted ADR.** ADR 261209-140000 §1 puts spawn, approval, termination and the policy commit of Apply under the kernel for every `kernel_primary` Swarm. Stage 1 leaves spawn, approval and Apply out, for the trial Swarm only. The human decided this in ADR 261212-193000. Phase 3 is closed only after stage 2.

**What it costs on the trial Swarm:**

| Action | Stage 1 | Full version (after stage 2) |
| --- | --- | --- |
| Apply; spawn policy or concurrency | 2 passphrase entries and 2 drains (hand back, switch again) | 1 passphrase entry, no drain |
| Reset | 2 entries and 2 drains | none; the first Reset of an imported session needs 1 entry |
| Spawn | not while the kernel is in charge | none inside the spawn policy; outside it the request is refused |
| Remove, Stop All | none (P3-29) | none (P3-29) |

The alternative is one stage with everything. It avoids the extra hand-backs but roughly doubles the work before the first real evidence. The human chose messages first (Q5). D2-1 and D2-3 are needed either way.

## 3. What the Paseo adapters can prove

### Messages (`NativeMessageAdapter`, `server/primary/message-executor.ts:21`)

Today's native call is the model: `send(text, { sourceAgentId, activeTurnBehavior: "queue", messageId })` (`server/team-messenger.ts:619`).

| Situation | Result | Evidence |
| --- | --- | --- |
| `send` resolves | `handed_off` | Paseo saved the message in its SQLite queue before it answered, or had already delivered it (`session.js:7970`, `sqlite-store.js:145`). It does not prove that the agent read it. |
| `send` throws, and `queue.list()` shows the delivery ID | `handed_off` | the queue keeps the caller's message ID |
| `send` throws, and the recipient's timeline shows the delivery ID | `handed_off` | same source that Paseo uses after a crash (`delivery.js:858`). Providers that drop the ID give no proof. |
| `send` throws, and neither shows it | **uncertain** | the message may be between queue and timeline, or withdrawn. Archiving clears the queue (`bootstrap.js`, `setAgentArchivedCallback`). |
| Refused before the call: archived, wrong labels or provider, 100 queued messages | nothing was sent | our own `verify`; the limit is `MAX_AGENT_QUEUE_DEPTH` |

- **Error texts are not proof.** The plugin gets only a string (`daemon-client-core.js`, `sendAgentMessage`). Every throw counts as unknown until a read proves otherwise.
- **Repeats.** On 0.21.0 the same ID with the same content is not delivered twice (`message-receipts/index.js:29`, `sqlite-store.js:145`). Check A has shown this for five providers within one daemon run (§6). We still never resend an uncertain message, and in stage 1 the Driver does not declare `idempotent_deliver`: a repeat after a daemon restart or after a long time has not been run. Check C2 can settle that.
- **Residual race.** A plugin send cannot pass `unarchive: false`. If the session is archived between `verify` and `send`, Paseo reopens it (`agent-prompt.js:287`). `verify` runs directly before `send`; the remaining window goes into `docs/limitations.md`.

### Intents (`NativeIntentAdapter`, `server/primary/intent-executor.ts:54`)

| Kind | Can be proven | Stays uncertain |
| --- | --- | --- |
| `create`, `reset` | The adapter derives the agent ID from the replay key and passes it as `agentId`, with the replay key as `idempotencyKey`. Paseo saves both before it starts work (`creation/index.js:26`). If `agents.ref(id)` finds the session with the right labels, it was created. This is also the native lookup by replay key that the hand-back mirror needs. | No session under that ID: the start may still be running, or may have failed. `not_attempted` needs our own marker from before the call. Paseo's `outcomeUnknown` is never retried (`creation/index.js:41`). |
| `rebind` | The session is live, unarchived and has the member's labels in the new Workspace. | Moving a session: the plugin API has no call for it and cannot change labels. A session in another Workspace is refused, not moved. |
| `archive` | `archive()` resolves, or a fresh read shows `archivedAt`. Repeating it is harmless (seen in check A), so `archive` and `cleanup` are repeatable. | A throw without a readable session. |
| `cleanup` | The session under the derived ID, or the agent ID in the completion receipt. | Sessions created before this rule and without a receipt. They are listed, never archived. |
| `publish` | Every file has the approved digest afterwards. | A partial write: some files have the new digest, some the old. The content bundle allows a safe repeat. |
| `workspace` | The same key mechanism as `create` (`kind: "workspace"`), and the result carries the Workspace ID. | As for `create`; the plugin cannot read a creation record by key, only repeat the call. |

Rules for `archive` and `cleanup` (SPEC §14.7): never archive a session that a current session is bound to; report `done` when nothing is left; `refused, retryable: false` when it can never be archived; `refused, retryable: true` when the adapter cannot tell. The adapter's `target` reads the current policy revision, because Stop All raises it.

`idempotent_lifecycle` stays undeclared until check D has shown it in a run. Check A has shown only the `archive` part.

### Oldest supported daemon

The plugin allows Paseo 0.19.0 and later (`paseo-plugin.json`). I compared the published `@getpaseo/server` packages 0.19.0, 0.19.3, 0.20.0 and 0.20.3 with 0.21.0 (read, not run, nothing installed):

| Part the adapters rely on | Difference from 0.21.0 |
| --- | --- |
| Send handler (`handleSendAgentMessageRequest`), receipts (`message-receipts/index.js`), history check (`submitted.js`) | none in any version |
| Saving, completing and recovering a queued message (`save`, `complete`, `reconcile` in `delivery.js`) | none, 0.19.0 against 0.21.0 |
| Queue insert (`sqlite-store.js`) | none; 0.19.0 lacks one unrelated function |
| Creation by key (`creation/index.js`) | only how an error is worded |
| Archiving clears the queue; a send reopens an archived session | the same in every version |

**Recommendation: do not raise `requirements.paseo`.** Reading shows no reason, and ADR 261211-040000 keeps the version as it is. Still open: no version has been run, and check A runs only on the version of the development daemon. The adapter therefore treats every unexpected answer as unknown. Raising the version is the human's decision; it becomes necessary only if a later slice needs a newer plugin API.

## 4. Slices

The constant `primaryActivationEnabled` stayed `false` on the branch in every slice until D2-9 removed it. "Real kernel" means the opt-in files with the pinned binary. "Dev daemon" means `~/.paseo-dev` with a throwaway Project, only after the human agrees.

### Stage 1

| Slice | Changes for the user | Files | Depends on | Verified by |
| --- | --- | --- | --- | --- |
| **D2-1** Adapters for messages, `archive` and `cleanup`; occupancy and Feed evidence reads | nothing | new `server/primary/paseo-adapter.ts`; `drain.ts`, `stop.ts` only for types | bundle pin | unit with a fake Paseo API; dev daemon check A |
| **D2-2** Driver loop: attach, lease, send, report, occupancy, reconcile, wake, restart; kernel unreachable means refuse | nothing | `managed.ts`, `message-executor.ts`, `intent-executor.ts`, new `driver-loop.ts`, `index.server.ts` | D2-1 | unit; real kernel: kill, block, slow, lease expiry, restart, two plugin processes |
| **D2-3** Host records that the mirror relies on: placement adoption after a move; definition copy and identity list on every kernel policy commit; adoption after `swarm adopt` | nothing | `fence-store.ts`, `enrolment.ts`, `transition.ts`, `definition-copies.ts`, `downgrade.ts`, `online-handback.ts` | bundle pin (P3-20, P3-28) | unit; real kernel: placement change during a hand-back, adopt and recover, operator rotation during a transition |
| **D2-4** Messages, Feed and status through the kernel; every other managed action refuses with the hand-back hint | nothing while no Swarm is switched | `team-messenger.ts`, `team-environment.ts`, `swarm-spawn.ts` (refusals), `research-team.ts` (reads), `model-guide.ts`, `shared/messages.ts` | D2-2 | unit: sender checks and grants in every mode, old tool closures in open sessions, the wording rules below; real kernel |
| **D2-5** Remove, terminate and Stop All through the kernel, and during the two gaps (Q1, Q2) | nothing while no Swarm is switched | `swarm-spawn.ts`, `stop.ts`, `managed.ts`, `SpawnControls.tsx`, `shared/messages.ts` | D2-1, D2-2, answers Q1 and Q2 | unit; real kernel: Stop All in each phase, including a lost commit reply |
| **D2-6** Switch and hand-back screens, decision about effects of a revoked Driver, facts for the user docs | a new panel that says switching is not available yet | new `client/KernelPanel.tsx`, RPCs in `server/primary/`, `shared/messages.ts`, `docs/` with `docs` | D2-3, D2-5 | unit, `messages.test.ts`; human looks at the panel on the dev daemon (check B) |
| **D2-7** Evidence run: no code unless a defect is found | nothing | tests and reports only | D2-1 to D2-6 | dev daemon check C; opt-in stress and memory tests; manual terminal check by the human |
| **D2-9** Activation | switching becomes possible; every Swarm stays on Paseo | `runtime.ts`, `KernelPanel.tsx`, docs | D2-7 passed, waivers decided, Q1–Q5 | full gate; human approval, per Swarm |

D2-1 and D2-3 can be written in parallel. D2-7 needs the constant on: it runs a worktree with that one-line change, which is never merged. The report names both tree hashes.

### D2-2: the Driver loop

Approved design (#2874, #2875). `server/primary/driver-loop.ts`, one loop for each switched Swarm, with its own Driver connection. It performs one effect at a time through the same step as the drain (`effect-step.ts`).

| State | Meaning | Leaves it |
| --- | --- | --- |
| `connecting` | open, attach, finish recorded effects | after the first pass |
| `running` | the last pass had no refusal | – |
| `waiting` | a refusal that can pass, or a lost connection | by itself, after 1 s doubling to 30 s |
| `blocked` | an intent with an unknown outcome, a changed fence, or a newer worker | tries again at the same pace; after `stale_worker` never |
| `stopped` | the loop has ended and its connection is closed | `serve` |

- **Visible reason.** `waiting` and `blocked` keep their reason and since when. The log gets one line for each change, not for each attempt.
- **Start and stop.** Start only on a `stable`, `kernel_primary` fence without an open `release`. `quiesce` ends the loop before a hand-back or a Reset and waits until the kernel shows no attached Driver. The planner, the drain and Reset refuse while a loop runs. Plugin cleanup waits 5 s at most. A native call that still runs then keeps its marker, and the next worker settles it.
- **Cost of idling.** While the kernel has nothing queued, a pass is one `swarm.status` request, at most every 5 s or on an event. It reads nothing from Paseo, so one idle minute costs **0 Paseo reads per member** and about 12 kernel requests per Swarm. While work is queued but cannot be leased (no free provider slot, or no session), each pass reads every bound session and its queue: 2 reads per member, every 2 to 5 s, so about 24 per member and minute.
- **Lost connection.** `kernel_unavailable`, and `protocol_error` after a close without an answer, count the same: the outcome is unknown unless a lookup proves it. New work is refused and never goes to the native path.
- **Retryable refusals.** A refusal after which the kernel offers the work again (message `queued`, intent `pending`) counts like a pause, in the loop and in the drain. Final for a message are only: session archived or gone, wrong labels, wrong provider, other Workspace, sender ended.

**A send with an unknown outcome** does not stop the Swarm (`MessageExecutor.settleUnknown`, also used by the drain; rules from #2879 and #2949). This holds for `delivery` markers only. Intents follow D2-2c.

1. **Read the kernel first** (`message.get`, Operator):

   | Kernel state | What the worker does |
   | --- | --- |
   | `dispatching` | The attachment that leased the delivery reports `uncertain`. Any other attachment waits until the kernel moves the delivery. |
   | `uncertain` | Under the attachment that leased the delivery, it reports `uncertain` again. The reply proves that the doubt is about this lease. `stale_lease` or `conflict`: read again. Under a later attachment the kernel refuses every such report with `epoch_advanced` (SPEC §14.2), so the worker reports nothing and goes to step 2. That is safe: no other effect could start while the marker was there, and the kernel ignores evidence for a lease that is no longer the open one. |
   | `uncertain` after `stale_lease` | A human requeued the message and it then ran out of time. The kernel holds the doubt and takes no evidence for the old lease, so the marker is released without a lookup. |
   | `handed_off`, `failed`, `expired` | Final. Release without a lookup. |
   | `not_found` | Counts as final if the same Operator can still read the Swarm and its `driver_epoch` is not older than the marker's: the kernel removes only final messages. Otherwise the marker stays. |
   | `queued` | Requeued, or given back by the kernel. Release; step 5 looks again before it sends. |

   **Another Driver made the call** (adoption, or a new Driver credential): the kernel takes no evidence from the attached Driver, so it reports and reconciles nothing. Every state except `dispatching` releases the marker after step 2, also if the outcome was saved. The saved outcome stays in the journal. If it says `accepted` while the kernel says `uncertain`, D2-6 shows that next to the requeue button.

2. **The native call is over.** In the same worker it has returned or thrown. Another worker must be superseded in the kernel's record, and the kernel must no longer show `dispatching`. No clock is involved.
3. **Look it up in Paseo**, only in the session of the marker and only by queue ID and message ID. A failed lookup keeps the marker. If the message is there, the worker saves that proof and offers it with `driver.reconcile`. If the kernel does not answer `handed_off` and still shows `uncertain`, its record must name this attachment's `driver_epoch`. Then the evidence was ignored because the lease is closed, and the marker is released. The journal keeps "accepted". A lost connection only repeats the saved proof.
4. **Release.** The attempt is on disk before the marker goes. Compaction keeps it until the kernel shows a final state.
5. **Nothing is sent again by itself.** In the loop, a leased delivery with `outcome_unknown` can only be a human's requeue. It is looked up once more: if found, it is `handed_off` without a send; after a failed lookup it goes back unsent; otherwise it is sent once under the same delivery ID. A drain never sends it.

#### D2-2c: intents that cannot be reported any more

Rules from #2924 (`IntentExecutor.settleEnded`, in the loop and in the drain). A report needs the attachment that leased the intent, so after any reconnect only `driver.reconcile` can still deliver a saved outcome. Rule 2 above (the native call is over) always applies, and so does this: the kernel must not show the intent as `dispatching` under the marker's lease epoch. The Driver principal does not matter.

| Intent | Saved outcome | What the worker does |
| --- | --- | --- |
| `archive`, `cleanup` | done, or refused for good | Offers it through `driver.reconcile`, then releases the marker. From P3-34 on the kernel closes the intent with it. |
| `archive`, `cleanup` | refused for now | Releases the marker. The human decides with `intent.resolve`. |
| `archive`, `cleanup` | unknown | Looks at the session. Archived or gone: saves that as done, as above. Still there: releases the marker, and the human decides. Not readable: the marker stays. |
| `create`, `reset`, `rebind` | any | Releases only if the intent is `done` under the marker's lease epoch, because only its own bind can have done that. |
| everything else | any | The marker stays. |

After `retry`, the loop leases the intent again. A session that has ended counts as done; otherwise it is archived again, which is harmless with all five providers (check A).

**For D2-6:** the frozen manifest names an uncertain `archive` or `cleanup` only by its intent ID. The panel takes the member and the session from the hand-back record or from `intent.list`. A message that Paseo no longer shows in its newest 400 timeline entries counts as "not found": it stays `uncertain`, and only a human can send it again.

**Residuals**, for `docs/limitations.md`: a superseded worker that still hangs inside a native call can deliver that one message late, or archive that one session late, even after a hand-back or a requeue. The worker asks the kernel directly before each send whether it is still in charge; the time between that answer and Paseo's call cannot be closed. One recipient with a full queue can delay messages to others by up to 30 s. After a plugin or daemon restart, delivery starts again when the app opens the plugin or an agent session runs.

#### D2-2b: starting and stopping the loops

`PrimaryRuntime.wake` and `PrimaryRuntime.called` are the only entries. A Swarm without a fence starts nothing.

- **Who calls it:** every finished turn, every opened session and every read of a Swarm by the app. It wakes the running loops. At most every 5 s it also looks for switched Swarms without a running loop, so delivery resumes after a plugin or daemon restart.
- **Before a loop starts,** the same checks as for Reset apply: the protected row, the fence (`stable`, `kernel_primary`, no release), the node, the kernel's record and the worker generation. A protected Swarm that Paseo serves, or one in a transition, is skipped silently. Any other refusal is logged once per reason, and the next wake tries again.
- **Each connection** reads the settings and both tokens again and opens its own Operator and Driver clients.
- **Sessions:** `swarmBindings` takes the agent ID from the Swarm's runtime file. For a generated member, the saved list must name that exact generation and agent. Otherwise the member has no binding, and the adapter refuses to use its session.
- **Hand-back, cutover and Reset** end the loop first, wait up to 5 s and check that the kernel shows no attached Driver. No loop starts until they have finished. If a native call still runs after 5 s, they refuse with `driver_not_quiesced`. A Reset still shows every such reason as `kernel_unavailable`; 8a gives it its own text.
- **Plugin cleanup** waits up to 5 s. A native call that still runs keeps its marker, and the next worker settles it.

**Condition for 8a:** a Reset or rebind by the kernel must write the new agent ID to the runtime file. Until then the adapter refuses messages to that member with `binding_unknown`.

### D2-4: messages, Feed and status

- **One way in.** `SwitchedSwarms` (`server/primary/switched.ts`) is all that the rest of the plugin sees of a switched Swarm. It answers nothing while activation is off, and nothing while a switch is open; `team_send_message` then refuses.
- **Every send.** The tool checks on each call who is in charge, so a session that opened before the switch uses the kernel too. All native sender, membership and grant checks run first. Then the plugin compares the calling session with the one the kernel has bound, and the kernel checks grants again.
- **A lost answer.** The plugin asks again with the same idempotency key for up to 10 seconds. After that, or after any refusal of a repeated request, the tool says that the kernel may have the message, because the kernel checks sessions, grants and an open switch before it looks for a repeated key. It never sends through Paseo instead.
- **Numbers.** `#N` is the kernel's `origin_seq`. A switch never uses a number twice (P3-36):
  - **To the kernel.** The plugin protects the row, then reads the highest native number from `feed.jsonl` and the outbox (`PrimaryTransition.lastNativeSeq`). Each damaged line adds one number for every 64 bytes it has, at least one, because it may have held messages; no message record is that short. The result is `last_native_seq`, which the human's approval covers. Begin and commit read it again and refuse when it changed. An unreadable file or a number above 2^40 stops the switch.
  - **Back to Paseo.** `NativeMirror.apply` writes one line, `{"seq": <last_origin_seq>, "status": "kernel-handback"}`, to `feed.jsonl` and syncs it before the row is released. It is no message, and older plugin versions respect it too. A repeat after a crash adds no second line. A record without `last_origin_seq` is refused with `handback_number_missing`.
  - **Replies.** A native reply cannot cite a kernel message, and the other way round; both are refused. They never reach another message.
  - **Known gap.** Messages that a power loss removed from `feed.jsonl` without a trace are not counted.
- **Feed.** The native ledger is shown as history, followed by the kernel's messages. Only the app reads it, through the Operator connection (Lead, 2026-12-12); no agent tool returns it.
- **Outage.** Feed and status say that the kernel does not answer. The Feed keeps the last confirmed messages of this plugin process. Nothing is read from the native outbox instead.
- **Model guide.** Both tools refuse a protected Swarm, because the kernel cannot decide about their grants yet.

### Sessions opened before the switch

`memberPrompt` tells configured members to use native `send_agent_prompt` (`shared/research-team.ts:154` and `:160`), and the open hook names it as a fallback (`server/team-messenger.ts:143`). A session that keeps this wording can bypass the kernel after the switch.

- **At open, while the kernel is in charge (D2-4).** The hook drops the fallback sentence and adds this last: "The swarm kernel is in charge of this swarm. This replaces every earlier instruction to use send_agent_prompt, including the one in your member prompt. Use only team_send_message to contact members. If it refuses or is unavailable, tell the user. Do not use send_agent_prompt instead." `memberPrompt` itself stays unchanged, so no prompt fingerprint changes and Apply sees no difference.
- **After the switch commits (D2-6).** The plugin reloads every bound session once. Idle sessions reload at once; a running one reloads after its turn, as after an Apply today (`reloadPending`), because a reload interrupts a turn. A session with background commands waits for them unless the user agreed to end them (D2-6). A reload keeps the agent ID, so the kernel's binding stays valid (assumed; check C2 proves it). It sends no prompt. It must not come before the commit, because the switch can still be aborted.
- **Proof.** The open hook records the agent ID and the mode revision it wrote the text for. The panel lists every session without that record as "may still use Paseo messages", with a reload action. Sessions that cannot reload yet, such as a Pi or Codex session without a message, stay listed until they open again.
- **After a hand-back.** The same reload once `finish` has succeeded; the hook then adds today's text again. A session that missed it keeps using only `team_send_message`, which works on the native path too, so this direction is harmless. It is listed all the same.
- **Limit.** This is an instruction, not a lock. Native sends stay possible, and the Feed still detects them only as best effort (ADR 261209-140000 §8).

The reload changes a session without changing who is bound to it, so it needs no kernel intent (Lead ruling #2740), if all of these hold:

1. The agent ID is the same, and the member is still bound to it under the current session epoch. This is checked directly before the reload.
2. Only the text of the open hook changes. A session with a pending prompt or launch change (`appliedPrompt`, `liveUpdates`) waits for an Apply instead.
3. It takes the same effect permit as a send, never during a drain or an open transition, and only with the current worker generation.
4. It never runs while a message lease for that session is open or uncertain. The other direction holds too: while a reload has not ended, messages for that session go back to the kernel unsent, and all others go on. The plugin tracks this itself, because Paseo shows a session as idle, or not at all, during most of its reload (read in `agent-manager.js` of Paseo 0.21.0: `reopenAgentSession` removes the old session, and only the new one is `initializing`). After 60 seconds the reload counts as failed, so one that hangs holds up only its own session. One pass holds back at most 64 messages; a message behind more than that waits. With a provider limit, the kernel counts a held message like one that is being sent (SPEC §7.1), so with a limit of 1 the idle sessions of the same provider wait too. Nothing is lost, and all go on when the reload has ended.
5. If the agent ID or the labels differ afterwards, the plugin reports it, stops delivering to that member and does not bind again by itself.

### D2-5: Remove, terminate and Stop All

Status: built behind the activation check, not verified. The human's decisions are in ADR 261212-193000 §2.

**One entry.** The Remove and Stop All RPCs and the agent tool first ask whether the Swarm is fenced. If it is not, today's native code runs unchanged. If it is, the local fence only says which question to ask. The kernel's answer decides, never the saved phase alone.

"Sessions" below means the generated sessions that Paseo still lists as running, each with a link. The plugin reads them from Paseo's labels, so the list also works when the kernel does not answer.

| Phase | What the kernel says | What Stop All does | What is saved | What the user sees |
| --- | --- | --- | --- | --- |
| **Not fenced** | not asked | today's native Stop All | nothing new | as today |
| **Kernel in charge** (stable `kernel_primary`) | `authority: kernel`, no transition | `member.terminate` with `stop_all` (SPEC §14.6). The Driver loop archives the sessions from the kernel's intents | the operation ID, before the first request; removed after a confirmed answer | the stopped members, and sessions that nothing has confirmed as archived |
| same, no connection | nothing was sent | nothing | nothing | "The kernel does not answer. Nothing was changed." and the sessions |
| same, answer lost | unknown | asks again with the same operation ID for a short time | the operation ID stays | "The outcome is unknown. Click again to check." and the sessions |
| **Switch open**, not committed | `authority: native`, `fencing_in` or no transition | aborts the switch, reopens the native path, then today's native Stop All | the click, before the abort | the stopped members, and "The switch was cancelled. Start it again if you still want it." |
| **Switch committed**, not finished here; also after a lost commit reply | `authority: kernel`, mode revision one higher | `member.terminate` with `stop_all`. No Driver runs yet, so the archives start when the switch is finished | the operation ID, as above | the stopped members, and the sessions: "still running until the switch is finished" |
| **Switch open**, no answer | nothing | nothing, no abort | nothing | "Nothing was changed." and the sessions |
| **Hand-back draining** | `authority: kernel`, `draining_out` | `member.terminate` with `stop_all` | the operation ID, as above | the stopped members, and the sessions: "archived when the hand-back commits" |
| **Hand-back committed**, not finished here; also a downgrade that this host did not plan | `authority: native`, mode revision one higher. Not asked if the saved fence already holds the receipt | nothing yet. Today's native Stop All runs once after `finish` | the click, before the answer | "Stops after the hand-back", and the sessions |
| **Hand-back open**, no answer, no saved receipt | nothing | nothing | nothing | "Nothing was changed." and the sessions |

**During the drain (requirement 4).** SPEC §14.9 decides it: "`member.terminate` and Stop All stay allowed" while a Swarm is `draining_out`. Their archive intents are outside the manifest, are never leased, and settle at the commit. So Remove and Stop All both run in the kernel, and the sessions run on until the mirror archives them. If the hand-back is aborted instead, the Driver loop leases the same intents. A session that the user archived by hand needs nothing more.

**Remove outside the stable phases.** The ADR names only Stop All for the two gaps. Remove does not abort a switch. While a switch is not committed, and between the commit of a hand-back and `finish`, it answers `switch_in_progress`, changes and saves nothing, and links the member's session. After the commit of a switch and during a drain it runs in the kernel.

**The agent tool** runs only while the kernel is in charge and no switch is open. It keeps every native check (not itself, not a configured member, a known generated member, the whole parent chain, Orchestrator or ancestor with `swarm.spawn`). The caller must also hold the session that the kernel has bound for it. Then it calls `member.terminate` with scope `one` on the attached Driver connection, and the kernel checks the chain again. In every other fenced phase it answers `switch_in_progress`. An agent never aborts a switch and never saves a click.

**The saved operation ID.** One private file for each request (Stop All, or Remove with its member), created before the first request and never replaced by a second click. A second click settles the saved request first:

1. The kernel repeats the result of a committed operation, so nothing is done twice (SPEC §7.1).
2. If live generated members are left after that, for example because the first click was days ago, the click starts a new operation. Without this, an old answer would be shown as if it covered the new members.
3. After an Operator rotation the kernel does not answer for the old operation. The lineage then decides in the same way.

**The saved click.** Only the two rows that promise a later native stop save one. It is written with `fsync` before the abort, or before the answer. It names the switch or the hand-back it was made for, and the kernel's mode revision while Paseo serves the Swarm. It runs when the Swarm is back on the native path: directly after `cancel` or `finish`, else on the next wake after a crash, a plugin reload or a daemon restart.

1. The run first saves `autoApprove: false`, then the exact session IDs that it will end, and only then archives. The list never grows. A repeat after a crash ends only those sessions, never a member that was started later, and leaves the spawn policy alone. A member with a newer session keeps its receipt. The list leaves out every member that was approved after the click was saved. This matters when the kernel home was removed from the settings in between, because spawning is not refused then.
2. A listed session that Paseo reports as archived, or no longer knows, counts as done. The file is removed when all are done. Until then the next wake tries again.
3. Spawning and changes to the spawn policy are refused while a click is saved without its list. From then on the list protects newer members, and the user may turn spawning on again.
4. If `finish` is refused, the click stays saved and the sessions stay listed.
5. A new switch does not start while a click is saved. The refusal names the sessions that still run.
6. After a crash, the next wake reads the kernel and continues in the matching row of the table. If the kernel names a later switch or hand-back, the click is out of date: it is removed, nothing else changes, and the log says so. Once Paseo serves the Swarm again, the stable fence holds the mode revision that the click names, so no kernel is needed.
7. When a saved click ends members in the kernel, its operation ID comes from the click. A crash between the kernel's answer and the removal of the file repeats that operation, which returns the first result and ends no later member.

Accepted limits of a click that waits while spawning is possible:

- The rule about later members compares two times of the host clock. If the clock is set back in between, a later member can look older, and the stop ends it.
- If an older parent ends and its child was approved after the click, the child stays and runs without its parent.
- A late run turns spawning off again.

The stop does not run inside `finish`. One session that cannot be archived would then keep the whole hand-back open.

**Local files never block a stop.** A damaged operation ID or click is set aside, and one that cannot be written stays in memory. A restart of the plugin loses it. For a click the answer says so. For an operation ID it does not, because a second `member.terminate` changes nothing for a member that has already ended. One exception: if a click is on disk and its list cannot be written, nothing is archived yet, because a crash would build a new list that names later members. Paseo serves the Swarm at that point, so another Stop All takes today's native path and is not held back. An agent's request is refused instead.

**Races.**

- The commit may win against the abort. The abort then fails, the plugin reads the kernel again and continues in the "committed" row. The saved click is removed only after the kernel stop is confirmed.
- The hand-back may commit while a kernel stop waits for its answer. `operation.lookup` tells whether the stop came first (built in `stop.ts`). If not, the click moves to the "hand-back committed" row.
- The abort reply may be lost. The plugin reads the kernel again, up to four times in all, and follows what it names. Without an answer it changes nothing further, and the click stays saved.
- A begin whose reply was lost and for which the kernel has no receipt cannot be aborted yet. The click stays saved until the switch can be aborted or has committed.
- A native effect that still runs blocks the abort. Stop All tries again for about a second. The click then stays saved as well.
- Stop All does not wait for the work that holds the Driver loop. A switch that runs in the same process stops at its next step, because its fence changed.

**A defect that this needs fixed first.** `matchesReceipt` in `fence-store.ts` requires exactly the policy and lineage revisions of the commit result. A Stop All between the commit of a switch and `finish` raises both. `recover` and `finish` then answered `conflict` for good: no Driver loop, no hand-back, a closed Swarm. Found by reading, not yet seen in a run. The fix: for a switch to the kernel, accept a higher policy and lineage revision, never a lower one, and keep the operation, the transition, the mode revision, the Driver epoch, the worker generation and the placement exact. If the policy revision moved, or if a take-over builds the result itself, the digest of the kernel's policy must also equal the definition copy that the commit saved. Otherwise the reason is `policy_changed`. After a hand-back nothing may move.

**Feed.** The mirror writes one entry for each member that ended while the kernel was in charge: "Recorded at the hand-back: {{member}} ended while the kernel was in charge". It carries the time of the hand-back and names no person and no cause. A failed write is logged and does not hold up the hand-back. The event ID comes from the hand-back, the member and the generation, so a repeated mirror writes it once. Until the hand-back, the Feed shows no entry.

### D2-6: the switch and hand-back panel

Status: design approved (#3144). 6a, 6b and 6c are merged, 6d, 6d-2, 6e and 6f are built behind the activation check. The list directly below describes the state before D2-6.

**What is missing besides the panel.** D2-1 to D2-5 built the single steps of a switch, but no production code puts them together:

- `withCutover` and `withHandback` (`runtime.ts`) have no caller. `index.server.ts` creates the runtime without the enrolment ports, so even the checks before a switch are not connected.
- `NativeSettlementAdapter` (`settlement.ts:201`) has no implementation. Nothing lists or settles the waiting native messages.
- Nothing writes the request file for `operator approve` (SPEC §12.4). The Shadow panel still shows the phase-2 `printf` command. Once the Operator has a passphrase, the kernel refuses every gated Shadow action without a grant: enrol, baseline, opening or closing a window, and the report. A new baseline after a hand-back needs a grant as well. The panel would then say "accept a new baseline", and no button could do it.
- Nothing can name the kernel's current revisions for an offline downgrade, which needs them exactly (below).

So D2-6 also builds the **switch run** on the server. The panel only shows it and starts it.

#### The run

A run is one switch or one hand-back of one Swarm. It belongs to the server: closing the app does not stop it. Its progress is the fence, the kernel's record and the files that D2-1 to D2-5 already write. The only new file holds what those cannot say: the request that waits for approval and the user's choices. Two things still run on their own, as today: a saved Stop All, and delivery after a finished switch.

**After a plugin or daemon restart** (Lead, #3220), in both directions:

| State | What happens |
| --- | --- |
| begin was certainly never sent | the run goes on for the rest of its 5 minutes, or cancels itself after them |
| begin was sent or may have been sent, and nothing proves a commit, also when the outcome cannot be read | it waits for "Continue" or "Cancel", and sends no message and no settle meanwhile. The panel and the Swarm view show the open run clearly |
| the kernel says now that exactly this operation has committed | it finishes by itself. Only `switchOutcome` after the restart counts as proof, never a file of the plugin |

After a lost connection in the same process, the run goes on by itself. A downgrade in the terminal has no plan here, so it always waits for "Continue". `finish` never sends a message that the settlement left open.

**One limit of "Cancel".** If the answer to begin was lost and the same kernel process still runs, the plugin cannot prove that begin will not arrive any more. "Cancel" then refuses with `begin_unresolved`, until "Continue" or a restart of the kernel settles it.

**Worker numbers.** The first switch on a host creates them (`provisionWorkerGenerations`): only if no fence directory and no protected row exists. In every other case a missing number file stays an error, because a lower number could let an old worker act.

**To the kernel:**

| Step | What happens | Who waits | Cancel |
| --- | --- | --- | --- |
| 1 Check | Read-only. Collects every reason (below) and lists what the user confirms | nobody | – |
| 2 Close | Protects the row and waits until running sends and setting updates have ended, 30 s. New messages are refused from here on | members | yes |
| 3 Approve | Reads the last message number, freezes the list of waiting messages, writes the request file, shows the command. Goes on by itself when the receipt of the CLI is there | members, and the user | yes |
| 4 Move | begin, deliver waiting messages for up to 60 s, settle, commit | members | until the commit is sent |
| 5 Finish | recover, `finish`, start the Driver loop | members | no |
| 6 Reload | open sessions read their new instructions (below) | one session at a time | – |

If step 3 gets no approval within 5 minutes, the run cancels itself and Paseo opens again. The kernel has not been asked to begin then, so this is no fallback. The limit also holds across a restart: if the fence proves that begin was never sent, the next wake after the limit cancels the run. Without the limit, a forgotten terminal would keep the Swarm closed.

**One rule must change for step 4.** The contract counts the 60 s from the moment the native path closes (`phase3-plugin-contracts.md` §2; `SettlementLane.freeze` requires `sample.wallMs === barrier.closedAt`). The approval covers that same time, so the user types the passphrase inside the 60 s. After a minute in the terminal, every waiting message would be given up. New rule (Lead, #3144): the cutoff is computed once, from the first known answer to begin, as the smallest of 60 s, the kernel's `drain_deadline_ms`, the expiry of the plan and the item's own deadline. It is saved before the first effect. If the reply to begin was lost, the period is at most what is left until `drain_deadline_ms`. A restart grants no second period. The plan stays valid for 1 minute longer than the request, so that an approval in the last second still gets its drain. The check in step 1 also names the waiting messages, so the user can let them arrive first. 6c changes the contract text in the same patch.

**Back to Paseo:** check (`NativeMirror.check` and open publishes) → request file and approval, while the kernel keeps working → stop the loop → begin → drain → commit → consume, mirror, `finish` → save the Feed of the kernel period → reload. Nothing is closed before the approval, so a hand-back interrupts members only for the drain and the few seconds of the mirror. `closed_at_ms` in the request is therefore the time of the request, because the approval covers the exact value and the loop stops only afterwards.

#### Screens and states

One new Workspace panel, `client/KernelPanel.tsx`, beside the Shadow panel. It always shows the same four parts: **state** in one sentence, **next step** with at most one primary button, **details**, and **needs your decision** if there is anything. The Swarm view and the Feed keep their short `KernelNotice` and get a link to it.

| State | Shown | Next step | Without the kernel |
| --- | --- | --- | --- |
| Not set up | which of kernel home, binary with digest, Operator token and Driver token is missing, or that this host is not supported | open the plugin settings | yes |
| Not enrolled | Paseo is in charge, and how to enrol in the Shadow panel | open the Shadow panel | yes |
| Ready | Paseo is in charge, `kernel.check` returns no reason, and the confirmation of the Shadow report is saved; members and sessions, waiting messages, behaviour differences, risks, background work | "Switch to the kernel" | no, shows "The kernel does not answer" |
| Refused | every reason that applies, each with what to do, and the members by name | "Check again" | partly: local reasons stay visible |
| Closing, waiting for approval, moving, finishing | the step, since when, what is closed, the command with its time left | "Cancel", later "Continue" | step and time from the saved fence. Cancel works before begin only if the fence proves that nothing was sent |
| Kernel in charge | last confirmed time, Driver connection with reason and since when, waiting and uncertain messages, sessions that may still use Paseo messages | "Hand back" | last known values with their time, and the way out: start the kernel, or downgrade offline |
| Draining | the time left, what is still open | "Finish now" is not offered: only the deadline ends a drain | last known |
| Hand-back committed | the step of the mirror, and what it refuses with | "Finish hand-back" | yes, if the record is already saved; offline also the CLI commands `prepare` and `downgrade` |
| Result | below | "Close" keeps it under "Last switch" | yes, it is a saved record |

**Result of a switch:** messages that were not delivered, by sender, recipient, number and summary; uncertain ones; sessions still to reload. **Result of a hand-back** (`MirrorRecord` and the hand-back record): undelivered and uncertain messages, never resent; sessions that were archived; sessions that may still run, with a link; members that no record explains; sessions still in use, with wrong labels or without an approval; whether spawning was turned off, an Apply was never published, or the file was reformatted; local evidence that could not be read. An empty group is not shown. The hand-back record has no message text, so sender, number and summary come from the saved Feed of the period (below), or are given by ID if that is missing.

**RPCs** (`shared/kernel-rpc.ts`, handlers in `server/primary/panel.ts`). All take the Workspace ID, or the enrolment key when the Workspace is gone.

| RPC | Serves | Changes |
| --- | --- | --- |
| `kernel.state` | every state, the run, the result, the decisions. Polled every 5 s while the panel is open. Local files first; the kernel gets 2 s, then the last confirmed values. 6e serves only the decisions; 6f adds the rest | nothing |
| `kernel.check` | Ready and Refused | nothing |
| `kernel.start` | `to: kernel` or `native`, with the digest of what the user saw in the check | starts a run |
| `kernel.run` | `continue` or `cancel` | the open run |
| `kernel.reload` | reload named sessions, with `endBackgroundWork` for each | sessions |
| `kernel.decide` | the decisions below; returns the request to approve where one is needed | one item |

There is no agent tool for any of them. Every refusal happens on the server and not only in the panel. `kernel.start` refuses if its digest no longer matches, so nobody confirms a list that has changed. Each RPC gets its row in `native-writers.test.ts`. A program of the same user that can call plugin RPCs can close a Swarm for 5 minutes with `kernel.start`. It cannot switch it, because the passphrase is missing. That belongs to the known residual R1.

**Request files.** One helper writes format 1 exactly as it will be sent, owner-only, in the plugin's approvals directory. The file also names the receipt path. The panel shows `swarm-kernel --home <home> operator approve --request <path> --ttl-seconds <n>`; the plugin waits for the receipt and sends the same request once more. It asks for an approval only after the kernel has refused the request without one: with `forbidden` for the Shadow requests on protocol 0.2, and with `approval_required` for begin on 0.3. If the approval then runs out or was already used, the action ends and has to be started again. Only one Shadow approval waits at a time on the host, for all Swarms together; a switch waits for its own approval separately. A read approval covers the Shadow reads of one Swarm for 15 minutes. The helper serves begin, `delivery.resolve` and `intent.resolve`, and in the Shadow panel `swarm.register`, `policy.commit`, the window calls and the read grant. An Operator without a passphrase keeps today's Shadow flow. After a stop or crash while an approval waits, the file stays. At the next start it only allows the plugin to ask: a waiting baseline is cleared if `policy.get` shows that the kernel's revision has not changed. **Known gap:** if the plugin crashes after it deleted the file and before the kernel committed, the baseline stays pending, as it does today without a passphrase. A new Apply replaces it.

#### Refusals before begin

`kernel.check` runs all checks and returns all reasons, not the first one. Begin repeats the binding ones under the lock, as today. "New" means that no check or no own reason exists yet.

| Reason | Found by | What the text tells the user |
| --- | --- | --- |
| `member_without_session` (new) | `paseoNativeReader`; today it hides in `settings_changed` | Name the members. Start them with Apply, or remove them, then accept a new baseline. The kernel would end such an imported member after 15 minutes (`never_bound`) |
| `spawn_unfinished` (new) | a session of a spawn that was never approved still runs, because the plugin stopped halfway or could not clean up | Archive that session. The kernel would not import it, and Stop All does not end it |
| `member_without_parent` (new) | live generated members whose approval names no valid parent | Remove or promote them. The kernel cannot check their rights |
| `too_many_members` (new) | more than 256 live generated members, a chain deeper than 16, or more than 512 other members. Counted on the members, because lowering the setting does not end anybody | The number, the limit, and that members must end first |
| `spawn_policy_limit`, `spawn_policy_outdated` | exists (`transition.ts`) | below |
| `stop_unfinished` | exists (D2-5) | Names the sessions that still run. Switch again when they have ended, or click Stop All again |
| `message_numbers_unreadable`, `message_numbers_exhausted` | exists (P3-36) | Which file cannot be read, and that a copy should be kept before repairing it. For the second: this Swarm cannot be switched |
| `definition_changed`, no trusted baseline | exists; the second from the enrolment row | Accept a new baseline in the Shadow panel |
| `update_pending`, `settings_changed` | exists | Names the members, and Apply or wait |
| `comparison_missing` (new) | the enrolment row has no Shadow window for the current baseline | Turn Shadow on and let the Swarm work |
| `comparison_unconfirmed` (new) | no saved confirmation for this window and baseline | Open the Shadow report, which needs one approval, and confirm it. Before saving, the server reads the report itself with that approval and takes no numbers from the client. It saves the window, the baseline digest, the time, the operations without pairs and the accepted ones. A new baseline or window makes all of it invalid |
| `comparison_differs` (new) | the report has unexplained differences | Find the cause. Nobody can accept these (ADR 261208-034153, stage 3) |
| `comparison_incomplete` (new), with the operations | a kind of critical operation has no pair and the user has not accepted that. An Apply before the window (`apply_before_window`) is one of them | Compare these operations in Shadow, or accept each one explicitly. The acceptance is the user's written waiver |
| `credential_rejected` (new), `kernel_unavailable`, `unsupported_version`, `node_mismatch`, `kernel_configuration_invalid` | `runtime.ts` | below |
| `placement_*`, `native_unverified`, `pending_effect`, a run that is already open | exists | The Workspace, file or session to repair |

The kernel checks some of this again. `import_mismatch`, `parentless_member`, `depth_exceeded` and `busy` at begin mean that something changed after the check. The run then cancels, and the panel shows the fresh reasons. Waiting messages and background work are no refusals. They are listed, and the user decides.

The five behaviour differences that begin records (`confirmed_differences`) are shown and confirmed on every switch. The ones that Shadow has seen in this Swarm are marked.

#### Texts

English here. Korean, Japanese and Chinese come with the code. Server errors stay English, and the panel translates by reason. An unknown reason shows a general text with its code, never an empty line.

| Reason | Text | Button |
| --- | --- | --- |
| `credential_rejected` | The kernel runs, but it rejected the saved {{role}} token. The token was replaced or its principal was revoked. Put the current token into the configured file. If the Operator was revoked, give this Swarm to a new Operator with `swarm-kernel swarm adopt`. | Check again |
| `foreign_operator` | Another Operator started this switch. Its approval cannot be used any more. Continue to accept what the kernel has recorded: an uncommitted switch is cancelled, a committed one is finished. | Continue with this Operator |
| `handback_restart_required` | The Swarm moved to another Workspace while it was being handed back. Cancel this hand-back and start it again. You need to approve it again. The kernel stays in charge until then. | Cancel the hand-back |
| `spawn_policy_limit` | The kernel allows at most {{limit}} for {{setting}}, and this Swarm uses {{value}}. Lower it, then accept a new baseline. | Open spawn settings |
| `spawn_policy_outdated` | The kernel does not have the current spawn settings. Accept a new baseline. | Open the Shadow panel |
| `policy_changed` | The kernel's configuration of this Swarm is not the one you approved. The switch was not finished, and no messages are delivered. Find out who changed it before you go on. Then hand the Swarm back offline. | Show the commands |

- **`credential_rejected`** is `unauthenticated` from either connection, with the role in the text. If the kernel accepts the token but answers `not_found` for the Swarm, the Operator is the wrong one; that gets the text of `foreign_operator` without the button. Both replace today's "kernel unavailable" in `#withFence`, in the reason that the loop logs, and in the reasons of a Reset.
- **`foreign_operator`** calls `takeOver`, then `finish` if something was committed. Nothing of the earlier approval is sent again.
- **`policy_changed` has no complete way out today.** After an offline downgrade, `takeOver` accepts the result only from a stable fence or another Operator, but this fence still waits for its receipt. The kernel's record is then clear (`switchOutcome` answers `downgraded`), so `takeOver` will also accept it from the same Operator (#3144): only if `switchOutcome` says `downgraded` for exactly the operation of this fence, and the hand-back record passes its digest check. Nothing of the old approval is used again. It needs its own test. Only someone with the Operator token and passphrase can cause this state.

#### Needs your decision

Three kinds of items, each with member, session link, time and what the plugin knows. Nothing here is ever decided by a timer.

| Item | Where member and session come from | Choices |
| --- | --- | --- |
| Uncertain message | while the kernel is in charge: its message list. After a hand-back: the saved Feed of the period | "It arrived or is not needed" (`abandon`); "Send it again" (`requeue` with `accept_duplicate`), only while the kernel is in charge, with the warning that it may arrive twice |
| Uncertain `archive` or `cleanup` | `intent.list` with `state: uncertain`; after the commit, the hand-back record | "Try again" or "Leave it". "Leave it" names the session that may keep running. After a hand-back there is only the session link, because the kernel no longer takes a decision (SPEC §14.2) |
| Earlier action without a result: a marker that blocks every step (`pending_effect`), for example of a revoked Driver | the marker | "Record as unknown and go on". `PendingMarkerSettlement` with `uncertain` |

Each choice for the kernel is one approval with the passphrase. An approval covers one item, because the kernel has no method for several. The panel says so before the first one.

**What may be said about an uncertain message.** One of three sentences, the first that fits:

1. "This plugin recorded that Paseo accepted it." The journal has a saved `accepted` for the delivery while the kernel says `uncertain`. It stands directly next to "Send it again", because a repeat would very likely be a duplicate.
2. "This plugin did not send it." Only if the delivery has at least one journal record, every record says `not_attempted` and no marker for it is pending. The sentence says "this plugin" because another installation could have sent it. `message.get` gives no lease epoch, so the records are found by the delivery ID inside them.
3. "It is not known whether it arrived." Everything else, also when Paseo no longer shows it among its newest 400 timeline entries.

**For the marker** the panel offers only `uncertain`. `abandoned` would record that a call did not happen, and nobody can know that. First `repair` runs, which finishes a decision that was already made. `quiesced` is the rule of D2-2: the call is over, or the kernel has replaced its worker. If it cannot be shown, the button is missing and the text says what to wait for. The approval is the phase-2 host receipt, because this changes only local records and no kernel method exists for it. Release recovery with `ExclusiveReleaseHost` has no host implementation; the panel shows that state as text with its owner.

**As built in 6e** (`server/primary/decisions.ts`, `kernel.state` and `kernel.decide`):

- Every item carries `state`, a digest of what was shown: the kernel's record, the journal's statement and the session. `kernel.decide` reads the item again from its source and compares it, before it asks for an approval and before it uses one. Any difference answers `changed`, drops the approval and shows the item again.
- `kernel.decide` waits for nothing. The first call sends the request without an approval, and the kernel refuses it. The answer names the command. The same call after the approval sends the same bytes with the same operation ID. Another choice, another window or another item needs its own approval. A lost answer is `unanswered`, and a repeated call uses the same operation ID.
- While a switch or a hand-back is open, only the earlier action is offered. After a hand-back, "Send it again" is gone, and "It arrived or is not needed" also corrects the saved Feed copy. If the plugin stops between the two, only the Feed keeps saying uncertain.
- **Uncertain `create`, `reset`, `rebind`, `publish` and `workspace`** are listed without a choice. They may have started a session that nobody knows, and stage 1 makes none of them.
- **`quiesced` has one more case:** the kernel's mode revision is higher than that of the marker, no newer worker holds the Swarm, and the process that made the call has ended. The marker now names that process (boot, PID namespace, PID and start time), and the same proof as for a release owner applies. If the process may still run, the item waits with `process_running` and its PID, and a click without a kernel is refused with the same reason. Without this, a marker that outlives an offline downgrade could never be settled, because no Driver attaches to a native Swarm.
- **An earlier action without a kernel** (#3298). A marker blocks every step of a hand-back, and a kernel that dies during a send leaves one. If the kernel does not answer, the item carries `offline`, and the user's click decides alone, because nobody can check a passphrase. Before it records anything, the plugin reads the ledger once with the configured binary (`swarm show`). It goes on only if no kernel runs and the ledger shows the downgrade of exactly this fence, by the same `switchOutcome` check as `takeOverOffline`, with a mode revision above the marker's. That takes the downgrade in the terminal, with the passphrase. An earlier hand-back does not count. Otherwise it refuses with `downgrade_required`, `revision_mismatch`, `kernel_running` or the reason of the ledger. The click can only record `uncertain`. The resolution has the source `unverified` and names nobody, and a saved outcome stays. An item that was shown while the kernel answered needs a new click. The list itself never reads the ledger.
- If a kernel runs again after the downgrade, the normal approval on this host is needed. A loop that still looks for its kernel no longer holds the item back, because the kernel's mode revision is higher.
- A record of a call that the plugin still works on is shown only after 30 s. An approval for it survives the attempts of an open switch to go on by itself.
- Sessions that the last hand-back left alone are listed until they have ended or were archived. They have no choice.

**As built in 6f** (`client/KernelPanel.tsx`, `client/kernel-texts.ts`, `server/primary/panel.ts`, `server/primary/settings-check.ts`):

- The panel reads `kernel.state` every 5 s while it is open: the settings, the control records and the size of the ledger file, without a token, a connection or a process. The switch check reads both token files and the binary and opens one Operator and one Driver connection; it runs only for an enrolled Swarm with complete settings.
- Every RPC takes the Workspace ID, also for a Workspace that is gone. `kernel.state` names the protected Swarms of the same Project whose Workspace is gone or archived (`stranded`), each with the name of that Workspace, or its ID if Paseo no longer knows it. The panels of that Project show them with their state, the hand-back and the decisions. A Workspace that cannot be read is not taken for gone.
- `kernel.start` for a switch needs the digest of the check that the user saw and all five behaviour differences. The digest covers the reasons, the waiting messages, the confirmation, and the sessions with whether background commands run, but not their number, which changes all the time. Another digest answers `changed`, and nothing has started. `started` only says that the run goes on.
- `kernel.run` also answers `commands` and `prepare_again` for a hand-back without a kernel. The plugin runs none of these commands.
- **The last result** is `last-run.json` beside the fence. It serves only the panel, so a write that fails is logged once and holds up nothing. The mirror record now also has the messages that the hand-back ended or left uncertain. An older record has none, and then the panel lists none.
- **Reasons.** Each one has a text, and the server's code stands below it. An unexpected one reads `failed`, and the log has its name once. Only a kernel that does not answer reads `kernel_unavailable`, and only that leads to the commands for its ledger.
- **The Shadow report** is confirmed in the Shadow panel, where the user reads it, with a link back to the kernel panel. That part is shown only after activation.
- **The kernel paths** are saved through the SDK settings, which every client can write. `kernel.check-settings` fills the form with the Shadow setup, marked as a suggestion, and reports every problem at once by the rules that apply at each use. The form saves nothing while there is one. While a Swarm is protected or in a run, the form keeps the kernel home that the Swarm's own record names, also when another client has saved a different one. Every use checks all values again.
- **Another kernel home after a hand-back.** A Swarm's record names the home that it was switched with, also after the hand-back. The form names the Swarms that a new home leaves behind and saves only after a second click. `kernel.check` then gives `kernel_home_changed` with the recorded home, but only if every checkpoint of that record passes the same strict check; anything else stays `fence_untrusted`. The recorded home is only shown. With it in the settings again, the Swarm can switch, after a new comparison as after every hand-back.
- **Limits.** Whoever can use the app on this host can set these paths, and so choose which checked file the plugin runs. That person can open a terminal there anyway (R1). The size of the ledger is not shown, because the kernel does not report it.

#### Reloading sessions after the switch

The rules above (one reload after the commit, five conditions, the record of the open hook) stay. New is what happens to background work: a reload restarts the provider process and ends the shells and watchers that the session started (BUG-1).

- **Before the switch** the check names every session with `backgroundWork.count` above 0, and how many commands it has. The user chooses for all of them: **wait until they have ended** (default) or **reload and end them**. The choice can be changed for each session later.
- **After the commit** a session reloads when its turn is over, the five conditions hold, and its count is 0 or the user agreed. Status and count are read again directly before the reload. The Driver loop looks again whenever the kernel has nothing to deliver, at most every few seconds, and reloads one session at a time between two effects. A message of the same provider that is on its way holds the reload up until it has arrived.
- **A waiting session** stays in the list "may still use Paseo messages", with the number of its commands and "Reload now and end them". It works normally: its `team_send_message` already goes through the kernel. Only its instructions are old.
- **The list** is `session-reloads.json` beside the fence, written before the switch finishes. The open hook takes a session off it after it has written the new text. A reload that fails, or after which the hook did not run or the labels are wrong, stays in the list for the user and is not repeated by itself.
- **An unclear message** can last until the user decides about it, so it holds up the reloads of its provider too, and every waiting session names the cause: a turn, background commands with their number, a message on its way, unclear messages with their numbers, an open Apply, a session that does not match its member, a session that Paseo cannot read, or a failed reload. "Reload now" beside an unclear message needs a warning that names it, and the session goes on waiting if another message becomes unclear meanwhile. A session that the unclear message was **for** stays until the user has decided about the message, because a reload could hide whether it arrived. The server applies this rule again directly before the reload (Lead, #3201).
- **Only some providers report this.** In Paseo 0.21.0 I found reports for Claude and OMP. The field is absent when there is nothing to report, so the plugin cannot tell "none" from "not reported". The check names the sessions of other providers with "Paseo does not report background commands for this provider", and they reload as soon as they are idle.
- **After the hand-back** no reload starts and the panel offers none (#3335). Such a session sends only through `team_send_message`, which works on both paths, so nothing justifies ending commands. It keeps the kernel's wording in its instructions until it is opened again.

The Apply dialog has the same defect. It is not changed here, but `sessionsWithBackgroundWork` goes into `server/session-sync.ts`, so that a later fix can use it.

#### A hand-back for recovery

After `swarm adopt`, or with a new Driver, no Driver can lease messages for the old sessions (SPEC §12.6). Waiting for them is useless, and the drain would last the full minute. If **every** session in the kernel was bound by another Driver than the configured one, the plugin asks for `drain_timeout_ms` 5,000 instead of 60,000. Five seconds are enough for one complete pass, so saved outcomes are still offered. To know this, the switch saves the ID of the Driver that it names at the commit, beside the list of imported members. If that record is missing, or a single session belongs to the current Driver, the timeout stays at 60 s. The panel says before the approval that waiting messages cannot be delivered and will be listed. The user does not choose a number.

**Offline.** `swarm downgrade` compares five revisions exactly, and every Driver connection raises `driver_epoch`. The fence keeps only minimum values, and a copy in the plugin would be out of date after a crash, so the plugin saves none. The kernel writes the request itself (P3-37, SPEC §12.5). `downgrade-commands.ts` chooses the operation ID and the paths and saves them before it shows anything. The panel lists these commands in this order, with `--home` and the binary from the settings:

1. `swarm-kernel status` shows the process ID. Stop that process. The plugin does not show a `kill` command, because a saved process ID can belong to another program by now.
2. `swarm-kernel swarm downgrade prepare …` writes the request with the current revisions. It asks for no passphrase and finds the Operator itself.
3. `swarm-kernel swarm downgrade …` with that request asks for the passphrase.
4. "Finish hand-back" in the panel.

If the kernel ran again in between, step 3 answers `revision_mismatch` before the passphrase. "Prepare again" then shows steps 2 and 3 with a new, unused path and the same operation ID. The plugin reads neither the request nor the receipt: only the kernel's record counts.

- **With a running kernel (6d):** after the downgrade, start the kernel and click "Finish hand-back". `settleAuthority` reads the kernel's record, checks it as before, and consumes it. It also serves another Operator after `swarm adopt`.
- **If the kernel cannot start (6d-2):** the same button. If no kernel answers, the plugin runs three commands of the pinned binary and nothing else (`offline-kernel.ts`): `swarm show`, `swarm receipt show` and `swarm receipt consume`. The user has asked for it with the click; after a restart, the plugin never starts them by itself.

  - **Order:** `swarm show`, `swarm receipt show`, `swarm receipt consume`, then `swarm show` again before each change of the fence. Each `swarm show` must give the same `mode` **and** `policy` as the first one. If not, the plugin stops with `authority_changed`.
  - **Same checks:** `PrimaryTransition` and the fence ask a narrow `Authority` (`authority.ts`), which a connection or the binary answers. So the record, its digest, its revisions and its consumer are checked by the same code.
  - **Process:** the binary is checked like before every start (owner, SHA-256, safe directory) and started through its open descriptor, without a shell, with `--home` from the fence and no environment but `PATH`. Its output is limited to 1,114,112 bytes for `swarm show` and 25,165,824 for the other two, and its error text to 4 KiB.
  - **Time:** each command has 120 seconds. `switchStep` names the command that runs. At the limit, on "Cancel" and when the plugin stops, the process is killed. If the plugin's own process is killed, a command that runs goes on until it has finished. Repeating is harmless, because the consumer ID stays the same.
  - **Reasons:** the plugin reads only the code of a refusal (SPEC §12.5) and has its own text for each: `kernel_running`, `home_unusable`, `ledger_missing`, `ledger_unusable`, `ledger_older` (since H1-7 also `ledger_incompatible`, SPEC §15.13), `ledger_newer`, `corrupt_store`, `not_found`, `output_failed`, `invalid_params`. Its own reasons are `binary_outdated`, `time_limit`, `stopped`, `command_failed`, `downgrade_required` (nobody has run the downgrade yet) and `kernel_required`. `ledger_older` also carries the `principal list` command for the terminal, which upgrades the ledger for good. The plugin never runs it.

  **Limits**
  - **An unfinished switch to the kernel** stops with `kernel_required`: the switch has committed, this host never finished it, and then came the downgrade. Paseo's queue still shows messages that the switch has settled, and only a kernel can name them. **Way out:** start a kernel once, with this ledger, and click "Finish hand-back". If no kernel ever runs again, the Swarm stays closed: its definition, sessions and `feed.jsonl` are still there, and the terminal downgrade stays valid, but the plugin sends nothing for it and changes none of its settings.
  - **A hand-back that the kernel itself committed** and that this host has not finished also needs a running kernel. Its record is not one of a terminal downgrade.
  - **An open action of a dead kernel** blocks the hand-back until the user settles it (6e). Without a kernel, `uncertain` is the only possible answer. Nobody can check a passphrase then, nobody can offer the kernel evidence, and "it did not happen" or "send it again" would be a guess that could lose or repeat the action. The downgrade has already written into the hand-back record what became of it, and the plugin never sends it again. If the plugin process that made the call may still run, the plugin refuses even that and names the process. End it, or restart the host.
  - **The Feed** says that the messages of this period are only in the kernel, until a kernel runs again.
  - **The Operator** is the one that the fence names. A ledger has no session that could prove another one. Whoever can read the ledger as its owner can do this anyway (R1).

#### The Feed after a hand-back

Today the messages of the kernel period disappear from the Feed when the hand-back finishes. The kernel still has them, and the Operator may still read them (SPEC §14.2). The hand-back record has no text, so it cannot be the source.

| | Copy into `feed.jsonl` | Read from the kernel each time | **Own file (recommended)** |
| --- | --- | --- | --- |
| Visible without the kernel | yes | no, and a hand-back is often the end of that kernel | yes |
| Effect on numbers and older plugin versions | writes thousands of records into the file that decides the next number; a repeat after a crash can double them | none | none, nobody else reads the file |
| State `uncertain`, `failed`, `expired` | needs new record types | yes | yes |
| A second switch | old messages come from the file and from the kernel | none | the live message wins, by delivery ID |
| Cost | one full read; each Feed read parses more | kernel and token needed for good | one full read for each hand-back, and disk |

**Recommendation:** `feed-kernel.jsonl` next to `feed.jsonl`, with the same access and the same ignore rule.

- It is written after `finish` and never holds up the release. The numbers of messages that are not saved yet stand in `kernel-messages.json` beside the fence, from the moment the mirror starts. The plugin reads all pages of `message.list`, adds what an earlier file still has, and replaces the file in one step. A message that the kernel has pruned since stays.
- If the kernel does not answer, for example after an offline downgrade, the Feed shows one line: "Messages #{{first}} to #{{last}} are still in the kernel. Start it to show them here." The numbers are known from the switch and the hand-back. Each later read of the Feed by the app tries again in the background, at most once a minute.
- Agent IDs are resolved at the time of writing, so the links to conversations stay.
- **Size:** this Swarm's ledger has 3,142 messages in 5.9 MB, about 1.9 KB each. A period of 1,000 messages would cost about 2 MB and a handful of requests.
- **Who can read it:** every member with a shell, as with `feed.jsonl` today. That includes messages between other members, which the kernel did not show them before.
- **Memory:** copying holds the whole period twice, as pages and as the merged file. `feed.jsonl` is read in the same way today.
- **If the period cannot be noted,** the hand-back still finishes, and the plugin logs up to which number the messages stay in the kernel. Nothing copies them later.
- **Reading:** one read returns at most 200 saved messages, and `before` asks for older ones. The live message wins over a saved copy, by delivery ID.
- **Not changed:** a native reply still cannot cite a kernel message. The Shadow comparison and the agents do not read this file. Deleting the Swarm's records deletes it too, and the delete dialog lists it.

#### Patches

Each can be merged alone and changes nothing while the constant is false, except the new panel with its one sentence.

| # | Content | Tests |
| --- | --- | --- |
| **6a** Request files | The helper, `credential_rejected`, the Shadow panel with a passphrase | without a passphrase, requests and behaviour byte for byte as today; exact bytes and digest against the kernel's vectors; expired, used and foreign receipt; real kernel with a passphrase: enrol, baseline, window, report |
| **6b** Checks | `kernel.check`, new reasons, ports connected in `index.server.ts`, background work helper | one test for each reason and one with several at once; reads only (fake host that fails on every write) |
| **6c** The run to the kernel | the confirmation of the Shadow report, with one shared rule for the report in the panel and on the server; begin repeats every reason of `kernel.check` under the lock; closing, settlement adapter for outbox and direct sends, the new start of the 60 s, commit, reload | a test that fails if begin misses a reason of the check; a client cannot send report numbers; real kernel: full switch, lost answers at every step, crash and Continue at every step, no approval, Stop All in between, a message at each stage of the old queue |
| **6d** The run back | hand-back, recovery timeout, offline commands (after P3-37), `takeOver`, the way out of `policy_changed`, `feed-kernel.jsonl` | real kernel: online, offline, adopted, second switch and second hand-back; one test that joins plugin runtime, real kernel and native path after `finish`, which D2-5 named as a gap |
| **6d-2** Finish without a kernel | the pinned binary reads the ledger; the path through files in the fence's directory is gone (`downgrade-files.ts`, `consumeOfflineDowngrade`, `planner.offline`, `reconcileOffline`, `awaitOfflineReceipt`, `acceptOffline`) | see the table below |
| **6e** Decisions | the three kinds of items, the sentences, `PendingMarkerSettlement` | each sentence with its counter-example; two items with one approval must fail; marker of a revoked Driver with the real kernel |
| **6f** Panel | `KernelPanel.tsx`, `kernel.state`, texts in four languages, links from Swarm view and Feed; facts for `docs` | one render test for each state and reason; `messages.test.ts`; a test that every reason of the server has a text |

**6d-2: old and new tests.** `downgrade.test.ts` needs no real disk any more.

| Old test | Now |
| --- | --- |
| quiesces the Driver, reuses the consume ID after a lost reply | "repeats the same consume after it was ended" and "starts no command while this process may still change a session" |
| validates the request, refuses without quiescence | no request is read any more; `enrolment.test.ts`: "takes over nothing while this process may still change a session" |
| fails closed before consume (5 cases) | "consumes nothing and stays closed when …" (19 cases) and "saves nothing if the consume prints …" (4 cases) |
| reads the files of the human; keeps the fence closed without them | "finishes a downgrade from the ledger of a stopped kernel, with exactly these commands" |
| refuses a foreign operator, a shared file and a symlink | another Operator: "also finishes it while an approved hand-back was open"; another home: "starts no command …"; the binary: `offline-kernel.test.ts` |
| a record without the last number; the byte cap | two cases of "consumes nothing …"; "may print exactly its limit and nothing more" |
| reconciles without reading the missing Workspace | part of "finishes a downgrade from the ledger …" |
| the block about Stop All | the same checks, started with `takeOverOffline` |
| `reset-wire.e2e.test.ts`, last part | the same record, accepted with `takeOver` after both files were deleted |

**Before each handoff** (Lead, #3274): run the full suite once with 120 ms of delay in every private file write, on the remote host. It finds tests that look at a file too early. The first run found four.

Order: 6a and 6b, then 6c, 6d, 6e, with 6f growing beside them. 6a to 6e need no Paseo daemon. Waiting for the passphrase cannot be tested automatically; the real-kernel tests create the grant with the test terminal of the kernel's own tests, and the human's terminal check stays in D2-7.

**Check B: what the human looks at.** About 15 minutes, 0 tokens, on the development daemon. The version merged at that time showed only "not available in this version". For the other states I prepare a worktree with one additional file that feeds the panel with fixed examples. It is never merged and has no kernel and no agent.

1. Is it clear in each state who is in charge and what to do next, without knowing the words Driver, epoch or lease?
2. The refused state with six reasons at once: readable, and is each way out possible from there?
3. The approval step: command complete and selectable, time left visible, and what happens if you walk away.
4. The warning before "Send it again" and before ending background commands: would you know what you lose?
5. The hand-back result with every group filled: what is missing, what is too much?
6. The same on a phone-sized window, in light and dark, and the Chinese texts.

### Stage 2 (D2-8, after the first Swarm has run)

Each part merges alone; until then its action keeps the hand-back hint.

- **8a Create and Reset.** Adapter for `create` and `reset`; Reset through a gated plan, because of `launch_unknown`; the bind writes the new agent ID to the runtime file and calls `saveGeneratedSession`. Dev daemon. **Condition:** the adapter may not accept `create`, `reset` or `rebind` before `decideSessions` goes through every completion receipt of a session that no current member uses. The hand-back record holds only intents that were open at begin, so after the human abandoned a `cleanup`, nothing else names its session. A live one goes into `mayStillRun` with its agent ID and is not archived. The confirmation of `abandon` already names that session if a receipt knows it (#2929).
- **8b Spawn.** `swarm_spawn_member` through `member.spawn`; `spawn_refused` becomes main's `refused` with its reasons; the neutral Feed entry. Dev daemon.
- **8c Apply and settings.** `policy.commit` with plan and `publish`, then `markPublished`; spawn policy and concurrency; an unconfirmed baseline commit. Dev daemon.
- **8d Restore and Reconnect.** `workspace` and `rebind`. Restore first; Reconnect only if a session can be verified in the new Workspace.
- **8e Model guide.** `capability.check` before every read and proposal.

Stage 2 needs no constant of its own, because each part has its own refusal. From the first switch on, a defect here reaches a live Swarm, so each part gets the full gate.

## 5. The collected list, item by item

| Item in PROJECT_STATE.md | Where |
| --- | --- |
| Two periods without Stop All; revoked session during a drain | §7 for the human, then D2-5 |
| Composer residual risk | accepted by the human (Q3, 2026-12-14); D2-9 names it in the switch question and in `docs/limitations.md` |
| Audit retention policy | decided by the human (Q4, 2026-12-14): keep everything during the trial; D2-9 shows the size in the panel. A rule for deleting follows with real data |
| ATK-041 with real sessions; memory and stress tests; terminal check | D2-7 |
| Production Paseo adapters | D2-1 (messages, `archive`, `cleanup`), 8a–8d (others) |
| Production Reset target; `reset_not_wired` | 8a. Stage 1 keeps the refusal |
| Worker quiescence across a plugin reload | D2-2: two plugin processes, the old one must lose every lease and permit |
| Operator rotation during a transition | D2-3 |
| Placement change during a hand-back (#2402) | D2-3 |
| Kernel Reset writes the agent ID to the runtime file | 8a |
| UI for effects under a revoked Driver (`PendingMarkerSettlement`) | D2-6; the server part is done (`settlement.ts:501`) |
| `stop` only for a fenced Swarm | D2-5 |
| Neutral feed entry for members ended under the kernel | D2-5 (Stop), 8b (spawn) |
| `markPublished` after `publish`; unconfirmed baseline commit | 8c |
| `saveGeneratedSession` on a bind | 8a |
| Definition copy on every policy commit; identity list | D2-3 for the commits that stage 1 has (cutover, Stop All); 8a and 8c for the rest |
| Archive and cleanup rules; `target` reads the policy revision | D2-1 |
| Agent terminate answers `switch_in_progress` during a hand-back | D2-5 |
| `spawn_refused` → `refused` | 8b |
| Hand-back results in four languages; requeue wording | D2-6 |
| After an adoption: skip `operation.lookup`, offline record without a plan, finish reconciliation first | D2-3 |
| User docs facts and `docs/limitations.md` | D2-6, with `docs` |
| Spawn policy in the cutover policy | **done** in P3-21a (bundle, not merged yet) |
| Native mirror, terminated members, retention | **done** in D1d-4 (70ae2eb, 401526e, 9cf25c1, d66746c, 106d22b) |

**Proposed for removal:** nothing.

**Missing from the list:**

- the working day under the kernel (§1): D2-2, D2-4, 8a–8e;
- Reset after an import answers `launch_unknown`: 8a;
- an imported member without a live session ends as `never_bound`: refused before begin, D2-6;
- open sessions and the member prompt still tell members to use native `send_agent_prompt`, which would bypass the kernel: D2-4 and D2-6 (§4);
- tool closures in sessions opened before the switch: D2-4 checks authority on every call, not at open;
- an abort recorded under another operator (`foreign_operator`), and texts for `handback_restart_required`, `spawn_policy_limit` and `spawn_policy_outdated`: D2-6;
- a short drain timeout for a recovery hand-back, because a message queued to an old session blocks it until the deadline: D2-6;
- a `create`, `reset` or `rebind` inherited from a revoked Driver: test in D2-3.

## 6. Development daemon checks and their cost

Creating, reloading and archiving idle sessions sends no prompt and costs no tokens; `tests/swarm-daemon.e2e.test.ts` already works that way. Only delivered messages cost tokens. The figures assume 15,000–30,000 input tokens per short turn, mostly harness prompt and tools. That is an estimate, not a measurement.

| Check | Slice | Sessions and turns | Rough cost |
| --- | --- | --- | --- |
| **A** Adapters: queue, timeline proof, archive, reopen race, restart of the dev daemon with a queued message | D2-1 | 2 sessions per provider, about 5 turns each provider | 0.1 million input tokens per provider; two providers suggested |
| **B** The human looks at the panel | D2-6 | none | 0 |
| **C1** ATK-041 import and switch | D2-7 | real idle sessions | 0 |
| **C2** Full drill: switch, work, plugin reload, kernel stop and start, Stop All, hand back, native again | D2-7 | 3 members, 20–30 turns | 0.5–0.9 million input tokens, under 30,000 output |
| **D** Create, Reset, spawn, Apply | 8a–8c | idle sessions, about 5 turns | 0.1 million input tokens |

Use the cheapest model the human names. An option with no token cost: a small local ACP agent that only echoes, set up as a custom provider on the development daemon. It covers check A and most of C2, but says nothing about which real providers keep the message ID. It is not tried, and one real provider would still be needed.

Restarting the development daemon is part of check A and C2 and also needs the human's consent.

### Result of check A (2026-12-12, development daemon 0.21.0)

Claude (`claude-sonnet-5-5`), Pi and OpenCode (`deepseek/deepseek-flash`), Codex (`gpt-6-luna`) and Antigravity (`gemini-4-hydrogen`) proved the same facts:

- An unknown session ID reads as gone.
- The delivery ID shows in the queue while the message waits, and in the timeline afterwards.
- A message sent during a turn waits in the queue, and the session reads as running.
- The same ID and text sent again arrives once, both while the first copy waits and after it has arrived.
- An archive shows on the next read. A second archive is accepted and changes nothing.
- The adapter refuses an archived session.
- A plain send to an archived session reopens it, so the residual race in §3 is real.
- Archiving clears the queue.

With Claude only: a queued message survives a restart of the daemon and arrives once. The queue belongs to the daemon and not to the provider.

The check found two defects in the adapter, both fixed before the merge. Paseo refuses to list the queue of an archived session, so a message to one would have gone back to the kernel again and again. The lookup also took an unreadable queue for "not there".

Not covered: other Paseo versions, a repeated send after a restart, a `cleanup` intent (it makes the same call as `archive`), and a delivery older than the newest 400 timeline entries, which the lookup reports as not found.

Cost: 25 prompts, about 0.5 million input tokens for five providers (estimated from the context size; the counter of the script reads too low).

## 7. Questions for the human

The human chose the recommended option (1) for Q1a, Q1b and Q2 on 2026-12-12 (ADR 261212-193000). P3-29 removes the passphrase from Remove and Stop All; until it is merged, the kernel still asks for one (SPEC §14.6).

**Q1a. Stop All while a switch to the kernel is open, before its commit.** The native path is closed and the kernel is not in charge yet.

1. **Abort, then stop natively (recommended).** The button first reads the kernel's state. Still open: abort, then today's Stop All. Already committed: Stop All in the kernel. One click, and the switch must be started again. If the kernel does not answer, nothing can be aborted safely: the user sees the sessions with links and stops them in Paseo.
2. **No Stop All, only the session list.** Simplest. The user must stop each session by hand during a switch, which normally takes about a minute.
3. **Stop natively under the open switch.** No abort needed, but archiving changes the sessions that the switch is about to bind. The commit then fails or binds a dead session. Not advised.

**Q1b. Stop All after a hand-back has committed, until it is finished.** The kernel is no longer in charge and the plugin is still writing the native records. Usually seconds; longer when the mirror refuses and needs the user.

1. **Remember the click and stop as soon as `finish` succeeds (recommended).** The panel says "will stop after the hand-back", shows the sessions, and links to each one for an immediate manual stop. A crash must not lose the click, so it is saved.
2. **No Stop All until finished, only the session list.** Less code; the user has to come back.
3. **Archive at once, inside the hand-back.** Fastest, but it changes a decision that is already saved and verified, in the part where a mistake loses records.

**Q2. A member was removed during a hand-back drain. Its session still runs until the hand-back commits.** It can no longer send or receive kernel messages. The drain lasts at most its timeout (one minute by default), after which the commit is allowed and the plugin archives the session.

1. **Show it with a link; the user stops it in Paseo if it cannot wait (recommended).** No new authority. Needs one test: a session that the user archived by hand counts as already archived.
2. **Let the kernel lease these archives during the drain.** The plugin would archive at once, fully recorded, but it changes the SPEC, the kernel and the drain (ruling #1387 Q5), and needs a new verified kernel.
3. **Let the plugin archive it directly.** Also at once and without a kernel change, but it breaks the rule that every lifecycle effect has a kernel intent (SPEC §14.7, ATK-034). Not advised.

**Q3. Composer residual risk** (#2246). **Decided 2026-12-14, by the human: accept it** and name it before a switch and in the limitations. **Q4. Audit retention.** **Decided 2026-12-14, by the human: keep all audit records during the trial**, show the ledger size in the panel, and set a rule for deleting once there is real data. **Q5. Messages first or everything at once** (§2); decided: messages first. **Q6.** Consent for the checks in §6: daemon, providers, model and budget.

**Q7. Sessions with background commands when a Swarm switches.** **Decided 2026-12-13, by the human: option 1.** A reload ends them, and without a reload the session keeps its old instructions.

1. **Wait until the commands have ended, with a button to reload now (recommended).** Nothing is lost. Until then the session may still send past the kernel. Sessions of providers that do not report background commands are named in the check and reload as soon as they are idle.
2. **Always reload as soon as the session is idle.** The new instructions arrive everywhere at once, but running commands end, as with Apply today.
3. **No switch while any session has background commands.** The strictest; a member with a permanent watcher blocks the switch.

**Q8.** Not open: ADR 261208-034153, stage 3, requires a Shadow report without unexplained differences before a switch.

**Q9. How long may a switch wait for the passphrase?** **Decided 2026-12-13, by the human: option 1.** The Swarm delivers no messages during this time.

1. **5 minutes, then it cancels itself and Paseo continues (recommended).** The same as the lifetime of a grant.
2. **No limit.** The user cancels. A forgotten terminal keeps the Swarm closed.

**Q10. Messages of the kernel period after a hand-back.** **Decided 2026-12-13, by the human: option 1.**

1. **Keep a copy in the Swarm's records, in a file of its own (recommended).** This is `feed-kernel.jsonl` beside `feed.jsonl`, with the same access and ignore rule. Visible without the kernel; about 2 MB for 1,000 messages. The text then exists in two places, as `feed.jsonl` does today beside Paseo's own history.
2. **Read them from the kernel.** No copy, but the Feed has a gap whenever the kernel is stopped or removed.

## 8. D2-9: the activation itself

**Who.** Only the human at the host. Agents cannot switch: no tool offers it, and the kernel accepts `paseo.swarm.mode.begin` only with a single-use grant that the human issues with the passphrase in a terminal. The Operator must be set to `token+passphrase`.

**What the activation means.** D2-9c removes the constant `primaryActivationEnabled`, so this version of the plugin can switch. It switches nothing by itself. Without kernel settings and an enrolled Swarm the panel only explains the requirements. Every Swarm stays on Paseo until its own approval.

**What the panel shows, per Swarm.** Authority (Paseo, Shadow, switching, kernel, handing back, kernel unreachable), the last verified time, Driver connection, counts of waiting and uncertain messages, the size of the ledger, and the reasons why a switch is not possible now. These include a missing Shadow comparison, unexplained differences, a wrong binary digest, a generated member without a parent or session, spawn limits that the kernel cannot represent, and pending live settings.

**What the user confirms before a switch.**

1. The panel lists members and sessions, waiting native messages, expected behaviour differences from the Shadow report (each confirmed), actions that will need a hand-back (§2), and the remaining risks: native `send_agent_prompt` bypasses the kernel, and the composer risk.
2. The plugin closes the native path, waits for running effects and writes a request file.
3. The panel shows one command, `swarm-kernel operator approve --request <path>`. The human checks the summary and enters the passphrase in the terminal. The grant is valid for 5 minutes.
4. The panel shows the result, including messages that could not be delivered, by name, and the sessions that still have to reload. Cancel is possible until the commit.

**How the user goes back.**

- **Kernel running:** "Hand back" with the same passphrase step. Waiting messages are delivered until the deadline; the rest is listed, never resent. The panel reports sessions that may still run, an unpublished Apply, and whether the definition file was reformatted.
- **Kernel cannot run:** stop it, run `swarm-kernel swarm downgrade prepare` and then `swarm-kernel swarm downgrade` in the terminal, then "Finish hand-back" in the panel.
- **Operator revoked:** `swarm-kernel swarm adopt`, start the kernel, then the normal hand-back. Driver work of the old operator needs the user's decision in the panel first.

**Since H1-7 (ledger schema 24):** the first kernel of protocol 0.4 refuses every ledger of schema 1 to 23 with `ledger_incompatible`, also an empty one, and changes nothing in it (SPEC §15.13). The upgrades described from here to "Schema 16" no longer exist. A Swarm under an older kernel is handed back with that kernel first, and the new kernel gets a new home.

**Schema 24 was amended in H1-GROWTH-2**, without a new number. Sessions that are over are in a table of their own, `past_sessions`, and each used member ID also has the epoch of its latest session (SPEC §15.4). No release had schema 24 before. A kernel home that an earlier build with this number made is refused with "the tables of the ledger are not the ones this kernel makes", and nothing in its ledger changes. Make a new home for this build; the earlier build still opens the old one.

**A new kernel version: the ledger cannot go back.** The kernel of REQ-1k (member availability, SPEC §14.15) writes ledger schema 13; the pinned kernel before it writes 12.

- The first `serve` of the new binary changes the ledger to schema 13, in one transaction and without a question. With the kernel stopped, every other command of the new binary that opens the ledger does the same, also `principal list` and `swarm downgrade`, with the three exceptions below. Messages, sessions and all other records stay as they are.
- From then on the older binary refuses this ledger and changes nothing in it (`ledger_newer` in the panel). There is no command that changes it back. Setting the old pin again is therefore not a way back; the way back for a Swarm is the hand-back above, with the new binary.
- `swarm show`, `swarm receipt show` and `swarm downgrade prepare` only read. With the new binary they refuse a ledger that is still at schema 12 (`ledger_older`) and name the command that would change it. To stay with the old binary, run every command with the old binary.
- To be able to return to the old binary, stop the kernel and copy the whole kernel home before the first command of the new binary, with the same permissions: it holds tokens. The copy is usable only as long as neither `serve` nor `swarm downgrade` has run on the home since it was made. Everything that happened after the copy is missing in it, and a message that is still waiting in the copy would be delivered a second time. A kernel on such a copy also gives message IDs and the numbers of leases and attachments a second time. A recipient then drops a new message, because it knows the ID already, and nobody hears of it. Never run the copy and the original both (SPEC §15.17). The copy also undoes every offline command that you ran after it: an old token or passphrase works again, for example. Repeat each one before you start the kernel, in the same order, and one with `--leaked` again with `--leaked`: a plain rotation leaves what the holder of the token sent, started and asked for. Use the binary that will serve the copy: a command of the newer one changes the ledger of the copy, and the older one then refuses it. If the older binary does not have `--leaked`, it cannot repeat such a command, and the copy is no way back. A principal that you created since gets another ID, and every create or rotation gives another token: give both to the clients. `operator passphrase change` and `operator passphrase recover` ask for the older secrets, those of the copy. If nobody has them, use `principal rotate` of the operator and then `operator passphrase set`.
- The trial with a throwaway Swarm uses the new binary and a fresh kernel home of its own, so no ledger has to change its schema. (Earlier plan: the old pin. Changed because member outages need the new kernel.)

**Schemas 14 and 15 (H1-2, several drivers per Swarm).** The kernel of H1-2 writes ledger schema 15. Everything above about schema 13 applies in the same way: the first `serve` or other command of the new binary changes the ledger in one transaction, the older binary then refuses it (`ledger_newer`), no command changes it back, and the way back is the hand-back with the new binary or a copy of the whole kernel home made before the first command. The copy is a way back only under the conditions for schema 13 above: neither `serve` nor `swarm downgrade` has run on the home since it was made (SPEC §15.17).

- **Schema 14** adds one stored attachment record per Swarm and driver principal (its `attach_epoch`, highest worker generation and declared binding kinds), the deduplication domain and stranded mark of each delivery (SPEC §15.9), and the binding kind, leasing principal and pin of each intent (§15.8). Attachments themselves stay in memory, so an upgraded ledger has no records yet; each principal's first attach writes its own.
- **Existing rows get no guessed values.** A delivery that an earlier lease may have handed off has no domain, so it strands at its next check and is never leased into another domain; it settles by its deadline, by evidence or by `abandon`. An intent that may have run has no pin, so no attachment acts on it; it ends by `abandon` or by expiry.
- **Schema 15** records that a session ended without a new bind (`session.end`, `driver.detach` with `end_sessions`, an `archive` that is done, or the revocation of its driver principal). Existing sessions have not ended. An index serves the revocation, which ends every open session of the principal in every Swarm.
- **Schema 15 also records the binding kind of each approved launch** (SPEC §15.8 `member.reset`). Existing approved launches and intents without a kind were written by 0.3, which had only Paseo bindings, so the migration gives them kind `paseo`. A token-only Reset (`member.reset`) whose approved launch has another kind than the member's current session gets `conflict` / `kind_change_gated`, also for a pull-only session; such a member is Reset through a `reset` entry in a gated `policy.commit`.
- **Revoking a driver principal now changes Swarms.** With the new binary, `principal revoke` for a driver, or for an operator with drivers, also ends those sessions, strands their bound deliveries, ends the resets that expected them and removes the principal's attachment records, in the revocation's transaction. Each member affected needs a `create` intent to work again. A revocation made with an older binary ended no session; running `principal revoke` again with the new binary ends them.
- **Revoking while the kernel runs.** `principal revoke` works while `serve` runs. Until H2, the running kernel then sends no `message.state` events for the deliveries that the revocation stranded. A panel that relies on those events shows the new states only after its next read.
- **Schema 15 was amended during H1-2** (Lead #224, #243), without a new schema number. The amendments are:
  - `lease_session_id` and `lease_session_epoch` on each delivery: the recipient session its lease was issued to, which occupancy and accounting use (SPEC §15.9);
  - `replaced_at` on each session, the time a later bind replaced it; the migration backfills 0 for every existing session that a later bind already replaced, so the revocation's index skips them;
  - the end reason `terminated`, for a session ended by termination or by removal from the policy (SPEC §15.4);
  - the end reason `revoked` and the binding kind of each approved launch (above).
- A development ledger at schema 15 that was created before these amendments lacks them, and the binary does not change it again because its schema number is already 15. It may refuse writes or read wrong values. Use a fresh kernel home for such tests.

**Schema 16 (H1-3, `swarm.create`).** The kernel of H1-3 writes ledger schema 16, with the same one-way rules as schemas 13 to 15 above. Schema 16 records where each Swarm's authority came from: `registered` for a Swarm that `swarm.register` added and that may have switched from `native`, `created` for a Swarm that `swarm.create` made `kernel` from its start (SPEC §15.5), and for a created Swarm its title and placement as given. The migration marks every existing Swarm `registered`, because no earlier kernel could create one. A created Swarm never switches (SPEC §15.12): the extension methods (`swarm.mode.*`, hand-back, `placement.change`, `swarm.register` on its key, `shadow.*`) refuse it with `conflict` / `not_extension_swarm`, and so do the offline commands `downgrade prepare` and `downgrade`; `swarm show` still reads it. A created Swarm has no way back to Paseo's native path; the way back from the binary is a copy of the whole kernel home made before the first command, under the same conditions: neither `serve` nor `swarm downgrade` has run on the home since it was made (SPEC §15.17).

**Never automatic.** If the kernel is unreachable, the Swarm refuses new work and says so. It does not fall back to Paseo.

**Gate for the first Swarm.** D2-1 to D2-7 passed, every activation item verified or waived by the human in writing, the drill C2 done on a throwaway Swarm, the full test gate on the merged tree, and the human's approval for that one Swarm. The running `com-kernel` Swarm should not be the first.

## 9. Order

1. Bundle with the new pin.
2. D2-1 and D2-3 side by side; check A when the human agrees.
3. D2-2, then D2-4.
4. D2-5 (needs Q1 and Q2), then D2-6.
5. D2-7, then D2-9 for one throwaway Swarm and after that the first real one.
6. D2-8a to 8e.
