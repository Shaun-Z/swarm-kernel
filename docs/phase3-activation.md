# D2: from the merged switch code to the first switched Swarm

**Status: accepted (2026-12-12, ADR 261212-193000).** Messages first (Q5), the recommended options of Q1a, Q1b and Q2, and Remove and Stop All without a passphrase (P3-29). Q3, Q4 and Q6 still wait for the human. No Swarm is approved for a switch.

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

`primaryActivationEnabled` (`server/primary/runtime.ts:35`) stays `false` on the branch in every slice except D2-9. "Real kernel" means the opt-in files with the pinned binary. "Dev daemon" means `~/.paseo-dev` with a throwaway Project, only after the human agrees.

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
   | `queued`, `admitted` | Requeued, or given back by the kernel. Release; step 5 looks again before it sends. |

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

`PrimaryRuntime.wake` is the only entry, and it returns at once while `primaryActivationEnabled` is false.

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
- **After the switch commits (D2-6).** The plugin reloads every bound session once. Idle sessions reload at once; a running one reloads after its turn, as after an Apply today (`reloadPending`), because a reload interrupts a turn. A reload keeps the agent ID, so the kernel's binding stays valid (assumed; check C2 proves it). It sends no prompt. It must not come before the commit, because the switch can still be aborted.
- **Proof.** The open hook records the agent ID and the mode revision it wrote the text for. The panel lists every session without that record as "may still use Paseo messages", with a reload action. Sessions that cannot reload yet, such as a Pi or Codex session without a message, stay listed until they open again.
- **After a hand-back.** The same reload once `finish` has succeeded; the hook then adds today's text again. A session that missed it keeps using only `team_send_message`, which works on the native path too, so this direction is harmless. It is listed all the same.
- **Limit.** This is an instruction, not a lock. Native sends stay possible, and the Feed still detects them only as best effort (ADR 261209-140000 §8).

The reload changes a session without changing who is bound to it, so it needs no kernel intent (Lead ruling #2740), if all of these hold:

1. The agent ID is the same, and the member is still bound to it under the current session epoch. This is checked directly before the reload.
2. Only the text of the open hook changes. A session with a pending prompt or launch change (`appliedPrompt`, `liveUpdates`) waits for an Apply instead.
3. It takes the same effect permit as a send, never during a drain or an open transition, and only with the current worker generation.
4. It never runs while a message lease for that session is open or uncertain. The other direction holds too: while a reload has not ended, messages for that session go back to the kernel unsent, and all others go on. The plugin tracks this itself, because Paseo shows a session as idle, or not at all, during most of its reload (read in `agent-manager.js` of Paseo 0.21.0: `reopenAgentSession` removes the old session, and only the new one is `initializing`). After 60 seconds the reload counts as failed, so one that hangs holds up only its own session.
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

### Stage 2 (D2-8, after the first Swarm has run)

Each part merges alone; until then its action keeps the hand-back hint.

- **8a Create and Reset.** Adapter for `create` and `reset`; Reset through a gated plan, because of `launch_unknown`; the bind writes the new agent ID to the runtime file and calls `saveGeneratedSession`. Dev daemon. **Condition:** the adapter may not accept `create`, `reset` or `rebind` before `decideSessions` goes through every completion receipt of a session that no current member uses. The hand-back record holds only intents that were open at begin, so after the human abandoned a `cleanup`, nothing else names its session. A live one goes into `mayStillRun` with its agent ID and is not archived. The confirmation of `abandon` already names that session if a receipt knows it (#2929).
- **8b Spawn.** `swarm_spawn_member` through `member.spawn`; `spawn_refused` becomes main's `refused` with its reasons; the neutral Feed entry. Dev daemon.
- **8c Apply and settings.** `policy.commit` with plan and `publish`, then `markPublished`; spawn policy and concurrency; an unconfirmed baseline commit. Dev daemon.
- **8d Restore and Reconnect.** `workspace` and `rebind`. Restore first; Reconnect only if a session can be verified in the new Workspace.
- **8e Model guide.** `capability.check` before every read and proposal.

Stage 2 does not need the activation constant, because each part has its own refusal. From the first switch on, a defect here reaches a live Swarm, so each part gets the full gate.

## 5. The collected list, item by item

| Item in PROJECT_STATE.md | Where |
| --- | --- |
| Two periods without Stop All; revoked session during a drain | §7 for the human, then D2-5 |
| Composer residual risk | human (Q3), before D2-9 |
| Audit retention policy | human (Q4), before D2-9. A trial Swarm can start with "keep everything" and a size shown in the panel |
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

**Q3. Composer residual risk** (#2246) and **Q4. audit retention**, as already collected. **Q5. Messages first or everything at once** (§2); decided: messages first. **Q6.** Consent for the checks in §6: daemon, providers, model and budget.

## 8. D2-9: the activation itself

**Who.** Only the human at the host. Agents cannot switch: no tool offers it, and the kernel accepts `swarm.mode.begin` only with a single-use grant that the human issues with the passphrase in a terminal. The Operator must be set to `token+passphrase`.

**What the constant means then.** It allows switching on this version of the plugin. It switches nothing. Without kernel settings and an enrolled Swarm the panel only explains the requirements. Every Swarm stays on Paseo until its own approval.

**What the panel shows, per Swarm.** Authority (Paseo, Shadow, switching, kernel, handing back, kernel unreachable), the last verified time, Driver connection, counts of waiting and uncertain messages, the size of the ledger, and the reasons why a switch is not possible now. These include a missing Shadow comparison, unexplained differences, a wrong binary digest, a generated member without a parent or session, spawn limits that the kernel cannot represent, and pending live settings.

**What the user confirms before a switch.**

1. The panel lists members and sessions, waiting native messages, expected behaviour differences from the Shadow report (each confirmed), actions that will need a hand-back (§2), and the remaining risks: native `send_agent_prompt` bypasses the kernel, and the composer risk.
2. The plugin closes the native path, waits for running effects and writes a request file.
3. The panel shows one command, `swarm-kernel operator approve --request <path>`. The human checks the summary and enters the passphrase in the terminal. The grant is valid for 5 minutes.
4. The panel shows the result, including messages that could not be delivered, by name, and the sessions that still have to reload. Cancel is possible until the commit.

**How the user goes back.**

- **Kernel running:** "Hand back" with the same passphrase step. Waiting messages are delivered until the deadline; the rest is listed, never resent. The panel reports sessions that may still run, an unpublished Apply, and whether the definition file was reformatted.
- **Kernel cannot run:** stop it, `swarm-kernel swarm downgrade` in the terminal, then "Finish hand-back" in the panel.
- **Operator revoked:** `swarm-kernel swarm adopt`, start the kernel, then the normal hand-back. Driver work of the old operator needs the user's decision in the panel first.

**Never automatic.** If the kernel is unreachable, the Swarm refuses new work and says so. It does not fall back to Paseo.

**Gate for the first Swarm.** D2-1 to D2-7 passed, every activation item verified or waived by the human in writing, the drill C2 done on a throwaway Swarm, the full test gate on the merged tree, and the human's approval for that one Swarm. The running `com-kernel` Swarm should not be the first.

## 9. Order

1. Bundle with the new pin.
2. D2-1 and D2-3 side by side; check A when the human agrees.
3. D2-2, then D2-4.
4. D2-5 (needs Q1 and Q2), then D2-6.
5. D2-7, then D2-9 for one throwaway Swarm and after that the first real one.
6. D2-8a to 8e.
