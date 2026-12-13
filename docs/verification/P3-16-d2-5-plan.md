# D2-5 verification plan — stopping members through the kernel and during switch/hand-back gaps

Status: **plan only** (2026-12-13), written from `ADR 261212-193000` (§2, §3),
`kernel/docs/phase3-activation.md` (row D2-5, §7 Q1a/Q1b/Q2), `SPEC.md` (§14.6, §14.7, §14.9),
and `kernel/docs/threat-model.md` (`ATK-034`, `ATK-036`, `ATK-039`) before reading
`integration-dev`'s implementation.

## 0. Specification & security invariants

1. **Stable `kernel_primary` (`ATK-034`, `ATK-039`, `SPEC.md` §14.6–14.7):**
   - Remove (`scope: "remove"`), agent terminate (`scope: "one"`), and Stop All
     (`scope: "stop_all"`) MUST go only through `member.terminate` (token-only for
     `remove` and `stop_all`; attested Driver `actor` session for `one`).
   - No native session may be archived directly outside a kernel `archive` or `cleanup`
     intent (`ATK-034`). Never fall back to Paseo on a kernel error or unreachable kernel.
   - A lost `member.terminate` reply means `outcome_unknown` (never treat as unexecuted);
     retries reuse the same `operation_id` so the kernel stays idempotent.
2. **Stop All during an open cutover (`Q1a` option 1, `ADR 261212-193000` §2):**
   - Read the kernel's state first (`swarm.mode.get` / active transition state).
   - **Not committed:** persist the Stop All click first, then abort the open cutover
     (`swarm.mode.abort`), release the fence, and run native Stop All. If the `abort`
     answer is lost, return `after_switch` (not `unknown`); the saved click ensures Stop
     All runs once back on the native path.
   - **Already committed (including when `swarm.mode.commit` committed in the kernel and
     only its reply was lost):** finish/treat as committed and run Stop All in the kernel
     (`member.terminate { scope: "stop_all" }`). `matchesReceipt` (`fence-store.ts`)
     MUST allow `policy_revision` and `lineage_revision` to be higher (`>=`, never lower)
     on a switch to `kernel` so a Stop All or `never_bound` before `finish` does not
     leave the Swarm closed for good, provided `policy.get` `digest` still equals the
     plugin's digest of the definition copy saved at the commit (both when
     `policy_revision` is higher and always when a take-over builds the result without a
     saved receipt); hand-back keeps the exact check.
   - **Saved click & crash recovery:** the saved click names the transition (or
     hand-back) it was made for; after a crash before `swarm.mode.abort` was sent, the
     next wake continues from the kernel's state; a click for an earlier transition is
     removed without any effect.
   - **Lost `swarm.mode.abort` reply or `abort` losing against `commit`:** re-read the
     kernel's state (`swarm.mode.get`) when reachable; if the second read names `native`,
     release the fence and run native Stop All; if `abort` lost to `commit` (`kernel`),
     run Stop All in the kernel and clear the saved click only after confirmation. If the
     `abort` reply is lost without a second answer, return `after_switch` (not `unknown`)
     with the click saved.
   - **Damaged / unwritable local records:** a damaged or unwritable local record MUST
     NOT block the user's Remove or Stop All (except that if the saved click is on disk
     and its session list cannot be written, nothing is archived and a second Stop All
     MUST work on the native path). By contrast, the agent tool (`scope: "one"`) IS
     refused when its local record is damaged or unwritable, and sends nothing.
   - **New switch while click saved:** a new switch is refused with `stop_unfinished`
     while a Stop All click remains saved.
   - **Kernel unreachable / no answer (before saving click):** change nothing (no abort,
     no native archive, no fence release) and return the live sessions with Paseo links.
3. **Stop All between committed hand-back and `finish` (`Q1b` option 1, `ADR §2`):**
   - Persist the Stop All click durably before returning the UI/RPC answer ("will stop
     after the hand-back" + session links for immediate manual stop).
   - Execute native Stop All **exactly once** immediately after `finish` succeeds,
     including across a crash or plugin reload and with two plugin processes, while
     keeping automatic spawning off (`autoApprove: false`). A saved click ends **only**
     members that were approved before the click was saved (e.g. crash after Stop All
     before clearing the saved click, user re-enables spawning and starts a new member,
     plugin restarts → the new member stays alive), and never runs on a hand-back whose
     `handbackId` differs from the saved click.
   - While a click is saved, a new switch is refused with `stop_unfinished`.
   - A damaged or unwritable local record MUST NOT block Stop All or Remove, except that
     if the click is on disk and its session list cannot be written, nothing is archived
     and a second Stop All works on the native path.
   - Spawning and spawn policy changes are refused **only** until the run has saved
     `autoApprove: false` and the exact list of sessions. A session that cannot be
     archived MUST NOT block spawning for good, and sessions that Paseo reports as
     archived or no longer knows count as done.
   - A saved click MUST NOT execute against a different Swarm or leak into a later
     cutover/switch if one starts.
4. **Stop All and Remove during hand-back drain (`draining_out`, `SPEC.md` §14.9):**
   - `member.terminate` (`remove` and `stop_all`) remains allowed during `draining_out`:
     epochs are revoked, `auto_approve` is set to `false` (`stop_all`), and `archive` /
     `cleanup` intents are issued outside the frozen manifest (never leased during drain,
     settled at hand-back commit so `NativeMirror.apply` archives them after `finish`).
   - `stop_all` raises `policy_revision` while preserving the plugin policy `digest`, so
     hand-back `commit` still succeeds.
5. **Member removed during drain (`Q2` option 1, `ADR §2`):**
   - Listed with its native session and Paseo link so the user can stop it immediately in
     Paseo if they cannot wait for the drain timeout.
   - A session manually archived in Paseo before `NativeMirror.apply` counts as already
     archived (no failure or stuck retry).
6. **Remove during the two gaps & agent terminate tool (`swarm_terminate` / `scope: "one"`):**
   - Remove during the two gaps (open cutover before commit, and committed hand-back
     before `finish`) answers `switching` and changes nothing.
   - Agent terminate (`swarm_terminate`) answers `switch_in_progress` during an open
     cutover or hand-back (no native archive, no kernel call while fenced).
   - Preserves parent/ancestor and `swarm.spawn` grant checks in both `kernel_primary`
     and native Swarms (`SPEC.md` §14.6).
7. **Native Swarms & activation flag:**
   - `off` and `shadow` Swarms behave identically to today.
   - `primaryActivationEnabled = false` keeps existing Swarms untouched; new UI/error
     strings exist in `shared/messages.ts` in `en`, `ko`, `ja`, and `zh`.
8. **Neutral Feed entry:**
   - Appears at the hand-back (not earlier) for members ended under the kernel, without
     consuming or colliding with message `#N` sequence numbers.

## 1. Failure, race & cross-phase matrix

| Scenario | Open cutover (`Q1a`) | `draining_out` (drain) | Hand-back committed → `finish` (`Q1b`) | Stable `kernel_primary` |
| --- | --- | --- | --- | --- |
| **Lost reply before commit** | Kernel still `native` → abort + native Stop All | Drain open → `member.terminate` allowed (`archive` waits for commit) | Hand-back not committed yet → stays in drain | `member.terminate` lost reply → `outcome_unknown`, retry with same `operation_id` |
| **Lost reply after commit** | Kernel already `kernel` → reconcile/treat committed + kernel `stop_all` | Hand-back committed → enters `Q1b` durable click path | Kernel hand-back committed → click saved durably, runs once `finish` completes | `member.terminate` committed → same `operation_id` returns committed result, no double audit/archive |
| **Crash at each durable step** | Crash before/after `abort` leaves fence consistent; no partial native archive | Crash during drain keeps kernel termination + manifest consistent | Crash (a) before saving click, (b) after saving click before reply, (c) during `finish`, (d) after `finish` before Stop All, (e) after Stop All before clearing click → exactly-once post-`finish` Stop All | Crash after `member.terminate` before intent execution → `archive` intent leased & executed by Driver loop |
| **Double click** | Second click sees aborted/native or closing state; no double Stop All | Repeated `remove`/`stop_all` safe; idempotent or clean state | Second click returns same pending-after-handback state; Stop All runs once after `finish` | Repeated `stop_all` / `remove` safe; no fallback to Paseo |
| **Two plugin processes** | Exclusive fence lock prevents one worker aborting while another commits | Only active worker/lease acts | Old + new process race on `finish` / saved click → fence serialization ensures Stop All runs once | Exclusive Driver attachment ensures `archive` intent runs once |
| **Click by wrong Swarm** | Swarm B's Stop All never reads/aborts Swarm A's fence | Swarm B's `remove`/`stop_all` never touches Swarm A | Swarm B's saved click never triggers or clears on Swarm A's `finish` | Swarm B's `member.terminate` never affects Swarm A (`not_found` / scoped) |
| **Saved click meets a later switch** | N/A | N/A | Stale Q1b click from an earlier hand-back is cleared or refused if a new switch begins; never fires into `kernel_primary` | N/A |

## 2. Planned test cases

1. **Stable `kernel_primary` routing & refusals:**
   - Remove, agent terminate (`scope: "one"`), and Stop All call `member.terminate` with
     expected `scope`, `actor` (`one`), `target_member_id` (`one`/`remove`), and
     `operation_id`; zero direct calls to `paseo.agents.ref(...).archive()`.
   - Kernel unreachable / error (`internal`, `conflict`, transport drop) refuses without
     falling back to Paseo; lost `member.terminate` reply reports `outcome_unknown` and
     retries with the same `operation_id`.
   - Agent terminate enforces Orchestrator / ancestor + `swarm.spawn` checks and
     rejects configured or unknown targets.
2. **Open cutover (`Q1a`):**
   - Kernel reports uncommitted → calls `swarm.mode.abort`, releases fence, runs native
     Stop All.
   - Kernel reports committed (including after a simulated lost `swarm.mode.commit`
     reply) → does not abort; runs kernel `member.terminate { scope: "stop_all" }`.
   - **Lost `swarm.mode.abort` reply & `abort`-vs-`commit`:** saves click first, calls
     `abort`; when the `abort` reply is lost and the second `swarm.mode.get` read names
     `native`, releases the fence and runs native Stop All; if `abort` lost to `commit`,
     runs kernel `member.terminate`; if the `abort` reply is lost without a second
     answer, returns `after_switch` (not `unknown`) with the click saved.
   - **`matchesReceipt` (`fence-store.ts`):** Stop All between cutover commit and
     `finish`, and `never_bound` after 15 min, both succeed on `finish`; lower
     `policy_revision`/`lineage_revision` refuses; `policy.get` `digest` differing from
     the plugin's digest of the definition copy saved at commit refuses both when
     `policy_revision` is higher and on take-over without a saved receipt; hand-back keeps
     the exact revision check.
   - **Saved click & crash before abort:** saved click names its transition/hand-back;
     crash before `swarm.mode.abort` continues from the kernel's state on next wake;
     stale click for an earlier transition is removed with no effect.
   - **Damaged/unwritable local records:** damaged/unwritable `stop-requests` / auxiliary
     records do not block Remove/Stop All; if click is on disk and session list cannot be
     written, nothing is archived and a second Stop All succeeds on the native path.
   - **New switch blocked:** `stop_unfinished` refuses a new switch while a click is saved.
   - Kernel unreachable (before click save) → changes nothing and returns live sessions
     with links.
   - Two plugin processes & double click during open cutover: serialized cleanly.
3. **Committed hand-back before `finish` (`Q1b`):**
   - Stop All persists durable click *before* returning UI/RPC response with session
     links and `autoApprove: false`.
   - Crash injection at all 5 durable checkpoints (before save, after save / before reply,
     mid-`finish`, after `finish` / before Stop All, after Stop All / before clear):
     Stop All executes **exactly once** after `finish` completes. Specifically, when
     crashing after Stop All ran and before clearing the click, if the user re-enables
     spawning and starts a new member before plugin restart, the new member MUST live.
   - Double click, two-process `finish` race, and mismatched `handbackId` (saved click
     naming a different hand-back than the one that finished): Stop All runs at most once
     and only for the matching `handbackId`.
   - Spawning and spawn policy changes unlock once `autoApprove: false` and the exact
     session list are saved; an unarchivable session does not block spawning for good,
     and archived / unknown Paseo sessions count as done.
   - Wrong Swarm (`teamId`/`swarmId`) click isolation; saved click meeting a later
     cutover/switch does not fire into the new kernel period.
4. **Hand-back drain (`draining_out`, `Q2`):**
   - `remove` and `stop_all` during `draining_out` succeed via kernel `member.terminate`
     (including real kernel where `stop_all` keeps policy `digest` so `commit` succeeds).
   - Removed member during drain is listed with its session & link; manual archive in
     Paseo before `NativeMirror.apply` succeeds cleanly as already archived.
   - Remove during the two gaps (open cutover, post-commit before `finish`) returns
     `switching` and changes nothing.
   - Agent terminate tool returns `switch_in_progress` during both cutover and drain.
5. **Native parity, Feed, i18n & activation off:**
   - `off` and `shadow` Swarms use the existing native path unchanged.
   - Neutral Feed entry appears at the hand-back (not earlier) for kernel-ended members
     without disturbing `#N`.
   - `shared/messages.ts` has `en`, `ko`, `ja`, and `zh` entries; `primaryActivationEnabled`
     remains `false`.
6. **Real-kernel e2e cases:**
   - Stop All in stable `kernel_primary`, open cutover (uncommitted + lost commit reply),
     `draining_out` (with `remove` + manual Paseo archive), and post-commit `Q1b` before
     `finish`.
7. **Own verifier specification tests (`tests/primary/verifier-d25.test.ts`):**
   - No native archive after an unanswered kernel stop;
   - Agent `scope: "one"` refused with zero kernel sends on damaged/unwritable local record;
   - Lost `swarm.mode.abort` reply followed by `swarm.mode.get` returning `native` releases
     fence and runs native Stop All;
   - Crash points of the saved click (`Q1b`), a later member approved after the click that
     stays alive across crash/restart, and a click naming another `handbackId`;
   - Receipt digest check against the saved commit definition copy (higher `policy_revision`
     and take-over without a saved receipt, plus lower revision and hand-back exact check).

## 3. Planned mutations & detectors

| Mutation | Target change | Detector test file |
| --- | --- | --- |
| `d25_fallback_to_paseo` | Fall back to native `archive()` when kernel `member.terminate` fails/times out | `tests/primary/kernel-stop.test.ts`, `tests/primary/verifier-d25.test.ts` |
| `d25_new_op_id_on_retry` | Generate a fresh `operation_id` when retrying after a lost `member.terminate` reply | `tests/primary/stop-requests.test.ts`, `tests/primary/kernel-stop.test.ts` |
| `d25_q1a_native_without_abort` | Run native Stop All during open cutover without checking kernel state / calling `swarm.mode.abort` | `tests/primary/switch-stop.test.ts` |
| `d25_q1a_abort_after_commit` | Call `swarm.mode.abort` even when kernel already committed cutover (lost commit reply) | `tests/primary/switch-stop.test.ts` |
| `d25_q1a_archive_on_unreachable` | Archive natively or clear fence when kernel is unreachable during open cutover | `tests/primary/switch-stop.test.ts` |
| `d25_q1a_blind_after_abort_loss` | Do not re-read `swarm.mode.get` after a lost `swarm.mode.abort` reply (when a second read would name `native` or `kernel`) | `tests/primary/switch-stop.test.ts`, `tests/primary/verifier-d25.test.ts` |
| `d25_q1a_lost_abort_as_unknown` | Return `unknown` instead of `after_switch` when `swarm.mode.abort` reply is lost without a second answer | `tests/primary/switch-stop.test.ts` |
| `d25_q1b_forget_click_on_crash` | Keep Stop All click only in memory (lost across crash/reload before `finish`) | `tests/primary/stop-click.test.ts`, `tests/primary/verifier-d25.test.ts` |
| `d25_q1b_double_execute` | Omit approved-before-click / post-Stop-All guard so crashing before clear stops a newly spawned post-hand-back member | `tests/primary/stop-click.test.ts`, `tests/primary/verifier-d25.test.ts` |
| `d25_q1b_cross_swarm_or_wrong_handback` | Apply saved Q1b click without matching `swarmId`, `handbackId`, and fence generation against a later switch | `tests/primary/stop-click.test.ts`, `tests/primary/verifier-d25.test.ts` |
| `d25_allow_switch_with_saved_click` | Allow starting a new switch instead of refusing `stop_unfinished` while a click is saved | `tests/primary/runtime.test.ts`, `tests/primary/switch-stop.test.ts` |
| `d25_archive_when_session_list_unwritable` | Archive sessions natively when the saved click's session list cannot be written | `tests/primary/stop-click.test.ts`, `tests/kernel-stops.test.ts` |
| `d25_remove_in_gap_wrong_reason` | Answer something other than `switching` (or mutate state) on Remove during the two gaps | `tests/primary/switch-stop.test.ts`, `tests/kernel-stops.test.ts` |
| `d25_agent_terminate_during_switch` | Allow `swarm_terminate` during cutover/hand-back instead of returning `switch_in_progress` | `tests/primary/switched.test.ts`, `tests/kernel-stops.test.ts` |
| `d25_agent_terminate_on_corrupt_record` | Allow agent `scope: "one"` when local record is damaged or unwritable instead of refusing with nothing sent | `tests/primary/verifier-d25.test.ts`, `tests/primary/kernel-stop.test.ts` |
| `d25_q2_fail_on_manual_archive` | Fail `NativeMirror.apply` / drain cleanup when user manually archived a removed member's session | `tests/primary/mirror-apply.test.ts` |
| `d25_missing_feed_notice` | Omit neutral Feed entry at hand-back when members ended under the kernel | `tests/primary/mirror-apply.test.ts` |
| `d25_matches_receipt_allow_lower_rev` | Allow lower `policy_revision` / `lineage_revision` in `matchesReceipt` | `tests/primary/enrolment.test.ts`, `tests/primary/verifier-d25.test.ts` |
| `d25_matches_receipt_skip_digest_check` | Skip comparing `policy.get` `digest` with the plugin's digest of the saved commit definition copy (higher `policy_revision` or take-over without receipt) | `tests/primary/enrolment.test.ts`, `tests/primary/verifier-d25.test.ts` |
| `d25_matches_receipt_loosen_handback` | Allow higher revisions in `matchesReceipt` on hand-back (`to: native`) too | `tests/primary/enrolment.test.ts`, `tests/primary/verifier-d25.test.ts` |
| `d25_stop_blocks_spawn_on_unarchivable` | Keep blocking spawning / spawn policy changes when a session cannot be archived | `tests/primary/stop-click.test.ts`, `tests/kernel-stops.test.ts` |
| `d25_missing_i18n_keys` | Missing locale strings in `shared/messages.ts` | `tests/messages.test.ts`, `tests/kernel-stop-notice.test.tsx` |
