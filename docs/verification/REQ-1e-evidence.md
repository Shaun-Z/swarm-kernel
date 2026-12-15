# REQ-1e: verification of backup launches

Recorded by `lead` from the reports and its own runs. Plan: `REQ-1e-plan.md`.

## Part a: definition, conditions and editor
- **integration-dev**, remote build host (x86_64), Node 20.20.2: types clean, full suite 3924 passed, 0 failed on the final tree.
- **Verifier**, same host. Version 1 (`bb57215f`): 98 passed, 2 failed at its new assertions. Found: the Git import missed the mode warning when the incoming primary was stricter (`lead` found this too), and the quota field changed `1.5` to `15` without a word (`lead` had missed it). Fixed in the follow-up (`bdb0dc74`): 104 passed, 1 skipped in eight files; reverting each of the three fixed files alone failed at the expected assertion. The whole Team Editor keeps `1.5`, shows the error and blocks Apply (`3caef81e`).
- **Older plugin:** the parser of v0.5.17 reads a definition with `backup`, keeps the primary launch and ignores the backup. Not run: an Apply by an old plugin.
- **Full run by `lead`** on the agent host (aarch64, tree `be4b357a`): types **PASS**, `npm test` in memory **3924 passed | 151 skipped (4075)**; real kernel `839ac6b1`, switch, hand-back, runtime and passphrase files **61 passed (61)**.
- **Found by integration-dev while starting part b:** a member promoted from a generated one stayed "pending" after it got a backup launch, because a saved hash covers the whole member (`lead` and `verifier` had missed it). Fixed in `ec982cfe`. Verifier: adding, changing and removing the backup keeps the session and shows nothing as pending; a changed prompt or a changed Role still does; without the fix the test fails (`31feb55f`). That a changed launch of such a member still shows as pending is read from the code, not tested.
- **Final tree** (`d1c09ce4`, with that fix and the editor test) on the agent host: types **PASS**, every test file that uses the changed server module or the Team Editor: **843 passed | 21 skipped (864)**. The full run was not repeated for this one expression.
- **Not in this part:** switching itself (parts b and c); "treats errors like" for providers with their own name (part c); Swarms on the kernel (part d, with D2-8a).

## Part b: switch by a button, and back
- **integration-dev**, remote build host (x86_64), Node 20.20.2: types clean on each of the four patches, full suite 3995 passed, 0 failed on the last tree. 37 of 39 planted faults caught on version 1; of the other two, one fault was planted wrongly and is caught since it was corrected, and one is caught since the verifier's test went in. 14 more for the fixes, all caught. The 37 were not repeated on the final version.
- **Verifier**, same host. Version 1: the focused files passed, three new tests failed. Found: Apply kept the backup mark after the backup was removed; without a binding in the runtime file, a session that the member had left could act again; a move could commit to a session that had gone to another Workspace. Version 3 (tree `8b9e4adb`): types clean, 165 passed in seven files. Several runtime rows for one member are refused for every session (ruling by `lead`); before, only messages were refused then, now also spawn, terminate and the model guide.
- **Found by `lead` in review:** after Load removed the backup without Apply, the check before the switch to the kernel asked to switch back although no button was left. It now names Apply.
- **Full run by `lead`** on the agent host (aarch64, tree `8b9e4adb`): types **PASS**, `npm test` in memory **2 failed | 3993 passed | 151 skipped (4146)**. The two failures are 5 s timeouts in `task-052-neutral-prompts` and `task-052-runtime-gitignore`, one of them in a test that only reads a file. A system upgrade was writing to the SD card during the run, which is the likely cause, not a proved one. Both files, run again alone on the same tree: **15 passed (15)**. The full run was not repeated. Real kernel `839ac6b1` in 14 files **125 passed | 1 skipped (126)**; older kernel `448e5028` in two files **2 passed | 14 skipped (16)**.
- **Not run:** nothing on a daemon, so a move between real sessions has not been seen. Unknown: whether Paseo can reopen an archived primary with its history; a return always starts a new session with a handoff file. The refusal in a runtime file of another Workspace is read from the code, not tested.
- **From the code only:** an Apply by an older plugin drops the record of the backup and gives the member a new primary session.
- **Not in this part:** the saved conditions switch nothing yet (part c); Swarms on the kernel (part d).

## Part c: own-named providers, and the automatic switch
Four patches, verified one by one, with one full run by `lead` for all of them.

- **Found on the way** (each fixed in the version that went in, each with a test):
  - c1: both model guide tools hid why a session with duplicate runtime rows was refused (`verifier`).
  - c2: two usage windows with one ID were accepted when only one of them had a percentage (`verifier`).
  - c3: a prompt edited during the check got into the new session without Apply, and an accepted "Try again" was lost when a switch was about to commit (`verifier`). The recovery after an interruption committed without asking whether the switch was still due (`lead`).
  - c4: one move read the usage several times, so it could ignore a low backup account or mark the wrong window; a condition that Apply had just replaced could still move a member; the new reset of a window that was used a second time was ignored in the recovery (`verifier`). Ruling by `lead`: one usage reading decides everything about a move, and the commit reads none.
- **integration-dev**, remote build host (x86_64), Node 20.20.2, tree `682f1b7d`: types clean, full suite 4141 passed, 0 failed, 151 skipped. Planted faults: c3 60 of 61 caught; the last one, "cause not saved at commit", has no effect there by reading the code. c4 46 of 46 caught.
- **Verifier**, same host: c1 version 2, c2 version 2, c3 version 3 and c4 version 3 passed. On the last tree types clean and 406 passed in 15 files. Three more checks for windows without a reset time passed and were not kept.
- **Full run by `lead`** on the agent host (aarch64, tree `682f1b7d`): types **PASS**, `npm test` in memory **4141 passed, 0 failed, 151 skipped**. Real kernel `839ac6b1` in 14 files **125 passed, 1 skipped**; older kernel `448e5028` in two files **2 passed, 14 skipped**.
- **Not run:** nothing on a daemon, with a real provider, real usage data or a killed process. Interruptions are injected errors, and time is a fake clock.
- **Assumed:** a quota window keeps its `id` between readings (read from Paseo's code).
- **Accepted:** the backup's account can become low while the new session is created; the member moves anyway. A member can also reach its limit before a low reading is seen; the failure conditions apply then.
- **Parts b and c ship in one release:** a build with only part b reads the record of moves as damaged after a switch for little quota.
- **Not in this part:** Swarms on the kernel (part d).

## REQ-1f: quota, error texts and "Try again" after the trial
Six patches on `143756c` (tree `00d1a3e2`) and eight tests by the verifier (tree `55862959`).

- **Why:** the human pointed out that Codex shows a full 5-hour window again while the weekly one is empty, and goes on with paid credits. Codex session logs on the agent host show turns in that state in October, November and December. The kernel trial showed the rest: no **Try again** after a first unknown error, and a refused key behind Pi counted as unknown.
- **integration-dev**, remote build host (x86_64), Node 20.20.2: types clean, full suite 4157 passed, 0 failed, 152 skipped; 12 real-kernel files 89 passed, 7 skipped.
- **verifier-backup**: agent host (aarch64, Node 26.15.0) types clean, 376 passed in 10 files, real kernel `839ac6b1` `continue` 6 passed, `availability` 10 passed, 1 skipped, each alone. Remote build host: full suite 4157 passed, 0 failed, 152 skipped. 9 of 9 planted faults caught. With both real-kernel files at the same time, the hand-back test failed once with "The kernel is unavailable"; alone it passed. The cause is not proved.
- **Full run by `lead`** on the agent host (aarch64, tree `55862959`): types **PASS**, `npm test` **4165 passed, 0 failed, 152 skipped**. Real kernel `839ac6b1` in 14 files **1 failed, 125 passed, 1 skipped**: `verifier-d27d.e2e.test.ts` waited more than 60 s for the second switch. 30 s of that are a fixed wait, and another program used the host in those seconds. The file run alone three times on the same tree: **2 passed (2)** each time. The cause is not proved. Older kernel `448e5028` in two files **2 passed, 15 skipped**.
- **From source only:** the text for the end of Codex's program is from Paseo 0.21.0; no real one has been compared yet.
- **Not run:** a daemon, a real provider or a real reading at 0%.
- **Accepted:** the quota is read only after a turn and from a reading up to about 5 minutes old, so some credits can be spent before the switch.
