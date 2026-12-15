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
