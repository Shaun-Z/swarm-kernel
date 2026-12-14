# D2-9: verification of the activation

Recorded by `lead` from the reports and its own runs. Plan: `P3-16-d2-9c-plan.md`.

- **Change:** the constant `primaryActivationEnabled` is gone (`de16ee76`, fix `b9fdc058`). A user can switch an enrolled Swarm in the panel, with the passphrase in a terminal. This approves no switch of any Swarm.
- **verifier-backup**, remote build host (x86_64), Node 20.20.2: types clean, 291 focused tests passed, six deliberate faults caught. Found: one failed look at the host's records would have blocked every later look until a restart. It could not happen with the code of that day, because the read below it catches its errors. Fixed in `b9fdc058`. On the final tree (`bc8a7e3c`) it confirmed the fix, with one more fault caught, and Passed.
- **integration-dev**, same host: a whole working day of a Swarm, compared with the plugin before activation on four kinds of hosts: no loop, timer, connection, log line, process or new file more. Ten planted faults caught; real kernel 114 passed, 1 skipped.
- **Cost for a Swarm that was never switched:** at most two more looks at the host's records for reading the Swarm or the Feed, one for a turn end, a session open or a spawn. One look is one request to Paseo for its Projects, one for its Workspaces and a few small files.
- **Full run by `lead`** on the agent host (aarch64, tree `bc8a7e3c`): types **PASS**, `npm test` in memory **3816 passed | 146 skipped (3962)**; real kernel `839ac6b1` **120 passed | 1 skipped (121)** in 13 files; kernel without the capability `448e5028`, availability file **2 passed | 9 skipped (11)**.
- **Replaced tests:** four tests that only proved the constant (`verifier-d2`, `verifier-d26b`, `verifier-d26c`, `verifier-d26e`), approved by `lead`.
- **Accepted limit:** the switch check does not name a missing passphrase. The Swarm closes for up to five minutes and stays on Paseo. The kernel gets a field for this in its next change.
- **Not shown:** the time of a look on a real daemon; a reload of the plugin with the final build; macOS and Windows.
- **Second look by the primary verifier** (read only, tree `bc8a7e3c`, after the merge): no path from a plugin tool, a hook, a poll or a drawn panel to `kernel.start`, `kernel.run`, `kernel.reload` or `kernel.decide`; the replaced tests are strong enough for what they claim. One narrow case has no test of its own: a damaged or unreadable fence folder of a never-switched Swarm lets a wake read the settings and look for a saved Stop All. It found no write and no kernel connection there. No blocking finding.
