# Member outages (REQ-1): verification

Decision: ADR 261214-014600. Recorded by `lead` from the reports and its own runs.

## Kernel part (REQ-1k) and first plugin step (REQ-1b)
- **kernel-dev**, remote build host (x86_64-unknown-linux-gnu, rustc 1.100.1): all three parts 782 passed, 0 failed, 2 ignored; format and Clippy clean.
- **Verifier**, same host: part 1 (`ad9042db`) 755 passed; lease deadline and part 2 (`02fcfcd3`, `37abe704`) 774 passed; part 3 (`0fae7645`, tree `73e20ab8`) 782 passed, 177 vectors on each store, 20 schema checks, three deliberate faults caught. Its review found that the schema allowed a waiting time for a `probing` member; the second version of part 3 refuses that.
- **Lead**, agent host (aarch64-unknown-linux-gnu, rustc 1.100.1), the same `kernel/crates` and `kernel/protocol`: format and Clippy clean, **782 passed, 0 failed, 2 ignored**.
- **Wire types** (`80647cfa`): generated; read by `lead`, verifier waived.
- **REQ-1b**, verifier, remote build host, Node 20.20.2: the first version (`250d1b14`) counted repeated reports of one turn and could bring back an ended outage. The second version (`c028f124`) passed: 118 focused tests, types clean.
- **Full plugin run by `lead`** on the agent host (tree `06254529`, pinned kernel `448e5028`): types **PASS**, `npm test` in memory **3647 passed | 134 skipped (3781)**, real kernel **109 passed (109)** in 12 files.
- **Accepted limits:** one notice too many if Paseo took a notice, its answer was lost and another member stops before the retry. After a plugin restart, a repeated report of a good turn from before the outage ends the outage; the next failure opens it again.
- **REQ-1k-f**, the last kernel correction (`3b58ecc1`, an occupancy report that ended a probe is never answered with an error): verifier on the remote build host 783 passed, 178 vectors on each store. Lead on the agent host, native build, tree `760af6a0`: format, Clippy clean, **783 passed, 0 failed, 2 ignored**, client tests 378 passed.
- **New pin** `839ac6b1`, built from tree `760af6a0` with the cross toolchain of `kernel/AGENTS.md` (Arm GNU Toolchain 12.2.Rel1), twice from nothing with the same hash. The cross-built tests of the same tree ran on the agent host: 783 passed, 0 failed, 2 ignored; all 785 test lines are equal to the native run. A deliberate fault (the old `driver.rs`) made exactly the 3 expected tests fail. The verifier compared all 785 results with its own parser and confirmed them.
- **Not shown:** the plugin runs above used the pin `448e5028`, which does not offer `availability`. No real agent session was stopped by an error on purpose, and nobody has seen the notice or the dashboard card on a screen. macOS and Windows: not run.

## Holding messages in the plugin (REQ-1c)
- **Verifier**, remote build host (x86_64), Node 20.20.2. Four rounds. Found and fixed: an active Shadow observation ended the pass over the queue at the first held message; the expiry of held messages ran again when a test was allowed but impossible; a late pass over the queue decided when the expiry stopped and ran again; a message accepted during an outage was not held from its first save. Version 4 (`9ceffe27`) passed with an audit of every place that touches the expiry, the follow-up (`73520ad0`) with 125 focused tests, types clean.
- **integration-dev**, same host: version 4 over the real kernel 62/62 in six files; 45 planted faults caught on version 2.
- **Full run by `lead`** on the agent host (aarch64, tree `73fe599d`, pinned kernel `448e5028`): types **PASS**, `npm test` in memory **3689 passed | 134 skipped (3823)**, real kernel **1 failed | 108 passed (109)** in 12 files.
- **The failed test** is a time limit: "finishes a committed switch by its own timer …" took 37.1 s, allowed are 35 s, and the timer itself runs every 30 s. Four repetitions on the same tree measured 30.2 to 30.9 s in all eight cases. In one of them another part of the test took 15 s longer than in the others, so single operations on this host do stall (the plugin's files of these tests are on the SD card). The changed code does not run in the measured part. Judged as a stall of the host, not as a regression; the test should count timer passes instead of seconds (open).
- **Accepted limits:** a crash between writing the outage and the queue leaves a wrong expiry until the next pass; a message can start some milliseconds after its deadline once its claim is saved; each failed test uses up one message.
- **Not shown:** no real agent session was stopped by an error on purpose.

## Reporting outages to the kernel (REQ-1p, part a)
- **verifier-backup**, remote build host (x86_64), Node 20.20.2, version 2 (`2dc20203`): reading, five groups of new tests, six deliberate faults caught. Found: an operator session accepted the capability `availability` below protocol 0.3 (SPEC §14.1). Fixed in version 4 (`ea0e2a54`).
- **Verifier**, same host, version 4: types clean, 666 focused tests passed; the real kernel with and without the capability, a manual test of a member across a reconnect, and a failure during a hand-back.
- **Lead's review** found that an error of the plugin's outage record stopped the delivery for the whole Swarm (version 1). Since version 2 the other members get their messages and the cause is logged once for each connection.
- **integration-dev**, same host: 63 planted faults caught.
- **Full run by `lead`** on the agent host (aarch64, tree `d3896fa4`): types **PASS**, `npm test` in memory **3750 passed | 141 skipped (3891)**; real kernel `839ac6b1` **115 passed | 1 skipped (116)** in 13 files; kernel without the capability `448e5028`, availability file **1 passed | 6 skipped (7)**.
- **Accepted limits:** no Feed entry for a failure before the first pass of a connection; if the plugin cannot write its record and its loop restarts, the 30 s for a missing turn report start again.
- **Not shown:** outages are simulated; no real agent session was stopped by an error on purpose.
