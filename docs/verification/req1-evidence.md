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
- **Not shown:** the pinned binary is still `448e5028`, which does not offer `availability`. No real agent session was stopped by an error on purpose, and nobody has seen the notice or the dashboard card on a screen. macOS and Windows: not run.
