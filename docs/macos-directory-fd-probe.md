# P2-5 held-directory probe

Phase 2 supports shadow mode on Linux. This disposable Node probe checks whether macOS `/dev/fd/<fd>/<entry>` can provide the same held-directory behavior as Linux `/proc/self/fd/<fd>/<entry>`. [ADR 261208-034153 §2b](https://github.com/Shaun-Z/paseo-agent-swarm/blob/main/.forge/adr/261208-034153-kernel-migration-roadmap.md)

Run `node .github/probes/held-directory.mjs` from the repository root. The probe checks child open, stat, exclusive create, rename, hard link, unlink and mkdir before and after replacing the original directory path with a symlink to a decoy. It checks the identity or effect of each operation against the held directory and verifies that the decoy remains unchanged. Unsupported operations fail the probe with the operation and error code.

| Environment | Result | Evidence |
| --- | --- | --- |
| Local Linux arm64, Node v26.14.0 | **Pass** | 16 checks passed, 0 failed. Replacing the descriptor path with the original pathname in an in-memory negative control gave 8 passing and 8 failing checks, including the decoy integrity failure. |
| Ubuntu 24.04 x64, Node v22.23.5 | **Pass** | 16 passed, 0 failed. [Job log](https://github.com/Shaun-Z/paseo-agent-swarm/actions/runs/48289866206/job/148254177791) |
| Ubuntu 24.04 arm64, Node v22.23.5 | **Pass** | 16 passed, 0 failed. [Job log](https://github.com/Shaun-Z/paseo-agent-swarm/actions/runs/48289866206/job/148254178277) |
| macOS 15 arm64, Node v22.23.5 | **Fail** | 2 passed, 14 failed with `ENOENT`. [Job log](https://github.com/Shaun-Z/paseo-agent-swarm/actions/runs/48289866206/job/148254178255) |
| macOS 15 Intel x64, Node v22.23.2 | **Fail** | 2 passed, 14 failed with `ENOENT`. [Job log](https://github.com/Shaun-Z/paseo-agent-swarm/actions/runs/48289866206/job/148254178763) |

All seven child operations failed through `/dev/fd/<fd>/<entry>` on both macOS runners, before and after the swap. The two passing checks verified the swap fixture and the untouched decoy. [Workflow run 48289866206](https://github.com/Shaun-Z/paseo-agent-swarm/actions/runs/48289866206)

This rules out the tested Node-only route on macOS. Phase 2 shadow stays Linux-only. A native addon or helper requires separate human approval.
