# P2-5 held-directory probe

Phase 2 supports shadow mode on Linux. This disposable Node probe checks whether macOS `/dev/fd/<fd>/<entry>` can provide the same held-directory behavior as Linux `/proc/self/fd/<fd>/<entry>`. [ADR 261208-034153 §2b](../../.forge/adr/261208-034153-kernel-migration-roadmap.md)

Run `node .github/probes/held-directory.mjs` from the repository root. The probe checks child open, stat, exclusive create, rename, hard link, unlink and mkdir before and after replacing the original directory path with a symlink to a decoy. It checks the identity or effect of each operation against the held directory and verifies that the decoy remains unchanged. Unsupported operations fail the probe with the operation and error code.

| Environment | Result | Evidence |
| --- | --- | --- |
| Local Linux arm64, Node v26.14.0 | **Pass** | 16 checks passed, 0 failed. Replacing the descriptor path with the original pathname in an in-memory negative control gave 8 passing and 8 failing checks, including the decoy integrity failure. |
| Ubuntu 24.04 x64 and arm64 | Pending | CI runs await review. |
| macOS 15 arm64 and Intel x64 | Pending | CI runs await review. |

The [standalone workflow](../../.github/workflows/directory-fd-probe.yml) runs only the probe. Add the Actions run links and each runner's outcome here after the first run. A macOS pass informs a separate adapter proposal. That proposal would still need to verify the held directory's actual location against protected roots and exercise the complete guard, including path validation and recursive operations.
