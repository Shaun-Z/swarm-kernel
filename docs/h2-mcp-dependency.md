# H2-DEP: how `swarm-kernel mcp` speaks MCP

Task H2-DEP (Lead #97), P2, no code. Author `kernel-dev`, 2026-12-22. The shared x86_64 host (Linux), toolchain 1.100.1.

Evidence labels follow `docs/harness-surfaces.md`: **[Obs]** seen here, **[Doc]** from a document, **[Asm]** inferred or unknown.

## 1. What the server must do

`swarm-kernel mcp` is a stdio MCP server (ADR 261221-232657 Q1; "Lead decisions": stdio only, because HTTP would open a network service). The harness starts it as a child process. It connects to the kernel over local IPC as a **session principal** (SPEC §15.3) and offers a few tools: `swarm_send`, `swarm_inbox`, `swarm_read`, `swarm_ack`, and `swarm_info`, which maps to `session.info`.

The MCP surface it needs:

| Need | Methods |
|---|---|
| Lifecycle, clients up to 2025-11-25 | `initialize` → result, `notifications/initialized`, `ping` |
| Lifecycle, clients on 2026-07-28 | No `initialize`: every request carries `_meta` with `io.modelcontextprotocol/protocolVersion` and `io.modelcontextprotocol/clientCapabilities` (SEP-2567), plus `server/discover`. A missing or malformed `_meta` gets a JSON-RPC error. [Obs] rmcp 3.16 `src/model.rs` `NO_INITIALIZE`, `src/model/meta.rs` `missing_required_keys` |
| Tools | `tools/list` (static list, no `listChanged`), `tools/call` |
| Notifications | None that we send. `inbox.available` (SPEC §15.9) is a kernel event, and the MCP plane has no standard wake (ADR: wake belongs to drivers). We ignore `notifications/cancelled` and we do not advertise `subscriptions/listen` |
| Errors | JSON-RPC −32700, −32600, −32601, −32602, −32603; tool failures as `isError` results, never with kernel internals |

**Both lifecycle eras are needed.** All five harnesses contain all five revision strings (2024-11-05 through 2026-07-28) [Obs]; see §4. Which one each negotiates with a stdio server is unknown without a session [Asm]. A server that speaks only 2026-07-28, or only the `initialize` era, could fail with some harness.

## 2. Option (a): the official Rust SDK `rmcp`

| Item | Finding |
|---|---|
| Purpose | Official MCP SDK for Rust (`modelcontextprotocol/rust-sdk`): client, server, all transports, tool macros [Obs] `cargo info rmcp` |
| Version, licence | 3.16.0 (2026-12-17), Apache-2.0, MSRV 1.88 [Obs] |
| Maintenance | Very active: 75 releases in the changelog; 49 of them in 2026, with majors 1.0.0 (2026-03-03), 2.0.0 (2026-06-27) and 3.0.0 (2026-07-28); releases roughly weekly in December [Obs] `CHANGELOG.md`. Good for fixes, costly for us: three breaking majors in one year |
| MCP revisions | 2024-11-05, 2025-03-26, 2025-06-18, 2025-11-25, 2026-07-28 (`KNOWN_VERSIONS`); handles both eras, `_meta` validation and `server/discover` [Obs] source |
| Features we would use | `default-features = false`, `features = ["server", "transport-io"]`. `server` turns on `schemars`, `pastey` and `uuid`; without `macros` the tool router is written by hand [Obs] `cargo info --verbose` |
| Transitive footprint | 55 crates in its tree, **32 not already in the kernel's tree**: `futures` (8 crates), `hashbrown`, `indexmap`, `jiff` + `jiff-core`, `schemars` + `schemars_derive` + `serde_derive_internals`, `tracing` + `tracing-attributes` + `tracing-core`, `tokio-util`, `uuid`, `dyn-clone`, `ref-cast` (+ impl), `pastey`, `percent-encoding`, `slab`, `tinyvec`, `unicode-normalization`, `unicode-general-category`, `equivalent` [Obs] `cargo tree` on a probe crate in `/tmp`, compared with `cargo tree --workspace` (57 crates today) |
| Proc macros added | `futures-macro`, `schemars_derive`, `tracing-attributes`, `ref-cast-impl`, `pastey` [Obs] |
| Licences | All MIT, Apache-2.0, Zlib, Unlicense/MIT or Unicode-3.0 combinations, within `AGENTS.md` [Obs] `cargo metadata` |
| `unsafe` | rmcp itself: none in the enabled features. Its 4 `unsafe` lines are in a test module (`transport/io.rs`) and in `transport/child_process.rs` (feature off) [Obs]. New transitive crates use it internally as usual: `hashbrown` (~490 lines), `futures-util` (137), `jiff` (79), `tracing-core` (33), `tokio-util` (31), `uuid` (25) and others [Obs] grep. Our crates keep `forbid(unsafe_code)` |
| Runtime coupling | Requires tokio (it is `+tokio@1`, with `io-std`, `net`, `io-util` and `tokio-util/codec`). Compatible with the kernel's pinned `~1.53` [Obs]. The MCP process becomes async |
| Logging | Uses `tracing`. At `trace` it logs whole request payloads (`service.rs:2121`) [Obs]. The kernel installs no `tracing` subscriber, so nothing is written unless we add one. A future subscriber would have to filter `rmcp` |
| Native build step, network service | None with these features (no `reqwest`, no HTTP server) [Obs] |
| Interop evidence | Codex embeds `rmcp` as its MCP client (`rmcp::transport`, `rmcp::service` strings in the 0.179.0 binary) [Obs] |

## 3. Option (b): hand-written JSON-RPC 2.0 over stdio

- **Scope.** Newline-delimited JSON on stdin and stdout (MCP stdio framing), with one request at a time per id, and a dispatcher for the methods of §1. Both eras:
  - `initialize`: answer with the newest version the client and server share, up to 2025-11-25;
  - 2026-07-28: validate the `_meta` keys on every request and answer `server/discover`.

  Static tool list with hand-written JSON Schemas for the five tools. Bounded input lines (for example 1 MiB; longer lines get −32600 and are discarded), no panics on bad input, typed errors. JSON-RPC batches (allowed only in 2025-03-26) get −32600.
- **Size.** About 600–900 lines plus tests [Asm, estimate]. It needs `serde` and `serde_json`, which are already workspace dependencies. **No new crate.**
- **Runtime.** It can be synchronous std I/O: one client on stdio and one kernel connection, in a separate process. No async runtime is needed, so it is also not coupled to tokio. If the kernel client used by the CLI ends up async, the MCP process can use the same tokio features the kernel already has.
- **Maintenance.** We track MCP revisions ourselves. The surface is five revisions of three methods plus the 2026-07-28 `_meta` rule; new revisions need an explicit review. Risk: a harness that starts requiring something we do not implement (for example a mandatory capability) fails until we add it.
- **Interop evidence.** Without an SDK on our side we must test against real clients. Proposal: `rmcp` as a **dev-dependency only** (`client` and `transport-child-process`), in one interop test that starts `swarm-kernel mcp` and runs `tools/list` and `tools/call` in both eras. That is the client Codex uses. A `[dev-dependencies]` crate still needs your approval, but it never ships.
- **`unsafe`, licence, network.** None, ours (MIT), none.

## 4. Harness clients today

All `--version` only; no session started, no tokens spent. Revision strings found with `grep -a` in the installed binaries or bundles [Obs]:

| Harness | Version | Revision strings present | MCP library | Documented 2026-07-28 support |
|---|---|---|---|---|
| Claude Code | 2.1.353 | all five (2026-07-28 ×16) | — | Yes [Doc] (`harness-surfaces.md` line 43) |
| Codex | codex-cli 0.179.0 | all five (×6) | `rmcp` [Obs] | Not documented [Asm] |
| OpenCode | v2.6.6 | all five (×51) | not identified | Not documented [Asm] |
| Pi | 1.10.0 | all five (×3) | not identified | Yes, with limits (no elicitation or sampling) [Doc] (`harness-surfaces.md` line 181) |
| Antigravity (`agy`) | 1.6.2 | all five (×1) | not identified | Not documented [Asm] |

Strings show that a client knows a revision, not which one it requests first [Asm]. The H2 test bed has to establish that per harness with one real launch, which needs the Lead's approval because it spends tokens.

## 5. The session credential and the token

This applies to both options.

- **How the server gets it.** Every harness passes environment variables to a stdio MCP server: Claude Code `env`/`-e`, Codex `--env`, OpenCode `environment`, Pi `env`, agy `env` [Doc] `harness-surfaces.md`. None documents passing an inherited file descriptor through to the server it spawns [Asm], so an inherited fd works only where the driver spawns the MCP server itself, which is not the case for these harnesses.
- **Do not put the token in a per-launch config string.** `claude --mcp-config '<json>'` and `codex -c …` put the config on the harness's command line. A token there is readable by **every local user** through `/proc/<pid>/cmdline`, which is wider than R1 (same OS user). [Obs] for the flags in `harness-surfaces.md`; the `/proc` exposure is standard Linux behaviour.
- **Recommendation.** The server reads `SWARM_KERNEL_CREDENTIAL_FILE`: the path of an owner-only (0600) file in a 0700 directory, written by the issuer (driver or operator CLI) for that session. The path may appear in config and argv; the token never does.
  - The server opens the file without following a final symlink and checks owner and mode, refusing otherwise. It reads the token, keeps it in a zeroized buffer, and presents it only in `auth` on the kernel socket.
  - It deletes the file after reading, so the token sits on disk only from issue until the server starts.
  - A token in the environment (`SWARM_KERNEL_CREDENTIAL`) can be a fallback for harnesses that expand variables from their own environment (Claude Code `${VAR}`). It is allowed only there, never as a literal in argv.
  - The server cannot remove the variable from its own environment without `unsafe` (`std::env::remove_var` is `unsafe` in Rust 2024). Its children inherit it, and the server starts none.
- **Never in MCP traffic or logs.**
  - No tool takes or returns a token or a credential ID. `swarm_info` returns `session.info` without anything secret, and `session.info` has no token.
  - Kernel errors are mapped to fixed MCP error texts, never echoed.
  - The server writes no logs by default. With logging enabled (stderr, a debug flag) it logs method names and outcomes only, never params, results or the token.
  - With `rmcp`: no `tracing` subscriber, or one that drops `rmcp` events below `info`.
  - A test greps the server's stdout and stderr for the token in every flow, the error paths included.
- **What remains.** R1 (a same-user process can read the file before it is deleted, or the process memory). The credential file path is not a secret.

## 6. Recommendation

**(b) hand-written**, with `rmcp` as a dev-dependency for one interop test.

1. **Footprint and policy.** (b) adds no crate to the shipped binary. (a) adds 32, including two families of proc macros we do not otherwise use (`schemars`, `futures`) and `tracing`, to serve three methods and five tools.
2. **Stability.** `rmcp` shipped three major versions in 2026. Each major would be a dependency review and a port. The protocol surface we use is small and changes only with an MCP revision, which we must review anyway, because the harnesses move at different speeds (§4).
3. **Both eras are explicit.** We need exact control over which revision we answer in `initialize` and over the 2026-07-28 `_meta` checks, and every refusal tested. That is easy to see in ~800 lines of our own code.
4. **No runtime coupling.** A synchronous stdio loop keeps the agent-plane process simple and leaves the kernel's tokio pin alone.
5. **Evidence that we interoperate** comes from the `rmcp` dev-dependency test, which is the client Codex uses, plus the H2 test bed with real harnesses.

Choose (a) instead if you want to spend less on following spec revisions and accept the 32 crates and the major-version churn. Then pin `rmcp = "=3.16"` with `default-features = false, features = ["server", "transport-io"]`, and re-review on each major.

Approval needed under either option:
- (b): `rmcp` as a `[dev-dependencies]` crate of the crate that holds the MCP server (licence Apache-2.0, `features = ["client", "transport-child-process"]`).
- (a): `rmcp` as a normal dependency.

Neither adds a network service or a native build step, so neither needs the human under that rule. The credential-file convention of §5 is a driver/issuer contract; I propose writing it into SPEC §15.3 ("Handing the token to the agent") with H2.

## 7. Decision (Lead #108, 2026-12-22)

1. **(b) hand-written** JSON-RPC 2.0 over stdio: a synchronous std loop, `serde` and `serde_json` only.
2. **`rmcp` is approved as a dev-dependency only:** `=3.16`, `default-features = false`, features `client` and `transport-child-process`, for one interop test. It must never appear in `[dependencies]`. A check (`cargo tree` or `deny.toml`) fails the build if it does. The commit that adds it records this approval.
3. **Credential handoff:** the file convention of §5 is adopted. H2 specifies it in the SPEC section for the `swarm-kernel` CLI (`swarm-kernel mcp`). §15.3 keeps "handing the token to the agent is outside the protocol" and links to that section. The verifier adds argv exposure through `/proc/<pid>/cmdline` and file races to the threat model.
4. **MCP revisions:** both eras are served. The H2/H3 test bed checks which revision each harness negotiates, with one real launch per harness on a cheap model. The Lead tells the human before the launches.

**Changed on 2026-12-26 (H2-DESIGN, L1 and F5):** the credential file is not deleted after it was read, because a harness may start the server again. Its path is an argument, not `SWARM_KERNEL_CREDENTIAL_FILE`, and no token is taken from the environment. SPEC §12.7 has the rules.
