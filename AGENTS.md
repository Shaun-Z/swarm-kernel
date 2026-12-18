# AGENTS.md

Rules for the Rust swarm communication kernel in this repository. This file is a contract: change it only through the Kernel Lead. Volatile detail (task status, measurements, open questions) belongs in the swarm's PROJECT_STATE.md, decisions in `.forge/adr/` of the plugin repository (Shaun-Z/paseo-agent-swarm), and research in `docs/`.

## Scope and branch

- Kernel work happens on `main` of this repository. Never push, tag or release unless the human asks.
- This repository is a self-contained Cargo workspace: crates in `crates/`, the protocol specification and conformance vectors in `protocol/`, design documents in `docs/`. The plugin repository keeps a pinned copy of `protocol/`; nothing kernel-specific goes into its `AGENTS.md`.
- Paseo's native messaging path stays the plugin default until the human approves a switch.

## Crate layout

| Crate | Role | May depend on |
|-------|------|---------------|
| `swarm-kernel-core` | Domain logic: identifiers, state machine, authorization, FIFO, traits for every external effect. No I/O, no async, no OS APIs | — |
| `swarm-kernel-proto` | Wire types, framing, envelope decoding, handshake. No I/O | core |
| `swarm-kernel-server` | Request service: executes protocol methods over the core traits. No I/O | core, proto |
| `swarm-kernel-store` | SQLite implementation of the store traits. Synchronous; never chooses its own path. Test seeders only behind the `test-fixtures` feature, which production builds never enable | core |
| `swarm-kernel-testkit` | Fakes, simulator, conformance-vector runner. Dev-dependency only, never used by a production crate | any of the above |

Planned crates (transport, binary, and the single platform crate that may use `unsafe`) are added one per task with the Lead's approval. Dependencies point inward toward `core`; no crate depends on testkit outside `[dev-dependencies]`.

## Toolchain

- The exact toolchain version and components are pinned in `rust-toolchain.toml`. It lists no targets, so building from source fetches only the host's standard library. Edition 2024; `rust-version` (MSRV) equals the pinned version; `Cargo.lock` is committed.
- Install: rustup at user level (`~/.rustup`, `~/.cargo`), then run `rustup toolchain install` from the repository root to install the pinned version and components. Developers who run cross checks also add the targets listed under Commands. Shells need `. "$HOME/.cargo/env"` (rustup was installed without editing shell profiles).
- Cross-building for the agent host (optional): on the second build host, `rustup target add aarch64-unknown-linux-gnu` for the pinned toolchain and the Arm GNU Toolchain 12.2.Rel1 (`aarch64-none-linux-gnu`, GCC 12.2.1, glibc 2.36) as C compiler, linker and sysroot. Its glibc must not be newer than the one on the agent host (2.36). The setup script fixes the SHA-256 of the archive. Changing this toolchain needs the human's approval.
- Bumping the toolchain is a reviewed change that updates `rust-toolchain.toml` and `rust-version` together and passes every command below.
- Installing other toolchains or system packages (cross C compilers, zig, qemu, wine) needs the human's approval.

## Commands

Run cargo from the repository root so `.cargo/config.toml` and the toolchain file apply.

```bash
cargo fmt --all --check                                             # format
cargo clippy --workspace --all-targets --locked -- -D warnings      # lint, warnings are errors
cargo test --workspace --locked                                     # tests
cargo check --workspace --all-targets --locked --target <target>    # cross check
```

Cross-check targets (install once, from the repository root):

```bash
rustup target add aarch64-unknown-linux-gnu x86_64-unknown-linux-gnu aarch64-unknown-linux-musl x86_64-unknown-linux-musl aarch64-apple-darwin x86_64-apple-darwin aarch64-pc-windows-msvc x86_64-pc-windows-msvc
```

All four must pass after the final edit of any kernel change. Cross checks of crates whose build scripts compile C (bundled SQLite) need a C cross compiler; targets without one are checked by CI or reported as not checked.

## Shared host limits

- The agent host is a shared Raspberry Pi (aarch64, 16 KiB pages, little free memory). `.cargo/config.toml` caps builds at 2 parallel jobs. Do not override it with `-j` or `CARGO_BUILD_JOBS` on this host. CI may raise it.
- Compile on this host only when there is no other way; use the second build host. If you must, iterate with `cargo check` and focused tests (`cargo test -p <crate> <filter>`). Announce long or release builds to the other members first; one target directory (`target/`) is shared and Cargo serializes concurrent builds on its lock.

## Second build host (x86_64)

The human provides a second, much faster Linux machine for kernel builds and tests. Its login, directory layout and limits are in the swarm's instructions, not in this repository. It is optional: without it, everything runs on the agent host. The scripts for cross-building are in the swarm's state directory (`tools/kernel-cross/`).

| Check | Where |
|-------|-------|
| Format, lint (also with `--target aarch64-unknown-linux-gnu`), focused tests, controls with old code, deliberate faults, repeated runs, the workspace suite while developing | Second host (x86_64). Counts as a gate result |
| Compiling the workspace tests and the release binary that the plugin pins, for aarch64 | Second host, cross-compiled |
| Running all these test binaries, with `e2e` and `durability` on the disk, once on the final tree of a merge | Agent host (aarch64) |
| Plugin type check and `npm test` for a change that touches only `client/`, UI text in `shared/messages.ts`, `tests/` or docs | Second host with the Node version of the agent host. Counts as a gate result |
| Plugin type check and `npm test` for any other plugin change, and once before a release | Agent host |
| Every test file that starts a real kernel from the plugin | Agent host, with the cross-built binary |

- A cross-built run counts only if the source and target directories have the same absolute path on both hosts (the tests contain it), the Git tree and the SHA-256 of every binary match on both, and every test binary reports a result. A focused run is never a gate result.
- Doc tests cannot be carried over. None exist; the build stops if one is added.
- Building needs no slot on the agent host. Fetching the binaries (about 0.7 GB) and running them does. Copying large files to the agent host or deleting them there uses its slot like a build: it stalls the SD card and spoils running tests.
- Pin a binary only with the script that checks its tree and hash, never by hand.
- Compare the tree hash on both hosts before a run. Report host, target, toolchain version and tree hash with each result.
- Build with `CARGO_BUILD_JOBS=16` there; the limit of 2 jobs is for the agent host only.
- A test that fails on one host only is a finding. Do not repeat it until it passes.
- A fault that is caught only by a kernel that did not start, or by a timeout, does not count on either host.

## Kernel homes for tests

- A newer kernel binary changes the schema of a ledger for good, and the older binary then refuses it. Starting the new kernel is enough, and so is almost every command that only shows something. The exceptions and the only way back are in `docs/phase3-activation.md`, §8.
- So run a binary that is not the pinned one only on a kernel home made for that test. Never point it at the home of the development daemon, of a trial or of a Swarm that somebody uses, not even to look.

## Safety policy

- Every crate forbids `unsafe` (`unsafe_code = "forbid"` in the workspace lints). The single exception is one designated platform crate for OS FFI (for example Windows pipe ACLs and peer SIDs), where each `unsafe` block carries a `// SAFETY:` justification approved by the Lead.
- Input from IPC peers, files, environment and configuration is untrusted: validate it, bound message sizes, queue lengths and nesting, and return typed errors. A read loop feeds a decoder bounded chunks and closes the connection before buffered bytes exceed the frame limit plus header; decoders do not cap their own buffers. Non-test code must not panic on untrusted input (no `unwrap`, `expect`, unchecked indexing or arithmetic on such paths).
- Refuse the operation whenever identity or authorization is uncertain.
- Never block the async executor; use explicit timeouts and cancellation. Blocking work (SQLite, file sync) runs on dedicated threads.
- Persistent writes are atomic and crash-recoverable; files and sockets are created owner-only; secrets never appear in logs or error messages.
- Transports, storage, clocks and session delivery drivers sit behind traits; platform-specific code lives in cfg-gated modules that share one contract.

## Platform claims

Report every platform at one of these levels, with the evidence:

| Level | Meaning |
|-------|---------|
| Tested | Format, lint and the full test suite ran on that OS and architecture. |
| Cross-compiled, tested | Format and lint ran on another architecture; the full test suite was cross-compiled and ran on that OS and architecture. |
| Checked | `cargo check` and `cargo clippy` passed for that target. |
| Built | A binary was linked for that target, not run. |
| Unverified | None of the above. |

On the agent host, `aarch64-unknown-linux-gnu` reaches Tested with a native build and "Cross-compiled, tested" with binaries from the second build host. Name the cross compiler in the evidence. A full run on the second build host is evidence for `x86_64-unknown-linux-gnu` and never for aarch64. Never describe a platform above the level its evidence supports.

CI (`.github/workflows/ci.yml`) counts as evidence only for the targets its jobs ran. Cite the run.

- A passing `test` job is Tested for that runner's target only when the same run also passed format and `cargo clippy --workspace --all-targets --locked -- -D warnings` for that target. Without that lint, report "tests pass, not linted".
- A passing `cross-check` job is Checked for its `--target`.
- A skipped, cancelled or failed job is no evidence, and no runner implies anything about targets it did not run.

On Windows the Unix-only commands (`serve`, `swarm adopt`, `swarm downgrade`, `swarm downgrade prepare`) only return an unsupported-platform error, and their tests are not built. No level covers these commands there.

## Dependencies and licences

- Every new crate needs the Lead's approval before it is added: purpose, maintenance status, licence, `unsafe` exposure, transitive footprint and alternatives. Use `default-features = false` and enable only needed features.
- Anything that adds a network service, a new native build step or a licensing concern also needs the human's approval.
- The repository is MIT-licensed. Dependency licences must be MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, Zlib, Unicode-3.0 or public domain; anything else is requested case by case.

## Protocol and interfaces

- Wire types derive from the agreed schema in `protocol/`; Rust and TypeScript must pass the same conformance vectors.
- Public interfaces, the wire schema and the security model change only through the Lead (QUESTION or CHALLENGE first, then an ADR or spec update).
- Do not edit TypeScript plugin code from kernel tasks, and do not modify the verifier's tests to make them pass.
