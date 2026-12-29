# AGENTS.md

Rules for the Rust swarm communication kernel in this repository. This file is a contract: change it only through the Kernel Lead. Volatile detail (task status, measurements, open questions) belongs in the swarm's PROJECT_STATE.md, decisions in `.forge/adr/` of the plugin repository (Shaun-Z/paseo-agent-swarm), and research in `docs/`.

## Scope and branch

- Kernel work happens on the `com-kernel` branch of this repository (human, 2026-12-21); `main` receives it only when the human approves a merge. Never push, tag or release unless the human asks.
- This repository is a self-contained Cargo workspace: crates in `crates/`, the protocol specification and conformance vectors in `protocol/`, design documents in `docs/`. The plugin repository keeps a pinned copy of `protocol/`; nothing kernel-specific goes into its `AGENTS.md`.
- Paseo's native messaging path stays the plugin default until the human approves a switch.

## Crate layout

| Crate | Role | May depend on |
|-------|------|---------------|
| `swarm-kernel-core` | Domain logic: identifiers, state machine, authorization, FIFO, traits for every external effect. No I/O, no async, no OS APIs | — |
| `swarm-kernel-proto` | Wire types, framing, envelope decoding, handshake. No I/O | core |
| `swarm-kernel-client` | A client of the kernel for agents: discovery, handshake, session calls, the MCP server on stdio. Opens no ledger; synchronous | core, proto |
| `swarm-kernel-server` | Request service: executes protocol methods over the core traits. No I/O | core, proto |
| `swarm-kernel-store` | SQLite implementation of the store traits. Synchronous; never chooses its own path. Test seeders only behind the `test-fixtures` feature, which production builds never enable | core |
| `swarm-kernel-testkit` | Fakes, simulator, conformance-vector runner. Dev-dependency only, never used by a production crate | any of the above |

Planned crates (transport, binary, and the single platform crate that may use `unsafe`) are added one per task with the Lead's approval. Dependencies point inward toward `core`; no crate depends on testkit outside `[dev-dependencies]`.

## Toolchain

- The exact toolchain version and components are pinned in `rust-toolchain.toml`. It lists no targets, so building from source fetches only the host's standard library. Edition 2024; `rust-version` (MSRV) equals the pinned version; `Cargo.lock` is committed.
- Install: rustup at user level (`~/.rustup`, `~/.cargo`), then run `rustup toolchain install` from the repository root to install the pinned version and components. Developers who run cross checks also add the targets listed under Commands. Shells need `. "$HOME/.cargo/env"` (rustup was installed without editing shell profiles).
- No C cross compiler is installed on the development host, so workspace cross checks of non-host targets stop at the bundled SQLite build script (see Commands). Installing one needs the human's approval.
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

## Host limits

- Development runs on one shared x86_64 Linux machine (Ubuntu 22.04, glibc 2.35, 64 CPUs) that other people also use. `.cargo/config.toml` caps builds at 16 parallel jobs; leave the rest of the machine to its other users and do not raise the cap with `-j` or `CARGO_BUILD_JOBS`. CI may set its own value.
- `target/` of this checkout is shared, and Cargo serializes concurrent builds on its lock. Members who work in their own worktree or export set `CARGO_TARGET_DIR` and keep one full target directory each. Iterate with `cargo check` and focused tests (`cargo test -p <crate> <filter>`); announce release builds to the other members first.
- The disk is nearly full and shared too. For builds outside this checkout set `CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0`. Start no full gate with less than 30 GB free on `/`; several builds at once count together. A whole test build may go to `/dev/shm` instead, one per member at a time, with at least 60 GB free there and 60 GB of available memory. Delete exports and build output right after the run, wherever they are. A failure while the disk was full proves nothing: run it again.
- A full gate may run test binaries side by side, with at most 32 test threads in total (processes times `RUST_TEST_THREADS`). Run every test of `crates/store/tests/damaged_swarm.rs` in a process of its own: in one process its threads block each other for more than 20 minutes. Count the runs that ended against the runs that were started, so that a test that never ran is noticed.
- For the whole suite set `CARGO_PROFILE_TEST_OPT_LEVEL=1`. The run then needs about 40% less CPU time, which is more than the longer build costs. Overflow checks and debug assertions stay on. Set it always or never in one target directory, because every change builds everything again. CI does not set it: there each job builds for itself, and the build would cost what the run saves.
- Every gate (format, lint, tests, cross checks, the release binary that the plugin pins, and the plugin's tests against it) runs on this host. Report host, target, toolchain version and the Git tree hash with each result.
- A test that fails only sometimes is a finding. Do not repeat it until it passes.
- A fault that is caught only by a kernel that did not start, or by a timeout, does not count.

## Kernel homes for tests

- A newer kernel binary changes the schema of a ledger for good, and the older binary then refuses it. Starting the new kernel is enough, and so is almost every command that only shows something. The exceptions and the only way back are in `docs/phase3-activation.md`, §8, paragraphs "A new kernel version: the ledger cannot go back" and "Schemas 14 and 15".
- So run a binary that is not the pinned one only on a kernel home made for that test. Never point it at the home of the development daemon, of a trial or of a Swarm that somebody uses, not even to look.

## Safety policy

- Every crate forbids `unsafe` (`unsafe_code = "forbid"` in the workspace lints). The single exception is one designated platform crate for OS FFI (for example Windows pipe ACLs and peer SIDs), where each `unsafe` block carries a `// SAFETY:` justification approved by the Lead.
- Input from IPC peers, files, environment and configuration is untrusted: validate it, bound message sizes, queue lengths and nesting, and return typed errors. A read loop feeds a decoder bounded chunks and closes the connection before buffered bytes exceed the frame limit plus header; decoders do not cap their own buffers. Non-test code must not panic on untrusted input (no `unwrap`, `expect`, unchecked indexing or arithmetic on such paths).
- Refuse the operation whenever identity or authorization is uncertain.
- Never block the async executor; use explicit timeouts and cancellation. Blocking work (SQLite, file sync) runs on dedicated threads.
- One `serve` process holds the home lock, and its service handles requests, ticks and events one at a time: from a request's checks to its commit, no other request of that process runs. Several checks rely on this and are not repeated inside the write transaction, for example the policy revision and the grants of a `message.send`. Commands that write to the ledger while `serve` runs (`principal ...`, `operator ...`) are other processes, so everything they can change is read again inside the write transaction: principals, their epochs, sessions and credentials. A change that runs requests concurrently, or lets another process write policy, authority or lineage state while `serve` runs, first moves those checks into the transactions; it needs the Lead's approval.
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

A full run on the development host is evidence for `x86_64-unknown-linux-gnu` only. Without a C cross compiler, the other targets reach Checked only through CI; a local `cargo check` of the library crates without `--all-targets` (no SQLite) is additional evidence, not a level. Name the cross compiler in any cross-compiled evidence. Never describe a platform above the level its evidence supports.

CI (`.github/workflows/ci.yml`) counts as evidence only for the targets its jobs ran. Cite the run.

- A passing `test` job is Tested for that runner's target only when the same run also passed format and `cargo clippy --workspace --all-targets --locked -- -D warnings` for that target. Without that lint, report "tests pass, not linted".
- A passing `cross-check` job is Checked for its `--target`.
- A skipped, cancelled or failed job is no evidence, and no runner implies anything about targets it did not run.

Newest run with every job passed: CI run 52576037946 on the published commit `97a8def5` (2026-12-29), attempt 2: in attempt 1 the Bash of a Windows arm64 runner crashed and no test failed.

| Target | Level or report |
|--------|-----------------|
| `x86_64-unknown-linux-gnu` | Tested |
| `aarch64-unknown-linux-gnu`, `aarch64-apple-darwin`, `x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc` | Tests pass, not linted in that run |
| `x86_64-apple-darwin` | Checked |
| both musl targets | Unverified by CI |

It says nothing about later commits. Replace this table when a newer run has passed every job.

On Windows the Unix-only commands (`serve`, `swarm adopt`, `swarm downgrade`, `swarm downgrade prepare`) only return an unsupported-platform error, and their tests are not built. No level covers these commands there.

**Windows and macOS lint without a C compiler.** The whole workspace with its tests can be linted for Windows and macOS on any host, because clippy does not link. Work in a scratch copy, never in the checkout, since it changes the manifest:

1. Remove `"bundled"` from the features of `rusqlite` in the root `Cargo.toml` of the copy.
2. Set `SQLITE3_LIB_DIR` to an empty directory.
3. Run `cargo clippy --workspace --all-targets --offline --keep-going --target <target> -- -D warnings` for `x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc`, `x86_64-apple-darwin` and `aarch64-apple-darwin`. With a target directory each, they can run at the same time.

Run it for every change that touches a test or platform-specific code, before the change is handed over. The cross-checks of the library crates do not see the tests.

This is additional evidence and no level, because it checks a changed copy. It finds what does not compile before CI does; it says nothing about SQLite's own build or about how the tests run.

## Dependencies and licences

- Every new crate needs the Lead's approval before it is added: purpose, maintenance status, licence, `unsafe` exposure, transitive footprint and alternatives. Use `default-features = false` and enable only needed features.
- Anything that adds a network service, a new native build step or a licensing concern also needs the human's approval.
- The repository is MIT-licensed. Dependency licences must be MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, Zlib, Unicode-3.0 or public domain; anything else is requested case by case.

## Protocol and interfaces

- Wire types derive from the agreed schema in `protocol/`; Rust and TypeScript must pass the same conformance vectors.
- Public interfaces, the wire schema and the security model change only through the Lead (QUESTION or CHALLENGE first, then an ADR or spec update).
- Do not edit TypeScript plugin code from kernel tasks, and do not modify the verifier's tests to make them pass.
