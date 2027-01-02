# swarm-kernel

A communication kernel for agent swarms, written in Rust. It gives a swarm one place for identity, authorization, message routing, delivery state and an audit ledger. It runs as its own process, with no Paseo dependency, and talks to its clients over local IPC with a versioned wire protocol.

The [Paseo Agent Swarm](https://github.com/Shaun-Z/paseo-agent-swarm) plugin is its first client. The plugin does not link this code. It starts a kernel binary that the operator provides and pins by SHA-256, and it keeps a pinned copy of `protocol/`.

## Status

Under development; not stable. A Swarm in the plugin uses Paseo's native messaging path unless the operator switches it to the kernel. Today the kernel serves a single device. The protocol reserves identifiers for several devices, but no network transport exists yet.

- Protocol: version 0.4, a draft. The kernel offers no earlier version and refuses a ledger of an earlier kernel. See `protocol/SPEC.md`; what exists only for the Paseo plugin is in `protocol/EXT-PASEO.md`.
- Platforms: `aarch64-unknown-linux-gnu` and `x86_64-unknown-linux-gnu` are tested. Other targets are at most checked; `AGENTS.md` ("Platform claims") defines the levels.

## Layout

| Path | Contents |
|------|----------|
| `crates/core` | Domain logic: identifiers, delivery state machine, authorization. No I/O |
| `crates/proto` | Wire types, framing, handshake |
| `crates/server` | The request service over the core traits |
| `crates/store` | The SQLite ledger |
| `crates/transport` | Local IPC |
| `crates/kernel` | The `swarm-kernel` binary |
| `crates/testkit` | Fakes, simulator and the conformance-vector runner (tests only) |
| `protocol/` | Specification, JSON Schemas and conformance vectors |
| `docs/` | Design documents and verification records |

## Build and test

The toolchain is pinned in `rust-toolchain.toml` (Rust 1.100.1, with rustfmt and clippy); rustup installs it on the first cargo command. Run cargo from the repository root.

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --release --locked -p swarm-kernel      # target/release/swarm-kernel
```

`.cargo/config.toml` limits builds to 2 parallel jobs for a small shared host. Set `CARGO_BUILD_JOBS` to use more on a larger machine. SQLite is compiled from source, so a C compiler is needed.

`swarm-kernel version` prints the version and the protocol versions it speaks; `swarm-kernel serve` runs the kernel on its home directory (`--home` or `SWARM_KERNEL_HOME`). A newer binary migrates the ledger for good; read `docs/phase3-activation.md` §8 before pointing a new binary at a home that is in use.

See [Two agents using the kernel CLI](docs/two-agents-cli.md) for a standalone example.

The `principal` commands also run while `serve` holds the home: they write to the same ledger in their own transactions. The running kernel notices a revocation at its next timer pass and ends the revoked principal's connections, attachments and leases. A known limitation until H2: when `principal revoke` ends a driver's sessions while `serve` runs, the running kernel sends no `message.state` events for the deliveries that the revocation stranded. Subscribers see those states on their next read (`message.get`, `message.list`). Once a write of a request has committed, the request keeps that write: a request refused later, for example because its principal was revoked or rotated while it ran (SPEC §12.2), still sends the events of its committed writes, and a store read that fails while an event is built costs only that event, never the reply. A missing event is named in the operator's log; the state is in the ledger, and readers see it on their next `message.get`, `message.list` or `swarm.status` (events are best-effort, SPEC §9).

## Contributing

`AGENTS.md` holds the rules for changes: safety policy, dependencies and licences, platform claims and the protocol process.

## License

MIT, see `LICENSE`.
