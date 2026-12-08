# Swarm Communication Kernel: Technology Survey (P0-3)

- Status: draft for Lead review. Research only. Nothing in this document adopts a crate, package, toolchain or service.
- Author: `kernel-dev`. Date: 2026-12-08. Branch: `com-kernel`.
- Purpose: give the Lead sourced options with trade-offs for the kernel ADRs (identity/addressing, authorization, transport, wire protocol, delivery, persistence, operations, distribution).

## Evidence labels

Each claim carries one of these labels where it matters:

- **[verified]**: observed on this host during this survey (command output) or read in this repository's code.
- **[sourced]**: taken from a cited source checked during this survey (see the Sources section, entries marked "checked").
- **[recalled]**: from the author's knowledge of the cited source but not re-checked today. Re-check before an ADR relies on it.
- **[assumed]** / **[unknown]**: inference or open question.

Every crate or package named below is a *candidate*. Adopting one needs the Lead's approval; anything that adds a network service, a native build step or a licensing concern also needs the human's approval.

---

## 0. Summary of recommendations

| # | Area | Recommendation | Needs |
|---|------|----------------|-------|
| 1 | Toolchain | rustup-installed stable pinned to an exact version in `kernel/rust-toolchain.toml` (1.100.0 today, or the newest stable on the day of approval); `rust-version` (MSRV) equal to the pin; edition 2024; committed `Cargo.lock`. Claim targets in three evidence levels; only `aarch64-unknown-linux-gnu` can be *tested* here. | Human: toolchain install. |
| 1 | Platforms | Target set: Linux x86_64/aarch64 (gnu for dev, musl for distributed binaries), macOS aarch64, Windows x86_64/aarch64 MSVC. macOS x86_64 best-effort (upstream Tier 2 since Rust 1.90). | Human: platform claims, CI. |
| 2 | Local IPC | Unix domain sockets (Linux/macOS) and Windows named pipes, both behind one `Transport` trait; peer credentials (uid/SID) as a coarse same-user gate only; per-session kernel-issued credentials for agent identity; mutual challenge-response handshake so clients also authenticate the kernel. | Lead: identity model. |
| 2 | Network (reserved) | Kernel-to-kernel only (the TS client always talks local IPC to its local kernel). Node identity = Ed25519 key from day one. Choose Noise (`snow`) or mutual TLS with pinned keys (`rustls`) / QUIC (`quinn`) when multi-device is scheduled. | Later ADR. |
| 3 | Wire format | 4-byte length-prefixed frames carrying UTF-8 JSON (I-JSON profile), JSON-RPC 2.0-shaped envelopes, JSON Schema 2020-12 as source of truth, shared conformance vectors run by both the Rust and TS suites. `hello` handshake with explicit version negotiation. | Lead: protocol ADR. |
| 4 | Credentials | Phase 1: kernel-held authority (ACL from saved Role grants) behind a capability-shaped `Authorizer` interface; opaque per-session bearer tokens stored hashed. Reserve a `Delegated` credential variant. Biscuit is the leading candidate for cross-node verifiable attenuation; macaroons and UCAN are not recommended. | Later ADR. |
| 5 | Ledger/outbox | SQLite through `rusqlite` (WAL, `synchronous=FULL`, `fullfsync` on macOS), one event table + derived delivery table updated in one transaction (transactional outbox), behind `LedgerStore`/`OutboxStore` traits. Fallback if the C build step is rejected: `redb` (pure Rust). The kernel exports `feed.jsonl` as a projection during migration. | Human: C build step (bundled SQLite). |
| 6 | Async runtime | `tokio` with minimal features, pinned to an LTS line; `#![forbid(unsafe_code)]` in every kernel crate except one platform crate for Windows FFI; `cargo-deny` + RustSec advisories as tools. | Lead: crate approvals. |
| 7 | Distribution | Phase 1: opt-in, user-installed standalone binary (built from source or downloaded manually), discovered via configuration/discovery file. Phase 2: GitHub release assets per target with SHA-256 pinned in plugin source, fetched only on explicit user action, plus artifact attestations from a release workflow. npm optional platform packages only if the human wants npm publishing. | Human: network fetch, CI, npm, signing. |
| 8 | Prior art | Borrow: NATS (offline-verifiable trust chain, leaf nodes, dedupe window), D-Bus (broker + peer-credential auth + policy), MCP/ACP (JSON-RPC, schema-first SDKs, version errors), A2A (explicit task states), Erlang (location-transparent addresses, avoid shared-cookie auth), Matrix (per-node signing, no global order). | — |

Two findings that affect the architecture, not only technology choice:

1. **Peer credentials cannot identify agents.** Every agent session, the Paseo daemon and the plugin run as the same OS user **[assumed for Paseo; verified that this checkout is single-user]**. `SO_PEERCRED`, `getpeereid` and `GetNamedPipeClientProcessId` tell the kernel "same user" and a PID, not "member A". An agent with a `shell` grant can open the kernel socket directly. Agent identity must therefore come from kernel-issued per-session credentials, and the component that hands those credentials to sessions (today: the plugin, at `agent.open.before`) is an *attesting session driver* in the trust model. On a single OS user, a process with unrestricted shell can still read the user's files and other processes' environments; this is the same boundary ADR 261203-053435 T2/T3 already accepts for native tools. The threat model (P0-2) should state it explicitly.
2. **Host build risk.** This Raspberry Pi 5 runs a 16 KiB-page kernel (`getconf PAGESIZE` → 16384) **[verified]**, has 7.9 GiB RAM with ~4.1 GiB available while the swarm runs, and its 199 MiB swap is full **[verified]**. jemalloc-linked binaries built for 4 KiB pages abort on 16 KiB kernels **[sourced]**; whether the official `rustc` for `aarch64-unknown-linux-gnu` is affected is **[unknown]** and must be the first check after installation (§1.4).

---

## 1. Toolchain and platforms

### 1.1 Facts

- Latest stable is Rust 1.100.0 (12 Nov 2026); 1.101 is due around 24 Dec 2026 on the six-week cadence **[sourced: S5]**. Rust 1.100 also adds opt-in dependency cooldowns in Cargo **[sourced: S5]**, useful for supply-chain hygiene.
- The host is Debian 12 (bookworm) on Raspberry Pi OS; the distro `rustc` candidate is 1.63.0 **[verified: `apt-cache policy rustc`]**. That predates edition 2024 (Rust 1.85 **[recalled: S42]**) and current tokio's MSRV, so the distro package is not viable.
- glibc on this host is 2.36 **[verified]**. Binaries linked here against glibc require a glibc at least that new on users' machines.
- `rust-toolchain.toml` pins channel, components, profile and targets per directory **[recalled: S6]**; Cargo's `package.rust-version` declares the MSRV and, with resolver 3 (default in edition 2024, MSRV-aware since Rust 1.84), prefers dependency versions compatible with it **[recalled: S7, S41]**.

Platform tiers from the official Platform Support page **[sourced: S1–S4]**:

| Target | Upstream tier | Notes |
|--------|---------------|-------|
| `aarch64-unknown-linux-gnu` | Tier 1 | This host. The only target we can test locally. |
| `x86_64-unknown-linux-gnu` | Tier 1 | |
| `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl` | Tier 2 **[recalled]** | Static binaries; avoid glibc version coupling for distributed assets. |
| `aarch64-apple-darwin` | Tier 1 | |
| `x86_64-apple-darwin` | Tier 2 with host tools since 1.90 | Demoted because free x86_64 macOS CI runners went away **[sourced: S2]**. |
| `x86_64-pc-windows-msvc` | Tier 1 | |
| `aarch64-pc-windows-msvc` | Tier 1 since 1.91 | **[sourced: S3, S4]** |

### 1.2 Pinning options

| Option | Pros | Cons |
|--------|------|------|
| **A. Exact pin + MSRV = pin** (`channel = "1.100.0"`, `components = ["rustfmt", "clippy"]`, `profile = "minimal"`; `rust-version = "1.100"`; edition 2024; `Cargo.lock` committed) | Reproducible; one version to reason about; we ship binaries, not a library, so a low MSRV buys little. | Every bump is a deliberate change (desired). |
| B. Exact pin + lower MSRV checked separately | Lets distro/older toolchains build from source. | Needs a second toolchain and a CI job to mean anything; we have no CI. |
| C. Floating `stable` | Zero maintenance. | Builds differ across members and time; violates "pin the chosen version". |
| D. Distro `rustc` | No rustup. | 1.63 is far too old **[verified]**. |

**Recommendation: A.** Bump policy: one reviewed change per bump that updates `rust-toolchain.toml`, `rust-version` and records the new check results in PROJECT_STATE.md. Add the cross targets to `rust-toolchain.toml` `targets = [...]` only when cross-checking is approved (each adds ~tens of MB of `rust-std` **[assumed]**).

### 1.3 Evidence without CI

| Level | Meaning | How to obtain on this host | Limits |
|-------|---------|----------------------------|--------|
| **Tested** | Unit + integration tests ran on that OS/arch. | `aarch64-unknown-linux-gnu` only. | — |
| **Checked** | `cargo check`/`cargo clippy --target <t>` type-checks all cfg-gated code. | `rustup target add <t>`; no linker needed for pure-Rust crates. | Build scripts still run: crates that compile C (`libsqlite3-sys` with `bundled`, `ring`, `aws-lc-rs`) need a C cross compiler even for `check` **[assumed from how build scripts work]**. |
| **Built** | Linked binary for the target. | Linux: `cargo-zigbuild` (zig as cross C compiler/linker, can target a glibc version) **[recalled: S9]**. Windows MSVC: `cargo-xwin` downloads the MS CRT/SDK and requires accepting Microsoft's licence **[recalled: S9]**. macOS: no lawful route from Linux without the Apple SDK (its licence restricts it to Apple hardware) **[recalled]**. | zig, wine and qemu-user are not installed **[verified]**; each needs approval. |
| **Unverified** | Nothing run. | — | Must be labelled so in README/OVERVIEW. |

Running tests for other platforms needs real machines. Options: (a) GitHub-hosted runners: on public repositories standard runners are free, including `ubuntu-24.04-arm`, `windows-11-arm` and macOS arm64 (`macos-latest`/`macos-15`) **[sourced: S8]**; the repository is public **[verified: `gh repo view`]**. (b) The human runs a scripted check on their own Mac/Windows machines and pastes the output. (c) qemu-user for x86_64 Linux tests on this host (needs `apt install` approval). Wine is not evidence for named-pipe security semantics.

**Recommendation:** ask the human to approve a CI proposal (matrix of the six targets, `fmt`, `clippy -D warnings`, `test`) as the only source of "Tested" for macOS/Windows; until then claim "Tested: Linux aarch64; Checked: the others (once targets are added)".

### 1.4 Cost of building on this Raspberry Pi

Host facts **[verified]**: Raspberry Pi 5, 4 cores, 7.9 GiB RAM (~4.1 GiB available with the swarm running), swap 199 MiB and fully used, 72 GiB free disk, 16 KiB page kernel `6.12.75+rpt-rpi-2712`, gcc and cmake present, clang absent.

- **Page size risk [unknown]:** jemalloc compiled for 4 KiB pages aborts with "Unsupported system page size" on 16 KiB kernels; this has hit rustc on aarch64 before **[sourced: S43]**. First action after installing: run `rustc -V` and `cargo -V`. If they abort, options are a 4 KiB-page kernel (`kernel=kernel8.img` in the Pi firmware config **[recalled]**, a human decision because it reboots the agent host) or a different toolchain source. Our own binaries should use the system allocator (default) to stay page-size agnostic.
- **Memory:** parallel `rustc` jobs plus linking can each take hundreds of MiB to over 1 GiB on dependency-heavy crates **[assumed]**. With no swap headroom, an OOM kill could hit an agent session. Mitigations: `CARGO_BUILD_JOBS=2` (in `kernel/.cargo/config.toml` as `[build] jobs = 2`), `[profile.dev] debug = "line-tables-only"`, no LTO in dev, iterate with `cargo check` and focused `cargo test -p <crate> <filter>`.
- **Time [unknown]:** a cold debug build of tokio + rusqlite (bundled C) is expected to take minutes, not hours **[assumed]**. Measure the first clean `cargo build` and `cargo test` and record wall-clock and peak RSS (`/usr/bin/time -v`) in PROJECT_STATE.md.
- **Shared checkout:** Cargo locks the target directory, so concurrent builds serialize ("Blocking waiting for file lock") rather than corrupt **[recalled]**. Still announce long builds.
- **Disk:** toolchain ~1–1.5 GiB, target directory several GiB over time **[assumed]**; 72 GiB free is ample.

---

## 2. Local IPC transport

### 2.1 Options

| Option | Rust side | TS (Node) side, no native build | Pros | Cons |
|--------|-----------|-----------------------------------|------|------|
| **A. UDS on Unix + named pipes on Windows** | `tokio::net::UnixListener`, `tokio::net::windows::named_pipe` **[recalled: S11]** | `node:net` connects to a socket path on Unix and to `\\.\pipe\<name>` on Windows **[recalled: S16]** | Native OS access control; peer credentials; no ports; both runtimes support it without extra packages. | Two code paths (cfg-gated), path-length limits, Windows pipe namespace is global (squatting). |
| B. AF_UNIX on Windows too | Not in `std`/tokio on Windows; third-party crates only **[recalled]**. Windows 10 1803+ supports AF_UNIX **[recalled: S15]** | libuv maps `net` paths on Windows to named pipes, so Node cannot use AF_UNIX there **[assumed]** | One code path. | Breaks the Node client; weaker crate support. Reject. |
| C. Loopback TCP + token | trivial | trivial | Portable; same shape as a future network transport. | Any local user/process can connect; no peer credentials; port allocation; looks like a network service (human approval). Keep for tests only. |
| D. stdio (kernel as plugin child) | trivial | `child_process` | Pipes are inherently private. | Couples kernel lifetime to the plugin process and to one client; contradicts "runs on its own". Useful as an embedded/test mode only. |

**Recommendation: A**, with D allowed as a test harness.

### 2.2 Peer credentials

| Platform | Mechanism | What it gives | Rust access |
|----------|-----------|---------------|-------------|
| Linux | `SO_PEERCRED` | uid, gid, pid of the peer at `connect()` time **[recalled: S12]** | `tokio::net::UnixStream::peer_cred()` → `UCred { uid, gid, pid }` **[recalled: S11]** |
| macOS/BSD | `getpeereid()` (uid, gid); `LOCAL_PEERPID` (pid, macOS) **[recalled: S13]** | uid/gid; pid on macOS | Same tokio API; pid is `Option` **[assumed]** |
| Windows | `GetNamedPipeClientProcessId`; client token via `ImpersonateNamedPipeClient` or `OpenProcessToken` → user SID **[recalled: S14]** | pid, user SID | Not wrapped by tokio; needs `windows-sys` FFI (`unsafe`, to be justified to the Lead) |

Rules that follow:

- Hard check: peer uid (Unix) or SID (Windows) equals the kernel's own user. PID is advisory only (reuse races); log it for audit.
- **This does not identify agents** (see §0, finding 1). Agent/session identity must come from a credential presented in the handshake.
- Unix: create a per-user runtime directory with mode `0700`, verify owner and mode at start-up and refuse if group/world-writable; socket `0600`. Prefer `$XDG_RUNTIME_DIR` on Linux; on macOS the per-user `$TMPDIR`. Keep paths short: `sun_path` is 108 bytes on Linux and 104 on macOS **[recalled: S12, S39]**. Use an advisory lock file (`std::fs::File::try_lock`, stable since Rust 1.89 **[recalled: S40]**) to detect a live kernel before unlinking a stale socket.
- Windows: create the pipe with `FILE_FLAG_FIRST_PIPE_INSTANCE` (fail if someone squatted the name), `PIPE_REJECT_REMOTE_CLIENTS`, and a DACL granting only the current user SID **[recalled: S14]**; tokio's `ServerOptions` exposes `first_pipe_instance` and `reject_remote_clients` **[recalled: S11]**, the DACL needs FFI. Use a per-user, per-instance random suffix in the pipe name.
- **Clients must authenticate the kernel too.** Node cannot call `GetNamedPipeServerProcessId` or read peer credentials without a native addon. A mutual challenge-response in the first frames works everywhere with `node:crypto`: the kernel writes a random secret into a `0600` discovery file in its private directory (Windows: user-only ACL); both sides prove knowledge with HMAC over fresh nonces and bind the result to the session. The same `hello` messages later carry Ed25519 node signatures for kernel-to-kernel links.

### 2.3 Fitting a network transport behind the same trait

Proposed layering (names illustrative, for the transport ADR):

```
Transport (listen/dial)  ->  Connection: AsyncRead + AsyncWrite + PeerInfo
PeerInfo { transport: Local | Network, os_peer: Option<{uid|sid, pid}>, remote_key: Option<NodePublicKey>, addr }
Framing (length-prefixed, size-limited)  ->  Handshake (hello/version/auth)  ->  AuthenticatedPeer  ->  Router/Core
```

The core only ever sees an `AuthenticatedPeer` with a principal; it never inspects sockets. Local and network transports differ only in how `PeerInfo` is filled and which handshake proofs are mandatory.

Candidates for the later kernel-to-kernel transport **[recalled: S17]**:

| Option | Pros | Cons |
|--------|------|------|
| Noise (`snow`, e.g. `Noise_XX`/`Noise_IK` with static X25519 keys) | Small, no PKI, keys are identities (WireGuard/libp2p style); pure-Rust crypto backends exist. | We define framing/rekeying/session resumption ourselves; needs careful review. |
| Mutual TLS 1.3 with pinned self-signed keys (`rustls`) | Battle-tested; standard tooling. | Certificate plumbing for what is really key pinning; rustls' default crypto provider (`aws-lc-rs`) is a C/asm build, `ring` too. |
| QUIC (`quinn`, over rustls) | Multiplexed streams, no head-of-line blocking, connection migration for laptops changing networks. | UDP may be blocked; larger dependency; same crypto-provider build issue. |
| Overlay with NAT traversal (e.g. iroh: QUIC dialled by public key, relay fallback) | Device-to-device across NATs out of the box. | Relies on relay servers (a network service → human approval); younger API. |

**Recommendation:** do not choose now. Fix the invariants instead: (1) each kernel has an Ed25519 node key generated at first start and stored `0600`; (2) principals are addressed as `member@team` scoped by node, never by OS handles; (3) the TS plugin only ever talks local IPC to its own kernel, and kernels talk to kernels (homeserver/leaf-node model, §8). This keeps network crypto out of the TypeScript side.

---

## 3. Wire format and schema

### 3.1 Requirements

TS interop without a native build step; schema-first so Rust and TS cannot diverge; explicit version negotiation; size limits enforceable *before* allocation; human-readable conformance vectors; a canonical form if records are later signed.

### 3.2 Options

| Option | TS support (no native build) | Rust | Schema / codegen | Pros | Cons |
|--------|-------------------------------|------|------------------|------|------|
| **A. Length-prefixed JSON** (u32 big-endian length + UTF-8 JSON) | `JSON.parse` built in; validation with zod (already a dependency of the plugin **[verified: package.json, server imports]**) | `serde_json` | JSON Schema 2020-12 **[recalled: S18]**; TS types via dev-time codegen; Rust types hand-written and tested against the schema | Debuggable; vectors are plain files; matches MCP/ACP/LSP habits; no new runtime packages. | Verbose; binary data needs base64; JSON number/duplicate-key ambiguity unless profiled. |
| B. Newline-delimited JSON (MCP stdio, ACP style **[sourced: S22, S36]**) | built in | `serde_json` | same as A | Simplest framing. | Cannot reject an oversize message before reading it; a bounded line reader is still needed. |
| C. CBOR + CDDL (RFC 8949/8610) | pure-JS packages (e.g. `cbor-x`) — a new npm dependency | `ciborium`/`minicbor` | CDDL tooling for TS codegen is thin | Compact, binary-safe, deterministic encoding defined (RFC 8949 §4.2) — good for signed tokens. | Opaque on the wire; new package on both sides. |
| D. Protobuf | `@bufbuild/protobuf` (pure JS runtime; codegen is dev-time) **[recalled: S20]** | `prost` | `.proto` + generated code committed | Strong evolution rules (field numbers), unknown-field preservation. | `protoc`/`buf` dev tooling; serialization is explicitly not canonical **[recalled: S20]**; generated code churn. |
| E. Cap'n Proto | TS implementations historically weakly maintained **[recalled: S21]** | `capnp` | `capnp` compiler is a C++ binary | Zero-copy; object-capability RPC fits delegation. | Weakest TS story; heavy RPC model. Reject. |

**Recommendation: A**, with these profile rules for the protocol spec:

- Frame: 4-byte unsigned big-endian length, then exactly that many bytes of UTF-8 JSON. Default maximum frame 1 MiB, configurable *downwards*; reject and close on a larger length before allocating. Current `team_send_message` limits body to 65,536 and summary to 160 **JS UTF-16 code units [verified: server/team-messenger.ts]**; the spec must define limits in UTF-8 bytes (or Unicode scalar values) because JS `.length` and Rust `str::len()` disagree, and vectors must include astral-plane and multi-byte cases.
- I-JSON (RFC 7493) profile: valid UTF-8, no duplicate member names (reject), integers within ±2^53−1, no lone surrogates **[recalled: S18]**. Nesting depth limit (e.g. 32). IDs as strings, not numbers.
- Envelope: JSON-RPC 2.0 shape (`jsonrpc`, `id`, `method`, `params` / `result` / `error`) for requests, responses and notifications **[recalled: S18]**; kernel-specific error codes in a reserved range.
- Unknown fields: ignored inside extensible objects, rejected for unknown `method`s; a `critical` extension list (JOSE `crit` style) lets a sender require understanding.
- If signatures arrive (multi-device), sign either a JCS (RFC 8785) canonicalisation or switch only the signed artefacts (tokens) to deterministic CBOR; keep the transport JSON.
- Conformance vectors under `kernel/protocol/vectors/`: `{ name, direction, bytes_hex | json, expect: ok | error_code }`, consumed by both `cargo test` and `vitest`. Divergence is caught by shared vectors, not by trusting codegen.

### 3.3 Version negotiation

- First frame from the client: `hello { protocol: { name: "swarm-kernel", versions: ["1.0", ...] }, client: {...}, features: [...], auth: {...} }`. The kernel answers with the chosen version and its features, or an error that **lists supported versions** — the same idea MCP's 2026-07-28 revision adopted (`UnsupportedProtocolVersionError` with the supported list, error code −32022) **[sourced: S22]**. MCP moved to per-request version declaration because of stateless HTTP; our connections are stateful, so per-connection negotiation is sufficient and simpler.
- Major = breaking (new negotiation value); minor = additive. A kernel supports at least the previous major during a migration window. The plugin refuses an incompatible kernel and stays on the Paseo path.

---

## 4. Credentials and delegation

### 4.1 Requirement

Delegation may only narrow permissions (ADR 261203-053435 T2: a child's grants ⊆ parent's effective grants ∩ team ceiling ∩ host ceiling **[verified: ADR text]**), and later another node must be able to verify a credential without asking the issuer, where possible.

### 4.2 Options

| Option | Verification by other nodes | Attenuation | Revocation | Maturity / footprint |
|--------|------------------------------|-------------|------------|----------------------|
| **A. Kernel-held ACL + opaque session tokens** | No: other nodes must ask the authority or trust a replicated ACL. | Computed by the kernel at grant time (we already have the T1 vocabulary). | Immediate. | No new crypto; smallest. |
| B. Biscuit (Ed25519/P-256 signed blocks, Datalog checks, offline attenuation, third-party blocks, revocation IDs) | Yes, with the root public key. | Holder appends restricting blocks offline. | Revocation IDs + short expiry; needs a revocation list. | Eclipse Foundation incubating project, Apache-2.0; `biscuit-auth` 6.0.0 released June 2025 **[sourced: S23]**; JS via WebAssembly (no native build, but a sizeable wasm package) **[recalled]**. Specification with sample test vectors **[recalled]**. |
| C. Macaroons (HMAC caveat chains, third-party discharge) | No: verification needs the root secret. | Yes (caveats). | Via caveats/expiry. | Cheap, but ecosystem largely dormant **[recalled: S24]**; shared-secret model fits single-issuer only. |
| D. UCAN | Yes (DID keys). | Yes (delegation chains). | Revocation spec "recommended". | 1.0 still at release candidate (1.0.0-rc.1) **[sourced: S25]**; DID/IPLD dependency stack. Watch only. |
| E. Home-grown signed delegation certificates (Ed25519 over canonical bytes, NATS-JWT-like chain) | Yes. | Our subset rule. | Expiry + lists. | Small, but we own a crypto protocol design. |

**Recommendation:**

- **Now (single device): A**, exposed through an interface that already looks like capability evaluation: `authorize(principal, action, resource, context) -> Decision` with T1 capability classes and scopes, and a request credential type `Credential = LocalSession(token) | Delegated(bytes)` where `Delegated` is reserved and rejected in v1. Session tokens: 256-bit random, shown once to the session driver, stored only as a hash, bound to `{team, member, session, node, expiry}`.
- **Reserve:** an Ed25519 node key (shared with §2.3) so the kernel can later issue signed attestations.
- **Multi-device ADR:** evaluate B (Biscuit) first, E second. Biscuit expresses "only narrows" natively and is verifiable offline; the price is a Datalog policy language and a wasm package on the TS side (only if TS ever needs to verify, which the kernel-to-kernel model avoids). Reject C for cross-node use; revisit D after 1.0 final.

---

## 5. Durable ledger and outbox

### 5.1 Current state **[verified: code]**

- `server/team-messenger.ts` appends each message to `feed.jsonl` with `appendFile` (mode `0600`) and no `fsync`; delivery status is a later pending/terminal marker record. A crash can leave a torn last line or lose recent appends.
- `server/provider-queue.ts` stores the outbox as one JSON array rewritten on every change through `writeProjectFile`, and statuses `queued | sending | delivered | expired | uncertain`.
- Ledger and outbox are separate files, so a crash between the two writes can desynchronise them.

### 5.2 Options

| Option | Crash safety | Single writer | Queries | Build / licence | Notes |
|--------|--------------|---------------|---------|-----------------|-------|
| **A. SQLite via `rusqlite` (`bundled`)** | ACID; WAL mode with `synchronous=FULL` is durable across power loss; `NORMAL` can lose the last commits on power loss **[recalled: S27]**. On macOS set `PRAGMA fullfsync=ON` (off by default) **[recalled: S27]**. | One writer at a time, concurrent readers in WAL; we run all writes on one dedicated blocking thread. | SQL indexes (by thread, member, status, seq). | Compiles SQLite's C source (native C build step in the kernel build, not at plugin install); SQLite is public domain; `rusqlite` MIT **[recalled: S27]**. Current `rusqlite` 0.40.x/0.43 **[sourced: conflicting]**. | Inspectable with `sqlite3`. Not safe on network filesystems **[recalled: S27]** → keep the database in the kernel's local state directory, never in a synced/shared Project folder. |
| B. `redb` | ACID, copy-on-write B-trees, fsync on commit (default durability) **[recalled: S28]**. | Single writer, MVCC readers. | Key-value only; we maintain indexes. | Pure Rust, MIT/Apache-2.0; file format stable since 1.0 (2023); current major 5.x **[sourced: S28]** — majors move quickly. | Trivial cross-compilation; no external inspection tool (we would ship a `dump` command). |
| C. Own append-only segmented log + fsync | Ours to prove: length + CRC32C + seq per record, truncate a torn tail on recovery, fsync file and directory on segment creation. Rust's `File::sync_all` uses `F_FULLFSYNC` on macOS **[sourced: S29]**. | Ours (lock file). | Rebuilt in-memory indexes or snapshots. | No deps. | Closest to `feed.jsonl`; highest correctness burden (needs fault-injection tests). |
| D. Other embedded KV (`fjall` LSM, `sled`) | — | — | — | Pure Rust | `sled` has been pre-1.0 for years **[recalled]**; `fjall` younger. Not recommended. |

**Recommendation: A**, behind `LedgerStore` and `OutboxStore` traits:

- Schema shape: append-only `events(seq INTEGER PRIMARY KEY, origin_node, origin_seq, kind, payload_json, created_at)` plus derived `deliveries(delivery_id PRIMARY KEY, state, attempts, next_attempt_at, expires_at, ...)` updated in the **same transaction** as the event that caused the change (transactional outbox **[recalled: S30]**). Delivery is at-least-once with an idempotency key (`deliveryId`), like JetStream's dedupe window **[recalled: S26]**.
- Reserve `origin_node`/`origin_seq` now: with multiple devices there is no single global sequence; per-node sequences plus causal references (Matrix-style) avoid a later schema break.
- One kernel per state directory, enforced by an exclusive lock file; the database file and WAL created `0600` in a `0700` directory.
- Migration of `feed.jsonl`: the kernel becomes its only writer and keeps writing a `feed.jsonl` projection (one line per committed event, after commit) so existing readers keep working; later the plugin reads through the kernel API and the projection can stop. Import of existing `feed.jsonl` must tolerate a torn last line.
- **Fallback B** if the human rejects the bundled C build (it also makes the "Checked" level in §1.3 work for every target without a C cross compiler). The traits keep the choice reversible.

---

## 6. Async runtime, dependency footprint, licences, `unsafe`

### 6.1 Options

| Option | Pros | Cons |
|--------|------|------|
| **A. `tokio`** (MIT) with minimal features (`rt`, `net`, `io-util`, `time`, `sync`, `signal`, `macros`) | UDS with `peer_cred`, Windows named pipes with `first_pipe_instance`/`reject_remote_clients` **[recalled: S11]**; timeouts and cancellation primitives; LTS minor lines with ≥1 year of backports (1.51.x until March 2027 per snapshots; latest 1.54.0, MSRV 1.85 **[sourced: S11, conflicting snapshots]**); what `quinn`/`rustls` integrate with. | Larger than minimal runtimes; `unsafe` internally (as any runtime/mio). |
| B. `smol`/`async-io` family (Apache-2.0/MIT) | Small, readable. | Windows named pipes not first-class **[recalled]**; smaller ecosystem for later network transports. |
| C. Threads + `std` blocking I/O | Fewest dependencies; easy to reason about. | No named pipes in `std` on Windows (FFI anyway); per-connection threads; cancellation and timeouts are awkward; future QUIC/TLS stacks are async. |
| D. Completion-based runtimes (`compio`, `monoio`) | io_uring/IOCP performance. | Young; performance is not our bottleneck. Reject. |

**Recommendation: A**, pinned to a tokio LTS line at adoption time (re-check the README's LTS list then). SQLite work runs on a dedicated thread (`spawn_blocking` or an owned thread with a channel) so the executor never blocks.

### 6.2 Footprint and safety policy (proposal for `kernel/AGENTS.md`)

- `#![forbid(unsafe_code)]` in every kernel crate except one `platform` crate that wraps Windows pipe ACL/peer-SID FFI (`windows-sys`) with each `unsafe` block justified to the Lead. Dependencies with internal `unsafe` (tokio, rusqlite FFI) are accepted per crate approval.
- `default-features = false` everywhere; review `cargo tree -e features` in each dependency approval.
- Tools (not dependencies): `cargo-deny` (licences, bans, advisories, sources) and RustSec advisories **[recalled: S38]**; consider `cargo-vet` later. Cargo 1.100's dependency cooldown for new versions **[sourced: S5]**.
- Licence allowlist proposal: MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, Zlib, Unicode-3.0, public domain (SQLite). Deny GPL/AGPL/SSPL. **The repository has no licence file [verified]**; the human should choose one, because it determines what we can link and what notices release binaries must carry.
- Distributed binaries must ship third-party licence notices (e.g. generated by `cargo-about`, a tool) **[assumed]**.

---

## 7. Distributing the binary

### 7.1 Constraints **[verified: paseo-plugin.json, AGENTS.md]**

Git installs run only `npm ci --omit=dev --ignore-scripts`. No postinstall scripts, no compilers on users' machines, and the Paseo native path stays the default until the human approves a switch. The kernel is therefore opt-in for a long time.

### 7.2 Options

| Option | How | Pros | Cons |
|--------|-----|------|------|
| **A. User-installed binary** | User builds (`cargo install --locked --path kernel/...`) or downloads a release asset manually; plugin finds it via a configured path or the kernel's discovery file and checks the version in `hello`. | No install-time network or scripts; honest opt-in; works now. | Friction; users must update it themselves (the handshake must refuse mismatches). |
| **B. Release assets + pinned checksums, fetched on explicit user action** | Release workflow builds per-target archives; the plugin source contains `kernel-release.json` (version → target → URL → SHA-256). A UI action downloads, verifies the SHA-256 (trust root = the Git-installed plugin source itself), stores it in the daemon-home plugin data directory `0700`. Optional provenance via GitHub artifact attestations, verifiable with `gh attestation verify` / `gh release verify-asset` **[sourced: S32]**. | One click; tamper-evident; versions locked to the plugin tag. | Runtime network fetch (human approval); needs a release pipeline (CI) to be trustworthy; per-platform signing questions below. |
| C. Optional per-platform npm packages (esbuild model) | `optionalDependencies` on `@scope/kernel-<os>-<cpu>` packages with `os`/`cpu` fields; npm installs only the matching one and needs no scripts **[sourced: S31]**. | Works with `npm ci --ignore-scripts`; offline from the npm cache. | Requires publishing to npm (account, a new external service); lockfiles generated on one platform have historically missed other platforms' optional packages **[recalled: S31]**; adds packages to the plugin's dependency tree. |
| D. Binaries committed to Git (or LFS) | — | Immediate. | Repository bloat on every release; unreviewable diffs; LFS may not be fetched by Git installs. Reject. |
| E. Build at install (`cargo build` in the manifest) | — | No binaries to host. | Rust toolchain on every user machine; long builds; a native build step. Reject (keep as the developer path). |

Platform notes **[assumed, verify when scheduled]**: Apple Silicon requires every executable to be code-signed; the linker applies an ad-hoc signature automatically. Gatekeeper quarantine is applied when a downloading app sets the quarantine attribute (browsers do; a Node `fetch` writing a file does not), so B avoids quarantine prompts, but notarization would need an Apple Developer account. Windows SmartScreen keys off Mark-of-the-Web similarly. Linux assets should be musl-static to avoid the glibc floor (this host's glibc is 2.36).

**Recommendation:** A for the opt-in phase; B once a CI release workflow is approved; C only if the human wants npm publishing. Whatever the channel, the kernel/plugin compatibility check is the protocol `hello`, not file names.

---

## 8. Prior art

| System | What it is | What to borrow | What to avoid |
|--------|------------|----------------|---------------|
| NATS | Subject-based messaging; JetStream adds persistence and at-least-once delivery | Decentralised auth: operator → account → user JWTs signed with Ed25519 NKeys; the server verifies the chain and never stores user secrets **[sourced: S26]** — the model for offline-verifiable, narrowing delegation. Leaf nodes join a local server to a remote cluster — the model for kernel-to-kernel federation. Message-ID dedupe window for idempotent publish. | Subject wildcards as an authorization language are easy to over-grant. |
| D-Bus | Local message bus daemon | Broker enforces policy at the bus; local transport authenticated with peer credentials (SASL `EXTERNAL`); unique connection names vs well-known names **[recalled: S33]** — maps to session ID vs member ID. | XML policy files are notoriously hard to audit; keep our policy as typed grants. |
| Erlang distribution | Location-transparent processes across nodes | PIDs embed the node, so addressing does not change when a process is remote; monitors/links propagate failure **[recalled: S34]** — reserve node-qualified addresses and liveness signals. | Shared "magic cookie" authentication grants full node access to anyone with the cookie; unbounded mailboxes. |
| Matrix | Federated messaging over per-server homeservers | Events signed by the origin server's key; per-room DAG instead of a global order **[recalled: S35]** — per-node sequences and causal references in our ledger. | Full state resolution is far more than we need. |
| MCP | JSON-RPC 2.0 protocol between LLM apps and tool servers | Version negotiation with an explicit "unsupported version + supported list" error; stdio transport is newline-delimited JSON-RPC **[sourced: S22]**. | Per-request versioning exists for stateless HTTP; unnecessary for our stateful connections. |
| ACP (Agent Client Protocol) | JSON-RPC 2.0 between editors and coding agents, usually over stdio | Schema-first: a published JSON Schema with TypeScript and Rust SDKs **[sourced: S36]** — the same Rust/TS divergence problem we have. | — |
| A2A (Agent2Agent) | HTTP protocol between agents across organisations (Linux Foundation; v1.0 in 2026 **[sourced: S37]**) | Explicit task lifecycle: submitted, working, input-required, auth-required, completed, failed, canceled, rejected **[sourced: S37, partially]** — a reference vocabulary for our delivery/task state machine; a possible future bridge. | Discovery via public Agent Cards is out of scope for a private swarm. |
| LSP | JSON-RPC 2.0 over a byte stream | `Content-Length` header framing lets readers size-check before parsing **[recalled: S18]** — same reason for our length prefix. | — |
| Transactional outbox pattern | Write the business change and the outgoing message in one transaction | Exactly our ledger + delivery-state coupling **[recalled: S30]**. | — |

---

## 9. Questions only the human can answer

1. **Toolchain install:** approve installing Rust via rustup on this host (user-level `~/.rustup`, `~/.cargo`), pinned to the newest stable at approval (1.100.0 today), with `rustfmt` and `clippy`? Approve adding cross `rust-std` targets for `cargo check`? If the 16 KiB page kernel breaks `rustc`, is switching the Pi to a 4 KiB-page kernel (reboot of the agent host) acceptable, or should kernel builds happen elsewhere?
2. **Build resources:** OK to cap kernel builds at 2 parallel jobs, and/or enlarge swap? (Swap is 199 MiB and full today.)
3. **Platform claims:** which targets must the first release support? Is "macOS x86_64 best-effort" acceptable given upstream Tier 2?
4. **CI:** may we propose a GitHub Actions workflow on the public repository (free standard runners including Linux/Windows arm64 and macOS arm64) as the evidence source for macOS/Windows? Or will you run scripted checks on your own machines?
5. **Native C build in the kernel:** acceptable to compile bundled SQLite (C) as part of the kernel build (not at plugin install), or prefer pure-Rust storage (`redb`)?
6. **Distribution:** start with a user-installed opt-in binary? Later: runtime download of pinned release assets (a network fetch), npm platform packages (npm publishing), or both? Any appetite for paid code signing (Apple Developer ID/notarization, Windows Authenticode)?
7. **Licence:** the repository has no licence file. Which licence should the plugin and kernel carry? It determines acceptable dependency licences and the notices release binaries must include.
8. **Future multi-device networking (no action now):** would a relay/rendezvous service ever be acceptable, or must devices connect directly (LAN, VPN such as an overlay network, SSH tunnel)?

## 10. Notes for the Lead and peers (not human decisions)

- Identity model (Lead, verifier): peer credentials = same-user gate; agent identity = kernel-issued session credentials handed out by an attesting session driver; state the same-OS-user boundary in the threat model.
- `integration-dev`: please confirm the Paseo plugin server runtime exposes `node:net` (Unix sockets and Windows pipes) and `node:crypto`; this survey assumes it does because the server already uses `node:fs/promises`.
- `verifier`: conformance vectors should include frame-length boundary cases (0, max, max+1, truncated header), duplicate JSON keys, lone surrogates, UTF-16 vs UTF-8 length edge cases, and version-negotiation failures.
- Crate approvals to request later (each with maintenance and licence details at the time): `tokio`, `serde`/`serde_json`, `rusqlite` (or `redb`), `windows-sys`, an Ed25519 crate (`ed25519-dalek`), a CSPRNG source (`getrandom`), `thiserror`. Nothing else is needed for the first single-device milestone **[assumed]**.

---

## Sources

"checked" = consulted during this survey on 2026-12-08; "recalled" = cited from prior knowledge, re-check before relying on it.

- S1 Rust Platform Support — https://doc.rust-lang.org/rustc/platform-support.html (checked)
- S2 Demoting x86_64-apple-darwin to Tier 2 with host tools — https://blog.rust-lang.org/2025/08/19/demoting-x86-64-apple-darwin-to-tier-2-with-host-tools (checked)
- S3 Announcing Rust 1.91.0 (aarch64-pc-windows-msvc Tier 1) — https://blog.rust-lang.org/2025/10/30/Rust-1.91.0/ (checked)
- S4 RFC 3817 — https://rust-lang.github.io/rfcs/3817-promote-aarch64-pc-windows-msvc-to-tier-1.html (checked)
- S5 Rust 1.100 release coverage — https://phoronix.com/news/Rust-1.100-Released ; https://infoq.com/news/2026/11/rust-1-100-never-types ; release index https://blog.rust-lang.org/releases (checked; the official 1.100.0 post itself was not retrieved)
- S6 rustup toolchain overrides / `rust-toolchain.toml` — https://rust-lang.github.io/rustup/overrides.html (recalled)
- S7 Cargo `rust-version` — https://doc.rust-lang.org/cargo/reference/rust-version.html (recalled)
- S8 GitHub-hosted runners — https://docs.github.com/en/actions/reference/runners/github-hosted-runners ; arm64 runners GA for public repos — https://github.blog/changelog/2025-08-07-arm64-hosted-runners-for-public-repositories-are-now-generally-available/ (checked)
- S9 cargo-zigbuild — https://github.com/rust-cross/cargo-zigbuild ; cargo-xwin — https://github.com/rust-cross/cargo-xwin (recalled)
- S11 tokio — https://docs.rs/tokio/latest/tokio/net/struct.UnixStream.html#method.peer_cred ; https://docs.rs/tokio/latest/tokio/net/windows/named_pipe/struct.ServerOptions.html ; LTS list https://github.com/tokio-rs/tokio#lts-releases ; version snapshots https://docs.rs/crate/tokio/latest , https://newreleases.io/project/github/tokio-rs/tokio/release/tokio-1.54.0 (version/LTS checked, snapshots conflict; API pages recalled)
- S12 unix(7), `SO_PEERCRED`, `sun_path` — https://man7.org/linux/man-pages/man7/unix.7.html (recalled)
- S13 getpeereid(3) — https://man.freebsd.org/cgi/man.cgi?query=getpeereid (recalled)
- S14 Windows named pipes: `GetNamedPipeClientProcessId` — https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getnamedpipeclientprocessid ; `CreateNamedPipe` flags — https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createnamedpipea ; Named pipe security — https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights (recalled)
- S15 AF_UNIX comes to Windows — https://devblogs.microsoft.com/commandline/af_unix-comes-to-windows/ (recalled)
- S16 Node.js `net`, IPC paths — https://nodejs.org/api/net.html#identifying-paths-for-ipc-connections (recalled)
- S17 rustls https://github.com/rustls/rustls ; quinn https://github.com/quinn-rs/quinn ; snow https://github.com/mcginty/snow ; Noise Protocol Framework https://noiseprotocol.org/noise.html ; iroh https://www.iroh.computer/docs (recalled)
- S18 JSON-RPC 2.0 https://www.jsonrpc.org/specification ; I-JSON RFC 7493 https://www.rfc-editor.org/rfc/rfc7493 ; JCS RFC 8785 https://www.rfc-editor.org/rfc/rfc8785 ; JSON Schema https://json-schema.org/specification ; LSP base protocol https://microsoft.github.io/language-server-protocol/specifications/lsp/3.17/specification/#baseProtocol (recalled)
- S19 CBOR RFC 8949 https://www.rfc-editor.org/rfc/rfc8949 ; CDDL RFC 8610 https://www.rfc-editor.org/rfc/rfc8610 (recalled)
- S20 Protobuf-ES https://github.com/bufbuild/protobuf-es ; prost https://github.com/tokio-rs/prost ; "Proto serialization is not canonical" https://protobuf.dev/programming-guides/serialization-not-canonical/ (recalled)
- S21 Cap'n Proto and other-language implementations — https://capnproto.org/otherlang.html (recalled)
- S22 MCP versioning (2026-07-28) — https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning ; lifecycle — https://modelcontextprotocol.io/specification/2026-07-28/basic/lifecycle ; versioning overview — https://modelcontextprotocol.io/docs/learn/versioning (checked)
- S23 Eclipse Biscuit — https://projects.eclipse.org/projects/technology.biscuit/governance ; https://github.com/eclipse-biscuit/biscuit ; https://github.com/eclipse-biscuit/biscuit-rust (checked)
- S24 Macaroons (Birgisson et al., NDSS 2014) — https://research.google/pubs/macaroons-cookies-with-contextual-caveats-for-decentralized-authorization-in-the-cloud/ (recalled)
- S25 UCAN specification — https://github.com/ucan-wg/spec (checked)
- S26 NATS decentralized auth — https://docs.nats.io/learn/security/decentralized-auth (checked); JetStream dedupe and leaf nodes — https://docs.nats.io/running-a-nats-service/configuration/leafnodes (recalled)
- S27 SQLite WAL https://www.sqlite.org/wal.html ; PRAGMA synchronous / fullfsync https://www.sqlite.org/pragma.html ; SQLite over a network https://www.sqlite.org/useovernet.html ; copyright https://www.sqlite.org/copyright.html ; rusqlite https://github.com/rusqlite/rusqlite , https://docs.rs/crate/rusqlite/latest (rusqlite version checked, conflicting; SQLite pages recalled)
- S28 redb — https://github.com/cberner/redb ; https://docs.rs/crate/redb/5.0.0 (checked)
- S29 Rust `sync_all` uses `F_FULLFSYNC` on macOS — https://github.com/rust-lang/rust/pull/60121 ; https://github.com/rust-lang/miri/issues/1418 (checked via secondary pages)
- S30 Transactional outbox — https://microservices.io/patterns/data/transactional-outbox.html (recalled)
- S31 esbuild optional platform packages — https://github.com/evanw/esbuild/issues/789 (checked); npm optional-dependency lockfile issue — https://github.com/npm/cli/issues/4828 (recalled)
- S32 GitHub artifact attestations — https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations ; https://cli.github.com/manual/gh_release_verify-asset (checked)
- S33 D-Bus specification, auth mechanisms — https://dbus.freedesktop.org/doc/dbus-specification.html#auth-mechanisms ; dbus-daemon policy — https://dbus.freedesktop.org/doc/dbus-daemon.1.html (recalled)
- S34 Erlang distributed systems — https://www.erlang.org/doc/system/distributed.html (recalled)
- S35 Matrix server-server API — https://spec.matrix.org/latest/server-server-api/ (recalled)
- S36 Agent Client Protocol — https://agentclientprotocol.com ; Rust SDK https://docs.rs/crate/agent-client-protocol/latest (checked via SDK pages; the spec site itself was not retrieved)
- S37 A2A — https://www.linuxfoundation.org/press/linux-foundation-launches-the-agent2agent-protocol-project-to-enable-secure-intelligent-communication-between-ai-agents ; https://aaif.io/blog/a2a-v1-0-a-builder-s-guide-part-1-discovery-tasks-and-clients ; https://github.com/a2aproject (checked; full state enum not confirmed)
- S38 cargo-deny https://github.com/EmbarkStudios/cargo-deny ; RustSec https://rustsec.org ; cargo-vet https://mozilla.github.io/cargo-vet/ (recalled)
- S39 macOS `sun_path` limit (104 bytes, `<sys/un.h>`) (recalled)
- S40 Rust 1.89.0 (`File::lock`) — https://blog.rust-lang.org/2025/08/07/Rust-1.89.0/ (recalled)
- S41 Rust 1.84.0 (MSRV-aware resolver) — https://blog.rust-lang.org/2025/01/09/Rust-1.84.0/ (recalled)
- S42 Rust 1.85.0 (edition 2024) — https://blog.rust-lang.org/2025/02/20/Rust-1.85.0/ (recalled)
- S43 jemalloc on 16 KiB page kernels — https://github.com/BurntSushi/ripgrep/issues/2180 ; https://issues.guix.gnu.org/61461 (checked)
