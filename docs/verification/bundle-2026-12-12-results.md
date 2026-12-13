# Bundle gate results — 2026-12-12

Status: **Passed** (verifier report #2818). Base `c3aabfa`, merged in ten commits
(`3182df0`, `67652ca`, `30d3b20`, `3069738`, `08bf733`, `9952002`, `c5a6349`,
`684ad3d`, `97709a0`, `255ae31`). Verified tree **`273bd2813141835260884c24639a097e662d69cb`**
(62 changed files); pinned kernel **`1c8cb843cb025571387a4163877ccc1330cb5d74ef10e2dd323691e4fb2d92c5`**.

This page records what was run. Plans: `P3-27` (rulings in
`phase3-transition-control.md`), `P3-21-plan.md`, `P3-28` (in `P3-20-plan.md`),
`P3-20-plan.md`, `P3-20b-plan.md`.

## Inputs

| Part | Patch | SHA-256 |
| --- | --- | --- |
| P3-27 | `/tmp/p327-final.patch` | `48d6cbef…` |
| P3-21 | `/tmp/p321.patch` | `a6cc29ea…` |
| P3-28 | `/tmp/p328.patch` | `11914f64…` |
| P3-20 | `/tmp/p320.patch` | `e09740f4…` |
| P3-20t | `/tmp/p320t.patch` | `efd88afd…` |
| vectors | `p3-21-vectors.patch` | `72d9fd2e…` |
| P3-21a | `p3-21a.patch` | `f58c976a…` |
| P3-26a | `p3-26a.patch` | `4e5a2781…` |
| wire types | `p3-20-21-ts-final.patch` | `89ac5063…` |

## Layers: own tests, then that layer's mutations

| Layer | Tree | Own tests | Mutations |
| --- | --- | --- | --- |
| P3-27 | `c3aabfa`+27 | termination+switch **89/0** | `skip_old`, `gate`, `retry`, `lineage` caught; `unknown` **equivalent** |
| P3-21 | +21 | lifecycle **24/0**, shadow **166/0**, vectors **2/0** | `propose_shadow`, `refuse`, `supersede`, `rate`, `incomplete`, `room` all caught |
| P3-28 | +28 | clock-step-back **2/0** (`last_transition_ignores_a_clock_step_back`, memory and sqlite) | `sql`, `mem` caught |
| P3-20 | +20+vectors | adopt **18/0**, cli **4/0**, e2e **14/1**, vectors **2/0** (195 vectors: 170 passed, 25 client-only deferred) | `held`, `epoch`, `last_handback` caught; `store_scope` survived, closed by P3-20t |
| P3-20t | +P3-20t | adopt **20/0** (memory and sqlite), testkit `fmt` and `clippy -D warnings` clean | six variants of the store scope check caught (three SQLite, three memory), 19/1 each |
| plugin | base+all | typecheck 0, focused **1083/0**, real kernel **14/0**, npm **2601/0**, kernel-client **365/6** | `p21a_limit`, `p21a_drop`, `p26a_any`, `p26a_retention` caught |

`27_unknown` is an **equivalent mutant**, not a gap: each hand-back turns every
`dispatching` intent into `uncertain` with `outcome_unknown: true`
(`downgrade.rs`), and a `native` Swarm leases no intents, so no intent is
`dispatching` when a later commit ends the old ones. The line is defence in
depth (Lead ruling #2787).

`20_store_scope` was a survivor of the first pass; P3-20t closed it. The check
matters because a `principal` command runs in another process without the
instance lock.

## Top gate

`c3aabfa`+27/21/28/20+vectors, warm target, production sources identical to the
verified tree: `cargo fmt --all --check`, `clippy --workspace --all-targets
--locked -- -D warnings`, workspace **622 passed / 0 failed / 2 ignored**,
`scripts/check-release-hygiene.sh`, clippy for seven targets (`x86_64` and
`aarch64` gnu/musl, both Apple targets, both Windows targets; core+proto and
server), release build. Binary SHA-256 **`1c8cb843…`**, identical in three
independent builds.

## Plugin gate on the final tree

12 hashes after P3-21a/P3-26a, the same after the wire-types patch,
`git write-tree` **`273bd281…`** (62 files), `tsc --noEmit` 0, focused
`tests/primary tests/kernel-client tests/shadow tests/steward.test.ts
tests/task-037-spawn.test.ts` **1083/0**, three real-kernel files **14/0**
against `1c8cb843…`, `npm test` **2601/0**, `tests/kernel-client` **365/6**.

## Defects found in this cycle

1. **Vectors (my own, fixed).** The first patch (`1a70e945…`) missed
   `driver.attach`, so `member.spawn` answered `conflict`/`not_attached`, and it
   re-sent the same `session_bound` fact in every Shadow submit, which came back
   as `duplicate`. Fixed in `72d9fd2e…`; both stores pass.
2. **P3-20t (fixed).** An unused `OperatorStore` import failed
   `clippy -D warnings`; fixed in `efd88afd…`; re-verified.
3. **e2e test race (known, P3-32).** `serve()` in
   `crates/kernel/tests/e2e.rs` reads the previous instance ID after spawning;
   a fast discovery write is taken for the old one and the 20-second wait
   expires (`kernel did not start`). Reproduced in 2 of 8 suite runs under load,
   including `rotation_and_revocation_end_live_connections`. It is a defect in
   the test harness, not in the kernel.

## Limits

- Runtime evidence is aarch64-unknown-linux-gnu only; other targets are
  clippy-level.
- P3-20t changes the principal before `switch`; it does not run two processes
  against one database at the same moment.
- Paseo stays the default and activation is off; every existing Swarm behaves as
  before.
