# P2-4 verification plan — plugin-side shadow implementation

Derived from `kernel/docs/phase2-shadow-design.md` (P2-1, committed `7a0ce20`), the
human decisions recorded in `d7a331a` — ADR 261208-201500 “第二阶段的 Operator 证明”
and ADR 261208-034153 §2a “shadow 证据规则” — SPEC 0.2 §13, `kernel/protocol/stage-flow.md`
and the P2-2 vectors. Written before the P2-4 slices exist. The kernel-side protocol
vectors are the verifier's P2-3 tranche (`kernel/protocol/vectors/shadow/`, 13 vectors, plus
the four 0.1↔0.2 handshake vectors); kernel-dev codes against them, integration-dev codes
the plugin against the design. This plan covers the plugin (P2-4), not the kernel adapter.

## 1. Scope and target

The plugin-side shadow path: the protected control store and mode, the per-action
Operator approval gate, Operator/Observer credentials, kernel lifecycle, enrolment,
bounded observation capture and submission, the approved Apply baseline, the scoped
diagnostics view, the evidence labels, and the documentation limits. Paseo and the native
plugin remain the decider and deliverer in `off` and `shadow`.

**Off-mode guard invariant (Lead review #457, accepted exception #456/#471/#475).** The
descriptor guard is **inert before any provisioning**: at plugin start with no marker,
`createProtectedPaths` installs no policy, and every `server/guarded-files.ts` export calls
exactly the plain `node:fs/promises` function for that operation — no directory open, no
`realpath` of `/proc/self/fd`, no "parent changed" check, no `O_NOFOLLOW` switch. During an
**explicit initialization** the guard arms before creating the private control/kernel
directories and before the marker is published, so the new control directory is protected;
the marker is then published by exclusive hard-link. On restart or refresh with a marker it
arms before reading the index. Provisioning creates the control directory, kernel home and
marker **exclusively** and refuses any pre-existing one (no squatting); after provisioning,
every plugin file operation through the guarded exports uses the descriptor path. The
native-equivalence matrix compares outcomes and would not see the off-mode syscall
difference, so this is a separate invariant with its own tests.

**Platform scope (Lead ruling #404; P2-4 is Linux-procfs only).** The P2-4 control store
binds protected operations to a held directory descriptor through Linux procfs. On any
other host, provisioning MUST fail closed: refuse before creating any control directory,
kernel home, marker, index or credential file, show a translated "shadow unavailable on
this host" reason, provide no weaker guard, no partial protection and no fallback, and
leave native Swarm operation unchanged. A **macOS adapter is P2-5**, a separate task to
start after slice 1 reports feasibility and to finish before phase 2 is declared complete;
any native addon it needs goes to the human as a decision, and it may never weaken or
bypass the Linux guard. **Windows stays out of scope.** The human may overturn this and
keep shadow Linux-only for all of phase 2.

Acceptance target:
- Every MUST in design §1–§8 and ADR §2a has a test, a vector, or a recorded risk.
- Normal `off`/unregistered traffic does exactly what the pre-P2-4 tree does: same
  Paseo calls with the same arguments and call counts, same feed/outbox writes, same
  errors, notifications, wake behaviour and lifecycle effects.
- A shadow outage, refusal, version mismatch, overflow or blocked call changes no native
  result or side effect.
- No agent-reachable path (tool, hook, generic RPC, deputy file read, Feed/status read,
  native Apply/Reset/Restore, spawn, guide review) can acquire the Operator client, consume
  an approval, commit a baseline, or read a comparison report. The server boundary, not
  the UI or an RPC name, enforces this.
- An approval is single-use and bound; a replay, a changed intent, a stale revision, or a
  different daemon/Project/Workspace/Swarm/host fails before any side effect.
- Comparison evidence is always shown with its host-trust label, `baseline_trusted`,
  `control_rollback` and capture summary; untrusted, rolled-back or discarded periods are
  excluded from gate evidence; Feed and status evaluators must exist before any switch.
- No secret (Operator/Observer token, discovery secret, continuation, approval body) and
  no message/prompt content reaches RPC inputs/results, settings, env, arguments, prompts,
  observations, agent data, feed or logs.

## 2. Feature matrix

Test seam: fake Paseo recorder + fake observer transport + fake clock + injected ID
generation, as the design §7 native-equivalence fixture. Database assertions use a whole
file before/after comparison.

| Area | MUSTs to verify | Method |
|---|---|---|
| **A. Control store & path guard** (§1) | Daemon home from `PASEO_HOME`, validated; private control dir and kernel home rejected if they overlap any Project root, Workspace checkout or managed worktree (lexical and resolved; nearest existing parent for absent paths); incomplete paginated inventory refuses setup and suspends shadow; owner-only `0700`/`0600`; no symlink at protected boundaries; **inert before any provisioning: with no marker at plugin start every guarded export calls the plain fs function with no descriptor open; explicit initialization arms the guard before creating the private dirs and before publishing the marker; restart/refresh with a marker arms before reading the index; provisioning creates the control dir/kernel home/marker exclusively and refuses any pre-existing one; after provisioning every plugin file operation uses the guard**; protected opens/writes follow the held directory descriptor, not a re-resolved path; control index versioned, monotone revision, one commit ID and operation ID; `off` with no enrolment, `unavailable` for missing/corrupt/unreadable index after provisioning; unsupported future format refuses attach; protected-path guard covers browse/Load/Export/prompts/records/Git/drafts/receipts/model-guide/Feed/status and deputies; traversal, symlink aliases and prospective destinations refused; the actual operation's destination is rechecked; caller flags never bypass; unsupported/faked non-Linux platform fails closed before creating any control/kernel/marker/index/credential file, with a translated reason and no partial guard. | Unit + integration with temp homes, fake inventory, symlink/parent swaps and the injectable platform/host-API seam; **spy on `node:fs/promises` at plugin start with no marker and assert every guarded export calls the plain function exactly once with no descriptor open; provisioning refuses pre-existing control dir/kernel home/marker; after initialize, the same exports take the descriptor path**; post-validation rename/symlink swap proves the held descriptor is used; unsupported-platform case asserts zero control/kernel files and unchanged native behaviour; mutation (disable one guard, expect the test to fail). |
| **B. Operator approval gate** (§2) | UI continuation from platform CSPRNG, memory only, never returned by prepare; prepare commits an intent, returns opaque ID + safe description, grants no authority, reveals no continuation/status/data; bound to daemon, kernel home, action, Project/Workspace/Swarm, control and expected mode/baseline revisions, credential generation, candidate digest, operation ID, expiry; bounded intent count and lifetime; consume opens the receipt with `O_NOFOLLOW`, checks owner/mode/type/size, complete binding and continuation, rechecks revisions under the protected host lock; atomically creates the exclusive spent record before any side effect, then removes the receipt; crash before the spent record may leave an unused approval; crash after it cannot replay; recovery by bound operation ID; records `0600`; retention min(1,000 records, 30 days) but never shorter than approval validity; cap new approvals if retention cannot free space; diagnostics view grant ≤15 min after one consume. | Unit + integration: absent/duplicated/replayed/expired/wrong-daemon/wrong-Project/wrong-revision/wrong-digest/wrong-continuation receipts; interrupted consume on both sides of the spent write (injectable failpoint); forged `isHuman`, RPC name, UI placement and agent labels; direct generic RPC invocation; two concurrent consumes (one wins); retention boundary 999/1,000 records and 30 d; 15-minute view expiry with a fake clock. |
| **C. Credentials** (§2) | Operator and Observer tokens in distinct `0600` files under `credentials/`; immutable generation identifies Node, principals, roles, token files; check size, owner, mode, type, canonical 32-byte base64url on open; load only in the plugin server; no raw token/discovery secret in RPC inputs/results, settings, env, command arguments, prompts, agent config, observations, logs; Observer created under the Operator, parent verified from the authenticated auth result; activation is atomic; rotation/revocation handled with a paused lane on failure; a revoked Operator revokes Observers; `driver` slot empty in phase 2. | Unit with token-file fixtures (wrong owner/mode/size/symlink/truncated/non-canonical); activation/rotation/revocation sequences; fake kernel auth results; scan captured RPC/log/observation payloads for token bytes and secret; generic RPC cannot read `credentials/`. |
| **D. Kernel lifecycle** (§3) | Fixed per-daemon home; absolute `--home` on every invocation; never adopt shell default, env, Project setting or agent path; attach only after validating the full inventory; start action uses the configured absolute executable, `lstat` regular/current owner/no group-other write, containing-dir checks, optional SHA-256 pin, recheck at spawn, no shell, private cwd, minimal env, detached child; version probe never replaces location/permission checks; manual start outside scope; transient outage bounded backoff with jitter; refused credential/unsupported protocol/missing shadow capability suspends the generation until config/instance changes or human retry; no automatic start, protocol downgrade, fallback credential or readiness probe inside a native handler; plugin stop/reload disposes clients/observer worker but leaves the kernel. | Unit with a fake executable and fake spawn; inventory blocked; symlink swap at spawn; hash mismatch; 0.1-only kernel and 0.2 observer refusal; kernel stop mid-submit; backoff/clock; assert no spawn on off traffic and no auto-start after an outage. |
| **E. Mode and enrolment** (§1) | `off`/`shadow`/unavailable semantics; provisioning marker; expected mode revision serialisation; host lock + atomic replacement + durable commit with operation ID/actor/old-new mode/revision/time; publish immutable index and fence by mode revision; hold submissions for a new revision until its window receipt; attribute in-flight rows to the original window; lost window receipt reconciled by operation ID; interval without receipt incomplete; accepted control revision/commit ID stored with each window and cross-checked against high-water/latest window; lower or reused-with-different-ID revision freezes attribution and marks untrusted; exact replay harmless; restart provisional; mode readable without kernel storage/handshake; title/label/definition changes cannot switch mode or reattribute; Reconnect/Restore may update a known placement after verified association and collision checks; Destroy retires placement, recreation needs explicit enrolment; unregister/reset/restore/import/grant edit/definition edit do not copy or clear mode authority. | Unit + integration with control-index fixtures; concurrent mode changes; index corruption/rollback/replay; lost receipt; placement change/collision; restart; assert no cross-Swarm mode attachment. |
| **F. Observation capture & submission** (§4) | In-memory mode check; capture only primitive/bounded validated context at the native decision point; one attempt ID per native invocation/deferred item, distinct capture IDs; `{run_id, ordinal}` per worker lifetime/window; increasing ordinals even for dropped observations; ordinals under the existing feed/outbox lock where order is established; attempt boundaries at capped send, each drain pass and expiry transition; `delivery_ref` lineage; separate run after restart; nonthrowing bounded offer; no live-agent refresh/outbox/ledger read/file write/observer lock/kernel await/queue wait in a native handler or hook; worker serialization/hash/evaluation/network/checkpoint; native call order/approvals/status/writes/notifications/exceptions unchanged; plugin-local caps 1,024 stages/4 MiB per daemon, 128/512 KiB per Swarm, 8 KiB per stage, one batch in flight, five-minute queue age; record the specific limit and origin; retry transient with same ID+revision; gap counters/ordinal ranges per Swarm/operation/stage; idempotent monotone checkpoint summaries; closed-window gaps in host diagnostics; crash tail incomplete with a new run ID; no bodies/summaries/titles/rendered envelopes/prompts/raw error text/raw labels or config; citations as scoped provenance aliases; omitted inputs named in `unavailable`, never inferred. | Deterministic native-equivalence fixtures for each covered seam (send/capped/drain/expiry/open/turn/archive/spawn/approval/terminate/guide/apply/reset/reconnect/restore/feed/status); fake observer transport immediate success, pending promise, typed refusal, absent discovery, version mismatch; disable worker drain to fill the queue; assert exact Paseo calls/feed/outbox before releasing; interleave two Swarms and replace a window to prove no unrelated ordinal hole; assert no duplicate capped attempt and correct drain/expiry correlation; memory/size bounds. |
| **G. Approved Apply baseline** (§2) | Prepare the reviewed/validated effective candidate, including preserved spawn/concurrency policy; carry the exact approved intent through the outer `applyResearch`; capture bounded detached policy fields, reviewed definition digest and resulting placement facts at the native decision point under the Project lock; prepare/commit the kernel snapshot outside the lock; enqueue the authorised intent on a separate bounded Operator lane after native success; compare approved candidate and effective policy before sending; open the replacement window pinned to the committed revision and designated Observer; audited `observed_from` within ten minutes; original capture times and freshness limits; serialise with other window changes and reconcile both writes by ID; hold dependent observations; dropped intent/partial Apply/intervening edit/revision conflict/missing authority → incomplete/stale; lost reply retried with the same immutable intent; newer Apply supersedes and fences; restarted worker recovers a kernel-committed receipt by ID; plain native Apply or checkout edit produces an untrusted interval; prior trusted snapshot preserved; Reset/Reconnect/Restore/generated membership update placement under the fixed baseline. | Unit + integration with a fake Apply and fake kernel: approved≠effective, partial Apply, intervening edit, revision conflict, lost reply/retry, newer Apply, restart, plain native Apply; assert the kernel snapshot is never committed by a native Apply/Reset/Restore/agent tool and the approved digest is the one sent. |
| **H. Diagnostics and report** (§6) | Operator-scoped `shadow.report`/`shadow.stages`/`shadow.windows`; a diagnostics view only after consuming an approval, ≤15 min, scoped to the Swarm/Project; no cross-Swarm read (safe errors); effective mode/revision, connection health, baseline provenance/age, Node/instance, window bounds, last-receipt freshness; per-window control/mode revisions, approval/baseline receipts, comparator version, host-trust label, `baseline_trusted`, `control_rollback`, capture summary; per-operation rows with stages and per-class counts; eligible/paired/matches/expected differences/unexplained mismatches/recorded-only; unknown totals when capture gaps make them unknowable; untrusted/unavailable outside the trusted denominator; zero trusted pairs in a critical class cannot pass; Feed/status gates stay open until evaluators exist; a discarded window makes the period incomplete; bypass visibility separately with numerator/denominator/provenance, lower bounds when total traffic is unknown, no reconstructed pair. | Fake kernel report fixtures + UI/state tests: expired view, cross-Swarm denial, missing labels, untrusted/rollback/discarded exclusion, zero-pair gate, feed/status gate, bypass lower bound, partial provider/history labels; assert no classification reaches the Observer/agent path. |
| **I. Evidence rule and docs** (ADR §2a; §8) | Every switch decision shows the host-trust label, `baseline_trusted`, `control_rollback` and capture summary, plus bypass statistics; no automatic numeric threshold; untrusted/rollback/discarded periods never count; Feed and status evaluators required; README/OVERVIEW Limitations state the same-UID boundary, shadow diagnostics and 30-day adjustable retention; all new UI text in en/ko/ja/zh; `requirements.paseo` raised only if a newer API is adopted. | Doc assertions and i18n coverage tests (`tests/messages.test.ts`), UI state fixtures; grep for hard-coded text; review of README/OVERVIEW wording against the design drafts. |

## 3. Security invariants and attack catalogue

Every invariant gets a negative test; findings that change the design go to the Lead as a
`CHALLENGE`.

1. **Approval binding and single use.** No side effect before the exclusive spent record;
   a replayed/duplicated/expired/stale/wrong-scope receipt fails; two consumes cannot both
   win. (ATK-002, ATK-005, ATK-011)
2. **No agent route to Operator authority.** Direct generic RPCs, deputy file reads,
   forged origin flags/labels/`isHuman`, native Apply/Reset/Restore, spawn, guide review,
   Feed/status and observer submissions cannot acquire the Operator client, consume an
   approval, commit a baseline or read diagnostics. (ATK-002, ATK-017 reserved)
3. **Protected paths.** Symlink swap after validation, `..`, traversal aliases,
   prospective Export destinations, a daemon home inside a checkout and an incomplete
   inventory are refused at the actual open/write. (ATK-005, ATK-011)
4. **Secrets.** No token, discovery secret, continuation, approval body or message/prompt
   content in RPC/settings/env/args/prompts/observations/logs/feed; Observer and Operator
   credentials are distinct and a shadow credential cannot authenticate to a live method.
   (ATK-002, ATK-011)
5. **Native path unchanged.** Off/healthy-shadow/faulty-shadow produce identical native
   results, Paseo calls and side effects. (ATK-003 boundary, ATK-013)
6. **No downgrade or fallback.** A 0.1-only kernel, missing observer support or a version
   mismatch suspends shadow; the plugin never starts a process, downgrades the protocol,
   substitutes a credential or probes readiness inside a native handler. (ATK-013)
7. **Evidence cannot be laundered.** Untrusted baselines, control rollback and discarded
   windows are excluded; a period containing a discarded window stays incomplete; the
   Observer never sees a classification. (ADR §2a, SPEC §13.5–13.6)
8. **Supply chain.** No new dependency without Lead approval; binary pin/location checks
   and review of new packages. (ATK-019)

## 4. Failure and crash matrix

| Failure | Required result | Test |
|---|---|---|
| Crash before the spent record | Approval may remain unused; no side effect; retry with a fresh consume is allowed | Failpoint between validation and spent write |
| Crash after the spent record | No replay; recovery by bound operation ID; receipt removed or recoverable | Failpoint after spent write before side effect |
| Concurrent consumes | Exactly one wins; the other gets a typed refusal | Two parallel consumes |
| Control index missing/corrupt/unreadable | `unavailable`; native continues; capture paused; restore from trusted state; no kernel calls | Corrupt/marker-only fixtures |
| Control revision rollback/reuse | Attribution frozen, interval untrusted; exact replay harmless | Index fixtures |
| Lost window/receipt | Incomplete interval; reconcile by operation ID; no evidence claim | Dropped kernel reply |
| Worker restart | New run ID; unknown tail incomplete; no reconstructed observations from checkout | Restart at each checkpoint |
| Kernel outage/refusal/version mismatch | Native unaffected; shadow suspended; health shown; backoff with jitter | Fake transport per fault |
| Queue full / oversized / old | Drop with the specific limit and origin; final; native unaffected | Deterministic drain disabled |
| Apply partial/intervening edit/lost reply | Affected stages incomplete/stale; retry same intent or require fresh Operator Apply | Fake Apply/kernel |
| Token rotation/revocation mid-lane | Paused lane, sanitised status; no native effect; no secret leak | Rotation/revocation sequence |

## 5. Limits and boundaries

| Limit | Value | Boundary tests |
|---|---|---|
| Prepared intents | bounded count/lifetime (design §2) | at cap / one over |
| Approval validity / spent retention | expiry; min(1,000 records, 30 d), never shorter than validity | 999/1,000; 30 d; expiry boundary |
| Diagnostics view | ≤15 min after one consume | 14:59/15:00/15:01 |
| Plugin stage store | 1,024 stages or 4 MiB per daemon; 128 or 512 KiB per Swarm | exact/one over |
| Encoded stage | 8 KiB plugin-local (kernel 16 KiB) | 8,192/8,193 |
| Queue age | 5 minutes default | 4:59/5:00/5:01 |
| Batches in flight | one observation batch | second batch waits |
| Kernel limits | 1M/window, 5M/kernel, 2,000/s observer, 4 connections, 256/1,024 share | kernel vectors + plugin drop accounting |
| Shadow retention | 30 days adjustable | prune boundary; delivery rows untouched |

The plugin-local caps are stricter than the protocol's; reports must name the limit and
its origin, not present the plugin cap as the protocol cap (P2-1 recheck note).

## 6. Test and evidence plan

- **Vectors (already written, P2-3):** `kernel/protocol/vectors/shadow/` (13) and the four
  0.1↔0.2 handshake vectors are the contract integration-dev codes against. They do not
  test the plugin; plugin tests use the fake kernel/transport.
- **Unit:** control store, path guard, approval gate, credentials, mode/enrolment, capture
  projection, caps, gap/checkpoint, Apply intent, diagnostics ACL, report labels.
- **Native-equivalence integration:** the design §7 fixture; exact Paseo calls, feed and
  outbox bytes, notifications, wake, lifecycle; Off vs shadow under each fault.
- **Security:** direct generic RPCs, forged flags, deputy file access, replay/concurrency,
  symlink/parent swaps, cross-Swarm reads, secret scans.
- **Mutation checks (revert after):** disable the spent record, the revision recheck, the
  protected-path guard, the inventory check, the native-unaffected barrier, or the
  untrusted/discarded exclusion; each must fail a named test.
- **Commands:** `npm run typecheck`; `npm test -- --maxWorkers=2`; the plugin's kernel
  suites unchanged; dev-daemon (`~/.paseo-dev`, loopback 6768) integration on a throwaway
  Project once scheduled; never the production daemon.
- **Evidence:** `kernel/docs/verification/P2-4.md` with a MUST→test/vector table, the
  failure matrix, limit boundaries, secret-scan result, native-equivalence evidence,
  untested platforms and residual risks. Distinguish verified (run), code-reviewed and
  unknown.
- Deterministic: inject clocks, randomness, ID generation and transport; no sleeps; no
  live agent refresh; no kernel process in unit tests.

## 7. Open dependencies and decisions

- P2-4 slices are with integration-dev; this plan is the review baseline, not an
  implementation claim.
- Kernel 0.2 shadow adapter (kernel-dev) and the observer provisioning CLI are required
  for dev-daemon integration; the 13 shadow vectors stay deferred until the adapter exists.
- Platform scope is decided (#404): P2-4 is Linux-procfs only and fails closed elsewhere;
  the macOS adapter is the separate P2-5 task, to start after slice 1 reports feasibility
  and to finish before phase 2 is declared complete; Windows is out of scope. P2-5
  verification and any native-addon decision are outside this plan.
- Human decisions on the operator proof and evidence rule are recorded (`d7a331a`); the
  human may still overturn the macOS scope to Linux-only for all of phase 2.
- Dev-daemon integration must be scheduled with the Lead; it is not part of the default
  `npm test`.

## 8. Out of scope

Kernel shadow implementation (P2-2/P2-3), the macOS adapter (P2-5, separate task), Windows
support, kernel-primary switching, multi-device, any change to native delivery behaviour,
and OS-level isolation beyond the documented R1 boundary. The plan never assumes the
kernel or plugin is tamper-proof against an unsandboxed same-UID process; tests prove the
documented boundary, not a claim beyond it.
