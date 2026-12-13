# P3-29 verification plan — Remove and Stop All with the Operator token alone

Status: **plan only** (2026-12-12), written from specification before seeing
code, per Lead #2851, ADR `.forge/adr/261212-193000-kernel-first-switch-scope.md`
§3 (`e99b9c7`), kernel-dev #2757, Lead #2758, and verifier #2764/#2766. Joins
this round's gate (`base: e99b9c7` + `/tmp/p332v3.patch` `c69aaa35…` +
`/tmp/p330v3.patch` `b47abe4c…` + P3-29, plus plugin P3-31, P3-31b, P3-32b
and P3-29t) and produces one pin. D2-1 has its own gate.

## 0. Scope

`member.terminate` (`remove` and `stop_all`) leaves the §12.4 gated method
table so an Operator can end generated members and turn off automatic spawning
with its bearer token alone:

1. `member.terminate` with `remove` and `stop_all` needs no passphrase grant;
   both the operation record (`operation_auth`) and the `member.terminate` audit
   event record `auth_method: token` (closing the existing omission of
   `auth_method` on the `member.terminate` audit event).
2. A grant issued earlier for `member.terminate` is neither read nor consumed.
   `swarm-kernel operator approve` refuses `member.terminate` as not gated.
3. A policy revision created by `stop_all` preserves the previous policy's
   committer (`committed_by`), so a token-only `stop_all` never turns a
   baseline trusted (`baseline_trusted`). The audit event still names the
   actual caller.
4. `stop_all` changes nothing in the policy except `spawn_policy.auto_approve`
   (when `true`, setting it to `false`). Re-enabling `auto_approve` still
   requires `policy.commit` with a `token+passphrase` grant.
5. Every other §12.4 gated method stays gated. Driver calling `remove` or
   `stop_all` gets `forbidden`; Operator calling `scope: "one"` gets
   `forbidden`; Operator without the Swarm in its scopes gets `not_found`.
6. Behaviour during a hand-back drain (`draining_out`) and toward `kernel`
   (`fencing_in`) stays as SPEC §14.6 / §14.9–§14.10 says today. No rate limit
   on no-op `stop_all` calls; SPEC records the audit growth in one sentence.
7. No protocol version change (`0.3`), no new wire fields or error reasons, no
   new crate, no store migration.

## 1. Independent test cases

### 1.1 Core gating table & CLI (`core/operator.rs`, `kernel` CLI)

1. **`gate_kind` & `needs_grant`:** `gate_kind("member.terminate")` is `None`;
   `needs_grant("member.terminate", ...)` is `false` for `kernel`, managed
   `native`, never-switched `native`, and `None`, with or without a passphrase.
2. **Other gated methods unchanged:** `swarm.mode.begin`, `swarm.reconcile`,
   `policy.commit`, `member.approve`, `placement.change`, `delivery.resolve`,
   `intent.resolve`, `swarm.register`, `shadow.window.{open,close,discard}`,
   and the `shadow.{report,windows,stages}` read set all retain their §12.4
   `gate_kind` and `needs_grant` behaviour.
3. **`operator approve` refuses `member.terminate`:** request files with
   `kind: "operation"`, `method: "member.terminate"` for both `remove` and
   `stop_all` are rejected before reading a passphrase, touching the attempt
   counter, or writing a grant row. `operator approve` for `policy.commit` and
   `member.approve` continues to work.

### 1.2 Token-only execution, audit & unused grant (`lifecycle`, `termination`, `both stores`)

4. **Operator with passphrase, no grant (`stop_all` & `remove`):** on a
   `kernel` Swarm with `passphrases` configured and no grant seeded, both
   `stop_all` and `remove` succeed. Assert:
   - `operation_auth` records `auth_method: "token"` with no `grant_id`;
   - the `member.terminate` audit event body contains `auth_method` and `token`
     and names the calling Operator;
   - `lifecycle.rs:660` (`stop_all_terminates_everything_and_turns_auto_approval_off`)
     keeps the seeded grant in its fixture and asserts `operation_auth` is
     `auth_method: "token"` without `grant_id`, `operator.grant.consumed` count
     is `0`, the `member.terminate` audit event carries `auth_method`/`token`,
     and the P3-21 `disabled` spawn refusal stays intact.
5. **Operator without passphrase (`stop_all` & `remove`):** an Operator with
   no passphrase configured succeeds on `remove` (target + descendants) and
   `stop_all` on a `kernel` Swarm with `auth_method: "token"` and no `grant_id`.
   Verify that the same passphrase-less Operator still gets `forbidden` /
   `approval_required` on `policy.commit`, `member.approve`,
   `placement.change`, `delivery.resolve`, `intent.resolve`, and
   `swarm.mode.begin`.
6. **Pre-seeded grant is neither read nor consumed:** seed a valid, matching
   operation grant for `member.terminate` (`op-stop` and `op-remove`), execute
   the calls, and assert `operation_auth` is `auth_method: "token"` (no
   `grant_id`), `audit_counts["operator.grant.consumed"] == 0`, and the grant
   row remains unconsumed in the store until expiry.

### 1.3 Policy preservation & committer (`SqliteStore` and `MemoryStore`)

7. **Only `auto_approve` changes:** start from a policy with
   `auto_approve: true`, non-empty `roles` (with grants), `members`,
   `max_generated_members`, `max_depth`, `allowed_providers`, `rate`,
   `out_of_policy: "propose"`, `concurrency`, and plugin `digest`. After
   `stop_all`, `policy.get` shows `policy_revision + 1`, `auto_approve: false`,
   and every other policy field and the plugin `digest` unchanged. A subsequent
   `member.spawn` produces a proposal with reason `disabled` (because
   `out_of_policy: "propose"` was preserved).
8. **Re-enabling stays gated:** after `stop_all`, calling `policy.commit` to
   set `auto_approve: true` without a grant fails with `forbidden` /
   `approval_required`; with a valid `token+passphrase` grant it succeeds and
   restores automatic spawning.
9. **Previous committer preserved & `baseline_trusted` isolation (both
   stores):**
   - *Null / Driver committer:* Swarm policy has no `committed_by` (or `Driver`
     as committer). Token-only `OpA` calls `stop_all` (`policy_revision` rises).
     Assert `policy_committer` remains `None` (or `Driver`), while the
     `member.terminate` audit event names `OpA` with `auth_method: token`.
     After hand-back to `native` (`shadow`), `OpA` opens a shadow window ->
     `baseline_trusted` is `false`.
   - *Another Operator committer:* `OpB` committed the prior policy revision.
     `OpA` (in-scope, token-only) calls `stop_all` -> `policy_committer` stays
     `OpB`, audit names `OpA`.
   - *Same Operator committer:* `OpA` committed the prior revision (`policy.commit`
     with passphrase), then calls `stop_all` -> `policy_committer` remains `OpA`.
10. **No-op `stop_all` & idempotency:** when `auto_approve` is already `false`
    and 0 live lineage members exist:
    - a new `operation_id` does not increment `policy_revision` or
      `lineage_revision`, is not rate-limited across repeated calls, and writes
      one `member.terminate` audit event (`auth_method: token`) and one
      operation record;
    - repeating the same `operation_id` with identical params returns the
      stored result;
    - reusing the `operation_id` with different params (`remove` vs `stop_all`,
      or a different `target_member_id`) returns `conflict`.

### 1.4 Roles, scopes, authority & drain (`downgrade.rs`, plugin P3-29t)

11. **Role & scope denials:**
    - Driver calling `remove` or `stop_all` -> `forbidden` (no state/audit
      change).
    - Operator calling `scope: "one"` -> `forbidden`.
    - Operator without the Swarm in its `scopes` calling `remove` or
      `stop_all` -> `not_found` (does not leak Swarm existence or modify state).
    - `remove` on a configured member -> `forbidden` / `configured_target`;
      on an unknown or already-terminated member -> `not_found`.
12. **Authority & transitions:**
    - On a `native` (`off` / `shadow`) Swarm, or during `fencing_in` toward
      `kernel`: `member.terminate` returns `not_kernel_primary`.
    - During `draining_out` (hand-back drain): `stop_all` and `remove` succeed
      without a grant (`auth_method: token`), terminate members, settle
      deliveries and intents (`archive` / `cleanup`), and `stop_all` carries
      `auto_approve: false` into the hand-back policy record.
13. **Plugin P3-29t (`tests/primary/handback-wire.e2e.test.ts` &
    `kernel-fixture.ts`):**
    - `GatedMethod` drops `member.terminate`; `handback-wire.e2e.test.ts` calls
      Stop All without `approve(...)` and passes against the new kernel pin.
    - Confirm `server/primary/stop.ts` sends no grant and needs no code change.

## 2. Security review — attempts to widen token-only privilege

Every adversarial case below must fail closed:

1. **Cross-method `operation_id` replay:** run token-only `member.terminate`
   with `operation_id = "op-x"`, then send `policy.commit` or `member.approve`
   with `operation_id = "op-x"` and no grant -> must return `forbidden` /
   `approval_required` (`op_key` is keyed by `Method`, and `self.auth` is reset
   per request).
2. **Parameter smuggling on `stop_all`:** pass extra fields (`policy`,
   `auto_approve: true`, `digest`, `grant_id`, `actor`) to `member.terminate`
   -> strict schema (`deny_unknown_fields`) rejects with `invalid_params`.
3. **Trust laundering via `stop_all`:** token-only `OpA` runs `stop_all` on an
   untrusted/foreign-committed Swarm, hands back to `native`, and opens a shadow
   window -> `baseline_trusted` remains `false` (both stores).
4. **Escalation across Swarm or target types:** out-of-scope Operator gets
   `not_found`; `remove` on configured member gets `configured_target`; Driver
   gets `forbidden`.
5. **Grant-file abuse:** forged/expired/foreign grant for `member.terminate`
   is ignored (neither used nor able to authenticate another method); `operator
   approve` refuses to mint a `member.terminate` grant.
6. **Rotated-out token:** an open connection holding a rotated-out Operator
   token still gets `unauthenticated` when calling `member.terminate` (P3-30).
7. **Catalogue & docs consistency:** verify SPEC (§12.4, §14.6, audit growth
   sentence), `threat-model.md` (`ATK-025`, `ATK-036`, `ATK-039`: token-only
   residual risk — stolen operator token or same-UID process can end all
   generated members and expire their queued messages without human presence;
   `auth_method: token` is the audit discriminator), `phase3-member-lifecycle.md`,
   and `phase3-operator-passphrase.md` §2.5 all agree.

## 3. Mutations (for `bundle-gate.py`)

Exact `old`/`new` text matches are pinned in `bundle-gate.py` when kernel-dev's
P3-29 patch arrives. Planned mutations:

| Mutation | Intent | Detector |
| --- | --- | --- |
| `29_still_gated` | Keep `member.terminate` in `gate_kind` / `needs_grant` | `core` unit test + `lifecycle` token-only `stop_all`/`remove` + `operator approve` CLI test |
| `29_no_op_auth` | Skip setting `self.auth = Token` when `member.terminate` bypasses gate in `operator.rs` | `lifecycle` `operation_auth` assertion (`auth_method: "token"`) |
| `29_no_audit_auth` | Omit `auth_method` from the `member.terminate` audit string in `lifecycle.rs` | `lifecycle` `member.terminate` audit body assertion |
| `29_committer_sqlite` | Overwrite `committed_by` with Stop All caller in `store/src/lifecycle.rs` | `SqliteStore` `stop_all` committer / `baseline_trusted` test |
| `29_committer_mem` | Overwrite `committed_by` with Stop All caller in `testkit/src/store.rs` | `MemoryStore` `stop_all` committer / `baseline_trusted` test |
| `29_grant_consumed` | Still look up / consume a matching grant when one exists for `member.terminate` | Seeded-grant unused assertion (`operator.grant.consumed == 0`) |
| `29_driver_allowed` | Allow Driver to call `stop_all` or `remove` | `driver_stop` `forbidden` expectation |

Plus `--test vectors` to confirm existing JSON conformance vectors still pass
unchanged.

## 4. Gate composition & acceptance

- **Tree:** `e99b9c7` + `/tmp/p332v3.patch` (`c69aaa35…`) +
  `/tmp/p330v3.patch` (`b47abe4c…`) + P3-29; plugin adds P3-31, P3-31b,
  P3-32b, and P3-29t. One release build, one binary pin.
- **Checks:** per-layer tests (8x `e2e` on P3-32v3, P3-30 `e2e`+`transport`,
  P3-29 `core`/`lifecycle`/`termination`/`downgrade`/`shadow`/`cli`/`vectors`),
  all layer mutations (P3-30 + P3-29 + P3-31), disk-backed `e2e` +
  `durability`, top fmt/clippy `-D warnings`/workspace/hygiene/cross-target/release,
  and plugin rotation old/new pin, `tsc --noEmit`, focused (`primary`,
  `kernel-client`, `shadow`), real-kernel (`reset-wire`, `handback-wire`,
  `kernel-client/e2e`), full `npm test`, and plugin mutations.
- **Accepted when:** every case in §1 and security check in §2 passes on both
  stores, every mutation in §3 is `CAUGHT`, docs and `threat-model.md` match,
  and existing Swarms behave as before while the kernel is off.
