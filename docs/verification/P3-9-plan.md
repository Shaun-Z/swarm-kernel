# P3-9 readiness — member lifecycle, intents and Apply plan vectors

Prepared before kernel-dev's P3-9 handoff (SPEC §14.3–§14.8, §14.14 groups 6–9;
`kernel/docs/phase3-member-lifecycle.md` a0a7113 and its §6 test obligations; ATK-034,
ATK-037–ATK-041, ATK-016). The vectors below are the cases to write against the P3-9
runner fixtures; no implementation is read. P3-9 may split into 9a (member/lineage)
and 9b (intents/Apply); the cases are grouped so they can follow either.

## 1. Runner fixtures needed (request to kernel-dev with the handoff)

- `authority`/`attach` as in P3-7; `lineage` rows (member, generation, parent, state,
  grants, depth, provider); `proposals`; `intents`; `spawn_policy` in the fixture
  policy; `deliveries[].member` or sender/recipient for termination effects;
  `lifecycle` capability/`idempotent_lifecycle`; a fake clock for `never_bound`,
  proposal expiry (24 h), intent expiry and the spawn rate window.
- `tick` with `advance_ms` (already present) must run the lineage/proposal/intent
  expiries in the same step.
- Step results need `intents`, `lineage`, `proposals` reads and the
  `intent.list`/`lineage.get`/`member.proposals` pages; `driver.intents` leases and
  `driver.intent_report`.
- V8 write points: the exact point names from `AUTHORITY_WRITE_POINTS`-style
  `LIFECYCLE_WRITE_POINTS` (spawn/approve/reject/terminate/bind/intent/plan/
  expiry), plus the V7→V8 migration test.

## 2. §3.6 member methods (`member/`)

| id | steps | expected |
|---|---|---|
| `member-spawn-check-order` | non-live parent; existing member; chain not granted/delegation/invalid; duplicate proposal; caps | `not_live`, `member_exists`, `not_granted`/`delegation_exceeds`/`invalid_chain`, pending/`proposal_exists`, `busy`, in that order |
| `member-spawn-routing` | absent policy → every spawn pending; count/depth/provider/rate at boundaries; fake clock; manual approval not counted | `admitted` or proposal with exactly the routing reason; history only on automatic admissions |
| `member-spawn-repeat` | identical repeat; differing repeat | same proposal; `proposal_exists` |
| `member-approve` | digest mismatch; closed; parent changed/died; `member_id` taken; caps; gated | `digest_differs`, `proposal_closed`, `forbidden` (spawn reasons/`not_live`), `superseded`+`member_exists`, `busy`, `approval_required` |
| `member-reject` | pending; closed; ungated | `rejected`; `proposal_closed`; no grant required |
| `member-terminate-checks` | configured target; unknown/terminated; self; non-ancestor; driver calling remove/stop_all; operator calling one | `configured_target`, `not_found`, `self_target`, `not_ancestor`, `forbidden`; actor/scope gate |
| `member-terminate-cascade` | target generated chain; `one`/`remove`/`stop_all`; `auto_approve` true | deepest first; descendants `ancestor_terminated`; stop_all all lineage; policy revision flips `auto_approve:false` |
| `member-terminate-deliveries` | queued/dispatching/uncertain/terminal in both directions; counts | `failed member_terminated`; `dispatching`→`uncertain`; counters released; audit counts |

## 3. §3.7 member state (`member/`)

| id | steps | expected |
|---|---|---|
| `member-recipient-state` | send to `admitted`, `terminated`, unbound `active`, policy; lease-time recheck | `not_found`, `not_found`, queued; termination after lease → authorization-loss `member_terminated` |
| `member-bind-window` | first bind of `admitted`; bind after terminate; terminate after bind; both interleavings | `active` + revision; `not_found`; new epoch revoked; single-writer order |
| `member-never-bound` | fake clock 15 min; bind at the deadline both orders; restart | `never_bound` + intents settled + cap freed; bind survives if first; tick resumes after restart |
| `member-generation` | terminated member re-spawn; old generation bind/lease; new generation | new generation; old `not_found`/`intent_stale`; no cross-generation claim |

## 4. §3.8 intents (`intent/`)

| id | steps | expected |
|---|---|---|
| `intent-issue` | spawn/approve/plan/reset/placement/terminate | kind, member, generation, origin, digests, replay key |
| `intent-dependencies` | publish+create; workspace+create; dependency fails; workspace done | dependents wait; `dependency_failed`; `done` sets placement and raises `placement_revision` |
| `intent-lease-order` | two intents one member; cap 8/1024; max leases | one `dispatching`; later waits; `busy` at caps |
| `intent-bind-completes` | create/reset/rebind bind names the intent; plain bind; stale intent | intent `done`; `intent_required`; `intent_stale` |
| `intent-supersede-cleanup` | terminate/epoch change while a create is dispatching; archive dispatching | create `failed superseded` + cleanup; archive continues |
| `intent-lapse` | connection close/switch with `idempotent_lifecycle` true/false | `pending outcome_unknown` vs `uncertain`; no revival; reconcile |
| `intent-report` | done for archive/cleanup/publish/workspace; done for create; refused retryable/non-retryable | accepted with placement where required; `bind_required`; `pending`/`failed` |
| `intent-resolve` | uncertain abandon/retry; non-idempotent retry without accept | `failed`, `pending`, conflict |
| `intent-expiry` | fake clock; lineage create expiry | `failed expired`; lineage create terminates `never_bound` |
| `intent-reconcile` | reconnect with open intent leases | `driver.reconcile` `intents` evidence; no automatic retry |

## 5. §3.9 Apply plan (`policy/`)

| id | steps | expected |
|---|---|---|
| `plan-complete` | create/reset/archive/publication/workspace | intents + dependencies; one atomic result |
| `plan-incomplete` | removed member with a session, no archive | `invalid_params/plan_incomplete` |
| `plan-invalid` | wrong member/expected session/digests; restore plan with archive/reset | `invalid_params/plan_invalid` |
| `plan-member-busy` | member with a non-terminal intent | `conflict/member_busy` |
| `plan-parent-removed` | remove a configured parent | descendants terminated `parent_removed` + archive/cleanup intents |
| `plan-native-refused` | plan on a native Swarm | `invalid_params` |
| `plan-generated-in-policy` | policy member with `parent_member_id` on kernel | `invalid_params/generated_member_in_policy` |

## 6. V8 fault obligations (ATK-016)

Deterministic in-process failpoints on both stores; a few SIGKILL runs on the
kernel-primary state machine. Exact write-point names requested with the handoff.

| Area | Obligation |
|---|---|
| Spawn/proposal | admit or proposal row + audit + lineage_revision in one transaction; approve/reject/expire/supersede; crash between proposal and row leaves no partial; V8 migration from V7 |
| Bind/activation | epoch + member activation + intent `done` in one transaction; bind after terminate; terminate after bind; crash points |
| Termination | target + descendants + delivery states + intents + superseded proposals + stop_all policy revision in one transaction; queue counters; archive intent |
| never_bound/proposal expiry | tick transaction; restart resumes; no double expiry; cap release |
| Intents | issue + dependencies; lease/epoch; bind/report completion; `outcome_unknown` journal; resolve; supersede/cleanup; expiry; crash before/after native effect |
| Apply plan | policy revision + terminations + intents atomic; crash leaves whole plan or nothing; publication/workspace dependencies |
| Publish/workspace | content bundle published before dependents lease; workspace done sets placement atomically |

## 7. Closing evidence

- Both-store vector run for groups 6–9 with zero failures; V7→V8 migration test.
- Focused Rust tests for the member/intent/Apply write points and SIGKILL recovery.
- Plugin `apply-intent.test.ts`/`fence`/`settlement`/operator panel integration; no
  real Paseo adapter until the live phase.
- `swarm.status` intent/member counts and `as_of` provenance once the read fixtures
  land.

## 8. Open questions for kernel-dev with the handoff

1. Exact V8 write-point names and the V7→V8 migration fixture.
2. Whether the member/intent runner shares the `authority` step engine or needs a new
   area, and the fixture keys for lineage/proposals/intents/spawn_policy.
3. `intent.list`/`lineage.get`/`member.proposals` pagination fields for the vector
   assertions.
4. Whether `driver.intents` in the runner can lease with `idempotent_lifecycle` both
   ways.
