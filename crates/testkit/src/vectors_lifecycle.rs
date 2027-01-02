//! Lifecycle fixtures for the phase-3 step runner (SPEC §14.4–§14.7): `lineage`,
//! `proposals` and `intents`, seeded through the store's own lifecycle transaction
//! after the authority records. Every entry may name `swarm_id` (default: the
//! harness Swarm). Times default to the fixture clock.
//!
//! - `lineage`: `{member_id, generation = 1, parent_member_id, provider, grants = [],
//!   depth = 1, state, admitted_at_ms, activated_at_ms?, activated_epoch?,
//!   terminated_reason?}`. An `active` member without `activated_epoch` owns epoch 1
//!   onward.
//! - `lineage_revision`: the Swarm's revision after seeding (default: raised by one
//!   when `lineage` is non-empty, else unchanged).
//! - `proposals`: `{proposal_id, parent_member_id, member_id, provider, grants = [],
//!   depth = 1, request_digest, launch_digest, prompt_digest, replay_key, reasons,
//!   state = "pending", created_at_ms, expires_at_ms = created + 24 h}`; the
//!   `proposal_digest` is computed as the kernel computes it.
//! - `intents`, in issue order: `{intent_id, kind, member_id?, generation?, origin,
//!   replay_key, state = "pending", lease_epoch = 0, outcome_unknown = false,
//!   launch_digest?, prompt_digest?, expected_session?: {session_id, epoch},
//!   binding? (an `archive`: by default the handle of its session),
//!   issued_at_ms, expires_at_ms = issued + 15 min, project_ref?, driver_epoch?, idempotent?,
//!   exempt = false}`. A lease (`driver_epoch`) is recorded as issued to the driver
//!   principal labelled `leased_by`, by default the first fixture driver with the
//!   `lifecycle` capability (else the first driver), at `attach_epoch` (default:
//!   `driver_epoch`, as for one 0.3 driver; SPEC §15.4).
//! - `launches`: `{member_id, generation = 0, launch_digest, prompt_digest,
//!   binding_kind}`, the approved launch of a member generation (SPEC §14.8, §15.8),
//!   each stored in a transaction of its own after the others. The kind has no
//!   default.

use std::collections::BTreeMap;

use serde_json::Value;
use swarm_kernel_core::asked::AskedBy;
use swarm_kernel_core::authority::AuthMethod;
use swarm_kernel_core::binding::{EffectDomain, intent_may_have_run};
use swarm_kernel_core::ext_paseo::plan::IntentPart;
use swarm_kernel_core::ids::{BindingKind, DriverId, PoolId, SwarmId};
use swarm_kernel_core::lineage::{
    ApprovedLaunch, INTENT_TTL_MS, Intent, IntentKind, IntentLease, IntentOrigin, IntentState,
    IntentUpsert, LaunchDigests, LifecycleWrite, LineageMember, LineageState, PROPOSAL_LIFETIME_MS,
    Proposal, ProposalState, SessionPin, SpawnReason, TerminationReason,
};
use swarm_kernel_core::traits::{UsedId, WallMs};
use swarm_kernel_proto::text::Digest;
use swarm_kernel_proto::wire::GrantWire;

use crate::backend::FixtureStore;
use crate::harness::{Harness, parse};
use crate::vectors::R;
use crate::vectors_authority::fixture_drivers;

fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str, String> {
    v.get(key)
        .and_then(Value::as_str)
        .ok_or(format!("lifecycle fixture: `{key}`"))
}

fn opt_u64(v: &Value, key: &str) -> Option<u64> {
    v.get(key).and_then(Value::as_u64)
}

fn digest(v: &Value, key: &str) -> Result<[u8; 32], String> {
    let d: Digest = serde_json::from_value(v.get(key).cloned().unwrap_or(Value::Null))
        .map_err(|e| format!("lifecycle fixture `{key}`: {e}"))?;
    d.to_bytes().ok_or(format!("lifecycle fixture `{key}`"))
}

fn opt_digest(v: &Value, key: &str) -> Result<Option<[u8; 32]>, String> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(_) => digest(v, key).map(Some),
    }
}

fn grants_json(v: &Value) -> Result<Vec<u8>, String> {
    let grants: Vec<GrantWire> =
        serde_json::from_value(v.get("grants").cloned().unwrap_or(Value::Array(Vec::new())))
            .map_err(|e| format!("lifecycle fixture grants: {e}"))?;
    let value = serde_json::to_value(&grants).map_err(|e| e.to_string())?;
    swarm_kernel_proto::canonical::to_vec(&value).map_err(|e| e.to_string())
}

/// Without `pool` a member has none.
fn pool_of(v: &Value) -> Result<Option<PoolId>, String> {
    let pool = v.get("pool").map(|_| text(v, "pool")).transpose()?;
    if v.get("provider").is_some() {
        return Err("`provider` is `pool` now".into());
    }
    pool.map(parse).transpose()
}

/// `binding_kind`, or `paseo` when the fixture names none.
fn kind_of(v: &Value) -> Result<BindingKind, String> {
    match v.get("binding_kind").and_then(Value::as_str) {
        Some(k) => BindingKind::parse(k).map_err(|e| format!("binding_kind: {e}")),
        None => parse("paseo"),
    }
}

fn swarm_of(v: &Value, default: SwarmId) -> Result<SwarmId, String> {
    match v.get("swarm_id").and_then(Value::as_str) {
        Some(s) => parse(s),
        None => Ok(default),
    }
}

fn items<'a>(fixture: &'a Value, key: &str) -> &'a [Value] {
    fixture
        .get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn ensure<S: FixtureStore>(
    writes: &mut BTreeMap<SwarmId, LifecycleWrite>,
    store: &S,
    swarm: SwarmId,
    now: u64,
) -> R {
    if let std::collections::btree_map::Entry::Vacant(e) = writes.entry(swarm) {
        let record = store
            .authority(&swarm)
            .map_err(|e| e.to_string())?
            .ok_or("lifecycle fixture: Swarm without an authority record")?;
        e.insert(LifecycleWrite::new(
            swarm,
            WallMs(now),
            record.lineage_revision,
        ));
    }
    Ok(())
}

/// Seeds `fixture.lineage`, `fixture.proposals` and `fixture.intents`.
/// The driver principal an intent lease of the fixture was issued to.
fn lease_principal(fixture: &Value, intent: &Value) -> Result<Option<DriverId>, String> {
    let principals = fixture.get("principals").and_then(Value::as_object);
    let id_of = |p: &Value| -> Result<Option<DriverId>, String> {
        p.get("id").and_then(Value::as_str).map(parse).transpose()
    };
    if let Some(label) = intent.get("leased_by").and_then(Value::as_str) {
        let p = principals
            .and_then(|m| m.get(label))
            .ok_or(format!("fixture: unknown leased_by {label}"))?;
        return id_of(p);
    }
    let drivers: Vec<&Value> = principals
        .into_iter()
        .flat_map(|m| m.values())
        .filter(|p| p.get("kind").and_then(Value::as_str) == Some("driver"))
        .collect();
    let lifecycle = drivers.iter().find(|p| {
        p.get("capabilities")
            .and_then(Value::as_array)
            .is_some_and(|c| c.iter().any(|x| x == "lifecycle"))
    });
    match lifecycle.or(drivers.first()) {
        Some(p) => id_of(p),
        None => Ok(None),
    }
}

pub(crate) fn seed<S: FixtureStore>(h: &mut Harness<S>, fixture: &Value) -> R {
    let now = fixture
        .get("clock")
        .and_then(|c| c.get("now_utc_ms"))
        .and_then(Value::as_u64)
        .unwrap_or(1_700_000_000_000);
    let mut writes: BTreeMap<SwarmId, LifecycleWrite> = BTreeMap::new();
    let mut seq: BTreeMap<SwarmId, u64> = BTreeMap::new();
    let node = h.node;
    let default = h.swarm;
    let store = h.service.store_mut();
    // A fixture does not say who asked for a member: any of its drivers.
    let every_driver: AskedBy = Some(fixture_drivers(fixture)?.into_iter().collect());
    for m in items(fixture, "lineage") {
        let swarm = swarm_of(m, default)?;
        ensure(&mut writes, store, swarm, now)?;
        let state = LineageState::parse(text(m, "state")?).ok_or("lineage state")?;
        let activated_epoch = match opt_u64(m, "activated_epoch") {
            Some(e) => Some(e),
            None if state == LineageState::Active => Some(1),
            None => None,
        };
        let member = LineageMember {
            swarm,
            member_id: parse(text(m, "member_id")?)?,
            generation: opt_u64(m, "generation").unwrap_or(1),
            parent: parse(text(m, "parent_member_id")?)?,
            pool: pool_of(m)?,
            // `"grants": null` is a member on the default rules (an imported Role
            // without grants); an absent key stays the explicit empty list.
            grants_json: if m.get("grants").is_some_and(Value::is_null) {
                None
            } else {
                Some(grants_json(m)?)
            },
            depth: opt_u64(m, "depth")
                .unwrap_or(1)
                .try_into()
                .map_err(|_| "depth")?,
            state,
            origin_node: node,
            admitted_at: WallMs(opt_u64(m, "admitted_at_ms").unwrap_or(now)),
            activated_at: match opt_u64(m, "activated_at_ms") {
                Some(t) => Some(WallMs(t)),
                None if state != LineageState::Admitted => Some(WallMs(now)),
                None => None,
            },
            activated_epoch,
            terminated_at: (state == LineageState::Terminated).then_some(WallMs(now)),
            terminated_reason: match m.get("terminated_reason").and_then(Value::as_str) {
                Some(r) => Some(TerminationReason::parse(r).ok_or("terminated_reason")?),
                None if state == LineageState::Terminated => Some(TerminationReason::Terminated),
                None => None,
            },
            terminated_by: (state == LineageState::Terminated).then(|| "fixture".to_owned()),
        };
        let w = writes.get_mut(&swarm).ok_or("lineage write")?;
        w.asked
            .insert(member.member_id.clone(), every_driver.clone());
        w.lineage.push(member);
    }
    for p in items(fixture, "proposals") {
        let swarm = swarm_of(p, default)?;
        ensure(&mut writes, store, swarm, now)?;
        let created = opt_u64(p, "created_at_ms").unwrap_or(now);
        let reasons = p
            .get("reasons")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice)
            .iter()
            .map(|r| {
                r.as_str()
                    .and_then(SpawnReason::parse)
                    .ok_or_else(|| "proposal reason".to_owned())
            })
            .collect::<Result<Vec<_>, _>>()?;
        let state = match p.get("state").and_then(Value::as_str) {
            Some(s) => ProposalState::parse(s).ok_or("proposal state")?,
            None => ProposalState::Pending,
        };
        let mut proposal = Proposal {
            proposal_id: parse(text(p, "proposal_id")?)?,
            swarm,
            parent: parse(text(p, "parent_member_id")?)?,
            member_id: parse(text(p, "member_id")?)?,
            pool: pool_of(p)?,
            binding_kind: kind_of(p)?,
            grants_json: grants_json(p)?,
            depth: opt_u64(p, "depth")
                .unwrap_or(1)
                .try_into()
                .map_err(|_| "depth")?,
            request_digest: digest(p, "request_digest")?,
            launch: LaunchDigests {
                launch: digest(p, "launch_digest")?,
                prompt: digest(p, "prompt_digest")?,
            },
            replay_key: parse(text(p, "replay_key")?)?,
            reasons,
            proposal_digest: [0; 32],
            state,
            created_at: WallMs(created),
            expires_at: WallMs(
                opt_u64(p, "expires_at_ms").unwrap_or(created.saturating_add(PROPOSAL_LIFETIME_MS)),
            ),
            decided_at: (state != ProposalState::Pending).then_some(WallMs(now)),
            decided_by: None,
            decision_auth: p
                .get("decision_auth_method")
                .and_then(Value::as_str)
                .and_then(AuthMethod::parse),
            decision_grant: None,
            asked_by: every_driver.clone(),
        };
        proposal.proposal_digest = swarm_kernel_proto::lifecycle::proposal_digest(swarm, &proposal)
            .ok_or("proposal digest")?;
        writes
            .get_mut(&swarm)
            .ok_or("proposal write")?
            .proposals
            .push(proposal);
    }
    for i in items(fixture, "intents") {
        let swarm = swarm_of(i, default)?;
        ensure(&mut writes, store, swarm, now)?;
        if let Some(member) = i.get("member_id").and_then(Value::as_str) {
            store.seed_used(&swarm, &parse(member)?)?;
        }
        let next = {
            let existing = store.all_intents(&swarm)?;
            let base = existing.iter().map(|x| x.seq).max().unwrap_or(0);
            let s = seq.entry(swarm).or_insert(base);
            *s = s.saturating_add(1);
            *s
        };
        let issued = opt_u64(i, "issued_at_ms").unwrap_or(now);
        let launch = match (
            opt_digest(i, "launch_digest")?,
            opt_digest(i, "prompt_digest")?,
        ) {
            (Some(launch), Some(prompt)) => Some(LaunchDigests { launch, prompt }),
            (None, None) => None,
            _ => return Err("intent: launch_digest and prompt_digest go together".into()),
        };
        let expected_session = match i.get("expected_session") {
            Some(s) if !s.is_null() => Some(SessionPin {
                session_id: parse(text(s, "session_id")?)?,
                epoch: opt_u64(s, "epoch").ok_or("expected_session epoch")?,
            }),
            _ => None,
        };
        // As in the kernel, an `archive` names the native handle of its session.
        let binding = match (i.get("binding"), &expected_session) {
            (Some(b), _) if !b.is_null() => Some(serde_json::to_vec(b).map_err(|e| e.to_string())?),
            (_, Some(pin)) if i.get("kind").and_then(Value::as_str) == Some("archive") => {
                let session = store.session(&pin.session_id).map_err(|e| e.to_string())?;
                Some(match session {
                    Some(s) => s.binding,
                    None => br#"{"kind":"paseo","handle":"fixture-agent-gone"}"#.to_vec(),
                })
            }
            _ => None,
        };
        let state = match i.get("state").and_then(Value::as_str) {
            Some(s) => IntentState::parse(s).ok_or("intent state")?,
            None => IntentState::Pending,
        };
        let principal = lease_principal(fixture, i)?;
        // `binding_kind` (default `paseo`) and the effect-domain pin (SPEC §15.8):
        // `pin: {driver_id?, kind?}` or `null`; by default an intent that may have run,
        // and every `cleanup`, is pinned to its lease principal and kind, as the kernel
        // pins it.
        let binding_kind = kind_of(i)?;
        let outcome_unknown = i
            .get("outcome_unknown")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let pin = match i.get("pin") {
            Some(Value::Null) => None,
            Some(p) => Some(EffectDomain {
                principal: match p.get("driver_id").and_then(Value::as_str) {
                    Some(d) => parse(d)?,
                    None => principal.ok_or("pin: no driver to pin to")?,
                },
                kind: match p.get("kind").and_then(Value::as_str) {
                    Some(k) => BindingKind::parse(k).map_err(|e| format!("pin kind: {e}"))?,
                    None => binding_kind.clone(),
                },
            }),
            None => principal
                .filter(|_| {
                    intent_may_have_run(state, outcome_unknown)
                        || outcome_unknown
                        || i.get("kind").and_then(Value::as_str) == Some("cleanup")
                })
                .map(|principal| EffectDomain {
                    principal,
                    kind: binding_kind.clone(),
                }),
        };
        let intent = Intent {
            intent_id: parse(text(i, "intent_id")?)?,
            swarm,
            seq: next,
            kind: IntentKind::parse(text(i, "kind")?).ok_or("intent kind")?,
            member: i
                .get("member_id")
                .and_then(Value::as_str)
                .map(parse)
                .transpose()?,
            generation: opt_u64(i, "generation"),
            origin: IntentOrigin::parse(text(i, "origin")?).ok_or("intent origin")?,
            expected_session,
            binding,
            launch,
            placement: None,
            ext: IntentPart {
                project_ref: i
                    .get("project_ref")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                publication_digest: opt_digest(i, "publication_digest")?,
            },
            depends_on: i
                .get("depends_on")
                .and_then(Value::as_array)
                .map_or(&[][..], Vec::as_slice)
                .iter()
                .map(|d| {
                    d.as_str()
                        .ok_or("depends_on")
                        .map_err(str::to_owned)
                        .and_then(parse)
                })
                .collect::<Result<_, _>>()?,
            replay_key: parse(text(i, "replay_key")?)?,
            state,
            lease_epoch: opt_u64(i, "lease_epoch").unwrap_or(0),
            outcome_unknown: i
                .get("outcome_unknown")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            lease: match opt_u64(i, "driver_epoch") {
                None => None,
                // An `attach_epoch` is at least 1; `driver_epoch` is 0 before any attach.
                Some(driver_epoch) => Some(IntentLease {
                    driver_epoch,
                    idempotent: i
                        .get("idempotent")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    principal: principal.ok_or("lease: no driver that leased it")?,
                    attach_epoch: opt_u64(i, "attach_epoch").unwrap_or(driver_epoch).max(1),
                }),
            },
            binding_kind: binding_kind.clone(),
            pin,
            issued_at: WallMs(issued),
            expires_at: WallMs(
                opt_u64(i, "expires_at_ms").unwrap_or(issued.saturating_add(INTENT_TTL_MS)),
            ),
            settled_at: state.is_terminal().then_some(WallMs(now)),
            reason: None,
            exempt: i.get("exempt").and_then(Value::as_bool).unwrap_or(false),
        };
        writes
            .get_mut(&swarm)
            .ok_or("intent write")?
            .intents
            .push(IntentUpsert {
                intent,
                expected: None,
            });
    }
    let revision = fixture.get("lineage_revision").and_then(Value::as_u64);
    for (_, mut w) in writes {
        match revision {
            Some(r) => w.lineage_revision = r,
            None if !w.lineage.is_empty() => {
                w.raise_lineage().map_err(|e| e.to_string())?;
            }
            None => {}
        }
        let (ended, rest) = std::mem::take(&mut w.lineage)
            .into_iter()
            .partition(|m| m.state == LineageState::Terminated);
        w.lineage = rest;
        store.seed_ended_lineage(ended)?;
        // The state of a fixture is given: an open `reset` may name a session that is over.
        let intents = std::mem::take(&mut w.intents);
        store.commit_lifecycle(w).map_err(|e| e.to_string())?;
        for u in intents {
            store.seed_intent(u)?;
        }
    }
    for l in items(fixture, "launches") {
        let swarm = swarm_of(l, default)?;
        let record = store
            .authority(&swarm)
            .map_err(|e| e.to_string())?
            .ok_or("launch fixture: Swarm without an authority record")?;
        let mut w = LifecycleWrite::new(swarm, WallMs(now), record.lineage_revision);
        w.launch = Some(ApprovedLaunch {
            swarm,
            member_id: parse(text(l, "member_id")?)?,
            generation: opt_u64(l, "generation").unwrap_or(0),
            launch: LaunchDigests {
                launch: digest(l, "launch_digest")?,
                prompt: digest(l, "prompt_digest")?,
            },
            binding_kind: BindingKind::parse(text(l, "binding_kind")?)
                .map_err(|e| format!("launch binding_kind: {e}"))?,
        });
        store.commit_lifecycle(w).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Final lifecycle expectations:
///
/// - `lineage: {member_id: {state?, generation?, depth?, parent_member_id?,
///   terminated_reason?}}` against the member's latest generation; `{"absent": true}`
///   for a member with no record;
/// - `intents_of: {member_id: [{kind, state?, reason?, origin?, lease_epoch?,
///   outcome_unknown?, binding_kind?, pin?: {driver_id, kind} | null}]}`: every intent
///   of the member in issue order;
/// - `intent_counts: {state: n}` over the harness Swarm;
/// - `proposals_by_member: {member_id: [state, …]}` in creation order;
/// - `spawn_history: n` automatic admissions recorded for the harness Swarm;
/// - `approved_launch: {member_id: {generation, launch_digest, prompt_digest,
///   binding_kind?}}` (generation 0 for configured members; `null` for none; the kind
///   is compared when named).
pub(crate) fn check_final<S: FixtureStore>(h: &Harness<S>, e: &crate::vectors::Expect<'_>) -> R {
    use crate::vectors::check;
    let store = h.service.store();
    let swarm = h.swarm;
    if let Some(want) = e.get("lineage").and_then(Value::as_object) {
        let all = store.all_lineage(&swarm)?;
        for (id, w) in want {
            let latest = all
                .iter()
                .filter(|m| m.member_id.as_str() == id)
                .max_by_key(|m| m.generation);
            if w.get("absent").and_then(Value::as_bool) == Some(true) {
                crate::vectors::only(&format!("lineage {id}"), w, &["absent"])?;
                check(&format!("lineage {id} absent"), latest.is_none(), true)?;
                continue;
            }
            let m = latest.ok_or(format!("lineage {id}: no record"))?;
            let got = serde_json::json!({
                "state": m.state.as_str(),
                "generation": m.generation,
                "depth": m.depth,
                "parent_member_id": m.parent.as_str(),
                "terminated_reason": m.terminated_reason.map(|r| r.as_str()),
            });
            for (k, v) in w.as_object().ok_or("lineage entry")? {
                // `generations`: every record of the member, oldest first.
                if k == "generations" {
                    let mut mine: Vec<&LineageMember> =
                        all.iter().filter(|m| m.member_id.as_str() == id).collect();
                    mine.sort_by_key(|m| m.generation);
                    let want = v.as_array().ok_or("lineage generations")?;
                    check(&format!("lineage {id} generations"), mine.len(), want.len())?;
                    for (m, w) in mine.iter().zip(want) {
                        let g = serde_json::json!({
                            "generation": m.generation,
                            "state": m.state.as_str(),
                            "terminated_reason": m.terminated_reason.map(|r| r.as_str()),
                        });
                        for (gk, gv) in w.as_object().ok_or("lineage generation")? {
                            check(
                                &format!("lineage {id} generation {}.{gk}", m.generation),
                                g.get(gk),
                                Some(gv),
                            )?;
                        }
                    }
                    continue;
                }
                check(&format!("lineage {id}.{k}"), got.get(k), Some(v))?;
            }
        }
    }
    let intents = store.all_intents(&swarm)?;
    if let Some(want) = e.get("intents_of").and_then(Value::as_object) {
        for (id, w) in want {
            let mine: Vec<Value> = intents
                .iter()
                .filter(|i| i.member.as_ref().is_some_and(|m| m.as_str() == id))
                .map(|i| {
                    serde_json::json!({
                        "kind": i.kind.as_str(),
                        "state": i.state.as_str(),
                        "reason": i.reason.map(|r| r.as_str()),
                        "origin": i.origin.as_str(),
                        "lease_epoch": i.lease_epoch,
                        "outcome_unknown": i.outcome_unknown,
                        "binding_kind": i.binding_kind.as_str(),
                        "pin": i.pin.as_ref().map(|p| serde_json::json!({
                            "driver_id": p.principal.to_string(),
                            "kind": p.kind.as_str(),
                        })),
                    })
                })
                .collect();
            let w = w.as_array().ok_or("intents_of entry")?;
            // Without this a misspelled ID with no intents would check nothing.
            let used = store.used_id(&swarm, &parse(id)?);
            if w.is_empty() && used.map_err(|e| e.to_string())? == UsedId::No {
                return Err(format!("intents_of: the Swarm never had a member {id:?}"));
            }
            check(&format!("intents of {id}: count"), mine.len(), w.len())?;
            for (n, (got, want)) in mine.iter().zip(w).enumerate() {
                for (k, v) in want.as_object().ok_or("intent expectation")? {
                    check(&format!("intents of {id}[{n}].{k}"), got.get(k), Some(v))?;
                }
            }
        }
    }
    if let Some(want) = e.get("intent_counts").and_then(Value::as_object) {
        for (state, n) in want {
            let count = intents.iter().filter(|i| i.state.as_str() == state).count();
            check(
                &format!("intents {state}"),
                u64::try_from(count).ok(),
                n.as_u64(),
            )?;
        }
    }
    if let Some(want) = e.get("proposals_by_member").and_then(Value::as_object) {
        let mut all = store.all_proposals(&swarm)?;
        all.sort_by_key(|p| p.created_at.0);
        for (id, w) in want {
            let got: Vec<&str> = all
                .iter()
                .filter(|p| p.member_id.as_str() == id)
                .map(|p| p.state.as_str())
                .collect();
            let w: Vec<&str> = w
                .as_array()
                .ok_or("proposals_by_member entry")?
                .iter()
                .filter_map(Value::as_str)
                .collect();
            check(&format!("proposals of {id}"), got, w)?;
        }
    }
    // `approved_launch: {member_id: {generation, launch_digest, prompt_digest,
    // binding_kind?} | null}`; the kind is compared when the vector names it.
    if let Some(want) = e.get("approved_launch").and_then(Value::as_object) {
        for (id, w) in want {
            let generation = w.get("generation").and_then(Value::as_u64).unwrap_or(0);
            let got = store
                .approved_launch(&swarm, &parse(id)?, generation)
                .map_err(|e| e.to_string())?
                .map(|l| {
                    let mut got = serde_json::json!({
                        "generation": generation,
                        "launch_digest": Digest::sha256(&l.launch.launch).as_str(),
                        "prompt_digest": Digest::sha256(&l.launch.prompt).as_str(),
                    });
                    if w.get("binding_kind").is_some()
                        && let Some(o) = got.as_object_mut()
                    {
                        o.insert("binding_kind".into(), l.binding_kind.as_str().into());
                    }
                    got
                });
            let want = (!w.is_null()).then(|| w.clone());
            check(&format!("approved launch of {id}"), got, want)?;
        }
    }
    if let Some(n) = e.get("spawn_history").and_then(Value::as_u64) {
        let got = store
            .spawns_since(&swarm, WallMs(0))
            .map_err(|e| e.to_string())?;
        check("spawn_history", u64::try_from(got).ok(), Some(n))?;
    }
    Ok(())
}

/// Replaces `params.use_results: {param: "step.path.to.field"}` with values from
/// earlier step results (dotted paths into the result object).
pub(crate) fn substitute(
    params: &mut Value,
    results: &BTreeMap<String, serde_json::Map<String, Value>>,
) -> R {
    let Some(p) = params.as_object_mut() else {
        return Ok(());
    };
    let Some(uses) = p.remove("use_results") else {
        return Ok(());
    };
    for (param, path) in uses.as_object().ok_or("use_results")? {
        let path = path.as_str().ok_or("use_results path")?;
        let mut parts = path.split('.');
        let step = parts.next().ok_or("use_results step")?;
        let mut value = Value::Object(
            results
                .get(step)
                .cloned()
                .ok_or(format!("use_results: no result from {step}"))?,
        );
        // A numeric segment indexes an array (`l.intents.0.intent_id`).
        for part in parts {
            let next = match (&value, part.parse::<usize>()) {
                (Value::Array(items), Ok(n)) => items.get(n),
                _ => value.get(part),
            };
            value = next
                .cloned()
                .ok_or(format!("use_results: {path} not found"))?;
        }
        p.insert(param.clone(), value);
    }
    Ok(())
}
