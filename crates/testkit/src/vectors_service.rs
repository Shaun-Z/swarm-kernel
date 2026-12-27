//! Service-layer vectors: each runs against a real [`Service`] over [`MemoryStore`]
//! through [`Harness`], built from the vector's `fixture` (per-case `fixture` keys
//! override it). Step-based vectors share one engine ([`run_steps`]); the others have
//! an adapter each.
//!
//! [`Service`]: swarm_kernel_server::Service
//! [`MemoryStore`]: crate::store::MemoryStore

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};
use swarm_kernel_core::delivery::DeliveryState;
use swarm_kernel_core::ids::{DeliveryId, SwarmId};
use swarm_kernel_server::conn::{Connection, Step};
use swarm_kernel_server::{Caller, Event};

use crate::backend::FixtureStore;
use crate::fakes::SeededRandom;
use crate::harness::{Harness, NoTokens, Response, merge, parse};
use crate::store::points;
use crate::vectors::{Expect, R, Vector, check};

/// Runs the adapter for `v`, or `None` if there is none (reported as deferred).
pub(crate) fn run<S: FixtureStore>(v: &Vector) -> Option<R> {
    let f: fn(&Vector) -> R = match v.id.as_str() {
        "policy-swarm-register-idempotent-and-opaque-locator" => steps_vector::<S>,
        "policy-policy-out-of-scope-swarm-not-found" => out_of_scope::<S>,
        "policy-identifier-validation-and-no-trim" => identifier_validation::<S>,
        "policy-session-bind-epoch-increment-and-revocation" => steps_vector::<S>,
        "policy-policy-commit-valid-and-jcs-digest" => steps_vector::<S>,
        "policy-policy-commit-revision-conflict-and-op-idempotency" => steps_vector::<S>,
        "policy-policy-commit-unknown-scope-member-kept" => steps_vector::<S>,
        "policy-policy-commit-validation-errors" => policy_validation_errors::<S>,
        "policy-policy-delegation-ancestor-chain-and-parent-exception" => delegation::<S>,
        "policy-policy-grants-omitted-vs-empty" => grants_omitted_vs_empty::<S>,
        "policy-v04-format-2-validation-errors" => policy_validation_errors::<S>,
        "policy-v04-contact-members-invalid" => policy_validation_errors::<S>,
        "message-send-valid-admit-and-seq" => send_valid::<S>,
        "message-send-stale-or-unknown-session-and-self-send" => send_session_checks::<S>,
        "message-send-queue-backpressure-busy" => send_busy::<S>,
        "message-send-idempotency-retry-and-conflict" => steps_vector::<S>,
        "message-send-reply-to-causal-and-cross-thread" => send_reply_to::<S>,
        "message-read-acl-member-operator-driver" => read_acl::<S>,
        "message-list-ordering-filter-and-pagination" => steps_vector::<S>,
        "message-send-field-utf8-byte-and-control-limits" => send_field_limits::<S>,
        "message-send-lease-result-exceeds-max-frame" => send_max_frame::<S>,
        "policy-swarm-register-scope-and-foreign-natural-key" => steps_vector::<S>,
        "message-cross-driver-attestation-not-found" => cross_driver::<S>,
        "driver-lease-provider-cap-and-occupancy" => case_steps::<S>,
        "driver-lease-provider-cap-run-and-hold" => case_steps::<S>,
        "driver-lease-round-robin-across-senders" => case_steps::<S>,
        "driver-lease-authorization-loss-outcome-unknown" => steps_vector::<S>,
        "driver-reconcile-ignores-closed-lease" => steps_vector::<S>,
        "driver-lease-cap-blocked-recipient-skipped" => steps_vector::<S>,
        "driver-lease-cross-recipient-oldest-admission" => steps_vector::<S>,
        "driver-lease-handed-off-sets-occupancy-running" => steps_vector::<S>,
        "driver-lease-member-level-recheck-after-rebind" => steps_vector::<S>,
        "driver-lease-recorded-capability-governs-refusal" => steps_vector::<S>,
        "driver-delivery-resolve-operator-guards" => resolve_guards::<S>,
        "driver-delivery-resolve-cancel" => steps_vector::<S>,
        "driver-events-envelope-and-scoping" => events_scoping::<S>,
        "driver-lease-concurrency-cap-and-occupancy" => steps_vector::<S>,
        "driver-lease-fifo-per-pair-and-no-thread-barrier" => lease_fifo::<S>,
        "driver-lease-ttl-expiry-lapse-rule" => lease_ttl::<S>,
        "driver-reconcile-evidence-and-stale-sessions" => reconcile_evidence::<S>,
        "driver-reconcile-refused-from-dispatching-and-uncertain" => reconcile_refused::<S>,
        "driver-reconcile-missing-queue-row-is-unknown" => reconcile_missing_row::<S>,
        "driver-report-wrong-driver-and-outcome-validation" => report_validation::<S>,
        "errors-corrupt-store-and-internal-no-leak" => corrupt_and_internal::<S>,
        "errors-duplicate-inflight-request-id" => duplicate_inflight::<S>,
        "errors-inflight-cap-busy" => inflight_cap::<S>,
        "errors-forbidden-no-existence-leak" => forbidden_no_leak::<S>,
        "errors-not-found-indistinguishable" => not_found_indistinguishable::<S>,
        _ => return None,
    };
    Some(f(v))
}

// ---------------------------------------------------------------- helpers

fn field<'a>(v: &'a Value, key: &str) -> Result<&'a Value, String> {
    v.get(key).ok_or_else(|| format!("missing `{key}`"))
}

fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str, String> {
    field(v, key)?
        .as_str()
        .ok_or_else(|| format!("`{key}` is not a string"))
}

fn array<'a>(v: &'a Value, key: &str) -> Result<&'a Vec<Value>, String> {
    field(v, key)?
        .as_array()
        .ok_or_else(|| format!("`{key}` is not an array"))
}

fn state(t: &str) -> Result<DeliveryState, String> {
    DeliveryState::parse(t).ok_or_else(|| format!("unknown state `{t}`"))
}

fn fixture(v: &Vector) -> Result<&Value, String> {
    field(&v.input, "fixture")
}

/// The harness for case `case` (its `fixture` overrides the vector's).
fn harness_for<S: FixtureStore>(v: &Vector, case: Option<&Value>) -> Result<Harness<S>, String> {
    Harness::<S>::from_fixture(&merge(fixture(v)?, case.and_then(|c| c.get("fixture"))))
}

fn want_code(r: &Response, want: &str) -> R {
    check("error_code", r.code(), Some(want))
}

fn ok<'a>(r: &'a Response, what: &str) -> Result<&'a Map<String, Value>, String> {
    r.ok()
        .ok_or_else(|| format!("{what}: refused with {:?}", r.code()))
}

fn last_seq<S: FixtureStore>(h: &Harness<S>) -> Option<u64> {
    h.service
        .store()
        .last_seq(&h.swarm, &h.node)
        .ok()
        .flatten()
        .map(|s| s.get())
}

/// The error object of a response without its request id, to compare refusals.
fn error_body(r: &Response) -> Result<Value, String> {
    let v: Value = serde_json::from_slice(&r.raw).map_err(|e| e.to_string())?;
    v.get("error")
        .cloned()
        .ok_or("not an error response".into())
}

fn no_data(r: &Response) -> R {
    check(
        "error data",
        r.result.as_ref().err().and_then(|x| x.data.as_ref()),
        None,
    )
}

/// A valid `message.send` from `from`'s current session.
fn send_params<S: FixtureStore>(
    h: &Harness<S>,
    from: &str,
    to: &str,
    key: &str,
) -> Result<Value, String> {
    Ok(json!({
        "swarm_id": h.swarm.to_string(),
        "from": h.session_of(from)?,
        "to": to,
        "thread_id": "t-1",
        "summary": "summary",
        "body": "body",
        "idempotency_key": key,
    }))
}

/// Sends `from` → `to` through the driver that bound `from`.
fn member_send<S: FixtureStore>(
    h: &mut Harness<S>,
    from: &str,
    to: &str,
    key: &str,
) -> Result<Response, String> {
    let params = send_params(h, from, to, key)?;
    let driver = h.driver_of(from)?;
    Ok(h.call(&driver, "message.send", &params))
}

/// The caller of a step: `caller` label, else `caller_role`/`role`, else `default`.
fn caller_of<S: FixtureStore>(
    h: &Harness<S>,
    step: &Value,
    default: Option<&str>,
) -> Result<Caller, String> {
    if let Some(label) = step.get("caller").and_then(Value::as_str)
        && h.principals.contains_key(label)
    {
        return h.caller(label);
    }
    if let Some(role) = step
        .get("caller_role")
        .or_else(|| step.get("role"))
        .and_then(Value::as_str)
    {
        return h.by_role(role);
    }
    match default {
        Some(label) => h.caller(label),
        None => h.by_role("operator"),
    }
}

pub(crate) fn check_states<S: FixtureStore>(h: &Harness<S>, want: &Value) -> R {
    let want = want.as_object().ok_or("delivery_states")?;
    for (id, w) in want {
        let rec = h
            .record(&parse::<DeliveryId>(id)?)
            .ok_or(format!("{id} missing"))?;
        let e = Expect::new(w)?;
        if let Some(s) = e.str("state") {
            check(&format!("{id}: state"), rec.status.state, state(s)?)?;
        }
        if let Some(u) = e.bool("outcome_unknown") {
            check(
                &format!("{id}: outcome_unknown"),
                rec.status.outcome_unknown,
                u,
            )?;
        }
        if let Some(n) = e.get("lease_epoch").and_then(Value::as_u64) {
            check(&format!("{id}: lease_epoch"), rec.lease_epoch, n)?;
        }
        // The persisted lease disposition (SPEC §7.1, Lead #224 N1).
        if let Some(open) = e.bool("lease_open") {
            check(&format!("{id}: lease_open"), rec.lease_open, open)?;
        }
        // SPEC §15.9: the stranded mark and the recorded deduplication domain
        // (`{driver_id, kind, handle}` or null).
        if let Some(m) = e.bool("stranded") {
            check(&format!("{id}: stranded"), rec.domain.stranded, m)?;
        }
        if let Some(want) = e.get("domain") {
            let got = rec.domain.domain.as_ref().map(|d| {
                serde_json::json!({"driver_id": d.principal.to_string(),
                    "kind": d.kind.as_str(), "handle": d.handle.as_str()})
            });
            check(
                &format!("{id}: domain"),
                got.as_ref(),
                Some(want).filter(|v| !v.is_null()),
            )?;
        }
        // SPEC §14.15; a field named as null must be absent.
        let hold = [
            ("expires_at_ms", Some(rec.expires_at.0)),
            ("hard_end_ms", rec.hold.map(|h| h.hard_end.0)),
            ("held_remaining_ms", rec.hold.and_then(|h| h.remaining_ms)),
        ];
        for (key, got) in hold {
            if let Some(n) = e.get(key) {
                check(&format!("{id}: {key}"), got, n.as_u64())?;
            }
        }
        e.finish().map_err(|m| format!("{id}: {m}"))?;
    }
    Ok(())
}

fn lease_ids(r: &Map<String, Value>) -> Result<Vec<String>, String> {
    Ok(r.get("leases")
        .and_then(Value::as_array)
        .ok_or("leases")?
        .iter()
        .filter_map(|l| {
            l.get("delivery_id")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .collect())
}

// ---------------------------------------------------------------- step engine

/// Defaults a step may inherit from its vector.
#[derive(Clone, Copy, Default)]
struct Ctx<'a> {
    base_params: Option<&'a Value>,
    caller: Option<&'a str>,
}

/// Runs one step. Forms: `{method, params}`; a member send `{caller: <member>, to}`;
/// an idempotency send `{from_member, overrides}` on `base_params`. Params may use
/// `use_cursor_from` and `from.use_session_from` to reference earlier results.
/// Puts the session that an earlier step answered in the place of each
/// `{"use_session_from": "<step>"}`.
fn fill_sessions(params: &mut Value, results: &BTreeMap<String, Map<String, Value>>) -> R {
    if let Some(name) = params.get("use_session_from").and_then(Value::as_str) {
        let session = results.get(name).and_then(|r| r.get("session"));
        *params = session.cloned().ok_or(format!("no session from {name}"))?;
        return Ok(());
    }
    match params {
        Value::Object(o) => o.values_mut().try_for_each(|v| fill_sessions(v, results)),
        Value::Array(a) => a.iter_mut().try_for_each(|v| fill_sessions(v, results)),
        _ => Ok(()),
    }
}

fn run_step<S: FixtureStore>(
    h: &mut Harness<S>,
    step: &Value,
    index: usize,
    ctx: Ctx<'_>,
    results: &BTreeMap<String, Map<String, Value>>,
) -> Result<Response, String> {
    let earlier = |name: &str| {
        results
            .get(name)
            .ok_or(format!("no result from step {name}"))
    };
    if let Some(member) = step.get("from_member").and_then(Value::as_str) {
        let mut params = ctx.base_params.ok_or("base_params")?.clone();
        let (Some(p), Some(o)) = (
            params.as_object_mut(),
            field(step, "overrides")?.as_object(),
        ) else {
            return Err("overrides".into());
        };
        for (k, v) in o {
            p.insert(k.clone(), v.clone());
        }
        if let Some(from) = p
            .get("from")
            .and_then(|f| f.get("use_session_from"))
            .and_then(Value::as_str)
        {
            let session = earlier(from)?.get("session").cloned().ok_or("session")?;
            p.insert("from".into(), session);
        }
        let epoch = p
            .get("from")
            .and_then(|f| f.get("epoch"))
            .and_then(Value::as_u64);
        check(
            "epoch_at_call",
            epoch,
            step.get("epoch_at_call").and_then(Value::as_u64),
        )?;
        let driver = h.driver_of(member)?;
        return Ok(h.call(&driver, "message.send", &params));
    }
    if step.get("to").is_some() && step.get("params").is_none() {
        let from = text(step, "caller")?;
        return member_send(h, from, text(step, "to")?, &format!("step-{index}"));
    }
    let mut params = field(step, "params")?.clone();
    if let Some(p) = params.as_object_mut()
        && let Some(from) = p.remove("use_cursor_from")
    {
        let from = from.as_str().ok_or("use_cursor_from")?;
        let cursor = earlier(from)?
            .get("next_cursor")
            .cloned()
            .ok_or("next_cursor")?;
        p.insert("cursor".into(), cursor);
    }
    fill_sessions(&mut params, results)?;
    let caller = caller_of(h, step, ctx.caller)?;
    let method = text(step, "method")?;
    // The operator approved exactly this request.
    if step.get("approved") == Some(&json!(true)) {
        h.approve("operator", method, &params)?;
    }
    // Lifecycle work of this kind, under the `intent_id` of the params, that the caller
    // leases before it binds.
    if let Some(kind) = step.get("intent") {
        let member = text(&params, "member_id")?;
        let digest = format!("sha256:{}", "a".repeat(64));
        let mut intent = json!({"intent_id": field(&params, "intent_id")?, "kind": kind,
            "member_id": member, "origin": "apply", "replay_key": format!("rk-{index}"),
            "launch_digest": digest, "prompt_digest": digest});
        if kind == "reset" {
            let of = h.session_of(member)?;
            let intent = intent.as_object_mut().ok_or("intent")?;
            intent.insert("expected_session".into(), of);
        }
        h.seed_intents(&json!({"intents": [intent]}))?;
        let work = json!({"swarm_id": h.swarm.to_string()});
        ok(&h.call(&caller, "driver.intents", &work), "driver.intents")?;
    }
    Ok(h.call(&caller, method, &params))
}

/// Checks one step expectation against its response.
fn check_step(
    name: &str,
    w: &Value,
    r: &Response,
    results: &BTreeMap<String, Map<String, Value>>,
) -> R {
    let e = Expect::new(w)?;
    e.ignore(&["name"]);
    if let Some(c) = e.str("error_code") {
        want_code(r, c)?;
        if let Some(reason) = e.str("error_reason") {
            let data = r.result.as_ref().err().and_then(|e| e.data.as_ref());
            let got = data.and_then(|d| d.get("reason")).and_then(Value::as_str);
            check("error_reason", got, Some(reason))?;
        }
        return e.finish();
    }
    let got = ok(r, name)?;
    let earlier = |n: &str| results.get(n).ok_or(format!("no step {n}"));
    let at = |path: &str| got.get(path);
    if let Some(want) = e.get("result") {
        check("result", &Value::Object(got.clone()), want)?;
    }
    if let Some(want) = e.get("result_fields").and_then(Value::as_object) {
        for (k, v) in want {
            check(&format!("result.{k}"), at(k), Some(v))?;
        }
    }
    for key in ["state", "revision", "created", "duplicate"] {
        if let Some(want) = e.get(key) {
            check(key, at(key), Some(want))?;
        }
    }
    if let Some(want) = e.get("epoch") {
        check(
            "epoch",
            got.get("session").and_then(|s| s.get("epoch")),
            Some(want),
        )?;
    }
    if e.bool("revoked_absent") == Some(true) {
        check("revoked", at("revoked"), None)?;
    }
    if let Some(want) = e.get("revoked_epoch") {
        check(
            "revoked.epoch",
            at("revoked").and_then(|x| x.get("epoch")),
            Some(want),
        )?;
    }
    if let Some(want) = e.get("origin_seq") {
        check(
            "origin_seq",
            at("message_id").and_then(|m| m.get("origin_seq")),
            Some(want),
        )?;
    }
    let matches = |id: &str, pattern: &Value| {
        let schema = json!({"type": "string", "pattern": pattern});
        crate::schema::Registry::get().holds("", false, &schema, &json!(id))
    };
    if let Some(pattern) = e.get("project_id_matches") {
        let id = at("project_id").and_then(Value::as_str).unwrap_or("");
        check("project_id_matches", matches(id, pattern), true)?;
        check(
            "project_id canonical",
            swarm_kernel_core::ids::ProjectId::parse(id).is_ok(),
            true,
        )?;
    }
    if let Some(pattern) = e.get("swarm_id_matches") {
        let id = at("swarm_id").and_then(Value::as_str).unwrap_or("");
        check("swarm_id_matches", matches(id, pattern), true)?;
        check("swarm_id canonical", SwarmId::parse(id).is_ok(), true)?;
    }
    for (key, f, same) in [
        ("same_project_id_as", "project_id", true),
        ("same_swarm_id_as", "swarm_id", true),
        ("different_swarm_id_from", "swarm_id", false),
        ("same_message_id_as", "message_id", true),
        ("same_delivery_id_as", "delivery_id", true),
    ] {
        if let Some(other) = e.str(key) {
            check(
                &format!("{key} {other}"),
                earlier(other)?.get(f) == at(f),
                same,
            )?;
        }
    }
    if let Some(want) = e.get("leases").and_then(Value::as_array) {
        let want: Vec<String> = want
            .iter()
            .filter_map(|x| x.as_str().map(str::to_owned))
            .collect();
        check("leases", lease_ids(got)?, want)?;
    }
    if let Some(n) = e.get("lease_count").and_then(Value::as_u64) {
        check(
            "lease_count",
            u64::try_from(lease_ids(got)?.len()).ok(),
            Some(n),
        )?;
    }
    if let Some(fields) = e.get("expected_fields").and_then(Value::as_array) {
        let first = at("leases").and_then(|l| l.get(0)).ok_or("no lease")?;
        for f in fields.iter().filter_map(Value::as_str) {
            check(&format!("lease has {f}"), first.get(f).is_some(), true)?;
        }
    }
    if e.bool("ordered_ascending") == Some(true) {
        let ids: Vec<(String, u64)> = at("messages")
            .and_then(Value::as_array)
            .ok_or("messages")?
            .iter()
            .filter_map(|m| {
                let id = m.get("message_id")?;
                Some((
                    id.get("origin_node")?.as_str()?.to_owned(),
                    id.get("origin_seq")?.as_u64()?,
                ))
            })
            .collect();
        check(
            "ascending",
            ids.windows(2).all(|w| matches!(w, [a, b] if a < b)),
            true,
        )?;
    }
    if e.bool("next_cursor_present") == Some(true) {
        check("next_cursor present", at("next_cursor").is_some(), true)?;
    }
    if e.bool("next_cursor_absent") == Some(true) {
        check("next_cursor", at("next_cursor"), None)?;
    }
    if let Some(scope) = e.get("preserved_scope") {
        let kept = at("policy")
            .and_then(|p| p.get("roles"))
            .and_then(Value::as_array)
            .is_some_and(|roles| {
                roles.iter().any(|r| {
                    r.get("grants")
                        .and_then(Value::as_array)
                        .is_some_and(|gs| gs.iter().any(|g| g.get("scope") == Some(scope)))
                })
            });
        check("preserved_scope", kept, true)?;
    }
    e.finish()
}

/// Runs `steps`, checks `step_expectations` and, if present, `delivery_states`.
fn run_steps<S: FixtureStore>(
    h: &mut Harness<S>,
    steps: &[Value],
    exp: &Expect<'_>,
    ctx: Ctx<'_>,
) -> R {
    let mut want: BTreeMap<&str, &Value> = BTreeMap::new();
    for e in exp
        .get("step_expectations")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        want.insert(text(e, "name")?, e);
    }
    let names: BTreeSet<&str> = steps
        .iter()
        .filter_map(|s| s.get("name")?.as_str())
        .collect();
    if let Some(orphan) = want.keys().find(|n| !names.contains(*n)) {
        return Err(format!("step expectation `{orphan}` names no step"));
    }
    let mut results: BTreeMap<String, Map<String, Value>> = BTreeMap::new();
    for (i, step) in steps.iter().enumerate() {
        let name = text(step, "name")?;
        let r = run_step::<S>(h, step, i, ctx, &results)?;
        if let Some(w) = want.get(name) {
            check_step(name, w, &r, &results).map_err(|m| format!("{name}: {m}"))?;
        }
        if let Some(map) = r.ok() {
            results.insert(name.to_owned(), map.clone());
        }
    }
    if let Some(states) = exp.get("delivery_states") {
        check_states(h, states)?;
    }
    Ok(())
}

fn steps_vector<S: FixtureStore>(v: &Vector) -> R {
    let exp = Expect::new(&v.expected)?;
    let mut h = harness_for::<S>(v, None)?;
    let ctx = Ctx {
        base_params: v.input.get("base_params"),
        caller: v.input.get("caller").and_then(Value::as_str),
    };
    run_steps(&mut h, array(&v.input, "steps")?, &exp, ctx)?;
    exp.finish()
}

/// `cases[]`, each with its own `fixture` override, `steps` and `expected`.
fn case_steps<S: FixtureStore>(v: &Vector) -> R {
    let exp = Expect::new(&v.expected)?;
    for case in array(&v.input, "cases")? {
        let name = text(case, "name")?;
        let mut h = harness_for::<S>(v, Some(case))?;
        let ce = Expect::new(field(case, "expected")?)?;
        run_steps(&mut h, array(case, "steps")?, &ce, Ctx::default())
            .and_then(|()| ce.finish())
            .map_err(|m| format!("{name}: {m}"))?;
    }
    check("all_cases_match", exp.bool("all_cases_match"), Some(true))?;
    exp.finish()
}

// ---------------------------------------------------------------- policy

/// A minimal valid policy whose members are `members` (role `worker`, provider codex).
fn policy_with(members: &[Value]) -> Value {
    let members: Vec<Value> = members
        .iter()
        .map(|m| json!({"member_id": m, "role_id": "worker", "pool": "codex"}))
        .collect();
    json!({"format": 2, "orchestrator_member_id": members.first().and_then(|m| m.get("member_id")).cloned().unwrap_or(json!("lead")),
        "roles": [{"role_id": "worker"}], "members": members,
        "concurrency": {"pools": {"codex": 1}, "expiry_minutes": 30}})
}

fn commit_params<S: FixtureStore>(
    h: &Harness<S>,
    revision: u64,
    policy: &Value,
    op: &str,
) -> Value {
    json!({"swarm_id": h.swarm.to_string(), "expected_revision": revision,
        "digest": format!("sha256:{}", "a".repeat(64)), "policy": policy, "operation_id": op})
}

fn out_of_scope<S: FixtureStore>(v: &Vector) -> R {
    let exp = Expect::new(&v.expected)?;
    let want = exp.str("all_error_code").ok_or("all_error_code")?;
    let mut h = harness_for::<S>(v, None)?;
    for call in array(&v.input, "calls")? {
        let caller = caller_of(&h, call, None)?;
        let r = h.call(&caller, text(call, "method")?, field(call, "params")?);
        want_code(&r, want)?;
    }
    exp.finish()
}

fn identifier_validation<S: FixtureStore>(v: &Vector) -> R {
    let exp = Expect::new(&v.expected)?;
    let code = exp.str("error_code").ok_or("error_code")?;
    let mut h = harness_for::<S>(v, None)?;
    let operator = h.by_role("operator")?;
    let mut all_rejected = true;
    // Member ids reach the kernel in a policy; swarm ids in any swarm-scoped call.
    for (i, id) in array(&v.input, "invalid_member_ids")?.iter().enumerate() {
        let params = commit_params(
            &h,
            0,
            &policy_with(std::slice::from_ref(id)),
            &format!("m-{i}"),
        );
        all_rejected &= h.call(&operator, "policy.commit", &params).code() == Some(code);
    }
    for id in array(&v.input, "invalid_swarm_ids")? {
        all_rejected &= h
            .call(&operator, "policy.get", &json!({"swarm_id": id}))
            .code()
            == Some(code);
    }
    check(
        "all_invalid_rejected",
        Some(all_rejected),
        exp.bool("all_invalid_rejected"),
    )?;
    let distinct = array(&v.input, "case_sensitive_distinct_member_ids")?;
    let params = commit_params(&h, 0, &policy_with(distinct), "case-1");
    ok(&h.call(&operator, "policy.commit", &params), "commit")?;
    let got = h.call(
        &operator,
        "policy.get",
        &json!({"swarm_id": h.swarm.to_string()}),
    );
    let members = ok(&got, "policy.get")?
        .get("policy")
        .and_then(|p| p.get("members"))
        .and_then(Value::as_array)
        .ok_or("members")?
        .iter()
        .filter_map(|m| m.get("member_id").cloned())
        .collect::<Vec<_>>();
    check(
        "distinct_case_preserved",
        Some(&members == distinct),
        exp.bool("distinct_case_preserved"),
    )?;
    exp.finish()
}

fn policy_validation_errors<S: FixtureStore>(v: &Vector) -> R {
    let exp = Expect::new(&v.expected)?;
    let want = exp.str("all_error_code").ok_or("all_error_code")?;
    let mut h = harness_for::<S>(v, None)?;
    let operator = h.by_role("operator")?;
    let get = json!({"swarm_id": h.swarm.to_string()});
    let before = h.call(&operator, "policy.get", &get).raw;
    let revision = fixture(v)?
        .get("policy_revision")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    for (i, case) in array(&v.input, "cases")?.iter().enumerate() {
        let params = commit_params(&h, revision, field(case, "policy")?, &format!("bad-{i}"));
        let r = h.call(&operator, "policy.commit", &params);
        want_code(&r, want).map_err(|m| format!("{}: {m}", text(case, "name").unwrap_or("?")))?;
    }
    if exp.bool("policy_unchanged") == Some(true) {
        let after = h.call(&operator, "policy.get", &get).raw;
        // Same answer apart from the request id.
        let strip = |raw: &[u8]| {
            serde_json::from_slice::<Value>(raw).ok().map(|mut v| {
                if let Some(o) = v.as_object_mut() {
                    o.remove("id");
                }
                v
            })
        };
        check("policy_unchanged", strip(&after), strip(&before))?;
    }
    exp.finish()
}

/// Cases `{from, to, expected_allowed, expected_error?, ancestor_active?}`; an
/// inactive ancestor is the `from` member's parent, unbound for the case.
fn send_cases<S: FixtureStore>(v: &Vector) -> R {
    let exp = Expect::new(&v.expected)?;
    for (i, case) in array(&v.input, "cases")?.iter().enumerate() {
        let name = text(case, "name")?;
        let mut h = harness_for::<S>(v, Some(case))?;
        let from = text(case, "from")?;
        if case.get("ancestor_active").and_then(Value::as_bool) == Some(false) {
            let policy = field(fixture(v)?, "policy")?;
            let parent = array(policy, "members")?
                .iter()
                .find(|m| m.get("member_id").and_then(Value::as_str) == Some(from))
                .and_then(|m| m.get("parent_member_id"))
                .and_then(Value::as_str)
                .ok_or(format!("{name}: {from} has no parent"))?;
            h.unbind(parent)?;
        }
        let r = member_send(&mut h, from, text(case, "to")?, &format!("c-{i}"))?;
        let allowed = case
            .get("expected_allowed")
            .and_then(Value::as_bool)
            .ok_or("expected_allowed")?;
        check(&format!("{name}: allowed"), r.ok().is_some(), allowed)?;
        if let Some(c) = case.get("expected_error").and_then(Value::as_str) {
            want_code(&r, c).map_err(|m| format!("{name}: {m}"))?;
        }
    }
    check("all_cases_match", exp.bool("all_cases_match"), Some(true))?;
    exp.finish()
}

fn delegation<S: FixtureStore>(v: &Vector) -> R {
    send_cases::<S>(v)
}

fn grants_omitted_vs_empty<S: FixtureStore>(v: &Vector) -> R {
    send_cases::<S>(v)
}

// ---------------------------------------------------------------- message

fn send_valid<S: FixtureStore>(v: &Vector) -> R {
    let exp = Expect::new(&v.expected)?;
    let mut h = harness_for::<S>(v, None)?;
    check(
        "node_id",
        h.node.to_string().as_str(),
        text(&v.input, "node_id")?,
    )?;
    let caller = h.by_role(text(&v.input, "caller_role")?)?;
    let _ = text(&v.input, "from_member_id")?;
    let requests = array(&v.input, "requests")?;
    let results = exp
        .get("results")
        .and_then(Value::as_array)
        .ok_or("results")?;
    check("results count", results.len(), requests.len())?;
    let operator = h.by_role("operator")?;
    for (req, want) in requests.iter().zip(results) {
        let r = h.call(&caller, text(req, "method")?, field(req, "params")?);
        let got = ok(&r, "send")?.clone();
        let e = Expect::new(want)?;
        for key in ["message_id", "state", "duplicate"] {
            if let Some(w) = e.get(key) {
                check(key, got.get(key), Some(w))?;
            }
        }
        if let Some(body) = e.get("body_preserved_verbatim") {
            let read = h.call(
                &operator,
                "message.get",
                &json!({"message_id": got.get("message_id")}),
            );
            let stored = ok(&read, "message.get")?
                .get("message")
                .and_then(|m| m.get("body"));
            check("body_preserved_verbatim", stored, Some(body))?;
        }
        e.finish()?;
    }
    exp.finish()
}

fn send_session_checks<S: FixtureStore>(v: &Vector) -> R {
    let exp = Expect::new(&v.expected)?;
    let mut h = harness_for::<S>(v, None)?;
    let before = last_seq(&h);
    for (i, case) in array(&v.input, "cases")?.iter().enumerate() {
        let name = text(case, "name")?;
        let caller = caller_of(&h, case, None)?;
        let params = json!({"swarm_id": h.swarm.to_string(), "from": field(case, "from")?,
            "to": field(case, "to")?, "thread_id": "t", "summary": "s", "body": "b",
            "idempotency_key": format!("k-{i}")});
        let r = h.call(&caller, "message.send", &params);
        want_code(&r, text(case, "expected_error")?).map_err(|m| format!("{name}: {m}"))?;
    }
    check("all_cases_match", exp.bool("all_cases_match"), Some(true))?;
    let used = last_seq(&h)
        .unwrap_or(0)
        .saturating_sub(before.unwrap_or(0));
    check(
        "origin_seq_consumed",
        Some(used),
        exp.get("origin_seq_consumed").and_then(Value::as_u64),
    )?;
    exp.finish()
}

fn send_busy<S: FixtureStore>(v: &Vector) -> R {
    let exp = Expect::new(&v.expected)?;
    let mut h = harness_for::<S>(v, None)?;
    let req = field(&v.input, "request")?;
    let before = last_seq(&h);
    let caller = h.by_role("driver")?;
    let r = h.call(&caller, text(req, "method")?, field(req, "params")?);
    want_code(&r, exp.str("error_code").ok_or("error_code")?)?;
    if exp.bool("data_has_non_negative_retry_after_ms") == Some(true) {
        let retry = r
            .result
            .as_ref()
            .err()
            .and_then(|e| e.data.as_ref())
            .and_then(|d| d.get("retry_after_ms"))
            .and_then(Value::as_u64);
        check("retry_after_ms", retry.is_some(), true)?;
    }
    check(
        "origin_seq_allocated",
        Some(last_seq(&h) != before),
        exp.bool("origin_seq_allocated"),
    )?;
    exp.finish()
}

fn send_reply_to<S: FixtureStore>(v: &Vector) -> R {
    let exp = Expect::new(&v.expected)?;
    let mut h = harness_for::<S>(v, None)?;
    let before = last_seq(&h).unwrap_or(0);
    let mut refusals = Vec::new();
    let mut accepted = 0u64;
    for (i, case) in array(&v.input, "cases")?.iter().enumerate() {
        let name = text(case, "name")?;
        let sender = text(case, "sender")?;
        let mut params = send_params(&h, sender, text(case, "to")?, &format!("r-{i}"))?;
        if let Some(p) = params.as_object_mut() {
            p.insert("thread_id".into(), field(case, "thread_id")?.clone());
            p.insert("reply_to".into(), field(case, "reply_to")?.clone());
        }
        let driver = h.driver_of(sender)?;
        let r = h.call(&driver, "message.send", &params);
        let want_ok = case
            .get("accepted")
            .and_then(Value::as_bool)
            .ok_or("accepted")?;
        check(&format!("{name}: accepted"), r.ok().is_some(), want_ok)?;
        if want_ok {
            accepted = accepted.saturating_add(1);
        } else {
            want_code(&r, text(case, "error_code")?).map_err(|m| format!("{name}: {m}"))?;
            refusals.push(error_body(&r)?);
        }
    }
    check("all_cases_match", exp.bool("all_cases_match"), Some(true))?;
    if exp.bool("unauthorized_and_nonexistent_indistinguishable") == Some(true) {
        let first = refusals.first().ok_or("no refusals")?;
        check(
            "identical refusals",
            refusals.iter().all(|r| r == first),
            true,
        )?;
    }
    if exp.bool("failed_sends_consume_zero_seq") == Some(true) {
        check(
            "seq used only by accepted sends",
            last_seq(&h).unwrap_or(0).saturating_sub(before),
            accepted,
        )?;
    }
    exp.finish()
}

/// Cases `{caller|role, method, params | viewer_member+target_message, expected_*}`.
fn read_cases<S: FixtureStore>(v: &Vector) -> R {
    let exp = Expect::new(&v.expected)?;
    let mut h = harness_for::<S>(v, None)?;
    for case in array(&v.input, "cases")? {
        let name = text(case, "name")?;
        let caller = caller_of(&h, case, None)?;
        let params = match case.get("params") {
            Some(p) => p.clone(),
            None => json!({"message_id": field(case, "target_message")?,
                "viewer": h.session_of(text(case, "viewer_member")?)?}),
        };
        let method = case
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("message.get");
        let r = h.call(&caller, method, &params);
        if let Some(c) = case.get("expected_error").and_then(Value::as_str) {
            want_code(&r, c).map_err(|m| format!("{name}: {m}"))?;
        } else {
            let got = ok(&r, name)?;
            check(
                &format!("{name}: expected_ok"),
                Some(true),
                field(case, "expected_ok")?.as_bool(),
            )?;
            if let Some(reply) = case.get("expected_reply_to") {
                let shown = got.get("message").and_then(|m| m.get("reply_to"));
                check(&format!("{name}: reply_to"), shown, Some(reply))?;
            }
        }
    }
    check("all_cases_match", exp.bool("all_cases_match"), Some(true))?;
    exp.finish()
}

fn read_acl<S: FixtureStore>(v: &Vector) -> R {
    read_cases::<S>(v)
}

fn cross_driver<S: FixtureStore>(v: &Vector) -> R {
    read_cases::<S>(v)
}

fn send_field_limits<S: FixtureStore>(v: &Vector) -> R {
    let exp = Expect::new(&v.expected)?;
    let mut h = harness_for::<S>(v, None)?;
    let mut key = 0u32;
    let mut send = |h: &mut Harness<S>, case: &Value| -> Result<Response, String> {
        key = key.saturating_add(1);
        let value = match case.get("value").and_then(Value::as_str) {
            Some(v) => v.to_owned(),
            None => {
                let g = field(case, "generator")?;
                let n = usize::try_from(g.get("count").and_then(Value::as_u64).ok_or("count")?)
                    .map_err(|e| e.to_string())?;
                let mut s = text(g, "repeat")?.repeat(n);
                s.push_str(text(g, "suffix")?);
                s
            }
        };
        if let Some(bytes) = case.get("utf8_bytes").and_then(Value::as_u64) {
            check(
                "fixture utf8_bytes",
                u64::try_from(value.len()).ok(),
                Some(bytes),
            )?;
        }
        let mut params = send_params(h, "alice", "bob", &format!("f-{key}"))?;
        if let Some(p) = params.as_object_mut() {
            p.insert(text(case, "field")?.to_owned(), Value::String(value));
        }
        let driver = h.driver_of("alice")?;
        Ok(h.call(&driver, "message.send", &params))
    };
    for case in array(&v.input, "accepted")? {
        let r = send(&mut h, case)?;
        ok(&r, &format!("accepted {}", text(case, "field")?))?;
    }
    check("accepted_ok", exp.bool("accepted_ok"), Some(true))?;
    let want = exp
        .str("rejected_error_code")
        .ok_or("rejected_error_code")?;
    for case in array(&v.input, "rejected_invalid_params")? {
        let r = send(&mut h, case)?;
        want_code(&r, want).map_err(|m| format!("{}: {m}", text(case, "reason").unwrap_or("?")))?;
    }
    exp.ignore(&["client_fails_locally_before_send"]); // a client-side check
    exp.finish()
}

/// SPEC §7.1 (b8d2a19): a message whose encoding as the single item of a
/// `driver.lease` result exceeds `max_frame` is refused at admission, even though the
/// send request itself fits; nothing is admitted. The lease side is checked by
/// admitting the same body under a large `max_frame` and measuring the real lease
/// response, so a wrong body size cannot pass vacuously.
fn send_max_frame<S: FixtureStore>(v: &Vector) -> R {
    let exp = Expect::new(&v.expected)?;
    let max_frame = v
        .input
        .get("max_frame")
        .and_then(Value::as_u64)
        .ok_or("max_frame")?;
    let max_frame = usize::try_from(max_frame).map_err(|e| e.to_string())?;
    let request = field(&v.input, "request")?;
    let params = field(request, "params")?.clone();
    let request_len = serde_json::to_vec(request)
        .map_err(|e| e.to_string())?
        .len();
    check(
        "request_fits_max_frame",
        Some(request_len <= max_frame),
        exp.bool("request_fits_max_frame"),
    )?;

    let mut h = harness_for::<S>(v, None)?;
    let driver = h.driver_of("alice")?;
    let before_seq = last_seq(&h);
    let before_audit = h.service.store().audit_len();
    let refused = h.call(&driver, "message.send", &params);
    want_code(&refused, exp.str("error_code").ok_or("error_code")?)?;
    check(
        "admitted",
        Some(refused.ok().is_some()),
        exp.bool("admitted"),
    )?;
    check(
        "origin_seq_consumed",
        Some(last_seq(&h) != before_seq),
        exp.bool("origin_seq_consumed"),
    )?;
    let delta = h.service.store().audit_len().saturating_sub(before_audit);
    check(
        "audit_delta",
        Some(u64::try_from(delta).unwrap_or(u64::MAX)),
        exp.get("audit_delta").and_then(Value::as_u64),
    )?;

    // The same body fits a 1 MiB frame; the real single-item lease result is
    // measured there and must exceed the small frame.
    let mut big = Harness::<S>::from_fixture_with(fixture(v)?, |c| {
        c.max_frame = 1_048_576;
    })
    .map_err(|e| e.to_string())?;
    let big_driver = big.driver_of("alice")?;
    let sent = big.call(&big_driver, "message.send", &params);
    ok(&sent, "large-max_frame admission")?;
    let leased = big.call(&big_driver, "driver.lease", &json!({"max": 1}));
    let leases = ok(&leased, "large-max_frame lease")?;
    check(
        "lease items",
        leases.get("leases").and_then(Value::as_array).map(Vec::len),
        Some(1),
    )?;
    check(
        "lease_result_exceeds_max_frame",
        Some(leased.raw.len() > max_frame),
        exp.bool("lease_result_exceeds_max_frame"),
    )?;
    exp.finish()
}

// ---------------------------------------------------------------- driver

fn resolve_guards<S: FixtureStore>(v: &Vector) -> R {
    let exp = Expect::new(&v.expected)?;
    for case in array(&v.input, "cases")? {
        let name = text(case, "name")?;
        let mut h = harness_for::<S>(v, Some(case))?;
        let params = field(case, "params")?;
        let id: DeliveryId = parse(text(params, "delivery_id")?)?;
        let before = h.status(&id);
        let caller = caller_of(&h, case, None)?;
        let r = h.call(&caller, "delivery.resolve", params);
        want_code(&r, text(case, "expected_error")?).map_err(|m| format!("{name}: {m}"))?;
        check(&format!("{name}: unchanged"), h.status(&id), before)?;
    }
    check("all_cases_match", exp.bool("all_cases_match"), Some(true))?;
    exp.finish()
}

fn events_scoping<S: FixtureStore>(v: &Vector) -> R {
    use swarm_kernel_proto::wire::{DeliveryAvailableParams, MessageStateParams};
    let exp = Expect::new(&v.expected)?;
    let mut valid = true;
    for e in array(&v.input, "valid_kernel_events")? {
        let params = field(e, "params")?.clone();
        valid &= match text(e, "event")? {
            "delivery.available" => {
                serde_json::from_value::<DeliveryAvailableParams>(params).is_ok()
            }
            "message.state" => serde_json::from_value::<MessageStateParams>(params).is_ok(),
            _ => false,
        };
    }
    check(
        "valid_events_match_schema",
        Some(valid),
        exp.bool("valid_events_match_schema"),
    )?;

    // A client-to-kernel event closes the connection without a response.
    let mut h = harness_for::<S>(v, None)?;
    let driver = h.by_role("driver")?;
    let payload = field(&v.input, "invalid_client_to_kernel_event")?.to_string();
    let mut conn = Connection::authenticated(driver);
    let step = conn.on_payload(payload.as_bytes(), &SeededRandom::new(1), &NoTokens);
    let w = Expect::new(
        exp.get("client_to_kernel_event_rejected")
            .ok_or("client_to_kernel_event_rejected")?,
    )?;
    let (written, closed) = match step {
        Step::Respond { reply, close } => (reply.is_some(), close),
        _ => (true, false),
    };
    check(
        "response_written",
        Some(written),
        w.bool("response_written"),
    )?;
    check("close_connection", Some(closed), w.bool("close_connection"))?;
    w.ignore(&["client_local_error_code"]); // the client's local mapping
    w.finish()?;

    // message.state goes only to the driver that attested the sender.
    let sender = h.driver_of("alice")?;
    let r = member_send(&mut h, "alice", "bob", "ev-1")?;
    ok(&r, "send")?;
    let targets: BTreeSet<_> = r
        .events
        .iter()
        .filter_map(|e| match e {
            Event::MessageState { driver, .. } => *driver,
            Event::DeliveryAvailable { .. }
            | Event::LifecycleAvailable { .. }
            | Event::InboxAvailable { .. } => None,
        })
        .collect();
    let scoped = targets.len() == 1 && targets.iter().all(|d| Some(*d) == sender.driver_id());
    check(
        "message_state_not_sent_to_unrelated_drivers",
        Some(scoped),
        exp.bool("message_state_not_sent_to_unrelated_drivers"),
    )?;
    exp.finish()
}

fn lease_fifo<S: FixtureStore>(v: &Vector) -> R {
    let exp = Expect::new(&v.expected)?;
    let mut h = harness_for::<S>(v, None)?;
    let steps = array(&v.input, "steps")?;
    let mut results = BTreeMap::new();
    let mut out = Vec::new();
    for (i, step) in steps.iter().enumerate() {
        let r = run_step::<S>(&mut h, step, i, Ctx::default(), &results)?;
        if let Some(map) = r.ok() {
            results.insert(text(step, "name")?.to_owned(), map.clone());
        }
        out.push(r);
    }
    let [first, report, second] = out.as_slice() else {
        return Err("expected three steps".into());
    };
    let set = |r: &Response| -> Result<BTreeSet<String>, String> {
        Ok(lease_ids(ok(r, "lease")?)?.into_iter().collect())
    };
    let want = |k: &str| -> Result<BTreeSet<String>, String> {
        Ok(exp
            .get(k)
            .and_then(Value::as_array)
            .ok_or(k.to_owned())?
            .iter()
            .filter_map(|x| x.as_str().map(str::to_owned))
            .collect())
    };
    let first_set = set(first)?;
    check(
        "first lease",
        &first_set,
        &want("first_lease_delivery_ids_set")?,
    )?;
    ok(report, "report")?;
    let second_set = set(second)?;
    if exp.bool("m2_held_while_m1_dispatching") == Some(true) {
        // The delivery released by the second lease was not in the first.
        check(
            "m2 held",
            second_set.iter().any(|id| first_set.contains(id)),
            false,
        )?;
    }
    check(
        "second lease",
        &second_set,
        &want("second_lease_delivery_ids")?,
    )?;
    exp.finish()
}

fn lease_ttl<S: FixtureStore>(v: &Vector) -> R {
    let exp = Expect::new(&v.expected)?;
    for case in array(&v.input, "cases")? {
        let name = text(case, "name")?;
        let mut h = harness_for::<S>(v, Some(case))?;
        let want = Expect::new(field(case, "expected")?)?;
        let id: DeliveryId = parse(want.str("delivery_id").ok_or("delivery_id")?)?;
        let elapsed = case
            .get("monotonic_elapsed_ms")
            .and_then(Value::as_u64)
            .ok_or("monotonic_elapsed_ms")?;
        h.clock.advance_monotonic(elapsed);
        h.tick()?;
        let got = h.record(&id).ok_or(format!("{name}: delivery"))?;
        check(
            &format!("{name}: state"),
            got.status.state,
            state(want.str("state").ok_or("state")?)?,
        )?;
        check(
            &format!("{name}: outcome_unknown"),
            Some(got.status.outcome_unknown),
            want.bool("outcome_unknown"),
        )?;
        want.finish()?;
    }
    check("all_cases_match", exp.bool("all_cases_match"), Some(true))?;
    exp.finish()
}

fn reconcile_request<S: FixtureStore>(v: &Vector) -> Result<(Harness<S>, Response), String> {
    let mut h = harness_for::<S>(v, None)?;
    let req = field(&v.input, "request")?;
    let caller = h.by_role("driver")?;
    let r = h.call(&caller, text(req, "method")?, field(req, "params")?);
    Ok((h, r))
}

fn reconcile_evidence<S: FixtureStore>(v: &Vector) -> R {
    let exp = Expect::new(&v.expected)?;
    let (h, r) = reconcile_request::<S>(v)?;
    let got = ok(&r, "reconcile")?;
    check_states(&h, exp.get("delivery_states").ok_or("delivery_states")?)?;
    check(
        "stale_sessions",
        got.get("stale_sessions"),
        exp.get("stale_sessions"),
    )?;
    exp.finish()
}

fn reconcile_refused<S: FixtureStore>(v: &Vector) -> R {
    let exp = Expect::new(&v.expected)?;
    let (h, r) = reconcile_request::<S>(v)?;
    let got = ok(&r, "reconcile")?;
    check(
        "result",
        Some(&Value::Object(got.clone())),
        exp.get("result"),
    )?;
    check_states(&h, exp.get("delivery_states").ok_or("delivery_states")?)?;
    exp.finish()
}

fn reconcile_missing_row<S: FixtureStore>(v: &Vector) -> R {
    let exp = Expect::new(&v.expected)?;
    for case in array(&v.input, "cases")? {
        let name = text(case, "name")?;
        let mut h = harness_for::<S>(v, Some(case))?;
        let ce = Expect::new(field(case, "expected")?)?;
        // What the driver must say is what the case makes it say. What it observed before,
        // and the `initial_state` that the fixture restates, are for the reader.
        if let Some(must) = case.get("driver_must_report_evidence") {
            let said = array(case, "operations")?
                .iter()
                .find_map(|op| op.get("params")?.get("deliveries")?.get(0)?.get("evidence"));
            check(&format!("{name}: evidence"), said, Some(must))?;
        }
        let target: Option<DeliveryId> = case
            .get("fixture")
            .and_then(|f| f.get("deliveries"))
            .and_then(|d| d.get(0))
            .and_then(|d| d.get("delivery_id"))
            .and_then(Value::as_str)
            .map(parse)
            .transpose()?;
        let ops: Vec<Value> = match case.get("operations").and_then(Value::as_array) {
            Some(ops) => ops.clone(),
            None => vec![case.clone()],
        };
        let mut last = None;
        for op in &ops {
            match op.get("op").and_then(Value::as_str) {
                Some("attach") => h.attach()?,
                Some(other) => return Err(format!("unknown op `{other}`")),
                None => {
                    let driver = h.by_role("driver")?;
                    last = Some(h.call(&driver, text(op, "method")?, field(op, "params")?));
                }
            }
        }
        if let Some(c) = ce.str("error_code") {
            want_code(last.as_ref().ok_or("no call")?, c).map_err(|m| format!("{name}: {m}"))?;
        }
        if let Some(id) = target {
            let got = h.status(&id).ok_or("delivery")?;
            if let Some(s) = ce.str("final_state") {
                check(&format!("{name}: final_state"), got.state, state(s)?)?;
            }
            if let Some(u) = ce.bool("outcome_unknown") {
                check(&format!("{name}: outcome_unknown"), got.outcome_unknown, u)?;
            }
            if ce.bool("must_not_become_queued") == Some(true) {
                check(
                    &format!("{name}: not queued"),
                    got.state == DeliveryState::Queued,
                    false,
                )?;
            }
        }
        ce.finish().map_err(|m| format!("{name}: {m}"))?;
    }
    check("all_cases_match", exp.bool("all_cases_match"), Some(true))?;
    exp.finish()
}

fn report_validation<S: FixtureStore>(v: &Vector) -> R {
    let exp = Expect::new(&v.expected)?;
    let run_one = |case: &Value| -> Result<Response, String> {
        let mut h = harness_for::<S>(v, Some(case))?;
        let caller = caller_of(&h, case, None)?;
        Ok(h.call(&caller, text(case, "method")?, field(case, "params")?))
    };
    for case in array(&v.input, "accepted")? {
        ok(&run_one(case)?, text(case, "name")?)?;
    }
    check("all_accepted_ok", exp.bool("all_accepted_ok"), Some(true))?;
    for case in array(&v.input, "cases")? {
        let name = text(case, "name")?;
        want_code(&run_one(case)?, text(case, "expected_error")?)
            .map_err(|m| format!("{name}: {m}"))?;
    }
    check("all_cases_match", exp.bool("all_cases_match"), Some(true))?;
    exp.finish()
}

// ---------------------------------------------------------------- errors

fn corrupt_and_internal<S: FixtureStore>(v: &Vector) -> R {
    let exp = Expect::new(&v.expected)?;
    let results = exp
        .get("scenario_results")
        .and_then(Value::as_array)
        .ok_or("scenario_results")?;
    let scenarios = array(&v.input, "scenarios")?;
    check("scenario count", results.len(), scenarios.len())?;
    for (scenario, want) in scenarios.iter().zip(results) {
        let e = Expect::new(want)?;
        e.ignore(&["name"]);
        let mut h = harness_for::<S>(v, None)?;
        let operator = h.by_role("operator")?;
        let seq = last_seq(&h);
        // The write carries a secret-looking path and body text, so a leak would show.
        let secret = text(scenario, "secret_body_or_path_in_host").unwrap_or("SECRET_BODY /home/x");
        let policy = policy_with(&[json!("lead")]);
        let mut params = commit_params(&h, 0, &policy, "fault-1");
        if let Some(p) = params.as_object_mut() {
            p.insert("operation_id".into(), json!("SECRET_BODY"));
        }
        match text(scenario, "fault")? {
            "corrupt_sqlite_store" => h.set_corrupt(true),
            "injected_internal_panic_or_io_error" => h.faults.arm(points::COMMIT_POLICY, 1),
            other => return Err(format!("unknown fault `{other}`")),
        }
        let r = h.call(&operator, "policy.commit", &params);
        h.set_corrupt(false);
        want_code(&r, e.str("error_code").ok_or("error_code")?)?;
        if e.bool("operation_refused") == Some(true) {
            let get = h.call(
                &operator,
                "policy.get",
                &json!({"swarm_id": h.swarm.to_string()}),
            );
            want_code(&get, "not_found").map_err(|m| format!("nothing committed: {m}"))?;
        }
        if e.bool("origin_seq_preserved") == Some(true) {
            check("origin_seq preserved", last_seq(&h), seq)?;
        }
        if e.bool("data_must_be_absent") == Some(true) {
            no_data(&r)?;
        }
        let raw = String::from_utf8_lossy(&r.raw).into_owned();
        let mut needles: Vec<String> = scenario
            .get("sensitive_substrings")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|s| s.as_str().map(str::to_owned))
            .collect();
        needles.push(secret.to_owned());
        needles.push("SECRET_BODY".into());
        for n in &needles {
            check(
                &format!("response contains `{n}`"),
                raw.contains(n.as_str()),
                false,
            )?;
        }
        e.ignore(&["must_not_contain_sensitive_substrings"]);
        e.finish()?;
    }
    exp.finish()
}

fn duplicate_inflight<S: FixtureStore>(v: &Vector) -> R {
    let exp = Expect::new(&v.expected)?;
    check("phase", text(&v.input, "phase")?, "authenticated")?;
    let h = harness_for::<S>(v, None)?;
    let mut conn = Connection::authenticated(h.by_role(text(&v.input, "role")?)?);
    let next = field(&v.input, "next_request")?;
    for id in array(&v.input, "inflight_request_ids")? {
        let mut first = next.clone();
        if let Some(o) = first.as_object_mut() {
            o.insert("id".into(), id.clone());
        }
        let step = conn.on_payload(
            first.to_string().as_bytes(),
            &SeededRandom::new(1),
            &NoTokens,
        );
        check("in flight", matches!(step, Step::Execute { .. }), true)?;
    }
    let step = conn.on_payload(
        next.to_string().as_bytes(),
        &SeededRandom::new(1),
        &NoTokens,
    );
    let (reply, close) = match step {
        Step::Respond { reply, close } => (reply, close),
        _ => (None, false),
    };
    check("accept", Some(false), exp.bool("accept"))?;
    let code = reply
        .as_deref()
        .and_then(|r| serde_json::from_slice::<Value>(r).ok())
        .and_then(|r| {
            r.pointer("/error/code")
                .and_then(Value::as_str)
                .map(str::to_owned)
        });
    check("error_code", code.as_deref(), exp.str("error_code"))?;
    check(
        "close_connection",
        Some(close),
        exp.bool("close_connection"),
    )?;
    exp.finish()
}

fn inflight_cap<S: FixtureStore>(v: &Vector) -> R {
    let exp = Expect::new(&v.expected)?;
    check("phase", text(&v.input, "phase")?, "authenticated")?;
    let h = harness_for::<S>(v, None)?;
    let mut conn = Connection::authenticated(h.by_role(text(&v.input, "role")?)?);
    let next = field(&v.input, "next_request")?;
    for id in array(&v.input, "inflight_request_ids")? {
        let mut first = next.clone();
        if let Some(o) = first.as_object_mut() {
            o.insert("id".into(), id.clone());
        }
        let step = conn.on_payload(
            first.to_string().as_bytes(),
            &SeededRandom::new(1),
            &NoTokens,
        );
        check("in flight", matches!(step, Step::Execute { .. }), true)?;
    }
    let step = conn.on_payload(
        next.to_string().as_bytes(),
        &SeededRandom::new(1),
        &NoTokens,
    );
    let (reply, close) = match step {
        Step::Respond { reply, close } => (reply, close),
        _ => (None, false),
    };
    check("accept", Some(false), exp.bool("accept"))?;
    let value = reply
        .as_deref()
        .and_then(|r| serde_json::from_slice::<Value>(r).ok());
    check(
        "error_code",
        value
            .as_ref()
            .and_then(|r| r.pointer("/error/code").and_then(Value::as_str)),
        exp.str("error_code"),
    )?;
    check(
        "close_connection",
        Some(close),
        exp.bool("close_connection"),
    )?;
    if let Some(want) = exp.get("retry_after_ms").and_then(Value::as_u64) {
        check(
            "retry_after_ms",
            value.as_ref().and_then(|r| {
                r.pointer("/error/data/retry_after_ms")
                    .and_then(Value::as_u64)
            }),
            Some(want),
        )?;
    }
    exp.finish()
}

fn forbidden_no_leak<S: FixtureStore>(v: &Vector) -> R {
    let exp = Expect::new(&v.expected)?;
    let mut h = harness_for::<S>(v, None)?;
    let member = text(field(&v.input, "caller")?, "member_id")?;
    let mut bodies = Vec::new();
    for probe in array(&v.input, "probe_pair")? {
        let r = member_send(&mut h, member, text(probe, "to")?, "same-key")?;
        want_code(&r, exp.str("both_error_code").ok_or("both_error_code")?)?;
        if exp.bool("data_must_be_absent") == Some(true) {
            no_data(&r)?;
        }
        bodies.push(error_body(&r)?);
    }
    let same = bodies.windows(2).all(|w| matches!(w, [a, b] if a == b));
    check(
        "responses_must_be_indistinguishable",
        Some(same),
        exp.bool("responses_must_be_indistinguishable"),
    )?;
    if exp.bool("must_not_leak_existence") == Some(true) {
        for b in &bodies {
            let t = b.to_string();
            for leak in ["lead", "auditor", "grant", "scope", "/"] {
                check(
                    &format!("refusal mentions `{leak}`"),
                    t.contains(leak),
                    false,
                )?;
            }
        }
    }
    exp.finish()
}

fn not_found_indistinguishable<S: FixtureStore>(v: &Vector) -> R {
    let exp = Expect::new(&v.expected)?;
    let mut h = harness_for::<S>(v, None)?;
    let member = text(field(&v.input, "caller")?, "member_id")?;
    let _ = field(&v.input, "existing_private_exchange")?; // restated by the fixture
    let driver = h.driver_of(member)?;
    let mut bodies = Vec::new();
    for probe in array(&v.input, "probe_pair")? {
        let r = h.call(&driver, text(probe, "method")?, field(probe, "params")?);
        want_code(&r, exp.str("both_error_code").ok_or("both_error_code")?)?;
        if exp.bool("data_must_be_absent") == Some(true) {
            no_data(&r)?;
        }
        bodies.push(error_body(&r)?);
    }
    let same = bodies.windows(2).all(|w| matches!(w, [a, b] if a == b));
    check(
        "responses_must_be_indistinguishable",
        Some(same),
        exp.bool("responses_must_be_indistinguishable"),
    )?;
    let forbidden = exp
        .get("forbidden_fields_in_error")
        .and_then(Value::as_array)
        .ok_or("forbidden_fields_in_error")?;
    for b in &bodies {
        let t = b.to_string();
        for f in forbidden.iter().filter_map(Value::as_str) {
            check(&format!("refusal mentions `{f}`"), t.contains(f), false)?;
        }
    }
    exp.finish()
}
