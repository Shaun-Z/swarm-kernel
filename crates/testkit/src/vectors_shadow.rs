//! Shadow vectors (SPEC §13, protocol 0.2) against a real [`Service`] through
//! [`Harness`].
//!
//! Runner conventions: `protocol/vectors/shadow/README.md`. Parts this service-level
//! adapter cannot execute (transport queue share, pre-authentication cases) make the
//! vector deferred after everything else in it ran and passed; never passed.
//!
//! [`Service`]: swarm_kernel_server::Service

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};
use swarm_kernel_core::ext_paseo::shadow::{
    AggregateKey, CaptureRow, GapRow, ShadowBatch, WindowRecord, WindowScope, WindowState,
};
use swarm_kernel_core::ids::{ObserverId, OperatorId, WindowId};
use swarm_kernel_core::traits::{Clock, OperationKey, OperationRecord, PrincipalRef, WallMs};
use swarm_kernel_server::comparison::compare::COMPARATOR_VERSION;
use swarm_kernel_server::conn::{Connection, Step};

use crate::backend::FixtureStore;
use crate::fakes::SeededRandom;
use crate::harness::{Harness, NoTokens, Response, parse};
use crate::vectors::{R, Vector, only};

/// `Ok(None)`: executed and passed. `Ok(Some(reason))`: everything executable passed,
/// but a part needs a layer this adapter does not drive, so the vector is deferred.
pub(crate) type Out = Result<Option<&'static str>, String>;

/// Deferral reason for the transport-level queue share.
const QUEUE_SHARE: &str = "queue-share step is transport-level (crates/transport/tests/limits.rs)";

/// Runs the adapter for a shadow vector, or `None` if there is none.
pub(crate) fn run<S: FixtureStore>(v: &Vector) -> Option<Out> {
    let f: fn(&Vector) -> Out = match v.id.as_str() {
        "shadow-stage-flow-table-and-interior-missing" => flow_cases::<S>,
        "shadow-observer-principal-and-forbidden-methods" => observer_cases::<S>,
        _ if v.input.get("steps").is_some() => steps::<S>,
        _ => return None,
    };
    Some(f(v))
}

// ---------------------------------------------------------------- setup

fn field<'a>(v: &'a Value, key: &str) -> Result<&'a Value, String> {
    v.get(key).ok_or_else(|| format!("missing `{key}`"))
}

fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str, String> {
    field(v, key)?
        .as_str()
        .ok_or_else(|| format!("`{key}` is not a string"))
}

fn uint(v: &Value, key: &str) -> Option<u64> {
    v.get(key).and_then(Value::as_u64)
}

/// The provisional policy for fixtures without one: the members the vectors name.
fn default_policy() -> Value {
    json!({"format": 2, "orchestrator_member_id": "lead",
        "roles": [{"role_id": "orchestrator"}, {"role_id": "worker"}],
        "members": [
            {"member_id": "lead", "role_id": "orchestrator", "pool": "claude"},
            {"member_id": "alice", "role_id": "worker", "pool": "codex"},
            {"member_id": "bob", "role_id": "worker", "pool": "codex"},
            {"member_id": "carol", "role_id": "worker", "pool": "codex"}],
        "concurrency": {"pools": {"codex": 3}, "expiry_minutes": 30}})
}

fn vector_fixture(v: &Vector) -> Result<&Value, String> {
    field(&v.input, "fixture")
}

fn harness<S: FixtureStore>(v: &Vector) -> Result<(Harness<S>, Binds), String> {
    let fx = vector_fixture(v)?;
    // The initial clock is the first step's `at_utc_ms`, else `now_utc_ms`.
    let first_at = v
        .input
        .get("steps")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(|s| uint(s, "at_utc_ms"));
    let now = first_at
        .or_else(|| uint(fx, "now_utc_ms"))
        .ok_or("fixture has no now_utc_ms")?;
    let hf = json!({
        "principals": fx.get("principals").cloned().unwrap_or(json!({})),
        "clock": {"now_utc_ms": now, "monotonic_ms": 0},
        "policy": fx.get("policy").cloned().unwrap_or_else(default_policy),
        "policy_revision": uint(fx, "policy_revision").unwrap_or(3),
    });
    let mut h = Harness::<S>::from_fixture(&hf)?;
    // `policy_committer`: the operator that committed the fixture policy, or null.
    if let Some(op) = fx.get("policy_committer").and_then(Value::as_str) {
        let swarm = h.swarm;
        h.service
            .store_mut()
            .seed_policy_committer(&swarm, PrincipalRef::Operator(parse(op)?))?;
    }
    let mut binds = Binds::default();
    for w in fx
        .get("windows")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let id = seed_window(&mut h, fx, w)?;
        binds.bind(&id, &id)?;
    }
    seed_report_rows(&mut h, fx)?;
    Ok((h, binds))
}

fn operator_of(fx: &Value, observer: &str) -> Result<OperatorId, String> {
    fx.get("principals")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|m| m.values())
        .find(|p| p.get("id").and_then(Value::as_str) == Some(observer))
        .and_then(|p| p.get("operator").and_then(Value::as_str))
        .ok_or_else(|| format!("observer {observer} has no fixture operator"))
        .and_then(parse)
}

fn seed_window<S: FixtureStore>(
    h: &mut Harness<S>,
    fx: &Value,
    w: &Value,
) -> Result<String, String> {
    let id = text(w, "window_id")?.to_owned();
    let observer = text(w, "observer")?;
    let operator = operator_of(fx, observer)?;
    let at = |k: &str| uint(w, k).map(WallMs);
    let opened_at = at("opened_at").ok_or("opened_at")?;
    let policy = h
        .service
        .store()
        .policy(&h.swarm)
        .map_err(|e| e.to_string())?
        .ok_or("fixture has no policy")?;
    let state = WindowState::parse(text(w, "state")?).ok_or("window state")?;
    let open_op = text(w, "open_operation_id")?.to_owned();
    let record = WindowRecord {
        window_id: parse::<WindowId>(&id)?,
        swarm: h.swarm,
        observer: parse::<ObserverId>(observer)?,
        operator,
        state,
        opened_at,
        closed_at: at("closed_at"),
        discarded_at: at("discarded_at"),
        observed_from: at("observed_from"),
        policy_revision: uint(w, "policy_revision").unwrap_or(policy.revision),
        control_revision: uint(w, "control_revision").unwrap_or(0),
        mode_revision: uint(w, "mode_revision").unwrap_or(0),
        trust: serde_json::to_vec(field(w, "trust")?).map_err(|e| e.to_string())?,
        baseline_trusted: w.get("baseline_trusted").and_then(Value::as_bool) == Some(true),
        control_rollback: w.get("control_rollback").and_then(Value::as_bool) == Some(true),
        // The fixture's comparator_version is a placeholder bound to the kernel's
        // (README); a seeded window carries the kernel's own.
        comparator_version: COMPARATOR_VERSION.to_owned(),
        policy: policy.policy,
        open_operation: open_op.clone(),
        close_operation: w
            .get("close_operation_id")
            .and_then(Value::as_str)
            .map(str::to_owned),
        discard_operation: w
            .get("discard_operation_id")
            .and_then(Value::as_str)
            .map(str::to_owned),
        observations: 0,
        facts: 0,
        simulated_seq: 0,
        scope: match w.get("scope") {
            Some(sc) => Some(WindowScope {
                project_ref: text(sc, "project_ref")?.to_owned(),
                workspace_ref: text(sc, "workspace_ref")?.to_owned(),
            }),
            None => None,
        },
    };
    let op = OperationRecord {
        key: OperationKey {
            principal: PrincipalRef::Operator(operator),
            method: "paseo.shadow.window.open",
            // Several seeded windows may share an open_operation_id; only the
            // window record keeps it, the operation table needs a unique key.
            operation_id: parse(&format!("seed-{}", &id[4..]))?,
        },
        params_digest: [0; 32],
        request_digest: None,
        auth: None,
        result: serde_json::to_vec(&json!({"window_id": id, "opened_at": opened_at.0}))
            .map_err(|e| e.to_string())?,
        at: opened_at,
    };
    let window_id = record.window_id;
    // Exactly as written: opening a window would close the swarm's open one.
    let store = h.service.store_mut();
    store.seed_window(record)?;
    store.seed_operation(op)?;
    for c in w
        .get("captures")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let n = |k: &str| uint(c, k).ok_or_else(|| format!("capture `{k}`"));
        let row = CaptureRow {
            run_id: text(c, "run_id")?.to_owned(),
            count: n("count")?,
            min_ordinal: n("min_ordinal")?,
            max_ordinal: n("max_ordinal")?,
            duplicates: n("ordinal_duplicates")?,
            last_at: opened_at,
        };
        h.service.store_mut().seed_capture(&window_id, row)?;
    }
    Ok(id)
}

/// The classification counters, which the kernel also counts without a code.
const CLASSES: [&str; 5] = [
    "match",
    "expected_difference",
    "mismatch",
    "incomplete",
    "recorded_only",
];

/// Seeds `fixture.aggregates` and `fixture.gaps` into the first fixture window, as
/// the kernel records them: a coded classification row also counts the plain one.
fn seed_report_rows<S: FixtureStore>(h: &mut Harness<S>, fx: &Value) -> R {
    let list = |k: &str| {
        fx.get(k)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    let (aggregates, gaps) = (list("aggregates"), list("gaps"));
    if aggregates.is_empty() && gaps.is_empty() {
        return Ok(());
    }
    let window: WindowId = fx
        .get("windows")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .ok_or_else(|| "report rows need a fixture window".to_owned())
        .and_then(|w| text(w, "window_id"))
        .and_then(parse)?;
    let mut batch = ShadowBatch::default();
    for a in &aggregates {
        let n = uint(a, "n").ok_or("aggregate `n`")?;
        let key = |code: &str| -> Result<AggregateKey, String> {
            Ok(AggregateKey {
                operation: text(a, "operation")?.to_owned(),
                stage: text(a, "stage")?.to_owned(),
                counter: text(a, "counter")?.to_owned(),
                code: code.to_owned(),
            })
        };
        let code = text(a, "code")?;
        batch.aggregates.push((key(code)?, n));
        if !code.is_empty() && CLASSES.contains(&text(a, "counter")?) {
            batch.aggregates.push((key("")?, n));
        }
    }
    for (i, g) in gaps.iter().enumerate() {
        let row = GapRow {
            source: text(g, "source")?.to_owned(),
            reason: text(g, "reason")?.to_owned(),
            count: uint(g, "count").ok_or("gap `count`")?,
            from: WallMs(uint(g, "from").ok_or("gap `from`")?),
            to: WallMs(uint(g, "to").ok_or("gap `to`")?),
        };
        h.service
            .store_mut()
            .seed_gap(&window, &format!("seed-gap-{i}"), row)?;
    }
    h.service
        .store_mut()
        .record_shadow(&window, batch, true)
        .map_err(|e| format!("seed report rows: {e}"))
}

// ---------------------------------------------------------------- comparison

/// Expected kernel-generated IDs bound to the IDs the kernel actually returned.
#[derive(Default)]
struct Binds {
    want_to_got: BTreeMap<String, String>,
    got_to_want: BTreeMap<String, String>,
    /// The expected `comparator_version` bound to the kernel's (README).
    comparator: Option<(String, String)>,
}

impl Binds {
    fn bind_comparator(&mut self, want: &str, got: &str) -> R {
        match &self.comparator {
            None => {
                self.comparator = Some((want.to_owned(), got.to_owned()));
                Ok(())
            }
            Some((w, g)) if w == want && g == got => Ok(()),
            Some((w, g)) => Err(format!(
                "comparator_version {want}/{got} differs from the binding {w}/{g}"
            )),
        }
    }

    fn bind(&mut self, want: &str, got: &str) -> R {
        match (self.want_to_got.get(want), self.got_to_want.get(got)) {
            (Some(g), _) if g != got => Err(format!("{want} is bound to {g}, got {got}")),
            (_, Some(w)) if w != want => Err(format!("{got} is bound to {w}, want {want}")),
            _ => {
                self.want_to_got.insert(want.to_owned(), got.to_owned());
                self.got_to_want.insert(got.to_owned(), want.to_owned());
                Ok(())
            }
        }
    }

    /// `params` with every bound expected ID replaced by the kernel's.
    fn translate(&self, params: &Value) -> Value {
        match params {
            Value::String(s) => Value::String(
                self.want_to_got
                    .get(s)
                    .cloned()
                    .unwrap_or_else(|| s.clone()),
            ),
            Value::Array(a) => Value::Array(a.iter().map(|x| self.translate(x)).collect()),
            Value::Object(o) => Value::Object(
                o.iter()
                    .map(|(k, x)| (k.clone(), self.translate(x)))
                    .collect(),
            ),
            other => other.clone(),
        }
    }
}

fn is_cursor_placeholder(s: &str) -> bool {
    s.starts_with("cursor")
}

/// Compares `got` with `want`, appending one line per difference to `diffs`.
fn compare(got: &Value, want: &Value, path: &str, binds: &mut Binds, diffs: &mut Vec<String>) {
    match (got, want) {
        (Value::String(g), Value::String(w)) if w.starts_with("win_") && g.starts_with("win_") => {
            if let Err(e) = binds.bind(w, g) {
                diffs.push(format!("{path}: {e}"));
            }
        }
        (Value::String(_), Value::String(w)) if is_cursor_placeholder(w) => {}
        (Value::Object(g), Value::Object(w)) => {
            for (k, wv) in w {
                match g.get(k) {
                    Some(Value::String(gv)) if k == "comparator_version" => {
                        if let Err(e) = binds.bind_comparator(wv.as_str().unwrap_or(""), gv) {
                            diffs.push(format!("{path}.{k}: {e}"));
                        }
                    }
                    Some(gv) => compare(gv, wv, &format!("{path}.{k}"), binds, diffs),
                    None => diffs.push(format!("{path}.{k}: missing, want {wv}")),
                }
            }
            for (k, gv) in g {
                if !w.contains_key(k) {
                    diffs.push(format!("{path}.{k}: unexpected {gv}"));
                }
            }
        }
        (Value::Array(g), Value::Array(w)) => {
            if g.len() != w.len() {
                diffs.push(format!("{path}: {} items, want {}", g.len(), w.len()));
            }
            for (i, (gv, wv)) in g.iter().zip(w).enumerate() {
                compare(gv, wv, &format!("{path}[{i}]"), binds, diffs);
            }
        }
        (g, w) if g == w => {}
        (g, w) => diffs.push(format!("{path}: got {g}, want {w}")),
    }
}

fn finish(diffs: Vec<String>, deferred: Option<&'static str>) -> Out {
    if diffs.is_empty() {
        Ok(deferred)
    } else {
        Err(diffs.join("\n    "))
    }
}

// ---------------------------------------------------------------- steps

fn steps<S: FixtureStore>(v: &Vector) -> Out {
    let (mut h, mut binds) = harness::<S>(v)?;
    let mut want: BTreeMap<&str, &Value> = BTreeMap::new();
    for e in v
        .expected
        .get("step_expectations")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        want.insert(text(e, "name")?, e);
    }
    let mut diffs = Vec::new();
    let mut deferred = None;
    for step in v
        .input
        .get("steps")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let name = text(step, "name")?;
        if let Some(t) = uint(step, "at_utc_ms") {
            if t < h.clock.wall().0 {
                return Err(format!("{name}: at_utc_ms {t} rolls the clock back"));
            }
            h.clock.set_wall(WallMs(t));
        }
        let caller = h.caller(text(step, "caller")?)?;
        let mut params = binds.translate(field(step, "params")?);
        let synthetic = step.get("synthetic").cloned().unwrap_or(Value::Null);
        if synthetic.get("shadow_queue_slots_in_use").is_some() {
            // The queue share lives in the transport (crates/transport/tests/limits.rs
            // executes it); the service never sees such a request.
            deferred = Some(QUEUE_SHARE);
            continue;
        }
        let limits = h.service.config().shadow;
        let saturated = apply_synthetic(&synthetic, &mut params)?;
        if saturated.is_some() {
            h = h.restart_with(|c| {
                if let Some(adjust) = saturated {
                    adjust(&mut c.shadow);
                }
            })?;
        }
        // `schema_invalid` params go out as written: `call` never reshapes params.
        let method = text(step, "method")?;
        let r = h.call(&caller, method, &params);
        if saturated.is_some() {
            h = h.restart_with(|c| c.shadow = limits)?;
        }
        let Some(w) = want.get(name) else {
            return Err(format!("{name}: no step expectation"));
        };
        expect_response(name, method, &r, w, &mut binds, &mut diffs);
        expect_stages(&mut h, name, method, &params, &r, w, &mut diffs)?;
    }
    // `input_notes` documents the vector; it is never an adapter assertion.
    let checked = ["step_expectations", "input_notes"];
    let unchecked: Vec<&String> = v
        .expected
        .as_object()
        .into_iter()
        .flat_map(|o| o.keys())
        .filter(|k| !checked.contains(&k.as_str()))
        .collect();
    if !unchecked.is_empty() {
        diffs.push(format!(
            "top-level expectations not executed: {unchecked:?}"
        ));
    }
    finish(diffs, deferred)
}

type Saturate = fn(&mut swarm_kernel_server::config::ShadowLimits);

static NULL: Value = Value::Null;

/// `v[key]` without indexing: `null` when absent.
fn at<'a>(v: &'a Value, key: &str) -> &'a Value {
    v.get(key).unwrap_or(&NULL)
}

/// Sets `v[key]` when `v` is an object.
fn put(v: &mut Value, key: &str, value: Value) {
    if let Some(o) = v.as_object_mut() {
        o.insert(key.to_owned(), value);
    }
}

fn encoded_len(v: &Value) -> Result<u64, String> {
    let n = serde_json::to_vec(v).map_err(|e| e.to_string())?.len();
    u64::try_from(n).map_err(|e| e.to_string())
}

/// A schema-valid observation of exactly `bytes` encoded bytes, with the head of
/// `first`: a snapshot fact (the only shape with a large collection) padded by its
/// agent refs.
fn sized_observation(first: &Value, bytes: u64) -> Result<Value, String> {
    let mut placements: Vec<Value> = Vec::new();
    let build = |placements: &Vec<Value>| {
        json!({"observation_id": at(first, "observation_id"), "observed_at": at(first, "observed_at"),
            "capture": at(first, "capture"), "kind": "fact", "fact": "snapshot",
            "data": {"placements": placements, "provenance": "window_open"}})
    };
    loop {
        let len = encoded_len(&build(&placements))?;
        if len >= bytes {
            break;
        }
        let entry = |r: usize| {
            json!({"member_id": format!("m{}", placements.len()), "agent_ref": "x".repeat(r),
                "provider": "codex", "live": true})
        };
        // One more entry of the smallest size, then grow its ref to fill the room.
        let mut with = placements.clone();
        with.push(entry(1));
        let grown = encoded_len(&build(&with))?;
        let extra = usize::try_from(bytes.saturating_sub(grown)).unwrap_or(usize::MAX);
        placements.push(entry(extra.saturating_add(1).min(128)));
    }
    let o = build(&placements);
    let len = encoded_len(&o)?;
    if len == bytes {
        Ok(o)
    } else {
        Err(format!(
            "could not build a {bytes}-byte observation ({len})"
        ))
    }
}

/// Applies a step's `synthetic` condition: rewrites `params`, or returns the limit
/// change that puts the kernel in the described state.
fn apply_synthetic(s: &Value, params: &mut Value) -> Result<Option<Saturate>, String> {
    let first = at(params, "observations")
        .get(0)
        .cloned()
        .unwrap_or(Value::Null);
    if let Some(r) = s.get("policy_revision")
        && let Some(obs) = params.get_mut("observations").and_then(Value::as_array_mut)
    {
        for o in obs {
            put(o, "policy_revision", r.clone());
        }
    }
    if let Some(n) = uint(s, "observation_count") {
        let copies: Vec<Value> = (0..n)
            .map(|i| {
                let mut o = first.clone();
                put(&mut o, "observation_id", json!(format!("synthetic-{i}")));
                o
            })
            .collect();
        put(params, "observations", Value::Array(copies));
    }
    if let Some(bytes) = uint(s, "encoded_observation_bytes") {
        let o = sized_observation(&first, bytes)?;
        put(params, "observations", json!([o]));
    }
    let saturate: Option<Saturate> = if s.get("observer_rate_per_second").is_some() {
        Some(|l| l.rate_per_second = 0)
    } else if s.get("stored_observations_in_window").is_some() {
        Some(|l| l.per_window = 0)
    } else if s.get("stored_observations_in_kernel").is_some() {
        Some(|l| l.per_kernel = 0)
    } else {
        None
    };
    Ok(saturate)
}

fn expect_response(
    name: &str,
    method: &str,
    r: &Response,
    w: &Value,
    binds: &mut Binds,
    diffs: &mut Vec<String>,
) {
    if let Some(code) = w.get("error_code").and_then(Value::as_str) {
        if r.code() != Some(code) {
            diffs.push(format!("{name}: error {:?}, want {code}", r.code()));
        }
        return;
    }
    match (r.ok(), w.get("result")) {
        (Some(got), Some(want)) if method == "paseo.shadow.stages" => {
            stages_subset(name, got, want, binds, diffs);
        }
        (Some(got), Some(want)) => {
            compare(&Value::Object(got.clone()), want, name, binds, diffs);
        }
        (None, _) => diffs.push(format!("{name}: refused with {:?}", r.code())),
        (Some(_), None) => {}
    }
}

/// Step expectation keys the adapter executes; any other key fails the vector, so
/// an assertion is never passed unexecuted.
const STEP_KEYS: [&str; 10] = [
    "name",
    "result",
    "error_code",
    "stage_classification_any",
    "stage_missing_contains_any",
    "stage_code_any",
    "stage_missing_contains",
    "stage_count",
    "stage_attempts",
    "stage_observation_ids",
];

fn strings(v: &Value) -> Vec<&str> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect()
}

/// The README step assertions on stage rows: for `paseo.shadow.submit`, the stage of the
/// submitted stage observation (the last one) looked up in `paseo.shadow.stages`; for
/// `paseo.shadow.stages`, the filtered result itself.
fn expect_stages<S: FixtureStore>(
    h: &mut Harness<S>,
    name: &str,
    method: &str,
    params: &Value,
    r: &Response,
    w: &Value,
    diffs: &mut Vec<String>,
) -> R {
    let unknown: Vec<&String> = w
        .as_object()
        .into_iter()
        .flat_map(|o| o.keys())
        .filter(|k| !STEP_KEYS.contains(&k.as_str()))
        .collect();
    if !unknown.is_empty() {
        diffs.push(format!("{name}: expectations not executed: {unknown:?}"));
    }
    if method == "paseo.shadow.stages" {
        let rows: Vec<Value> = r
            .ok()
            .and_then(|x| x.get("stages")?.as_array().cloned())
            .unwrap_or_default();
        if let Some(n) = uint(w, "stage_count")
            && u64::try_from(rows.len()).ok() != Some(n)
        {
            diffs.push(format!("{name}: {} stage rows, want {n}", rows.len()));
        }
        for (key, field_name) in [
            ("stage_attempts", "attempt_id"),
            ("stage_observation_ids", "observation_id"),
        ] {
            if let Some(want) = w.get(key) {
                let want: std::collections::BTreeSet<&str> = strings(want).into_iter().collect();
                let got: std::collections::BTreeSet<&str> = rows
                    .iter()
                    .filter_map(|row| at(row, field_name).as_str())
                    .collect();
                if got != want {
                    diffs.push(format!("{name}: {key} {got:?}, want {want:?}"));
                }
            }
        }
        return Ok(());
    }
    let keys = [
        "stage_classification_any",
        "stage_missing_contains_any",
        "stage_code_any",
        "stage_missing_contains",
    ];
    if !keys.iter().any(|k| w.get(*k).is_some()) {
        return Ok(());
    }
    let Some(id) = at(params, "observations")
        .as_array()
        .and_then(|a| a.iter().rev().find(|o| at(o, "kind") == "stage"))
        .map(|o| at(o, "observation_id").clone())
    else {
        diffs.push(format!(
            "{name}: stage assertions without a stage observation"
        ));
        return Ok(());
    };
    let op = h.caller("operator")?;
    let stages = h.call(
        &op,
        "paseo.shadow.stages",
        &json!({"swarm_id": h.swarm.to_string(), "window_id": at(params, "window_id"),
            "limit": 200}),
    );
    let row = stages
        .ok()
        .and_then(|s| s.get("stages")?.as_array().cloned())
        .unwrap_or_default()
        .into_iter()
        .find(|s| at(s, "observation_id") == &id);
    let Some(row) = row else {
        diffs.push(format!("{name}: no stage row for {id}"));
        return Ok(());
    };
    let class = at(&row, "classification");
    let kind = at(class, "kind").as_str().unwrap_or("");
    let missing = strings(at(class, "missing"));
    if let Some(any) = w.get("stage_classification_any")
        && !strings(any).contains(&kind)
    {
        diffs.push(format!("{name}: classification {class}, want one of {any}"));
    }
    if let Some(any) = w.get("stage_code_any")
        && !at(class, "code")
            .as_str()
            .is_some_and(|c| strings(any).contains(&c))
    {
        diffs.push(format!(
            "{name}: classification {class}, want code one of {any}"
        ));
    }
    if let Some(any) = w.get("stage_missing_contains_any")
        && kind == "incomplete"
        && !strings(any).iter().any(|m| missing.contains(m))
    {
        diffs.push(format!(
            "{name}: classification {class}, want missing with one of {any}"
        ));
    }
    if let Some(all) = w.get("stage_missing_contains")
        && !strings(all).iter().all(|m| missing.contains(m))
    {
        diffs.push(format!(
            "{name}: classification {class}, want missing containing {all}"
        ));
    }
    Ok(())
}

/// `paseo.shadow.stages` is a row subset (README): each expected row is matched by
/// `(window_id, observation_id)` and compared exactly; other fields compare as usual.
fn stages_subset(
    name: &str,
    got: &Map<String, Value>,
    want: &Value,
    binds: &mut Binds,
    diffs: &mut Vec<String>,
) {
    let rows = at(&Value::Object(got.clone()), "stages")
        .as_array()
        .cloned()
        .unwrap_or_default();
    for (i, w) in at(want, "stages")
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
    {
        let window = binds.translate(at(w, "window_id"));
        let found = rows.iter().find(|r| {
            at(r, "window_id") == &window && at(r, "observation_id") == at(w, "observation_id")
        });
        match found {
            Some(g) => compare(g, w, &format!("{name}.stages[{i}]"), binds, diffs),
            None => diffs.push(format!(
                "{name}.stages[{i}]: no row for {} / {}",
                at(w, "window_id"),
                at(w, "observation_id")
            )),
        }
    }
    let mut rest_got = got.clone();
    rest_got.remove("stages");
    let mut rest_want = want.clone();
    if let Some(o) = rest_want.as_object_mut() {
        o.remove("stages");
    }
    compare(&Value::Object(rest_got), &rest_want, name, binds, diffs);
}

// ---------------------------------------------------------------- stage-flow cases

fn first_window(v: &Vector) -> Result<String, String> {
    vector_fixture(v)?
        .get("windows")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .ok_or("no fixture window".to_owned())
        .and_then(|w| text(w, "window_id").map(str::to_owned))
}

/// What a stage-flow case can expect.
const FLOW_KEYS: [&str; 10] = [
    "error_code",
    "status",
    "statuses",
    "reason",
    "after_ms",
    "classification",
    "code",
    "missing",
    "missing_contains",
    "closes_attempt",
];

fn flow_cases<S: FixtureStore>(v: &Vector) -> Out {
    let window = first_window(v)?;
    only("expected", &v.expected, &["all_cases_match", "input_notes"])?;
    let mut diffs = Vec::new();
    for case in v
        .input
        .get("cases")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let name = text(case, "name")?;
        let (mut h, _) = harness::<S>(v)?;
        let observations: Vec<Value> = match case.get("observations").and_then(Value::as_array) {
            Some(a) => a.clone(),
            None => vec![field(case, "observation")?.clone()],
        };
        let obs = h.caller("observer")?;
        let r = h.call(
            &obs,
            "paseo.shadow.submit",
            &json!({"window_id": window, "observations": observations}),
        );
        let e = field(case, "expected")?;
        only(name, e, &FLOW_KEYS)?;
        if let Some(code) = e.get("error_code") {
            if r.code() != code.as_str() {
                diffs.push(format!("{name}: code {:?}, want {code}", r.code()));
            }
            continue;
        }
        let Some(result) = r.ok() else {
            diffs.push(format!("{name}: refused with {:?}", r.code()));
            continue;
        };
        let last = at(&Value::Object(result.clone()), "results")
            .as_array()
            .and_then(|a| a.last())
            .cloned()
            .unwrap_or(Value::Null);
        if let Some(s) = e.get("status")
            && last.get("status") != Some(s)
        {
            diffs.push(format!("{name}: status {}, want {s}", at(&last, "status")));
        }
        if let Some(want) = e.get("statuses") {
            let results = result.get("results").and_then(Value::as_array);
            let each = results
                .into_iter()
                .flatten()
                .map(|r| at(r, "status").clone());
            let got = Value::Array(each.collect());
            if &got != want {
                diffs.push(format!("{name}: statuses {got}, want {want}"));
            }
        }
        if let Some(reason) = e.get("reason")
            && last.get("reason") != Some(reason)
        {
            diffs.push(format!(
                "{name}: reason {}, want {reason}",
                at(&last, "reason")
            ));
        }
        if let Some(t) = uint(e, "after_ms") {
            h.clock.set_wall(WallMs(t.max(h.clock.wall().0)));
        }
        h.tick()?;
        h.tick()?;
        let op = h.caller("operator")?;
        let stages = h.call(
            &op,
            "paseo.shadow.stages",
            &json!({"swarm_id": h.swarm.to_string(), "window_id": window, "limit": 200}),
        );
        let records: Vec<Value> = stages
            .ok()
            .and_then(|s| s.get("stages")?.as_array().cloned())
            .unwrap_or_default();
        let last_id = observations
            .last()
            .and_then(|o| o.get("observation_id"))
            .cloned();
        let record = records
            .iter()
            .find(|s| s.get("observation_id") == last_id.as_ref());
        let class = record
            .map(|s| at(s, "classification").clone())
            .unwrap_or(Value::Null);
        if let Some(k) = e.get("classification")
            && class.get("kind") != Some(k)
        {
            diffs.push(format!("{name}: classification {class}, want kind {k}"));
        }
        if let Some(code) = e.get("code")
            && class.get("code") != Some(code)
        {
            diffs.push(format!("{name}: classification {class}, want code {code}"));
        }
        if let Some(m) = e.get("missing_contains") {
            let has = at(&class, "missing")
                .as_array()
                .is_some_and(|a| a.contains(m));
            if !has {
                diffs.push(format!(
                    "{name}: classification {class}, want missing containing {m}"
                ));
            }
        }
        if let Some(m) = e.get("missing") {
            if e.get("classification").is_some() {
                if class.get("missing") != Some(m) {
                    diffs.push(format!("{name}: classification {class}, want missing {m}"));
                }
            } else {
                let report = h.call(
                    &op,
                    "paseo.shadow.report",
                    &json!({"swarm_id": h.swarm.to_string(), "window_id": window}),
                );
                let counted: Vec<Value> = report
                    .ok()
                    .and_then(|r| r.get("rows")?.as_array().cloned())
                    .unwrap_or_default()
                    .iter()
                    .filter(|row| at(at(row, "counts"), "missing").as_u64().unwrap_or(0) > 0)
                    .map(|row| at(row, "stage").clone())
                    .collect();
                if &Value::Array(counted.clone()) != m {
                    diffs.push(format!(
                        "{name}: stages counted missing {counted:?}, want {m}"
                    ));
                }
            }
        }
        if e.get("closes_attempt").and_then(Value::as_bool) == Some(true) {
            let mut again = observations.last().cloned().unwrap_or(Value::Null);
            put(&mut again, "observation_id", json!(format!("{name}-again")));
            if let Some(c) = again.get_mut("capture") {
                put(c, "ordinal", json!(99));
            }
            let r = h.call(
                &obs,
                "paseo.shadow.submit",
                &json!({"window_id": window, "observations": [again]}),
            );
            let reason = r
                .ok()
                .and_then(|x| x.get("results")?.get(0)?.get("reason").cloned());
            if reason != Some(json!("attempt_closed")) {
                diffs.push(format!(
                    "{name}: a later stage gave {reason:?}, want attempt_closed"
                ));
            }
        }
    }
    finish(diffs, None)
}

// ---------------------------------------------------------------- connection cases

/// Default params for a method named by a case without params.
fn default_params(v: &Vector, method: &str) -> Result<Value, String> {
    let swarm = crate::harness::SWARM;
    Ok(match method {
        "paseo.shadow.window.open" => {
            json!({"swarm_id": swarm, "observer": "obs_0123456789ABCDEFGHJKMNPQRS",
            "operation_id": "case-open", "policy_revision": 3, "control_revision": 2,
            "mode_revision": 1, "trust": {"host": "sandboxed", "operator_approved_baseline": true,
            "members_sandboxed": true}})
        }
        "paseo.shadow.submit" => {
            json!({"window_id": first_window(v).unwrap_or_default(), "observations": [
            {"observation_id": "case-1", "observed_at": 1_050_000, "capture": {"run_id": "r", "ordinal": 1},
             "kind": "fact", "fact": "occupancy", "data": {"member_id": "bob", "agent_ref": "agent-bob",
             "state": "idle", "reserved": false}}]})
        }
        "paseo.shadow.windows" | "paseo.shadow.report" => json!({"swarm_id": swarm}),
        "message.send" => {
            json!({"swarm_id": swarm, "from": {"session_id": "sess_0123456789ABCDEFGHJKMNPQRS", "epoch": 1},
            "to": "bob", "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": "case"})
        }
        "driver.report" => {
            json!({"delivery_id": "dlv_0123456789ABCDEFGHJKMNPQRS", "lease_epoch": 1,
            "outcome": {"kind": "handed_off"}})
        }
        _ => json!({}),
    })
}

fn call_at<S: FixtureStore>(
    h: &mut Harness<S>,
    caller: swarm_kernel_server::Caller,
    method: &str,
    params: &Value,
) -> (Option<Value>, bool) {
    let mut conn = Connection::authenticated(caller.clone());
    let payload = json!({"id": 1, "method": method, "params": params}).to_string();
    match conn.on_payload(payload.as_bytes(), &SeededRandom::new(1), &NoTokens) {
        Step::Respond { reply, close } => {
            let v = reply.and_then(|r| serde_json::from_slice::<Value>(&r).ok());
            (v, close)
        }
        Step::Execute { .. } => {
            // Allowed by the connection: run it through the service.
            let r = h.call(&caller, method, params);
            let v: Value = serde_json::from_slice(&r.raw).unwrap_or(Value::Null);
            (Some(v), r.closed)
        }
        other => (Some(json!({"step": format!("{other:?}")})), false),
    }
}

fn check_case(name: &str, e: &Value, reply: Option<&Value>, closed: bool, diffs: &mut Vec<String>) {
    let known = [
        "error_code",
        "close_connection",
        "accepted",
        "result_fields_only",
    ];
    if let Err(e) = only(name, e, &known) {
        diffs.push(e);
    }
    let code = reply.and_then(|r| r.get("error")?.get("code")?.as_str());
    if let Some(want) = e.get("error_code").and_then(Value::as_str)
        && code != Some(want)
    {
        diffs.push(format!("{name}: error {code:?}, want {want} ({reply:?})"));
    }
    if let Some(want) = e.get("close_connection").and_then(Value::as_bool)
        && closed != want
    {
        diffs.push(format!("{name}: closed {closed}, want {want}"));
    }
    // `accepted`: not refused by the version or role rules (a later domain check of
    // the adapter's default params may still answer).
    let protocol_refusal = matches!(
        code,
        Some("protocol_error" | "forbidden" | "unauthenticated")
    ) || closed;
    if e.get("accepted").and_then(Value::as_bool) == Some(true) && protocol_refusal {
        diffs.push(format!(
            "{name}: refused {code:?}, want accepted ({reply:?})"
        ));
    }
    if let Some(fields) = e.get("result_fields_only").and_then(Value::as_array) {
        let items = reply
            .and_then(|r| r.get("result")?.get("results")?.as_array().cloned())
            .unwrap_or_default();
        for item in &items {
            for k in item.as_object().into_iter().flat_map(Map::keys) {
                if !fields.iter().any(|f| f == k) {
                    diffs.push(format!("{name}: result item carries `{k}`"));
                }
            }
        }
        if items.is_empty() {
            diffs.push(format!("{name}: no result items ({reply:?})"));
        }
    }
}

fn observer_cases<S: FixtureStore>(v: &Vector) -> Out {
    let mut diffs = Vec::new();
    let mut deferred = None;
    for case in v
        .input
        .get("cases")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let name = text(case, "name")?;
        let Some(method) = case.get("method").and_then(Value::as_str) else {
            // Authentication and connection caps need the pre-authentication and
            // transport layers; the transport and e2e suites (limits.rs, e2e.rs)
            // execute them. The vector is deferred, never passed.
            deferred = Some("preauth/transport cases (crates/transport/tests/limits.rs, e2e.rs)");
            continue;
        };
        let (mut h, _) = harness::<S>(v)?;
        let mut params = default_params(v, method).unwrap_or(json!({}));
        if method == "paseo.shadow.submit" && first_window(v).is_err() {
            let op = h.caller("operator")?;
            let open = h.call(
                &op,
                "paseo.shadow.window.open",
                &default_params(v, "paseo.shadow.window.open")?,
            );
            let id = open
                .ok()
                .and_then(|r| r.get("window_id").cloned())
                .ok_or("open")?;
            put(&mut params, "window_id", id);
        }
        let caller = h.caller(text(case, "role")?)?;
        let (reply, closed) = call_at(&mut h, caller, method, &params);
        check_case(
            name,
            field(case, "expected")?,
            reply.as_ref(),
            closed,
            &mut diffs,
        );
    }
    finish(diffs, deferred)
}
