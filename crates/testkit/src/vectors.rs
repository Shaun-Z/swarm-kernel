//! Conformance vector runner (SPEC §10).
//!
//! Discovers every `*.json` under `protocol/vectors/` (recursively, so new
//! files and areas are picked up without code changes), and executes those whose
//! `applies_to` is `kernel` or `both` against the layers that exist: framing and the
//! envelope (`proto::frame`, `proto::envelope`), the pre-auth handshake
//! (`proto::preauth`) and the delivery state machine (`core::delivery` through
//! [`crate::sim`]). Vectors that need the service layer (policy, message, driver and
//! store scenarios) are reported as deferred, by id, never silently passed.
//!
//! Every `expected` member must be checked by the runner: an unknown expectation key or
//! an unknown operation fails the vector, so a vector the runner cannot fully interpret
//! never counts as passed.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};
use swarm_kernel_core::deadline::{EffectiveWall, passed};
use swarm_kernel_core::delivery::{DeliveryEvent, DeliveryState, DeliveryStatus, DriverTraits};
use swarm_kernel_core::ids::{KernelInstanceId, NodeId, OperatorId};
use swarm_kernel_core::traits::{MonoMs, RandomError, RandomSource, WallMs};
use swarm_kernel_core::{ErrorCode, KernelError};
use swarm_kernel_proto::b64;
use swarm_kernel_proto::envelope::{self, Envelope, Method};
use swarm_kernel_proto::frame::{FrameDecoder, FrameError, PRE_AUTH_MAX_FRAME};
use swarm_kernel_proto::handshake::{
    HelloParams, HelloResult, Principal, PrincipalKind, Version, transcript,
};
use swarm_kernel_proto::preauth::{KernelHello, Login, PreAuth, PreAuthStep, TokenVerifier};
use swarm_kernel_proto::wire::{
    DeliveryResolveParams, DriverReconcileParams, DriverReportParams, Outcome, ResolveAction,
};
use swarm_kernel_server::conn::{Connection, Step};

use crate::sim::{Caller, DeliverySim, ReportOutcome, SimError, SimOp, reachable};

/// Vectors known to contradict the current SPEC, pending the verifier's revision. They
/// still run; a pass means the entry is out of date and is reported as a failure.
pub const KNOWN_DIVERGENT: &[(&str, &str)] = &[];

/// The vectors directory of this repository.
pub fn vectors_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../protocol/vectors")
}

/// One vector file.
#[derive(Clone, Debug)]
pub struct Vector {
    pub path: PathBuf,
    pub id: String,
    pub applies_to: String,
    pub area: String,
    pub input: Value,
    pub expected: Value,
}

/// The result of one vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Passed,
    Failed(String),
    /// Executed, failed, and listed in [`KNOWN_DIVERGENT`].
    Divergent {
        reason: &'static str,
        failure: String,
    },
    Deferred(&'static str),
}

/// Loads every vector below `dir`. A missing directory is an empty set.
pub fn load_all(dir: &Path) -> Result<Vec<Vector>, String> {
    let mut files = Vec::new();
    if dir.exists() {
        collect(dir, &mut files)?;
    }
    files.sort();
    let mut ids = BTreeSet::new();
    let mut out = Vec::with_capacity(files.len());
    for path in files {
        let bytes = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        // Not `strict::check`: vector files deliberately carry out-of-range integers
        // and other invalid wire values as data.
        let value: Value =
            serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
        let field = |k: &str| value.get(k).and_then(Value::as_str).map(str::to_owned);
        let id = field("id").ok_or_else(|| format!("{}: missing id", path.display()))?;
        if !ids.insert(id.clone()) {
            return Err(format!("{}: duplicate id {id}", path.display()));
        }
        let applies_to = field("applies_to").ok_or_else(|| format!("{id}: missing applies_to"))?;
        let area = path
            .parent()
            .and_then(|p| p.strip_prefix(dir).ok())
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let input = value
            .get("input")
            .cloned()
            .ok_or_else(|| format!("{id}: missing input"))?;
        let expected = value
            .get("expected")
            .cloned()
            .ok_or_else(|| format!("{id}: missing expected"))?;
        out.push(Vector {
            path,
            id,
            applies_to,
            area,
            input,
            expected,
        });
    }
    Ok(out)
}

fn collect(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for entry in entries {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.is_dir() {
            collect(&path, out)?;
        } else if path.extension().is_some_and(|e| e == "json") {
            out.push(path);
        }
    }
    Ok(())
}

/// What a case of `input.cases` can say about its own outcome.
pub const CASE_EXPECTATIONS: [&str; 10] = [
    "accepted",
    "driver_must_report_evidence",
    "error_code",
    "expected",
    "expected_allowed",
    "expected_delegable",
    "expected_error",
    "expected_ok",
    "expected_reason",
    "expected_reply_to",
];

/// Everything else that a case can have.
const CASE_MEMBERS: [&str; 51] = [
    "allowed_pools",
    "ancestor_active",
    "auth_frame",
    "auth_result",
    "authenticated_connections",
    "before_login",
    "caller",
    "caller_role",
    "capability",
    "ceiling",
    "child_pool",
    "clock_events",
    "delegated_generator",
    "driver_capabilities",
    "driver_observations",
    "file_content",
    "fixture",
    "from",
    "id",
    "initial_state",
    "kernel_home",
    "link_grants",
    "member",
    "member_grants",
    "member_origin",
    "method",
    "monotonic_elapsed_ms",
    "name",
    "observation",
    "observations",
    "operation",
    "operations",
    "pad_trailing_ascii_space_to_bytes",
    "params",
    "parent_member_id",
    "platform",
    "policy",
    "reply_to",
    "request",
    "requested_grants",
    "requires",
    "role",
    "scope",
    "sender",
    "setup_operations",
    "steps",
    "target_message",
    "thread_id",
    "to",
    "utf8_bytes",
    "viewer_member",
];

/// Every member of a case is known and every case has an expectation, its own or one of the
/// vector, which then covers all its cases. The adapters read a case by the names they know,
/// so without this a misspelled expectation would check nothing.
fn cases_say_what_they_expect(v: &Vector) -> R {
    let cases = v.input.get("cases").and_then(Value::as_array);
    let of_all = v.expected.as_object().into_iter().flat_map(|e| e.keys());
    let covered = of_all.into_iter().any(|k| k != "all_cases_match");
    for (i, case) in cases.into_iter().flatten().enumerate() {
        let Some(case) = case.as_object() else {
            continue;
        };
        let own = |k: &String| CASE_EXPECTATIONS.contains(&k.as_str());
        if let Some(k) = case
            .keys()
            .find(|k| !own(k) && !CASE_MEMBERS.contains(&k.as_str()))
        {
            return Err(format!("case {i}: unknown member `{k}`"));
        }
        if !covered && !case.keys().any(own) {
            return Err(format!("case {i} expects nothing"));
        }
    }
    Ok(())
}

/// Runs one vector; service-layer vectors run on [`MemoryStore`](crate::store::MemoryStore).
pub fn run(vector: &Vector) -> Verdict {
    run_with::<crate::store::MemoryStore>(vector)
}

pub use crate::vectors_authority::authority_harness;

/// Runs one vector; service-layer vectors run on the store backend `S`.
pub fn run_with<S: crate::backend::FixtureStore>(vector: &Vector) -> Verdict {
    if !matches!(vector.applies_to.as_str(), "kernel" | "both") {
        return Verdict::Deferred("applies to the client only");
    }
    let result = match vector.area.as_str() {
        "framing" => run_framing(vector),
        "handshake" => run_handshake(vector),
        "errors" => match run_errors(vector) {
            Some(r) => r,
            None => match crate::vectors_service::run::<S>(vector) {
                Some(r) => r,
                None => return Verdict::Deferred("no service-layer adapter for this vector id"),
            },
        },
        "state-machine" => run_state_machine(vector),
        "shadow" => match crate::vectors_shadow::run::<S>(vector) {
            Some(Ok(None)) => Ok(()),
            Some(Ok(Some(reason))) => return Verdict::Deferred(reason),
            Some(Err(e)) => Err(e),
            None => return Verdict::Deferred("no shadow adapter for this vector id"),
        },
        // Protocol 0.3 step vectors (SPEC §14.1, §14.2; P3-5 runner extensions).
        // `swarm`: `swarm.create` and created Swarms (SPEC §15.5, §15.12; H1-3).
        "version" | "authority" | "operator" | "credential" | "member" | "intent"
        | "availability" | "swarm" => crate::vectors_authority::run::<S>(vector),
        // Protocol 0.4 policy step vectors (SPEC §15.6, §15.7; H1-1) use the 0.3 step
        // runner: their methods (`driver.attach`, `capability.check`) need 0.3.
        "policy" if vector.id.starts_with("policy-v04-") && vector.input.get("steps").is_some() => {
            crate::vectors_authority::run::<S>(vector)
        }
        "policy" if vector.id.starts_with("policy-v04-") => {
            match crate::vectors_policy::run::<S>(vector) {
                Some(r) => r,
                None => crate::vectors_service::run::<S>(vector).unwrap_or_else(|| {
                    Err(format!(
                        "{}: no adapter for this 0.4 policy vector",
                        vector.id
                    ))
                }),
            }
        }
        "driver" if single_delivery_cases(&vector.input) => run_driver_cases(vector),
        // Pull-only sessions (SPEC §15.4, §15.14; H1-4) are step vectors of the 0.3 runner,
        // recognised by the `authority` of their fixture.
        "message"
            if vector.input.get("steps").is_some()
                && vector.input.pointer("/fixture/authority").is_some() =>
        {
            crate::vectors_authority::run::<S>(vector)
        }
        "policy" | "message" | "driver" => match crate::vectors_service::run::<S>(vector) {
            Some(r) => r,
            None => return Verdict::Deferred("no service-layer adapter for this vector id"),
        },
        _ => Err(format!("unknown area `{}`", vector.area)),
    };
    let result = result.and_then(|()| cases_say_what_they_expect(vector));
    let divergent = KNOWN_DIVERGENT
        .iter()
        .find(|(id, _)| *id == vector.id)
        .map(|(_, r)| *r);
    match (result, divergent) {
        (Ok(()), None) => Verdict::Passed,
        (Err(e), None) => Verdict::Failed(e),
        (Err(failure), Some(reason)) => Verdict::Divergent { reason, failure },
        (Ok(()), Some(_)) => {
            Verdict::Failed("passes but is listed in KNOWN_DIVERGENT; remove the entry".into())
        }
    }
}

/// Totals of a run.
#[derive(Debug, Default)]
pub struct Summary {
    pub results: Vec<(String, Verdict)>,
}

impl Summary {
    pub fn count(&self, f: impl Fn(&Verdict) -> bool) -> usize {
        self.results.iter().filter(|(_, v)| f(v)).count()
    }

    pub fn failures(&self) -> Vec<&(String, Verdict)> {
        self.results
            .iter()
            .filter(|(_, v)| matches!(v, Verdict::Failed(_)))
            .collect()
    }
}

impl fmt::Display for Summary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "vectors: {} total, {} passed, {} failed, {} known-divergent, {} deferred",
            self.results.len(),
            self.count(|v| matches!(v, Verdict::Passed)),
            self.count(|v| matches!(v, Verdict::Failed(_))),
            self.count(|v| matches!(v, Verdict::Divergent { .. })),
            self.count(|v| matches!(v, Verdict::Deferred(_))),
        )?;
        for (id, verdict) in &self.results {
            match verdict {
                Verdict::Passed => {}
                Verdict::Failed(e) => writeln!(f, "  FAILED    {id}: {e}")?,
                Verdict::Divergent { reason, failure } => {
                    writeln!(f, "  DIVERGENT {id}: {reason} [{failure}]")?
                }
                Verdict::Deferred(why) => writeln!(f, "  deferred  {id}: {why}")?,
            }
        }
        Ok(())
    }
}

/// Loads and runs every vector below `dir` (service layer on `MemoryStore`).
pub fn run_all(dir: &Path) -> Result<Summary, String> {
    run_all_with::<crate::store::MemoryStore>(dir)
}

/// Loads and runs every vector below `dir`, the service layer on backend `S`.
pub fn run_all_with<S: crate::backend::FixtureStore>(dir: &Path) -> Result<Summary, String> {
    let vectors = load_all(dir)?;
    Ok(Summary {
        results: vectors
            .iter()
            .map(|v| (v.id.clone(), run_with::<S>(v)))
            .collect(),
    })
}

// ---------------------------------------------------------------------------------
// Helpers

pub(crate) type R = Result<(), String>;

/// An `expected` object whose keys must all be consulted.
pub(crate) struct Expect<'a> {
    map: &'a Map<String, Value>,
    used: RefCell<BTreeSet<&'a str>>,
}

impl<'a> Expect<'a> {
    pub(crate) fn new(value: &'a Value) -> Result<Self, String> {
        let map = value.as_object().ok_or("expected is not an object")?;
        Ok(Self {
            map,
            used: RefCell::new(BTreeSet::new()),
        })
    }

    pub(crate) fn get(&self, key: &str) -> Option<&'a Value> {
        let (k, v) = self.map.get_key_value(key)?;
        self.used.borrow_mut().insert(k.as_str());
        Some(v)
    }

    /// Marks keys that are client-side or informational at this layer.
    pub(crate) fn ignore(&self, keys: &[&str]) {
        for key in keys {
            let _ = self.get(key);
        }
    }

    pub(crate) fn bool(&self, key: &str) -> Option<bool> {
        self.get(key).and_then(Value::as_bool)
    }

    pub(crate) fn str(&self, key: &str) -> Option<&'a str> {
        self.get(key).and_then(Value::as_str)
    }

    pub(crate) fn finish(&self) -> R {
        let used = self.used.borrow();
        let unknown: Vec<&String> = self
            .map
            .keys()
            .filter(|k| !used.contains(k.as_str()))
            .collect();
        if unknown.is_empty() {
            Ok(())
        } else {
            Err(format!("runner does not check expected keys {unknown:?}"))
        }
    }
}

/// An expectation whose members are read by name: one that is none of `keys` is never
/// passed unchecked.
pub(crate) fn only(what: &str, value: &Value, keys: &[&str]) -> R {
    let map = value
        .as_object()
        .ok_or_else(|| format!("{what}: not an object"))?;
    match map.keys().find(|k| !keys.contains(&k.as_str())) {
        None => Ok(()),
        Some(k) => Err(format!("{what}: runner does not check {k:?}")),
    }
}

pub(crate) fn check<T: PartialEq + fmt::Debug>(what: &str, got: T, want: T) -> R {
    if got == want {
        Ok(())
    } else {
        Err(format!("{what}: got {got:?}, want {want:?}"))
    }
}

fn hex(text: &str) -> Result<Vec<u8>, String> {
    if !text.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    text.as_bytes()
        .chunks(2)
        .map(|pair| {
            std::str::from_utf8(pair)
                .ok()
                .and_then(|p| u8::from_str_radix(p, 16).ok())
                .ok_or_else(|| "bad hex".to_owned())
        })
        .collect()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn field<'a>(value: &'a Value, key: &str) -> Result<&'a Value, String> {
    value.get(key).ok_or_else(|| format!("input lacks `{key}`"))
}

fn state(text: &str) -> Result<DeliveryState, String> {
    DeliveryState::parse(text).ok_or_else(|| format!("unknown state `{text}`"))
}

fn error_code_of(reply: &[u8]) -> Option<String> {
    let v: Value = serde_json::from_slice(reply).ok()?;
    v.get("error")?.get("code")?.as_str().map(str::to_owned)
}

// ---------------------------------------------------------------------------------
// framing/

fn run_framing(v: &Vector) -> R {
    let exp = Expect::new(&v.expected)?;
    let phase = field(&v.input, "phase")?.as_str().ok_or("phase")?;
    let max_frame = field(&v.input, "max_frame")?
        .as_u64()
        .and_then(|m| u32::try_from(m).ok())
        .ok_or("max_frame")?;
    let bytes = hex(field(&v.input, "frame_hex")?.as_str().ok_or("frame_hex")?)?;
    let eof = v
        .input
        .get("eof_after_bytes")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let new_decoder = || -> Result<FrameDecoder, String> {
        let mut d = FrameDecoder::new();
        match phase {
            "pre_auth" => check("pre-auth limit", max_frame, PRE_AUTH_MAX_FRAME).map(|()| d),
            "post_auth" => d
                .set_limit(max_frame)
                .map(|()| d)
                .map_err(|e| format!("set_limit: {e:?}")),
            other => Err(format!("unknown phase {other}")),
        }
    };

    if exp.bool("reject_before_alloc") == Some(true) {
        // The header alone must be refused: no payload buffer is ever allocated.
        let mut d = new_decoder()?;
        let header = bytes.get(..4).ok_or("frame shorter than a header")?;
        if !matches!(
            d.push(header),
            Err(FrameError::TooLarge { .. } | FrameError::Empty)
        ) {
            return Err("header was not rejected on its own".into());
        }
    }

    let mut d = new_decoder()?;
    // Err((code, answered)): `answered` is whether a response is written (a valid id).
    let outcome: Result<Value, (String, bool)> = (|| {
        let framing = || ("protocol_error".to_owned(), false);
        d.push(&bytes).map_err(|_| framing())?;
        match d.next_frame() {
            Err(_) => Err(framing()),
            Ok(None) if eof => Err(framing()),
            Ok(None) => Err(("incomplete frame without eof".to_owned(), false)),
            Ok(Some(payload)) => {
                if d.buffered() != 0 {
                    return Err(("bytes after the frame".to_owned(), false));
                }
                envelope::decode(&payload)
                    .map_err(|e| (e.code().as_str().to_owned(), e.id.is_some()))?;
                serde_json::from_slice::<Value>(&payload).map_err(|e| (e.to_string(), false))
            }
        }
    })();

    let accept = exp.bool("accept").ok_or("expected.accept missing")?;
    match outcome {
        Ok(decoded) => {
            check("accept", true, accept)?;
            if let Some(want) = exp.get("decoded") {
                check("decoded", &decoded, want)?;
            }
            exp.ignore(&["error_code"]);
            check(
                "close_connection",
                false,
                exp.bool("close_connection").unwrap_or(false),
            )?;
        }
        Err((code, answered)) => {
            check("accept", false, accept)?;
            check("error_code", Some(code.as_str()), exp.str("error_code"))?;
            if let Some(written) = exp.bool("response_written") {
                check("response_written", answered, written)?;
            }
            // Framing and strict-JSON violations always close (SPEC §3).
            check(
                "close_connection",
                true,
                exp.bool("close_connection").unwrap_or(true),
            )?;
        }
    }
    exp.finish()
}

// ---------------------------------------------------------------------------------
// handshake/

struct BytesRandom([u8; 32]);

impl RandomSource for BytesRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RandomError> {
        for (dst, src) in buf.iter_mut().zip(self.0.iter().cycle()) {
            *dst = *src;
        }
        Ok(())
    }
}

/// The tokens that somebody has, and whether the ledger with them can be read.
struct Tokens(Vec<([u8; 32], Principal)>, bool);

impl TokenVerifier for Tokens {
    fn verify(&self, token: &[u8; 32]) -> Option<Login> {
        let (_, principal) = self.0.iter().find(|(t, _)| self.1 && t == token)?;
        Some(Login {
            principal: principal.clone(),
            scopes: Vec::new(),
        })
    }

    fn refusal(&self) -> KernelError {
        if self.1 {
            KernelError::Unauthenticated
        } else {
            KernelError::NOT_READ
        }
    }
}

struct HandshakeCtx {
    kernel: KernelHello,
    nonce: BytesRandom,
    tokens: Tokens,
}

const DEFAULT_ID: &str = "inst_0123456789ABCDEFGHJKMNPQRS";
const DEFAULT_NODE: &str = "node_0123456789ABCDEFGHJKMNPQRS";

fn handshake_ctx(ctx: &Value) -> Result<HandshakeCtx, String> {
    let s = |path: &[&str]| -> Option<&str> {
        let mut v = ctx;
        for p in path {
            v = v.get(*p)?;
        }
        v.as_str()
    };
    let versions = match ctx.get("kernel_supported_versions") {
        Some(list) => list
            .as_array()
            .ok_or("versions")?
            .iter()
            .map(|v| {
                v.as_str()
                    .and_then(|s| s.parse::<Version>().ok())
                    .ok_or_else(|| "version".to_owned())
            })
            .collect::<Result<Vec<_>, _>>()?,
        None => swarm_kernel_proto::SUPPORTED_VERSIONS.to_vec(),
    };
    let instance =
        KernelInstanceId::parse(s(&["discovery_file", "kernel_instance_id"]).unwrap_or(DEFAULT_ID))
            .map_err(|e| e.to_string())?;
    let node = NodeId::parse(s(&["node_id"]).unwrap_or(DEFAULT_NODE)).map_err(|e| e.to_string())?;
    let secret = match s(&["discovery_file", "discovery_secret"]) {
        Some(text) => b64::decode_32(text).map_err(|e| format!("secret: {e:?}"))?,
        None => [0x55; 32],
    };
    let nonce = match s(&["server_nonce"]) {
        Some(text) => b64::decode_32(text).map_err(|e| format!("nonce: {e:?}"))?,
        None => [0x22; 32],
    };
    let max_frame = ctx
        .get("max_frame")
        .and_then(Value::as_u64)
        .and_then(|m| u32::try_from(m).ok())
        .unwrap_or(1_048_576);
    let mut tokens = Vec::new();
    for t in ctx
        .get("valid_tokens")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(text) = t.as_str() {
            // A bare token: issued to a default driver principal.
            let token = b64::decode_32(text).map_err(|e| format!("{e:?}"))?;
            let id = "drv_0123456789ABCDEFGHJKMNPQRS".to_owned();
            tokens.push((token, Principal::new(PrincipalKind::Driver, id, None)));
            continue;
        }
        let token = b64::decode_32(t.get("token").and_then(Value::as_str).ok_or("token")?)
            .map_err(|e| format!("{e:?}"))?;
        let principal = t.get("principal").cloned().ok_or("principal")?;
        let principal = serde_json::from_value(principal).map_err(|e| e.to_string())?;
        tokens.push((token, principal));
    }
    Ok(HandshakeCtx {
        kernel: KernelHello {
            versions,
            instance,
            node,
            max_frame,
            secret,
        },
        nonce: BytesRandom(nonce),
        tokens: Tokens(
            tokens,
            ctx.get("ledger_unread").and_then(Value::as_bool) != Some(true),
        ),
    })
}

/// A synthetic, successful `hello` for vectors that start after it.
fn complete_hello(pre: &mut PreAuth, ctx: &HandshakeCtx, role: &str, version: &str) -> R {
    let hello = serde_json::json!({"id": 1, "method": "hello", "params": {
        "versions": [version], "role": role, "capabilities": [],
        "client_nonce": "ERERERERERERERERERERERERERERERERERERERERERE"}});
    match pre.on_payload(hello.to_string().as_bytes(), &ctx.nonce, &ctx.tokens) {
        PreAuthStep::Continue { .. } => Ok(()),
        other => Err(format!("synthetic hello failed: {other:?}")),
    }
}

fn run_handshake(v: &Vector) -> R {
    let exp = Expect::new(&v.expected)?;
    if let Some(valid) = v.input.get("valid_canonical_example") {
        b64::decode_32(valid.as_str().ok_or("example")?)
            .map_err(|e| format!("canonical example rejected: {e:?}"))?;
        let ctx = handshake_ctx(&Value::Object(Map::new()))?;
        let want = exp.str("error_code");
        let close = exp.bool("close_connection");
        for case in v
            .input
            .get("invalid_values")
            .and_then(Value::as_array)
            .ok_or("invalid_values")?
        {
            let text = case.get("value").and_then(Value::as_str).ok_or("value")?;
            if b64::decode_32(text).is_ok() {
                return Err(format!("accepted non-canonical {text}"));
            }
            // As a `hello.client_nonce`, before authentication.
            let hello = serde_json::json!({"id": 1, "method": "hello", "params": {
                "versions": ["0.4"], "role": "driver", "capabilities": [], "client_nonce": text}});
            let mut pre = PreAuth::new(ctx.kernel.clone()).ok_or("kernel config")?;
            let step = pre.on_payload(hello.to_string().as_bytes(), &ctx.nonce, &ctx.tokens);
            let PreAuthStep::Close { reply: Some(reply) } = step else {
                return Err(format!("{text}: not closed with an error"));
            };
            if let Some(code) = want {
                check(text, error_code_of(&reply).as_deref(), Some(code))?;
            }
            check("close_connection", Some(true), close.or(Some(true)))?;
        }
        check("all_rejected", Some(true), exp.bool("all_rejected"))?;
        return exp.finish();
    }

    let empty = Value::Object(Map::new());
    let ctx_value = v.input.get("context").unwrap_or(&empty);
    let ctx = handshake_ctx(ctx_value)?;
    let role = ctx_value
        .get("role")
        .and_then(Value::as_str)
        .unwrap_or("driver");
    let version = ctx_value
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or("0.4");
    let hello_done = ctx_value
        .get("hello_completed")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    if let Some(cases) = v.input.get("cases").and_then(Value::as_array) {
        let all_code = exp.str("all_error_code");
        exp.ignore(&["all_cases_match"]);
        let want_auth = exp.bool("authenticated");
        let want_close = exp.bool("close_connection");
        for case in cases {
            // What the vector says of all its cases, no case contradicts.
            for (key, all) in [
                ("authenticated", want_auth),
                ("close_connection", want_close),
            ] {
                let own = case.get("expected").and_then(|e| e.get(key)?.as_bool());
                if own.is_some() && all.is_some() {
                    check(key, own, all)?;
                }
            }
            let name = case
                .get("name")
                .and_then(Value::as_str)
                .or_else(|| case.get("role").and_then(Value::as_str))
                .unwrap_or("?");
            handshake_case(&ctx, case, role, version, all_code, want_auth, want_close)
                .map_err(|e| format!("case {name}: {e}"))?;
        }
        return exp.finish();
    }

    let mut pre = PreAuth::new(ctx.kernel.clone()).ok_or("kernel config")?;
    if hello_done {
        complete_hello(&mut pre, &ctx, role, version)?;
    }
    let steps = v
        .input
        .get("steps")
        .and_then(Value::as_array)
        .ok_or("steps")?;
    let mut last: Option<PreAuthStep> = None;
    let mut replies: Vec<Vec<u8>> = Vec::new();
    let mut hello: Option<HelloParams> = None;
    let mut hello_result: Option<HelloResult> = None;
    let mut pending_reply: Option<Vec<u8>> = None;
    for step in steps {
        let frame = step.get("frame").ok_or("frame")?;
        match step.get("direction").and_then(Value::as_str) {
            Some("client_to_kernel") => {
                if frame.get("method").and_then(Value::as_str) == Some("hello") {
                    hello = frame
                        .get("params")
                        .and_then(|p| serde_json::from_value(p.clone()).ok());
                }
                let out = pre.on_payload(frame.to_string().as_bytes(), &ctx.nonce, &ctx.tokens);
                pending_reply = match &out {
                    PreAuthStep::Continue { reply } | PreAuthStep::Authenticated { reply, .. } => {
                        Some(reply.clone())
                    }
                    PreAuthStep::Close { reply } => reply.clone(),
                };
                if let Some(r) = &pending_reply {
                    replies.push(r.clone());
                }
                last = Some(out);
            }
            Some("kernel_to_client") => {
                let reply = pending_reply
                    .take()
                    .ok_or("kernel sent nothing where the vector expects a frame")?;
                let got: Value = serde_json::from_slice(&reply).map_err(|e| e.to_string())?;
                check("kernel frame", &got, frame)?;
                if let Some(result) = got.get("result").filter(|r| r.get("proof").is_some()) {
                    hello_result = serde_json::from_value(result.clone()).ok();
                }
            }
            other => return Err(format!("unknown direction {other:?}")),
        }
    }
    let last = last.ok_or("no client frame")?;
    let authenticated = matches!(last, PreAuthStep::Authenticated { .. });
    check(
        "authenticated",
        Some(authenticated),
        exp.bool("authenticated"),
    )?;
    let closed = matches!(last, PreAuthStep::Close { .. });
    if let Some(close) = exp.bool("close_connection") {
        check("close_connection", closed, close)?;
    }
    if let Some(code) = exp.str("error_code") {
        let reply = match &last {
            PreAuthStep::Close { reply: Some(r) } => r,
            _ => return Err("no error reply".into()),
        };
        check("error_code", error_code_of(reply).as_deref(), Some(code))?;
    }
    if let Some(want) = exp.get("kernel_response") {
        let reply = replies.last().ok_or("no kernel response")?;
        let got: Value = serde_json::from_slice(reply).map_err(|e| e.to_string())?;
        only("kernel_response", want, &["id", "error"])?;
        if let Some(error) = want.get("error") {
            only("kernel_response.error", error, &["code", "message", "data"])?;
        }
        // `message` text is not normative; compare id, code and data.
        check("response id", got.get("id"), want.get("id"))?;
        let (g, w) = (got.get("error"), want.get("error"));
        check(
            "error code",
            g.and_then(|e| e.get("code")),
            w.and_then(|e| e.get("code")),
        )?;
        check(
            "error data",
            g.and_then(|e| e.get("data")),
            w.and_then(|e| e.get("data")),
        )?;
    }
    if let Some(want) = exp.str("transcript_hex") {
        let (h, r) = (
            hello.as_ref().ok_or("no hello")?,
            hello_result.as_ref().ok_or("no hello result")?,
        );
        check(
            "transcript",
            to_hex(&transcript(h, r).map_err(|e| e.to_string())?),
            want.to_owned(),
        )?;
    }
    if let Some(want) = exp.str("proof") {
        let r = hello_result.as_ref().ok_or("no hello result")?;
        check("proof", b64::encode(&r.proof.0), want.to_owned())?;
    }
    if let PreAuthStep::Authenticated { session, .. } = &last
        && let Some(want) = exp.get("principal")
    {
        let principal = &session.auth.principal;
        let principal = serde_json::to_value(principal).map_err(|e| e.to_string())?;
        check("principal", &principal, want)?;
    }
    let mut forbidden: Vec<String> = exp
        .get("forbidden_substrings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|s| s.as_str().map(str::to_owned))
        .collect();
    if exp.bool("must_not_contain_secret") == Some(true) {
        forbidden.extend(ctx.tokens.0.iter().map(|(t, _)| b64::encode(t)));
        for step in steps {
            if let Some(token) = step
                .get("frame")
                .and_then(|f| f.get("params"))
                .and_then(|p| p.get("token"))
                .and_then(Value::as_str)
            {
                forbidden.push(token.to_owned());
            }
        }
    }
    for reply in &replies {
        let text = String::from_utf8_lossy(reply);
        if let Some(secret) = forbidden.iter().find(|s| text.contains(s.as_str())) {
            return Err(format!("reply leaks `{secret}`"));
        }
    }
    // What the client does afterwards is a client-side check.
    exp.ignore(&["client_frames_sent_after"]);
    exp.finish()
}

fn handshake_case(
    ctx: &HandshakeCtx,
    case: &Value,
    role: &str,
    version: &str,
    all_code: Option<&str>,
    want_auth: Option<bool>,
    want_close: Option<bool>,
) -> R {
    let mut pre = PreAuth::new(ctx.kernel.clone()).ok_or("kernel config")?;
    let case_role = case.get("role").and_then(Value::as_str).unwrap_or(role);
    complete_hello(&mut pre, ctx, case_role, version)?;
    let frame = match (case.get("auth_frame"), case.get("delegated_generator")) {
        (Some(frame), _) => frame.clone(),
        (None, Some(generator)) => {
            let unit = generator
                .get("repeat")
                .and_then(Value::as_str)
                .ok_or("repeat")?;
            let count = generator
                .get("count")
                .and_then(Value::as_u64)
                .and_then(|c| usize::try_from(c).ok())
                .ok_or("count")?;
            let suffix = generator
                .get("suffix")
                .and_then(Value::as_str)
                .unwrap_or("");
            let delegated = format!("{}{suffix}", unit.repeat(count));
            serde_json::json!({"id": case.get("id").cloned().unwrap_or(Value::from(2)),
                "method": case.get("method").and_then(Value::as_str).unwrap_or("auth"),
                "params": {"delegated": delegated}})
        }
        (None, None) => return Err("no auth frame".into()),
    };
    let step = pre.on_payload(frame.to_string().as_bytes(), &ctx.nonce, &ctx.tokens);
    let local = case.get("expected").map(Expect::new).transpose()?;
    let code = local
        .as_ref()
        .and_then(|e| e.str("error_code"))
        .or(all_code);
    let authenticated = local
        .as_ref()
        .and_then(|e| e.bool("authenticated"))
        .or(want_auth);
    let close = local
        .as_ref()
        .and_then(|e| e.bool("close_connection"))
        .or(want_close);
    let secret = local
        .as_ref()
        .and_then(|e| e.bool("must_not_contain_secret"))
        .unwrap_or(false);
    check(
        "authenticated",
        matches!(step, PreAuthStep::Authenticated { .. }),
        authenticated.unwrap_or(false),
    )?;
    if let Some(close) = close {
        check(
            "close_connection",
            matches!(step, PreAuthStep::Close { .. }),
            close,
        )?;
    }
    if let Some(code) = code {
        let PreAuthStep::Close { reply: Some(reply) } = &step else {
            return Err("not closed with an error".into());
        };
        check("error_code", error_code_of(reply).as_deref(), Some(code))?;
        if secret {
            let text = String::from_utf8_lossy(reply);
            let params = frame.get("params");
            for key in ["token", "delegated"] {
                if let Some(value) = params.and_then(|p| p.get(key)).and_then(Value::as_str)
                    && text.contains(value)
                {
                    return Err(format!("reply leaks the {key}"));
                }
            }
        }
    }
    local.map_or(Ok(()), |e| e.finish())
}

// ---------------------------------------------------------------------------------
// errors/ (envelope-level vectors only)

/// What a kernel writes for the envelope error `err` of `request`, on a connection that is
/// logged in, or with `before_login` on a new one: its `data` and that the connection closes.
fn in_frames(case: &Value, request: &Value, err: &envelope::DecodeError, local: &Expect) -> R {
    let before_login = case.get("before_login").and_then(Value::as_bool) == Some(true);
    let ctx = handshake_ctx(&Value::Object(Map::new()))?;
    let mut conn = if before_login {
        Connection::new(PreAuth::new(ctx.kernel.clone()).ok_or("kernel config")?)
    } else {
        let op = OperatorId::parse("op_0123456789ABCDEFGHJKMNPQRS").map_err(|e| e.to_string())?;
        Connection::authenticated(swarm_kernel_server::caller::Caller::operator(op, []))
    };
    let step = conn.on_payload(request.to_string().as_bytes(), &ctx.nonce, &ctx.tokens);
    let Step::Respond { reply, close: true } = step else {
        return Err(format!("not closed: {step:?}"));
    };
    let error = match reply.as_deref().map(envelope::decode) {
        None => None,
        Some(Ok(Envelope::Error { id, error })) => {
            check("id", Some(id), err.id)?;
            Some(error)
        }
        Some(other) => return Err(format!("not an error: {other:?}")),
    };
    check("written", error.is_some(), err.id.is_some())?;
    let data = error.and_then(|e| e.data).map(Value::Object);
    if let Some(want) = local.get("error_data") {
        check("error_data", data.as_ref(), Some(want))?;
    }
    if local.bool("error_data_absent") == Some(true) {
        check("error_data", data.as_ref(), None)?;
    }
    Ok(())
}

fn run_errors(v: &Vector) -> Option<R> {
    let exp = match Expect::new(&v.expected) {
        Ok(e) => e,
        Err(e) => return Some(Err(e)),
    };
    let input = &v.input;
    if let Some(responses) = input.get("responses").and_then(Value::as_array) {
        return Some((|| {
            for r in responses {
                match envelope::decode(r.to_string().as_bytes()) {
                    Ok(Envelope::Error { .. }) => {}
                    other => return Err(format!("not a valid error response: {r} -> {other:?}")),
                }
            }
            check("all_valid", Some(true), exp.bool("all_valid"))?;
            if let Some(n) = exp.get("count").and_then(Value::as_u64) {
                check("count", responses.len() as u64, n)?;
            }
            exp.finish()
        })());
    }
    if input.get("phase").and_then(Value::as_str) != Some("authenticated")
        || input.get("inflight_request_ids").is_some()
    {
        return None;
    }
    if let Some(cases) = input.get("cases").and_then(Value::as_array) {
        return Some((|| {
            exp.ignore(&["all_cases_match"]);
            let all_close = exp.bool("all_close_connection");
            for case in cases {
                let name = case.get("name").and_then(Value::as_str).unwrap_or("?");
                let request = case.get("request").ok_or("request")?;
                let local = Expect::new(case.get("expected").ok_or("expected")?)?;
                let err = envelope::decode(request.to_string().as_bytes())
                    .err()
                    .ok_or_else(|| format!("{name}: accepted"))?;
                in_frames(case, request, &err, &local).map_err(|e| format!("{name}: {e}"))?;
                let written = err.id.is_some();
                check(
                    &format!("{name}: response_written"),
                    Some(written),
                    local.bool("response_written"),
                )?;
                if let Some(id) = local.get("response_id").and_then(Value::as_u64) {
                    check(&format!("{name}: response_id"), err.id, Some(id))?;
                }
                // Without an id the client reports protocol_error locally.
                let code = local
                    .str("error_code")
                    .or_else(|| local.str("client_local_error_code"));
                check(
                    &format!("{name}: error_code"),
                    Some(err.code().as_str()),
                    code,
                )?;
                check(
                    &format!("{name}: close_connection"),
                    Some(true),
                    local.bool("close_connection").or(all_close),
                )?;
                local.finish().map_err(|e| format!("{name}: {e}"))?;
            }
            exp.finish()
        })());
    }
    if let Some(requests) = input.get("requests").and_then(Value::as_array) {
        return Some((|| {
            for r in requests {
                let err = envelope::decode(r.to_string().as_bytes())
                    .err()
                    .ok_or_else(|| format!("accepted {r}"))?;
                check(
                    "error_code",
                    Some(err.code().as_str()),
                    exp.str("error_code"),
                )?;
            }
            check("all_rejected", Some(true), exp.bool("all_rejected"))?;
            // Envelope violations close the connection (SPEC §4).
            check("close_connection", Some(true), exp.bool("close_connection"))?;
            exp.finish()
        })());
    }
    if let Some(request) = input.get("request") {
        return Some((|| {
            let (code, close) = match envelope::decode(request.to_string().as_bytes()) {
                Err(e) => (Some(e.code()), true),
                Ok(Envelope::Request { method, params, .. }) => {
                    match envelope::parse_params(method, params) {
                        Ok(_) => (None, false),
                        Err(e) => (Some(e.code()), e.code().closes_connection()),
                    }
                }
                Ok(other) => return Err(format!("not a request: {other:?}")),
            };
            check(
                "accept",
                code.is_none(),
                exp.bool("accept").unwrap_or(false),
            )?;
            check(
                "error_code",
                code.map(ErrorCode::as_str),
                exp.str("error_code"),
            )?;
            check(
                "close_connection",
                close,
                exp.bool("close_connection").unwrap_or(false),
            )?;
            exp.finish()
        })());
    }
    None
}

// ---------------------------------------------------------------------------------
// state-machine/

fn caps(value: Option<&Value>) -> DriverTraits {
    let idempotent = value.and_then(Value::as_array).is_some_and(|caps| {
        caps.iter()
            .any(|c| c.as_str() == Some("idempotent_deliver"))
    });
    DriverTraits {
        idempotent_deliver: idempotent,
    }
}

/// Builds the simulated delivery for an `initial_state`. The lease is open unless
/// queued or never leased; `lease_open` or `entered_uncertain_via` state it explicitly.
fn initial_sim(value: &Value, driver: DriverTraits) -> Result<DeliverySim, String> {
    let (status, epoch) = initial(value)?;
    let sim = DeliverySim::new(status, epoch, driver);
    let open = match value.get("entered_uncertain_via").and_then(Value::as_str) {
        Some("direct_dispatching_lapse") => Some(true),
        Some(other) => return Err(format!("unknown entered_uncertain_via `{other}`")),
        None => value.get("lease_open").and_then(Value::as_bool),
    };
    Ok(match open {
        Some(open) => sim.with_lease_open(open),
        None => sim,
    })
}

fn initial(value: &Value) -> Result<(DeliveryStatus, u64), String> {
    let s = state(
        value
            .get("state")
            .and_then(Value::as_str)
            .ok_or("initial state")?,
    )?;
    let unknown = value
        .get("outcome_unknown")
        .and_then(Value::as_bool)
        .unwrap_or(s == DeliveryState::Uncertain);
    let epoch = value
        .get("lease_epoch")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    Ok((DeliveryStatus::new(s, unknown), epoch))
}

fn parse_ops(op: &Value, caller: Caller, by_holder: bool) -> Result<Vec<SimOp>, String> {
    if let Some(name) = op.get("op").and_then(Value::as_str) {
        let epoch = op.get("lease_epoch").and_then(Value::as_u64).unwrap_or(0);
        return Ok(vec![match name {
            "deadline_elapsed" => SimOp::Deadline,
            "authorization_lost" => SimOp::AuthorizationLost,
            "lease_lapsed" | "lease_ttl_elapsed" => SimOp::LeaseLapsed,
            "kernel_restart" => SimOp::Restart,
            // 39b6938 implements this path as reconcile evidence `refused`.
            "reconcile_failed_per_adr_034151" => SimOp::Reconcile {
                lease_epoch: epoch,
                event: DeliveryEvent::ReconcileRefused,
            },
            other => return Err(format!("unknown op `{other}`")),
        }]);
    }
    let method = op
        .get("method")
        .and_then(Value::as_str)
        .and_then(Method::parse)
        .ok_or("unknown method")?;
    let params = op
        .get("params")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let bad = |e: swarm_kernel_core::KernelError| format!("params rejected: {e}");
    Ok(match method {
        Method::DriverLease => vec![SimOp::Lease],
        Method::DriverReport => {
            let p: DriverReportParams = envelope::typed(params).map_err(bad)?;
            let outcome = match p.outcome {
                Outcome::HandedOff {} => ReportOutcome::HandedOff,
                Outcome::Refused { retryable, .. } => ReportOutcome::Refused { retryable },
                Outcome::Uncertain { .. } => ReportOutcome::Uncertain,
            };
            vec![SimOp::Report {
                lease_epoch: p.lease_epoch.get(),
                outcome,
                by_holder,
            }]
        }
        Method::DriverReconcile => {
            let p: DriverReconcileParams = envelope::typed_checked(params).map_err(bad)?;
            p.deliveries
                .iter()
                .map(|d| SimOp::Reconcile {
                    lease_epoch: d.lease_epoch.get(),
                    event: d.evidence.event(),
                })
                .collect()
        }
        Method::DeliveryResolve => {
            let p: DeliveryResolveParams = envelope::typed_checked(params).map_err(bad)?;
            let event = match p.action {
                ResolveAction::Abandon => DeliveryEvent::OperatorAbandon,
                ResolveAction::Cancel => DeliveryEvent::OperatorCancel,
                ResolveAction::Requeue => DeliveryEvent::OperatorRequeue {
                    accept_duplicate: p.accept_duplicate.unwrap_or(false),
                },
            };
            vec![SimOp::Resolve { caller, event }]
        }
        other => {
            return Err(format!(
                "method {} is not a state-machine operation",
                other.as_str()
            ));
        }
    })
}

fn caller(value: Option<&Value>) -> Caller {
    match value.and_then(Value::as_str) {
        Some("driver" | "kernel") => Caller::Driver,
        _ => Caller::Operator,
    }
}

fn apply_all(sim: &mut DeliverySim, ops: &[SimOp]) -> Result<(), SimError> {
    ops.iter().try_for_each(|op| sim.apply(*op))
}

fn code_of(e: SimError) -> Option<&'static str> {
    match e {
        SimError::Code(c) => Some(c.as_str()),
        SimError::NotAllowed => None,
    }
}

/// Checks the common final-state expectations against `sim`.
fn check_final(exp: &Expect<'_>, sim: &DeliverySim, initial_id: Option<&Value>) -> R {
    if let Some(s) = exp.str("final_state") {
        check("final_state", sim.status.state, state(s)?)?;
    }
    if let Some(u) = exp.bool("outcome_unknown") {
        check("outcome_unknown", sim.status.outcome_unknown, u)?;
    }
    if let Some(e) = exp.get("lease_epoch").and_then(Value::as_u64) {
        check("lease_epoch", sim.lease_epoch, e)?;
    }
    if let Some(id) = exp.get("delivery_id") {
        // One delivery throughout: requeue keeps the delivery_id.
        if let Some(initial_id) = initial_id {
            check("delivery_id", Some(id), Some(initial_id))?;
        }
    }
    if let Some(s) = exp.str("forbidden_final_state")
        && sim.status.state == state(s)?
    {
        return Err(format!("reached forbidden final state {s}"));
    }
    if exp.bool("must_not_auto_requeue") == Some(true) && sim.status.state == DeliveryState::Queued
    {
        return Err("delivery was requeued automatically".into());
    }
    if exp.bool("audit_event_written") == Some(true) && sim.audit_events == 0 {
        return Err("no audit event".into());
    }
    if let Some(history) = exp.get("state_history").and_then(Value::as_array) {
        let want = history
            .iter()
            .map(|h| {
                h.as_str()
                    .ok_or("history")
                    .map_err(str::to_owned)
                    .and_then(state)
            })
            .collect::<Result<Vec<_>, _>>()?;
        check("state_history", &sim.history, &want)?;
    }
    Ok(())
}

fn run_state_machine(v: &Vector) -> R {
    let exp = Expect::new(&v.expected)?;
    let input = &v.input;

    if let Some(transitions) = input.get("transitions").and_then(Value::as_array) {
        for t in transitions {
            let from = t.get("from").and_then(Value::as_str).ok_or("from")?;
            let to = t.get("to").and_then(Value::as_str).ok_or("to")?;
            let (from_s, to_s) = (state(from)?, state(to)?);
            let flags: Vec<bool> = match t.get("outcome_unknown").and_then(Value::as_bool) {
                Some(f) => vec![f],
                None => vec![false, true],
            };
            if flags.iter().any(|f| reachable(from_s, *f, to_s)) {
                return Err(format!("{from} -> {to} is reachable"));
            }
        }
        check("all_rejected", Some(true), exp.bool("all_rejected"))?;
        // transition() refuses these; a service attempting one maps the refusal to `internal`.
        exp.ignore(&["internal_error_if_kernel_attempted"]);
        return exp.finish();
    }

    if let Some(cases) = input.get("cases").and_then(Value::as_array) {
        let all_rejected = exp.bool("all_rejected") == Some(true);
        let remains = exp.str("state_remains").map(state).transpose()?;
        check(
            "all_cases_match",
            true,
            exp.bool("all_cases_match").unwrap_or(true),
        )?;
        for case in cases {
            let name = case.get("name").and_then(Value::as_str).unwrap_or("?");
            run_case(case, all_rejected, remains).map_err(|e| format!("case {name}: {e}"))?;
        }
        return exp.finish();
    }

    run_sequence(input, &exp, None)?;
    exp.finish()
}

/// `driver/` vectors whose every case is one delivery driven by operations.
fn single_delivery_cases(input: &Value) -> bool {
    input
        .get("cases")
        .and_then(Value::as_array)
        .is_some_and(|cases| !cases.is_empty() && cases.iter().all(is_sequence))
}

fn run_driver_cases(v: &Vector) -> R {
    let exp = Expect::new(&v.expected)?;
    check("all_cases_match", Some(true), exp.bool("all_cases_match"))?;
    for case in v
        .input
        .get("cases")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let name = case.get("name").and_then(Value::as_str).unwrap_or("?");
        let local = Expect::new(
            case.get("expected")
                .ok_or_else(|| format!("case {name}: no expected"))?,
        )?;
        run_sequence(case, &local, v.input.get("driver_capabilities"))
            .map_err(|e| format!("case {name}: {e}"))?;
        local.finish().map_err(|e| format!("case {name}: {e}"))?;
    }
    exp.finish()
}

/// True if `value` describes one delivery driven by a list of operations.
fn is_sequence(value: &Value) -> bool {
    value.get("initial_state").is_some()
        && (value.get("operations").is_some() || value.get("steps").is_some())
}

/// Runs `initial_state` + `operations`/`steps` on one delivery and checks `exp`.
/// `inherited_caps` are the vector-level driver capabilities for a case.
fn run_sequence(seq: &Value, exp: &Expect<'_>, inherited_caps: Option<&Value>) -> R {
    let init = seq.get("initial_state").ok_or("initial_state")?;
    let driver = caps(seq.get("driver_capabilities").or(inherited_caps));
    let mut sim = initial_sim(init, driver)?;
    let mut owner = init.get("lease_owner").cloned();
    let ops = seq
        .get("operations")
        .or_else(|| seq.get("steps"))
        .and_then(Value::as_array)
        .ok_or("operations")?;
    let step_exps: BTreeMap<&str, &Value> = exp
        .get("step_expectations")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|s| {
            s.get("name")
                .and_then(Value::as_str)
                .map(|n| (n, s))
                .ok_or_else(|| "step expectation without a name".to_owned())
        })
        .collect::<Result<_, _>>()?;
    // Every step expectation must name an operation, so none is skipped silently.
    let names: Vec<&str> = ops
        .iter()
        .filter_map(|op| op.get("name").and_then(Value::as_str))
        .collect();
    if let Some(orphan) = step_exps.keys().find(|n| !names.contains(n)) {
        return Err(format!("step expectation `{orphan}` names no operation"));
    }
    let mut all_ok = true;
    let mut last: Option<Result<(), SimError>> = None;
    for (i, op) in ops.iter().enumerate() {
        let by_holder = match (&owner, op.get("caller")) {
            (Some(owner), Some(caller)) => owner == caller,
            _ => true,
        };
        let before = sim.status;
        let audits_before = sim.audit_events;
        let result = apply_all(
            &mut sim,
            &parse_ops(op, caller(op.get("caller_role")), by_holder)?,
        );
        if result.is_ok()
            && op.get("method").and_then(Value::as_str) == Some("driver.lease")
            && let Some(caller) = op.get("caller")
        {
            owner = Some(caller.clone());
        }
        all_ok &= result.is_ok();
        let n = i.saturating_add(1);
        if let Some(want) = exp.get(&format!("intermediate_after_op_{n}")) {
            let known = [
                "delivery_id",
                "state",
                "outcome_unknown",
                "lease_epoch",
                "lease_open",
            ];
            only(&format!("after op {n}"), want, &known)?;
            if let Some(id) = want.get("delivery_id") {
                check("delivery_id", init.get("delivery_id"), Some(id))?;
            }
            check_snapshot(&sim, want).map_err(|e| format!("after op {n}: {e}"))?;
        }
        if let Some(name) = op.get("name").and_then(Value::as_str)
            && let Some(want) = step_exps.get(name)
        {
            let audited = sim.audit_events > audits_before;
            check_step(&sim, want, result, before, audited, init.get("delivery_id"))
                .map_err(|e| format!("{name}: {e}"))?;
        }
        last = Some(result);
    }
    if exp.bool("all_accepted") == Some(true) && !all_ok {
        return Err("an operation was refused".into());
    }
    if let Some(accepted) = exp.bool("accepted") {
        check(
            "accepted (last operation)",
            last.is_some_and(|r| r.is_ok()),
            accepted,
        )?;
    }
    if let Some(result) = exp.get("result") {
        check_result(&sim, result)?;
    }
    if exp.bool("must_not_become_queued") == Some(true)
        && sim
            .history
            .iter()
            .skip(1)
            .any(|s| *s == DeliveryState::Queued)
    {
        return Err("delivery became queued".into());
    }
    check_final(exp, &sim, init.get("delivery_id"))
}

/// A method result `{state}`: the delivery's state after the call.
fn check_result(sim: &DeliverySim, result: &Value) -> R {
    let want = Expect::new(result)?;
    if let Some(s) = want.str("state") {
        check("result.state", sim.status.state, state(s)?)?;
    }
    want.finish().map_err(|e| format!("result: {e}"))
}

fn check_step(
    sim: &DeliverySim,
    want: &Value,
    result: Result<(), SimError>,
    before: DeliveryStatus,
    audited: bool,
    initial_id: Option<&Value>,
) -> R {
    let exp = Expect::new(want)?;
    exp.ignore(&["name"]);
    if let Some(accepted) = exp.bool("accepted") {
        check("accepted", result.is_ok(), accepted)?;
    }
    if let Some(code) = exp.str("error_code") {
        check("error_code", result.err().and_then(code_of), Some(code))?;
    }
    if let Some(changed) = exp.bool("state_changed") {
        check("state_changed", sim.status != before, changed)?;
    }
    if let Some(r) = exp.get("result") {
        check_result(sim, r)?;
    }
    if let Some(audit) = exp.bool("audit_event_written") {
        check("audit_event_written", audited, audit)?;
    }
    if let (Some(id), Some(initial_id)) = (exp.get("delivery_id"), initial_id) {
        check("delivery_id", id, initial_id)?;
    }
    check_snapshot(sim, want)?;
    exp.ignore(&["state", "outcome_unknown", "lease_epoch", "lease_open"]);
    exp.finish()
}

fn check_snapshot(sim: &DeliverySim, want: &Value) -> R {
    if let Some(s) = want.get("state").and_then(Value::as_str) {
        check("state", sim.status.state, state(s)?)?;
    }
    if let Some(u) = want.get("outcome_unknown").and_then(Value::as_bool) {
        check("outcome_unknown", sim.status.outcome_unknown, u)?;
    }
    if let Some(e) = want.get("lease_epoch").and_then(Value::as_u64) {
        check("lease_epoch", sim.lease_epoch, e)?;
    }
    if let Some(open) = want.get("lease_open").and_then(Value::as_bool) {
        check("lease_open", sim.lease_open, open)?;
    }
    Ok(())
}

fn run_case(case: &Value, all_rejected: bool, remains: Option<DeliveryState>) -> R {
    let local = case.get("expected").map(Expect::new).transpose()?;
    let driver = caps(case.get("driver_capabilities"));

    // A bare (from, to) pair: no event may make that move.
    let Some(_) = case.get("operation").or_else(|| case.get("clock_events")) else {
        let from = case.get("from").and_then(Value::as_str).ok_or("from")?;
        let to = case.get("to").and_then(Value::as_str).ok_or("to")?;
        let (f, t) = (state(from)?, state(to)?);
        if [false, true].iter().any(|u| reachable(f, *u, t)) {
            return Err(format!("{from} -> {to} is reachable"));
        }
        return Ok(());
    };

    // An initial `uncertain` is taken to come from a direct lapse of the current lease
    // (lease still open), the usual way to reach it (SPEC §7.1).
    let (mut sim, initial_id) = match case.get("initial_state") {
        Some(init) => (initial_sim(init, driver)?, init.get("delivery_id")),
        // Cases named only by `from` start there with an unknown outcome and lease 1.
        None => {
            let from = state(
                case.get("from")
                    .and_then(Value::as_str)
                    .unwrap_or("uncertain"),
            )?;
            (
                DeliverySim::new(DeliveryStatus::new(from, true), 1, driver),
                None,
            )
        }
    };

    if let Some(events) = case.get("clock_events").and_then(Value::as_array) {
        let init = case.get("initial_state").ok_or("initial_state")?;
        let admitted = init
            .get("admitted_at_utc_ms")
            .and_then(Value::as_u64)
            .ok_or("admitted_at_utc_ms")?;
        let expires = WallMs(
            init.get("expires_at_utc_ms")
                .and_then(Value::as_u64)
                .ok_or("expires_at_utc_ms")?,
        );
        let mut clock = EffectiveWall::start(WallMs(admitted), MonoMs(0));
        let mut mono = 0u64;
        let mut expired_at: Option<WallMs> = None;
        for e in events {
            let wall = e
                .get("wall_utc_ms")
                .and_then(Value::as_u64)
                .ok_or("wall_utc_ms")?;
            mono = mono.saturating_add(
                e.get("monotonic_delta_ms")
                    .and_then(Value::as_u64)
                    .ok_or("monotonic_delta_ms")?,
            );
            let (now, _) = clock.observe(WallMs(wall), MonoMs(mono));
            if expired_at.is_none() && passed(now, expires) {
                expired_at = Some(now);
                sim.apply(SimOp::Deadline).map_err(|e| format!("{e:?}"))?;
            }
        }
        let exp = local.as_ref().ok_or("case expected")?;
        // A deadline is extended if expiry needed more elapsed time than recorded.
        let elapsed = mono;
        let extended = expired_at.is_none() && admitted.saturating_add(elapsed) >= expires.0;
        check(
            "deadline_extended",
            extended,
            exp.bool("deadline_extended").unwrap_or(false),
        )?;
        check_final(exp, &sim, initial_id)?;
        return exp.finish();
    }

    let op = case.get("operation").ok_or("operation")?;
    let before = sim.status;
    let owner = case.get("initial_state").and_then(|i| i.get("lease_owner"));
    let by_holder = match (owner, case.get("caller")) {
        (Some(owner), Some(caller)) => owner == caller,
        _ => true,
    };
    let result = apply_all(
        &mut sim,
        &parse_ops(op, caller(case.get("caller_role")), by_holder)?,
    );
    if all_rejected {
        // Rejected: refused with the stated code, or a no-op that leaves the state.
        if let (Err(e), Some(code)) = (result, case.get("error_code").and_then(Value::as_str)) {
            check("error_code", code_of(e), Some(code))?;
        } else if let Some(code) = case.get("error_code").and_then(Value::as_str) {
            return Err(format!("accepted; want {code}"));
        }
        check("status", sim.status, before)?;
        if let Some(r) = remains {
            check("state_remains", sim.status.state, r)?;
        }
    }
    if let Some(exp) = &local {
        if let Some(accepted) = exp.bool("accepted") {
            check("accepted", result.is_ok(), accepted)?;
        }
        check_final(
            exp,
            &sim,
            case.get("operation")
                .and_then(|o| o.get("params"))
                .and_then(|p| p.get("delivery_id"))
                .or(initial_id),
        )?;
        exp.finish()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_directory_is_an_empty_set() {
        let summary = run_all(Path::new("/nonexistent/swarm-kernel-vectors")).unwrap();
        assert!(summary.results.is_empty());
    }

    #[test]
    fn unknown_expectations_fail_the_vector() {
        let v = Vector {
            path: PathBuf::new(),
            id: "x".into(),
            applies_to: "kernel".into(),
            area: "framing".into(),
            input: serde_json::json!({"phase":"post_auth","max_frame":1048576,"frame_hex":"00000000"}),
            expected: serde_json::json!({"accept":false,"error_code":"protocol_error","close_connection":true,"surprise":1}),
        };
        assert!(matches!(run(&v), Verdict::Failed(e) if e.contains("surprise")));
    }

    #[test]
    fn hex_round_trips() {
        assert_eq!(hex("00ff10").unwrap(), vec![0, 255, 16]);
        assert_eq!(to_hex(&[0, 255, 16]), "00ff10");
        assert!(hex("0").is_err());
    }
}
