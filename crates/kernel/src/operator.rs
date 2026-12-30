//! `swarm-kernel operator …` (SPEC §12.3, §12.4): passphrase records and approval
//! grants. Every function takes the store, the terminal, the randomness source and
//! the time, so tests drive them without a process or a real terminal.

use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};
use swarm_kernel_core::ids::{KernelInstanceId, NodeId, OperationId, OperatorId, SwarmId};
/// Which stored secret a verification checks.
pub use swarm_kernel_core::operator::Secret;
use swarm_kernel_core::operator::{
    Attempts, Booking, DEFAULT_GRANT_TTL_MS, GateKind, Grant, GrantId, GrantKind, GrantWithdrawal,
    MAX_GRANT_TTL_MS, OperatorStore, PASSPHRASE_FORMAT, PassphraseRecord, Verified, gate_kind,
};
use swarm_kernel_core::traits::{
    AuditEvent, PrincipalRef, PrincipalStore, RandomSource, StoreError, WallMs,
};
use swarm_kernel_proto::envelope::{self, Method};
use zeroize::Zeroizing;

use crate::passphrase;
pub use crate::summary::{Approval, approval, create_summary, message, shown_path, summary_of};
pub(crate) use crate::summary::{fitted, quoted, shown};
use crate::terminal::{Terminal, TerminalError};

/// The largest request file (SPEC §12.4).
pub const MAX_REQUEST_BYTES: u64 = swarm_kernel_proto::frame::MAX_FRAME as u64;

/// The one message for every failed verification: wrong secret, missing or corrupt
/// record (SPEC §12.4).
pub const VERIFICATION_FAILED: &str = "verification failed";

fn term(e: TerminalError) -> String {
    e.to_string()
}

fn store_err(e: impl std::fmt::Display) -> String {
    format!("the store refused the change: {e}")
}

/// Why something that a verified secret approved was not done: another secret by now, or
/// `otherwise`.
pub(crate) fn approved(e: &StoreError, otherwise: &str) -> String {
    match e {
        StoreError::SecretChanged => crate::downgrade::kernel_err(&e.clone().into()),
        _ => otherwise.to_owned(),
    }
}

/// The live operator's credential epoch.
pub(crate) fn live_operator<S: PrincipalStore>(store: &S, op: &OperatorId) -> Result<u64, String> {
    let id = PrincipalRef::Operator(*op);
    if store.revoked_in_log(&id) {
        return Err("corrupt_store: the log says that this operator was revoked".into());
    }
    match store.live_principal(&id) {
        Ok(Some(p)) => Ok(p.epoch),
        Ok(None) => Err("unknown or revoked operator".into()),
        Err(e) => Err(store_err(e)),
    }
}

/// Reads a new passphrase twice and checks the length rule.
fn new_passphrase<T: Terminal>(t: &mut T) -> Result<Zeroizing<Vec<u8>>, String> {
    let first = t.secret("New passphrase: ").map_err(term)?;
    if first.too_long {
        return Err("the passphrase must be at most 1,024 bytes".into());
    }
    passphrase::acceptable(&first.bytes)?;
    let second = t.secret("Repeat the new passphrase: ").map_err(term)?;
    if second.too_long || *second.bytes != *first.bytes {
        return Err("the passphrases differ".into());
    }
    Ok(first.bytes)
}

fn hash(secret: &[u8], random: &dyn RandomSource) -> Result<String, String> {
    let salt = passphrase::salt(random).map_err(|_| "the randomness source failed")?;
    passphrase::hash(secret, &salt).map_err(|_| "hashing failed".into())
}

/// A new recovery code, shown once on the terminal, and its hash.
fn new_recovery<T: Terminal>(t: &mut T, random: &dyn RandomSource) -> Result<String, String> {
    let code = passphrase::recovery_code(random).map_err(|_| "the randomness source failed")?;
    let phc = hash(&passphrase::normalize_recovery(code.as_bytes()), random)?;
    let mut text = Zeroizing::new(String::new());
    text.push_str("\nRecovery code (shown once; keep it off this host):\n\n    ");
    text.push_str(&code);
    text.push_str("\n\n");
    t.show(&text).map_err(term)?;
    Ok(phc)
}

/// After the remaining time, when somebody else's attempts are why it has to be waited for.
const OTHERS: &str = "; other attempts at this operator were counted while the secret was typed \
                      (see swarm-kernel operator passphrase status)";

fn backoff(ms: u64) -> String {
    format!("backoff: try again in {} s", ms.div_ceil(1000))
}

/// Applies the operator's backoff, reads one secret and verifies it. The attempt counts as
/// a failure before the secret is compared, so no guess is free: not one at the same time as
/// others, nor one whose process is killed. A right secret takes that back at once. A failure
/// is audited before the error returns; a cancel is not an attempt.
///
/// Whatever the secret allows takes the returned approval, and is done only if the secret is
/// still the operator's then ([`OperatorStore::rely_on_secret`]).
pub fn verify<S: OperatorStore, T: Terminal>(
    store: &mut S,
    t: &mut T,
    op: &OperatorId,
    which: Secret,
    command: &str,
    now: &dyn Fn() -> WallMs,
) -> Result<Verified, String> {
    let before = store.attempts(op).map_err(store_err)?.unwrap_or_default();
    if let Some(ms) = before.wait(now()) {
        return Err(backoff(ms));
    }
    let prompt = match which {
        Secret::Passphrase => "Passphrase: ",
        Secret::Recovery => "Recovery code: ",
    };
    let typed = t.secret(prompt).map_err(term)?;
    // Others can have guessed while this one was typed.
    let booked = store
        .book_attempt(op, which, command, now)
        .map_err(store_err)?;
    let (booked, hash) = match booked {
        Booking::Booked(b, hash) => (b, hash),
        Booking::Wait(ms) => {
            // Without others it was the clock that went back. Nothing here depends on what
            // was typed.
            let count = store.attempts(op).map_err(store_err)?.unwrap_or_default();
            let others = count.booked > before.booked;
            return Err(format!(
                "{}{}",
                backoff(ms),
                if others { OTHERS } else { "" }
            ));
        }
        // Compared with nothing, also when the operator has a passphrase by now: no attempt
        // was booked for that one.
        Booking::Nothing => (Attempts::default(), None),
    };
    let typed_bytes = match which {
        Secret::Passphrase => typed.bytes,
        Secret::Recovery => passphrase::normalize_recovery(&typed.bytes),
    };
    let right = match hash {
        Some(hash) if !typed.too_long => {
            passphrase::verify(&typed_bytes, &hash.0).then_some(Verified {
                operator: *op,
                secret: which,
                hash,
            })
        }
        _ => {
            passphrase::verify_nothing(&typed_bytes);
            None
        }
    };
    if let Some(by) = right {
        match store.rely_on_secret(booked.booked, &by) {
            // Replaced since the booking, so it is a wrong one now.
            Err(StoreError::SecretChanged) => {}
            done => return done.map(|()| by).map_err(store_err),
        }
    }
    store
        .operator_audit(
            AuditEvent {
                kind: "operator.passphrase.failed",
                detail: format!(
                    "principal_id {op} command {command} failures {}",
                    booked.failures
                ),
            },
            now(),
        )
        .map_err(store_err)?;
    Err(VERIFICATION_FAILED.into())
}

/// `operator passphrase set --id <op_id>`.
pub fn set<S: OperatorStore + PrincipalStore, T: Terminal>(
    store: &mut S,
    t: &mut T,
    random: &dyn RandomSource,
    op: &OperatorId,
    now: WallMs,
) -> Result<Value, String> {
    let epoch = live_operator(store, op)?;
    if store.has_passphrase(op).map_err(store_err)? {
        return Err("the operator already has a passphrase (use change or recover)".into());
    }
    let secret = new_passphrase(t)?;
    let phc = hash(&secret, random)?;
    let recovery_phc = new_recovery(t, random)?;
    store
        .set_passphrase(
            PassphraseRecord {
                principal: *op,
                phc,
                recovery_phc,
                format: PASSPHRASE_FORMAT,
                set_at: now,
                changed_at: now,
            },
            epoch,
            AuditEvent {
                kind: "operator.passphrase.set",
                detail: format!("principal_id {op} recovery_code_rotated true"),
            },
        )
        .map_err(|_| "the passphrase was not stored (the operator changed meanwhile?)")?;
    Ok(json!({"principal_id": op.to_string(), "passphrase_set": true}))
}

/// `operator passphrase change --id <op_id> [--new-recovery-code]`: deletes the operator's
/// unconsumed grants, as `recover` does.
pub fn change<S: OperatorStore + PrincipalStore, T: Terminal>(
    store: &mut S,
    t: &mut T,
    random: &dyn RandomSource,
    op: &OperatorId,
    new_recovery_code: bool,
    now: &dyn Fn() -> WallMs,
) -> Result<Value, String> {
    let epoch = live_operator(store, op)?;
    let by = verify(store, t, op, Secret::Passphrase, "change", now)?;
    let secret = new_passphrase(t)?;
    let phc = hash(&secret, random)?;
    let recovery = if new_recovery_code {
        Some(new_recovery(t, random)?)
    } else {
        None
    };
    store
        .replace_passphrase(
            phc,
            recovery,
            epoch,
            by,
            AuditEvent {
                kind: "operator.passphrase.changed",
                detail: format!("principal_id {op} recovery_code_rotated {new_recovery_code}"),
            },
            now(),
        )
        .map_err(|e| {
            approved(
                &e,
                "the passphrase was not changed (the operator changed meanwhile?)",
            )
        })?;
    Ok(json!({"principal_id": op.to_string(), "passphrase_set": true}))
}

/// `operator passphrase recover --id <op_id>`: deletes the operator's unconsumed
/// grants.
pub fn recover<S: OperatorStore + PrincipalStore, T: Terminal>(
    store: &mut S,
    t: &mut T,
    random: &dyn RandomSource,
    op: &OperatorId,
    now: &dyn Fn() -> WallMs,
) -> Result<Value, String> {
    let epoch = live_operator(store, op)?;
    let by = verify(store, t, op, Secret::Recovery, "recover", now)?;
    let secret = new_passphrase(t)?;
    let phc = hash(&secret, random)?;
    let recovery = new_recovery(t, random)?;
    store
        .replace_passphrase(
            phc,
            Some(recovery),
            epoch,
            by,
            AuditEvent {
                kind: "operator.passphrase.recovered",
                detail: format!("principal_id {op} recovery_code_rotated true"),
            },
            now(),
        )
        .map_err(|e| match e {
            StoreError::SecretChanged => {
                "conflict: the recovery code was changed meanwhile; nothing was done"
            }
            _ => "the passphrase was not recovered (the operator changed meanwhile?)",
        })?;
    Ok(json!({"principal_id": op.to_string(), "passphrase_set": true}))
}

/// `operator passphrase status --id <op_id>`: never a hash. The times are those of the
/// current passphrase record: a rotation deletes it, so a later `set` is a new one.
pub fn status<S: OperatorStore + PrincipalStore>(
    store: &S,
    op: &OperatorId,
    now: WallMs,
) -> Result<Value, String> {
    live_operator(store, op)?;
    let record = store.passphrase(op).map_err(store_err)?;
    let attempts = store.attempts(op).map_err(store_err)?.unwrap_or_default();
    let mut out = Map::new();
    out.insert("principal_id".into(), json!(op.to_string()));
    out.insert("passphrase_set".into(), json!(record.is_some()));
    out.insert("failures".into(), json!(attempts.failures));
    if let Some(r) = record {
        out.insert("set_at_ms".into(), json!(r.set_at.0));
        out.insert("changed_at_ms".into(), json!(r.changed_at.0));
    }
    if let Some(at) = attempts
        .next_attempt_at()
        .filter(|_| attempts.wait(now).is_some())
    {
        out.insert("next_attempt_at_ms".into(), json!(at.0));
    }
    Ok(Value::Object(out))
}

// ---------------------------------------------------------------- approve

/// A validated request file (SPEC §12.4 "Request file").
#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    pub operator: OperatorId,
    pub kind: GrantKind,
    pub method: Method,
    pub params: Map<String, Value>,
    pub receipt: Option<PathBuf>,
    /// `sha256(C({"method", "params"}))`.
    pub digest: [u8; 32],
}

impl Request {
    /// The Swarm the request names, if any.
    pub fn swarm(&self) -> Result<Option<SwarmId>, String> {
        self.params
            .get("swarm_id")
            .map(|v| {
                v.as_str()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| "params.swarm_id is not a Swarm ID".to_owned())
            })
            .transpose()
    }

    pub fn operation_id(&self) -> Option<OperationId> {
        self.params
            .get("operation_id")
            .and_then(Value::as_str)
            .and_then(|s| s.parse().ok())
    }
}

/// The name of a field that nobody knows, for a message: nothing in it acts on a terminal,
/// and only the beginning of a long one is shown.
fn name(k: &str) -> String {
    const MOST: usize = 64;
    let all = k.chars().count();
    let start: String = k.chars().take(MOST).collect();
    let text = shown(&[quoted(&start)]);
    if all > MOST {
        format!("{text} and {} more characters", all.saturating_sub(MOST))
    } else {
        text
    }
}

/// Parses and validates a request file's bytes: strict I-JSON, no unknown members,
/// a gated method of the kind, and params the method accepts.
pub fn parse_request(bytes: &[u8]) -> Result<Request, String> {
    swarm_kernel_proto::strict::check(bytes).map_err(|e| format!("request file: {e:?}"))?;
    let Value::Object(mut top) =
        serde_json::from_slice(bytes).map_err(|_| "request file: not JSON")?
    else {
        return Err("request file: not an object".into());
    };
    const MEMBERS: [&str; 6] = ["format", "operator", "kind", "method", "params", "receipt"];
    if let Some(k) = top.keys().find(|k| !MEMBERS.contains(&k.as_str())) {
        return Err(format!("request file: unknown member {}", name(k)));
    }
    if top.get("format") != Some(&json!(1)) {
        return Err("request file: format must be 1".into());
    }
    let text = |top: &Map<String, Value>, k: &str| -> Result<String, String> {
        top.get(k)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or(format!("request file: `{k}` must be a string"))
    };
    let operator: OperatorId = text(&top, "operator")?
        .parse()
        .map_err(|_| "request file: `operator` is not an operator ID")?;
    let kind = GrantKind::parse(&text(&top, "kind")?).ok_or("request file: unknown kind")?;
    let method_name = text(&top, "method")?;
    // No grant exists for the offline downgrade (Lead ruling #1504 item 1).
    if method_name == swarm_kernel_proto::ext_paseo::handback::DOWNGRADE_METHOD {
        return Err(
            "request file: `swarm.downgrade` is not approved with a grant; stop the \
                    kernel and run `swarm-kernel swarm downgrade` instead"
                .into(),
        );
    }
    let method = Method::parse(&method_name).ok_or("request file: unknown method")?;
    let receipt = match top.get("receipt") {
        None => None,
        Some(Value::String(p)) => Some(PathBuf::from(p)),
        Some(_) => return Err("request file: `receipt` must be a string".into()),
    };
    let Some(Value::Object(params)) = top.remove("params") else {
        return Err("request file: `params` must be an object".into());
    };
    let gate = gate_kind(&method_name);
    match (kind, gate) {
        (GrantKind::Operation, Some(GateKind::Operation)) => {
            if !params.get("operation_id").is_some_and(Value::is_string) {
                return Err("request file: an operation needs params.operation_id".into());
            }
            // The method must accept exactly these params, as the kernel will.
            let mut unknown = None;
            envelope::parse_params_or(method, params.clone(), &mut unknown).map_err(|e| {
                match &unknown {
                    Some(k) => format!("request file: params: unknown field {}", name(k)),
                    None => format!("request file: params: {e}"),
                }
            })?;
            // A definition whose authority cannot be shown cannot be approved
            // (SPEC §15.5 "Gate").
            if method == Method::SwarmCreate {
                create_summary(&params)?;
            }
        }
        (GrantKind::Read, Some(GateKind::Read)) => {
            if params.len() != 1 || !params.get("swarm_id").is_some_and(Value::is_string) {
                return Err("request file: a read request's params are {\"swarm_id\"}".into());
            }
        }
        _ => return Err("request file: the method is not a gated method of this kind".into()),
    }
    let digest = swarm_kernel_proto::canonical::request_digest_bytes(method.as_str(), &params)
        .map_err(|e| format!("request file: params: {e:?}"))?;
    let request = Request {
        operator,
        kind,
        method,
        params,
        receipt,
        digest,
    };
    request.swarm()?;
    Ok(request)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The running kernel a grant is bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kernel {
    pub node: NodeId,
    pub instance: KernelInstanceId,
}

/// Writes the receipt; the caller deletes the grant when this fails.
pub type WriteReceipt<'a> = dyn FnMut(&Path, &str) -> Result<(), String> + 'a;

/// `operator approve` steps 3–7 (SPEC §12.4): summary, backoff, passphrase, the
/// grant with its audit event, the receipt (or the grant's deletion), the output.
#[allow(clippy::too_many_arguments)]
pub fn approve<S: OperatorStore + PrincipalStore, T: Terminal>(
    store: &mut S,
    t: &mut T,
    random: &dyn RandomSource,
    request: &Request,
    shown: &Approval,
    receipt: Option<&Path>,
    ttl_ms: u64,
    kernel: Kernel,
    now: &dyn Fn() -> WallMs,
    write_receipt: &mut WriteReceipt<'_>,
) -> Result<Value, String> {
    if ttl_ms == 0 || ttl_ms > MAX_GRANT_TTL_MS {
        return Err("--ttl-seconds must be 1 to 900".into());
    }
    let op = request.operator;
    let epoch = live_operator(store, &op)?;
    let text = fitted(&shown.text, t.columns())?;
    t.show(&text).map_err(term)?;
    let by = verify(store, t, &op, Secret::Passphrase, "approve", now)?;
    // The time to read and to type is not taken from the approval.
    let issued_at = now();
    let grant_id = GrantId::generate(random).map_err(|_| "the randomness source failed")?;
    let operation = (request.kind == GrantKind::Operation).then(|| request.operation_id());
    let grant = Grant {
        grant_id,
        principal: op,
        node: kernel.node,
        instance: kernel.instance,
        kind: request.kind,
        method: request.method.as_str().to_owned(),
        swarm: request.swarm()?,
        operation_id: operation.flatten(),
        request_digest: (request.kind == GrantKind::Operation).then_some(request.digest),
        facts_digest: shown.facts_digest,
        issued_at,
        expires_at: WallMs(issued_at.0.saturating_add(ttl_ms)),
        consumed_at: None,
    };
    let digest = format!("sha256:{}", hex(&request.digest));
    let issued = AuditEvent {
        kind: "operator.grant.issued",
        detail: format!(
            "grant_id {grant_id} principal_id {op} node_id {} kind {} method {} swarm_id {} operation_id {} request_digest {} expires_at_ms {}",
            kernel.node,
            request.kind.as_str(),
            request.method.as_str(),
            grant
                .swarm
                .map_or_else(|| "-".to_owned(), |s| s.to_string()),
            grant.operation_id.as_ref().map_or("-", |o| o.as_str()),
            if request.kind == GrantKind::Operation {
                digest.as_str()
            } else {
                "-"
            },
            grant.expires_at.0
        ),
    };
    let expires_at = grant.expires_at;
    store.issue_grant(grant, epoch, by, issued).map_err(|e| {
        approved(
            &e,
            "the grant was not stored (the operator changed meanwhile?)",
        )
    })?;
    if let Some(receipt) = receipt {
        let body = json!({
            "operationId": request.params.get("operation_id").cloned().unwrap_or(Value::Null),
            "digest": digest,
            "grantId": grant_id.to_string(),
        })
        .to_string();
        if let Err(e) = write_receipt(receipt, &body) {
            let deleted = AuditEvent {
                kind: "operator.grant.deleted",
                detail: format!("grant_id {grant_id} reason receipt_not_written"),
            };
            return match store.delete_grant(&grant_id, deleted, now()) {
                Ok(GrantWithdrawal::Withdrawn) => Err(format!("{e}; the grant was withdrawn")),
                Ok(GrantWithdrawal::Used) => Err(format!("{e}; the approval was used already")),
                Ok(GrantWithdrawal::Missing) => {
                    Err(format!("{e}; the approval is no longer in the ledger"))
                }
                Err(_) => Err(format!(
                    "{e}; withdrawal could not be confirmed; any unused grant keeps its original expiry"
                )),
            };
        }
    }
    Ok(json!({"grant_id": grant_id.to_string(), "expires_at_ms": expires_at.0}))
}

/// `--ttl-seconds` in milliseconds: default 300, at most 900.
pub fn ttl_ms(seconds: Option<&str>) -> Result<u64, String> {
    match seconds {
        None => Ok(DEFAULT_GRANT_TTL_MS),
        Some(s) => s
            .parse::<u64>()
            .ok()
            .filter(|v| (1..=900).contains(v))
            .map(|v| v.saturating_mul(1000))
            .ok_or_else(|| "--ttl-seconds must be 1 to 900".into()),
    }
}
