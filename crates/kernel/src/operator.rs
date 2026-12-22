//! `swarm-kernel operator …` (SPEC §12.3, §12.4): passphrase records and approval
//! grants. Every function takes the store, the terminal, the randomness source and
//! the time, so tests drive them without a process or a real terminal.

use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};
use swarm_kernel_core::authority::SwarmOrigin;
use swarm_kernel_core::credential::TTL_DEFAULT_MS;
use swarm_kernel_core::ids::{KernelInstanceId, NodeId, OperationId, OperatorId, SwarmId};
use swarm_kernel_core::operator::{
    DEFAULT_GRANT_TTL_MS, GateKind, Grant, GrantId, GrantKind, MAX_GRANT_TTL_MS, OperatorStore,
    PASSPHRASE_FORMAT, PassphraseRecord, READ_METHODS, gate_kind,
};
use swarm_kernel_core::policy::Grant as PolicyGrant;
use swarm_kernel_core::traits::{
    AuditEvent, AuthorityStore, ControlStore, PrincipalRef, PrincipalStore, RandomSource,
    SessionRecord, StoreError, WallMs,
};
use swarm_kernel_proto::credential::{SessionCredentialIssueParams, SessionOpenParams};
use swarm_kernel_proto::envelope::{self, Method, Params};
use swarm_kernel_proto::text::Uint53;
use swarm_kernel_proto::wire::{GrantWire, grant_to_core};
use zeroize::Zeroizing;

use crate::passphrase;
use crate::terminal::{Terminal, TerminalError};

/// The largest request file (SPEC §12.4).
pub const MAX_REQUEST_BYTES: u64 = 65_536;

/// The one message for every failed verification: wrong secret, missing or corrupt
/// record (SPEC §12.4).
pub const VERIFICATION_FAILED: &str = "verification failed";

fn term(e: TerminalError) -> String {
    e.to_string()
}

fn store_err(e: impl std::fmt::Display) -> String {
    format!("the store refused the change: {e}")
}

/// The live operator's credential epoch.
fn live_operator<S: PrincipalStore>(store: &S, op: &OperatorId) -> Result<u64, String> {
    match store.principal(&PrincipalRef::Operator(*op)) {
        Ok(Some(p)) if !p.revoked => Ok(p.epoch),
        Ok(_) => Err("unknown or revoked operator".into()),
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

/// Which stored secret a verification checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Secret {
    Passphrase,
    Recovery,
}

/// Applies the kernel-wide backoff, reads one secret and verifies it. A failure is
/// counted and audited before the error returns; a cancel is not an attempt.
pub fn verify<S: OperatorStore, T: Terminal>(
    store: &mut S,
    t: &mut T,
    op: &OperatorId,
    which: Secret,
    command: &str,
    now: WallMs,
) -> Result<(), String> {
    let attempts = store.attempts().map_err(store_err)?;
    if let Some(ms) = attempts.wait(now) {
        return Err(format!("backoff: try again in {} s", ms.div_ceil(1000)));
    }
    let prompt = match which {
        Secret::Passphrase => "Passphrase: ",
        Secret::Recovery => "Recovery code: ",
    };
    let typed = t.secret(prompt).map_err(term)?;
    // A store error reading the record is treated like a missing record.
    let record = store.passphrase(op).ok().flatten();
    let ok = match (&record, which) {
        (Some(r), Secret::Passphrase) if !typed.too_long => {
            passphrase::verify(&typed.bytes, &r.phc)
        }
        (Some(r), Secret::Recovery) if !typed.too_long => passphrase::verify(
            &passphrase::normalize_recovery(&typed.bytes),
            &r.recovery_phc,
        ),
        _ => {
            passphrase::verify_nothing(&typed.bytes);
            false
        }
    };
    if ok {
        return Ok(());
    }
    let next = attempts.after_failure(now);
    store
        .record_failure(
            next,
            AuditEvent {
                kind: "operator.passphrase.failed",
                detail: format!(
                    "principal_id {op} command {command} failures {}",
                    next.failures
                ),
            },
            now,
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

/// `operator passphrase change --id <op_id> [--new-recovery-code]`.
pub fn change<S: OperatorStore + PrincipalStore, T: Terminal>(
    store: &mut S,
    t: &mut T,
    random: &dyn RandomSource,
    op: &OperatorId,
    new_recovery_code: bool,
    now: WallMs,
) -> Result<Value, String> {
    let epoch = live_operator(store, op)?;
    verify(store, t, op, Secret::Passphrase, "change", now)?;
    let secret = new_passphrase(t)?;
    let phc = hash(&secret, random)?;
    let recovery = if new_recovery_code {
        Some(new_recovery(t, random)?)
    } else {
        None
    };
    store
        .replace_passphrase(
            op,
            phc,
            recovery,
            false,
            epoch,
            AuditEvent {
                kind: "operator.passphrase.changed",
                detail: format!("principal_id {op} recovery_code_rotated {new_recovery_code}"),
            },
            now,
        )
        .map_err(|_| "the passphrase was not changed (the operator changed meanwhile?)")?;
    Ok(json!({"principal_id": op.to_string(), "passphrase_set": true}))
}

/// `operator passphrase recover --id <op_id>`: deletes the operator's unconsumed
/// grants.
pub fn recover<S: OperatorStore + PrincipalStore, T: Terminal>(
    store: &mut S,
    t: &mut T,
    random: &dyn RandomSource,
    op: &OperatorId,
    now: WallMs,
) -> Result<Value, String> {
    let epoch = live_operator(store, op)?;
    verify(store, t, op, Secret::Recovery, "recover", now)?;
    let secret = new_passphrase(t)?;
    let phc = hash(&secret, random)?;
    let recovery = new_recovery(t, random)?;
    store
        .replace_passphrase(
            op,
            phc,
            Some(recovery),
            true,
            epoch,
            AuditEvent {
                kind: "operator.passphrase.recovered",
                detail: format!("principal_id {op} recovery_code_rotated true"),
            },
            now,
        )
        .map_err(|_| "the passphrase was not recovered (the operator changed meanwhile?)")?;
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
    let attempts = store.attempts().map_err(store_err)?;
    let mut out = Map::new();
    out.insert("principal_id".into(), json!(op.to_string()));
    out.insert("passphrase_set".into(), json!(record.is_some()));
    out.insert("failures".into(), json!(attempts.failures));
    if let Some(r) = record {
        out.insert("set_at_ms".into(), json!(r.set_at.0));
        out.insert("changed_at_ms".into(), json!(r.changed_at.0));
    }
    if let Some(at) = attempts
        .next_attempt_at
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
        return Err(format!(
            "request file: unknown member {}",
            shown(&[quoted(k)])
        ));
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
    if method_name == swarm_kernel_proto::handback::DOWNGRADE_METHOD {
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
            envelope::parse_params(method, params.clone())
                .map_err(|e| format!("request file: params: {e}"))?;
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

/// What [`approve`] shows for `r`. A request that lets its operator act as a member
/// needs facts that its params only point to (SPEC §15.3 "What `operator approve` shows
/// for impersonation"): they are read from the ledger, and an error means that there is
/// nothing to approve. Every other request has its [`summary`].
pub fn summary_of<S: ControlStore + AuthorityStore>(
    store: &S,
    r: &Request,
) -> Result<String, String> {
    let (facts, issues) = match envelope::parse_params(r.method, r.params.clone()) {
        Ok(Params::SessionCredentialIssue(p)) => (issue_facts(store, &p)?, true),
        Ok(Params::SessionOpen(p)) => (open_facts(store, &p)?, p.credential.is_some()),
        _ => return Ok(summary(r)),
    };
    let op = r.params.get("operation_id").map(Value::to_string);
    let mut lines = vec![
        "Approve this kernel request?".to_owned(),
        format!("  operator:       {}", r.operator),
        format!("  kind:           {}", r.kind.as_str()),
        format!("  method:         {}", r.method.as_str()),
        format!("  operation_id:   {}", op.unwrap_or_else(|| "-".to_owned())),
    ];
    if issues {
        lines.push("  Whoever holds the credential acts as this member.".to_owned());
    }
    lines.extend(facts);
    lines.push(format!("  request digest: sha256:{}", hex(&r.digest)));
    lines.push(String::new());
    Ok(shown(&lines))
}

fn issue_facts<S: ControlStore + AuthorityStore>(
    store: &S,
    p: &SessionCredentialIssueParams,
) -> Result<Vec<String>, String> {
    let mut lines = vec![swarm_line(store, &p.swarm_id.0)?];
    let session = store
        .session(&p.session.session_id.0)
        .map_err(unreadable)?
        .filter(|s| s.swarm == p.swarm_id.0 && s.epoch.get() == p.session.epoch.get())
        .ok_or("the request names a session that this Swarm does not have")?;
    let current = store
        .current_session(&session.swarm, &session.member)
        .map_err(unreadable)?;
    if current.as_ref() != Some(&session) {
        return Err("the request names a session that is no longer current".into());
    }
    lines.push(format!(
        "  member_id:      {}",
        quoted(session.member.as_str())
    ));
    lines.push(format!("  session:        {}", session_text(&session)));
    lines.extend(credential_lines(p.ceiling.as_deref(), p.ttl_ms)?);
    Ok(lines)
}

fn open_facts<S: ControlStore + AuthorityStore>(
    store: &S,
    p: &SessionOpenParams,
) -> Result<Vec<String>, String> {
    let current = store
        .current_session(&p.swarm_id.0, &p.member_id.0)
        .map_err(unreadable)?;
    let named = p
        .expected_session
        .as_ref()
        .map(|s| (s.session_id.0, s.epoch.get()));
    // The kernel would refuse the call, and the human would approve a replacement
    // other than the one shown.
    if current.as_ref().map(|s| (s.session_id, s.epoch.get())) != named {
        return Err("expected_session is not the member's current session".into());
    }
    let mut lines = vec![
        swarm_line(store, &p.swarm_id.0)?,
        format!("  member_id:      {}", quoted(p.member_id.0.as_str())),
        "  session:        a new pull-only session".to_owned(),
        format!(
            "  replaces:       {}",
            current.as_ref().map_or("none".to_owned(), session_text)
        ),
    ];
    match &p.credential {
        Some(c) => lines.extend(credential_lines(c.ceiling.as_deref(), c.ttl_ms)?),
        None => lines.push("  credential:     none is issued".to_owned()),
    }
    Ok(lines)
}

/// The lines of a summary as one text. JSON encoding leaves some characters that act on
/// a terminal instead of showing: the ones that reorder or hide text, which a request may
/// contain, and the C1 controls, which only a damaged ledger has. They are escaped here,
/// so what a human approves is what is stored.
pub(crate) fn shown(lines: &[String]) -> String {
    let lines = lines.iter().map(|line| {
        line.chars()
            .map(|c| match c {
                '\u{ad}'
                | '\u{34f}'
                | '\u{61c}'
                | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e007f}'
                | '\u{e0100}'..='\u{e01ef}' => c.escape_unicode().to_string(),
                c if c.is_control() => c.escape_unicode().to_string(),
                c => c.to_string(),
            })
            .collect::<String>()
    });
    lines.collect::<Vec<_>>().join("\n")
}

/// `path` as a message shows it: what a request file names may hold any character.
pub fn shown_path(path: &std::path::Path) -> String {
    shown(&[path.display().to_string()])
}

/// A message for stderr. It may have several lines; nothing else in it acts on the
/// terminal.
pub fn message(text: &str) -> String {
    let lines: Vec<String> = text.split('\n').map(str::to_owned).collect();
    shown(&lines)
}

fn unreadable(_: StoreError) -> String {
    "the ledger cannot be read, so the request cannot be shown".to_owned()
}

/// JSON-encoded, so no control character reaches the terminal.
pub(crate) fn quoted(text: &str) -> String {
    json!(text).to_string()
}

/// The Swarm by ID and, when the ledger has one, its title.
fn swarm_line<S: AuthorityStore>(store: &S, swarm: &SwarmId) -> Result<String, String> {
    let record = store
        .authority(swarm)
        .map_err(unreadable)?
        .ok_or("the request names a Swarm that this kernel does not have")?;
    let title = match record.origin {
        SwarmOrigin::Created(c) => c.title,
        SwarmOrigin::Registered => record.registration.map(|r| r.team_title),
    };
    Ok(format!(
        "  swarm:          {swarm} title {}",
        title.map_or("(none recorded)".to_owned(), |t: String| quoted(&t))
    ))
}

fn session_text(s: &SessionRecord) -> String {
    let (id, epoch) = (s.session_id, s.epoch.get());
    format!("{id} epoch {epoch} owner {}", s.owner)
}

/// What the credential may do and for how long. The time is what is approved: it runs
/// from the issue, not from the approval.
fn credential_lines(
    ceiling: Option<&[GrantWire]>,
    ttl_ms: Option<Uint53>,
) -> Result<Vec<String>, String> {
    let mut lines = match ceiling {
        None => vec!["  ceiling:        follows the member's grants".to_owned()],
        Some([]) => vec!["  ceiling:        receive only".to_owned()],
        Some(entries) => {
            let mut shown = vec!["  ceiling:".to_owned()];
            for g in entries {
                let g = grant_to_core(g).map_err(|_| "a ceiling entry is not a valid grant")?;
                shown.push(format!("    {}", grant_text(&g)));
            }
            shown
        }
    };
    let (ttl, from) = match ttl_ms {
        Some(ms) => (ms.get(), "given"),
        None => (TTL_DEFAULT_MS, "absent: default"),
    };
    let minutes = ttl / 60_000;
    lines.push(format!(
        "  ttl_ms ({from}): {ttl} (about {} h {} min, from the issue on)",
        minutes / 60,
        minutes % 60
    ));
    Ok(lines)
}

/// One effective grant with its scope; JSON-encoded parts.
fn grant_text(g: &PolicyGrant) -> String {
    match g.scope_values() {
        None => format!("{} unscoped", json!(g.kind())),
        Some(scope) => format!("{} scope {}", json!(g.kind()), json!(scope)),
    }
}

/// The text shown to the human before the passphrase is read, derived from the
/// request's method and params only; values are JSON-encoded, so no control
/// character reaches the terminal.
pub fn summary(r: &Request) -> String {
    let mut lines = vec![
        "Approve this kernel request?".to_owned(),
        format!("  operator:       {}", r.operator),
        format!("  kind:           {}", r.kind.as_str()),
        format!("  method:         {}", r.method.as_str()),
    ];
    if r.kind == GrantKind::Read {
        lines.push(format!(
            "  covers:         {} (15 minutes at most)",
            READ_METHODS.join(", ")
        ));
    }
    if r.method == Method::SwarmCreate {
        let op = r.params.get("operation_id").map(Value::to_string);
        lines.push(format!(
            "  operation_id:   {}",
            op.unwrap_or_else(|| "-".to_owned())
        ));
        match create_summary(&r.params) {
            Ok(more) => lines.extend(more),
            Err(e) => lines.push(format!("  (no summary: {})", json!(e))),
        }
        lines.push(format!("  request digest: sha256:{}", hex(&r.digest)));
        lines.push(String::new());
        return shown(&lines);
    }
    for (k, v) in &r.params {
        let shown = match v {
            Value::Object(_) | Value::Array(_) => {
                let bytes = serde_json::to_vec(v).unwrap_or_default();
                format!("<{} bytes of JSON>", bytes.len())
            }
            other => other.to_string(),
        };
        lines.push(format!("  {:<15} {shown}", format!("{k}:")));
    }
    lines.push(format!("  request digest: sha256:{}", hex(&r.digest)));
    lines.push(String::new());
    shown(&lines)
}

/// The authority a `swarm.create` definition grants, computed from the exact params
/// the request digest covers, with every omitted default written out (SPEC §15.5
/// "Gate", R3 #104 item 5): the natural key, title and placement; every member with
/// its Role, pool and effective grants (each with its scope or "unscoped", or the
/// default rules with the capabilities they imply); `contact_members` and the
/// Orchestrator (display only); pool caps and `expiry_minutes`; `spawn_policy` with
/// every field; and every plan entry with its member and `binding_kind`. Values are
/// JSON-encoded, so no control character reaches the terminal. A definition the
/// kernel would refuse (an invalid policy, a format-1 policy, generated members, a
/// plan entry other than a `create` with a kind) has no summary.
pub fn create_summary(params: &Map<String, Value>) -> Result<Vec<String>, String> {
    use swarm_kernel_core::lineage::SpawnPolicy;
    use swarm_kernel_core::policy::{IMPLIED_BY_OMITTED, PolicyFormat};
    use swarm_kernel_proto::lifecycle::PlanAction;
    use swarm_kernel_proto::wire::SwarmCreateParams;
    let p: SwarmCreateParams = serde_json::from_value(Value::Object(params.clone()))
        .map_err(|e| format!("request file: params: {e}"))?;
    let policy = p
        .policy
        .to_core()
        .map_err(|e| format!("request file: the policy is invalid: {e:?}"))?;
    if policy.format() != PolicyFormat::V2 {
        return Err("request file: swarm.create takes only a format 2 policy".into());
    }
    if policy.has_generated_members() {
        return Err("request file: the policy names generated members".into());
    }
    // JSON-encoded, so no control character reaches the terminal.
    macro_rules! j {
        ($v:expr) => {
            serde_json::to_string($v).unwrap_or_else(|_| "\"?\"".to_owned())
        };
    }
    let list = |items: Vec<String>| {
        if items.is_empty() {
            "(none)".to_owned()
        } else {
            items.join(", ")
        }
    };
    let reg = &p.registration;
    let mut lines = vec![
        "  The new Swarm is kernel from its start and never switches (SPEC §15.5).".to_owned(),
        format!(
            "  natural key:    locator {} team_id {}",
            j!(&reg.locator),
            j!(&reg.team_id)
        ),
        format!(
            "  title:          {}",
            reg.title.as_ref().map_or("(none)".to_owned(), |t| j!(t))
        ),
        format!(
            "  placement:      {}",
            reg.placement
                .as_ref()
                .map_or("(none)".to_owned(), |t| j!(t))
        ),
        "  members:".to_owned(),
    ];
    for m in policy.members() {
        let grants = match policy.role(&m.role).map(|r| r.grants.as_ref()) {
            // A missing Role never passes validation; fail closed all the same.
            None => "none".to_owned(),
            Some(None) => format!(
                "default rules: {} (unscoped)",
                IMPLIED_BY_OMITTED.join(", ")
            ),
            Some(Some(g)) if g.is_empty() => "none".to_owned(),
            Some(Some(g)) => g.iter().map(grant_text).collect::<Vec<_>>().join("; "),
        };
        lines.push(format!(
            "    {} role {} pool {} grants: {grants}",
            j!(&m.id.as_str()),
            j!(&m.role.as_str()),
            m.pool
                .as_ref()
                .map_or("(none: uncapped)".to_owned(), |p| j!(&p.as_str()))
        ));
    }
    lines.push(format!(
        "  contact_members: {}",
        list(
            policy
                .contact_members()
                .iter()
                .map(|m| j!(&m.as_str()))
                .collect()
        )
    ));
    lines.push(format!(
        "  orchestrator:   {} (display only)",
        policy
            .orchestrator()
            .map_or("(none)".to_owned(), |m| j!(&m.as_str()))
    ));
    let c = policy.concurrency();
    lines.push(format!(
        "  pool caps:      {} (any other pool is uncapped)",
        list(
            c.pools
                .iter()
                .map(|(p, cap)| format!("{} {cap}", j!(&p.as_str())))
                .collect()
        )
    ));
    lines.push(format!("  expiry_minutes: {}", c.expiry_minutes));
    let (sp, given) = match policy.spawn_policy() {
        Some(sp) => (sp.clone(), "given"),
        None => (SpawnPolicy::default(), "absent: defaults"),
    };
    lines.push(format!(
        "  spawn_policy ({given}): auto_approve {} max_generated_members {} max_depth {} allowed_pools [{}] rate {} out_of_policy {}",
        sp.auto_approve,
        sp.max_generated_members,
        sp.max_depth,
        sp.allowed_pools
            .iter()
            .map(|p| j!(&p.as_str()))
            .collect::<Vec<_>>()
            .join(", "),
        sp.rate.map_or("(none)".to_owned(), |r| format!(
            "{} per {} minutes",
            r.max_spawns, r.window_minutes
        )),
        sp.out_of_policy.as_str()
    ));
    let plan = p.plan.unwrap_or_default();
    lines.push(format!("  plan:           {} entries", plan.len()));
    for e in &plan {
        let kind = match (&e.action, &e.binding_kind) {
            (PlanAction::Create, Some(k)) => k,
            _ => {
                return Err(
                    "request file: every plan entry must be a create with a binding_kind".into(),
                );
            }
        };
        lines.push(format!(
            "    create {} binding_kind {}",
            j!(&e.member_id),
            j!(kind)
        ));
    }
    Ok(lines)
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
pub fn approve<S: OperatorStore + PrincipalStore + ControlStore + AuthorityStore, T: Terminal>(
    store: &mut S,
    t: &mut T,
    random: &dyn RandomSource,
    request: &Request,
    receipt: &Path,
    ttl_ms: u64,
    kernel: Kernel,
    now: WallMs,
    write_receipt: &mut WriteReceipt<'_>,
) -> Result<Value, String> {
    if ttl_ms == 0 || ttl_ms > MAX_GRANT_TTL_MS {
        return Err("--ttl-seconds must be 1 to 900".into());
    }
    let op = request.operator;
    let epoch = live_operator(store, &op)?;
    t.show(&summary_of(store, request)?).map_err(term)?;
    verify(store, t, &op, Secret::Passphrase, "approve", now)?;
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
        issued_at: now,
        expires_at: WallMs(now.0.saturating_add(ttl_ms)),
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
    store
        .issue_grant(grant, epoch, issued)
        .map_err(|_| "the grant was not stored (the operator changed meanwhile?)")?;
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
        return match store.delete_grant(&grant_id, deleted, now) {
            Ok(()) => Err(format!("{e}; the grant was withdrawn")),
            Err(_) => Err(format!(
                "{e}; the grant could not be withdrawn and expires unused"
            )),
        };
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
