//! Operator commands over the socket. Only the kernel reads or changes the ledger.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use swarm_kernel_client::connection::{
    CallError, Connection, Object, OpenError, OperatorOpenError, Refusal,
};
use swarm_kernel_client::{escape, plain};
use swarm_kernel_core::error::{ErrorCode, Reason};
use swarm_kernel_core::ids::{CredentialId, MemberId, OperatorId, SwarmId};
use swarm_kernel_proto::envelope::Method;
use swarm_kernel_proto::text::{Cursor, Digest, Positive, Str, Uint53};
use swarm_kernel_proto::wire::SessionRef;

use crate::cli::{OperatorAction, OperatorCall, OperatorChange};
use crate::home;

pub(crate) const TIME_LIMIT: Duration = Duration::from_secs(30);

// After a useful answer, origin is supplementary information. A damaged authority
// record must not prevent direct revocation, or turn a documented success into failure.
const ORIGIN_TIME: Duration = Duration::from_secs(1);

pub fn run(home_path: Option<&str>, call: OperatorCall) -> ExitCode {
    match execute(home_path, &call) {
        Ok((answer, status)) => {
            let changes = !matches!(
                call.action,
                OperatorAction::PolicyGet { .. } | OperatorAction::Change(OperatorChange::Stop)
            );
            emit(answer, status, call.text, changes)
        }
        Err(error) => report(Err(error), call.text, false),
    }
}

pub(crate) fn report(result: Result<Value, Failure>, text: bool, changes: bool) -> ExitCode {
    let (answer, exit) = match result {
        Ok(result) => (result, 0),
        Err(error) => (error.output(), error.status()),
    };
    emit(answer, exit, text, changes)
}

pub(crate) fn emit(answer: Value, exit: u8, text: bool, changes: bool) -> ExitCode {
    let json = answer.to_string();
    let text = if text {
        plain::lines(&json)
    } else {
        format!("{}\n", escape::json(&json))
    };
    let mut out = std::io::stdout().lock();
    if out
        .write_all(text.as_bytes())
        .and_then(|()| out.flush())
        .is_err()
    {
        let _ = writeln!(std::io::stderr(), "swarm-kernel: cannot write to stdout");
        return ExitCode::from(match (exit, changes) {
            (0, true) => 5,
            (0, false) => 1,
            (code, _) => code,
        });
    }
    ExitCode::from(exit)
}

pub(crate) fn socket_target(home_path: Option<&str>) -> Result<(PathBuf, Instant), Failure> {
    if !cfg!(unix) {
        return Err(Failure::new(
            1,
            "unsupported_platform",
            "This command requires Unix.",
        ));
    }
    let dir = home::resolve(home_path).map_err(|_| {
        Failure::new(
            2,
            "invalid_home",
            "Give an absolute kernel home with --home.",
        )
    })?;
    let start = Instant::now();
    let deadline = start
        .checked_add(TIME_LIMIT)
        .ok_or_else(Failure::unavailable)?;
    Ok((dir, deadline))
}

fn execute(home_path: Option<&str>, call: &OperatorCall) -> Result<(Value, u8), Failure> {
    let refusal = |error| match &call.action {
        OperatorAction::Change(change) => change.refusal(error),
        _ => error,
    };
    let (dir, deadline) = socket_target(home_path).map_err(refusal)?;
    let (mut connection, principal) = connect(&dir, &call.token_file, deadline).map_err(refusal)?;
    let swarm = call.swarm;
    let scope = json!({"swarm_id": swarm.to_string()});
    match &call.action {
        OperatorAction::PolicyGet { out } => {
            let mut view = ask(&mut connection, Method::PolicyGet, &scope, deadline, false)?;
            if !policy_answer(&view) {
                return Err(Failure::bad_answer(false));
            }
            if let Some(path) = out {
                let body = json!({"revision": view.get("revision"), "policy": view.get("policy")});
                home::publish_private(path, &escape::json(&body.to_string()))
                    .map_err(|message| Failure::new(1, "output_failed", message))?;
            }
            let origin = origin_of(&mut connection, &scope, deadline);
            view.retain(|key, _| POLICY_FIELDS.contains(&key.as_str()));
            view.insert("swarm_id".into(), json!(swarm.to_string()));
            view.insert("swarm_origin".into(), json!(origin));
            Ok((Value::Object(view), 0))
        }
        OperatorAction::RevokeCredential(credential) => {
            let params =
                json!({"swarm_id": swarm.to_string(), "credential_id": credential.to_string()});
            let result = revoke(&mut connection, &params, deadline)?;
            let origin = origin_of(&mut connection, &scope, deadline);
            Ok((revocation(swarm, origin, result), 0))
        }
        OperatorAction::RevokeMember(member) => {
            let found =
                member_session(&mut connection, swarm, member, deadline)?.ok_or_else(no_session)?;
            let session = found.session.ok_or_else(no_session)?;
            let params = json!({"swarm_id": swarm.to_string(), "session": session});
            let result = revoke(&mut connection, &params, deadline)?;
            let empty = result.is_empty();
            let mut reply = revocation(swarm, found.origin, result);
            if empty && let Some(fields) = reply.as_object_mut() {
                fields.insert(
                    "note".into(),
                    json!("No credentials were revoked. The member may have a newer session."),
                );
            }
            Ok((reply, 0))
        }
        OperatorAction::RejectProposal(id) => {
            let params = json!({
                "swarm_id": swarm.to_string(),
                "proposal_id": id.to_string(),
                "operation_id": crate::gated_operator::operation_id()?,
            });
            let result = ask(
                &mut connection,
                Method::MemberReject,
                &params,
                deadline,
                true,
            )
            .map_err(|error| {
                if error.uncertain() {
                    Failure::new(
                        5,
                        "outcome_unknown",
                        "The proposal may have been rejected. Run swarm-kernel approvals list.",
                    )
                } else if error.code == ErrorCode::NotFound.as_str()
                    || error.has_reason(Reason::ProposalClosed)
                {
                    error.with_message(
                        "There is no pending proposal with that ID. Run swarm-kernel approvals list.",
                    )
                } else {
                    error
                }
            })?;
            Ok((Value::Object(result), 0))
        }
        OperatorAction::Change(change) => crate::operator_change::execute(
            &dir,
            &call.token_file,
            principal,
            connection,
            deadline,
            swarm,
            change,
        ),
    }
}

pub(crate) fn connect(
    dir: &std::path::Path,
    token: &std::path::Path,
    deadline: Instant,
) -> Result<(Connection, OperatorId), Failure> {
    loop {
        match Connection::open_operator(dir, token, deadline) {
            Ok(connected) => return Ok(connected),
            Err(OperatorOpenError::Credential) => {
                return Err(Failure::new(
                    6,
                    "no_credential",
                    "Give a readable private operator token file with --token-file.",
                ));
            }
            Err(OperatorOpenError::Connection(OpenError::Unavailable)) => {
                return Err(Failure::unavailable());
            }
            Err(OperatorOpenError::Connection(OpenError::NoCommonVersion)) => {
                return Err(Failure::version());
            }
            Err(OperatorOpenError::Connection(OpenError::Refused(refusal))) => {
                if !wait_for_busy(&refusal, deadline) {
                    return Err(Failure::refused(&refusal, false));
                }
            }
        }
    }
}

const POLICY_FIELDS: [&str; 5] = [
    "revision",
    "digest",
    "policy_digest",
    "policy",
    "committed_at_ms",
];

fn policy_answer(view: &Object) -> bool {
    view.get("policy").is_some_and(Value::is_object)
        && view
            .get("revision")
            .is_some_and(|n| serde_json::from_value::<Positive>(n.clone()).is_ok())
        && view
            .get("committed_at_ms")
            .is_some_and(|n| serde_json::from_value::<Uint53>(n.clone()).is_ok())
        && ["digest", "policy_digest"].iter().all(|key| {
            view.get(*key)
                .is_some_and(|n| serde_json::from_value::<Digest>(n.clone()).is_ok())
        })
}

pub(crate) fn revoke(
    connection: &mut Connection,
    params: &Value,
    deadline: Instant,
) -> Result<Vec<Str<CredentialId>>, Failure> {
    let mut result = ask(
        connection,
        Method::SessionCredentialRevoke,
        params,
        deadline,
        true,
    )?;
    result
        .remove("revoked")
        .and_then(|ids| serde_json::from_value(ids).ok())
        .ok_or_else(Failure::unknown)
}

fn revocation(swarm: SwarmId, origin: &'static str, revoked: Vec<Str<CredentialId>>) -> Value {
    json!({"swarm_id": swarm.to_string(), "swarm_origin": origin, "revoked": revoked})
}

fn known_origin(page: &Object) -> &'static str {
    match page.get("origin").and_then(Value::as_str) {
        Some("created") => "created",
        Some("registered") => "registered",
        _ => "unknown",
    }
}

fn origin_of(connection: &mut Connection, params: &Value, deadline: Instant) -> &'static str {
    let start = Instant::now();
    let limit = deadline.min(start.checked_add(ORIGIN_TIME).unwrap_or(start));
    if limit <= start {
        return "unknown";
    }
    match connection.call(Method::SwarmStatus, params, limit) {
        Ok(page) => known_origin(&page),
        Err(CallError::Refused(refusal))
            if refusal.reason.as_deref() == Some(Reason::NotKernelAuthority.as_str()) =>
        {
            "registered"
        }
        Err(_) => "unknown",
    }
}

pub(crate) struct MemberSession {
    pub session: Option<SessionRef>,
    pub origin: &'static str,
    pub pull_only: bool,
}

pub(crate) fn member_session(
    connection: &mut Connection,
    swarm: SwarmId,
    member: &MemberId,
    deadline: Instant,
) -> Result<Option<MemberSession>, Failure> {
    let mut params = json!({"swarm_id": swarm.to_string()});
    loop {
        let page = ask(connection, Method::SwarmStatus, &params, deadline, false)?;
        let rows = page
            .get("members")
            .and_then(Value::as_array)
            .ok_or_else(|| Failure::bad_answer(false))?;
        for row in rows {
            let id = row
                .get("member_id")
                .and_then(Value::as_str)
                .and_then(|id| id.parse::<MemberId>().ok())
                .ok_or_else(|| Failure::bad_answer(false))?;
            if &id == member {
                let session = row
                    .get("session")
                    .map(|session| serde_json::from_value::<SessionRef>(session.clone()))
                    .transpose()
                    .map_err(|_| Failure::bad_answer(false))?;
                return Ok(Some(MemberSession {
                    session,
                    origin: known_origin(&page),
                    pull_only: row.get("pull_only").and_then(Value::as_bool) == Some(true),
                }));
            }
        }
        let Some(next) = page.get("members_next_cursor") else {
            return Ok(None);
        };
        let next = serde_json::from_value::<Cursor>(next.clone())
            .map_err(|_| Failure::bad_answer(false))?;
        let next = json!(next);
        if params.get("member_cursor") == Some(&next) {
            return Err(Failure::bad_answer(false));
        }
        let fields = params
            .as_object_mut()
            .ok_or_else(|| Failure::bad_answer(false))?;
        fields.insert("member_cursor".into(), next);
    }
}

fn no_session() -> Failure {
    Failure::new(
        3,
        "no_session",
        "The member has no current session. Use credential revoke --credential to name a specific credential.",
    )
}

pub(crate) fn ask(
    connection: &mut Connection,
    method: Method,
    params: &Value,
    deadline: Instant,
    changes: bool,
) -> Result<Object, Failure> {
    loop {
        match connection.call(method, params, deadline) {
            Ok(answer) => return Ok(answer),
            Err(CallError::Refused(refusal)) if wait_for_busy(&refusal, deadline) => {}
            Err(CallError::Refused(refusal)) => return Err(Failure::refused(&refusal, changes)),
            Err(CallError::Lost) if changes => return Err(Failure::unknown()),
            Err(CallError::Lost | CallError::NotSent) => return Err(Failure::unavailable()),
            Err(CallError::TooLarge) => {
                return Err(Failure::new(
                    2,
                    "request_too_large",
                    "The request is larger than the kernel accepts.",
                ));
            }
        }
    }
}

pub(crate) fn wait_for_busy(refusal: &Refusal, deadline: Instant) -> bool {
    if !refusal.is(ErrorCode::Busy) {
        return false;
    }
    let time = refusal
        .retry_after
        .unwrap_or(Duration::from_millis(100))
        .max(Duration::from_millis(10));
    if time >= deadline.saturating_duration_since(Instant::now()) {
        return false;
    }
    std::thread::sleep(time);
    true
}

#[derive(Debug)]
pub(crate) struct Failure {
    exit: u8,
    code: &'static str,
    reason: Option<&'static str>,
    message: String,
}

impl Failure {
    pub(crate) fn new(exit: u8, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            exit,
            code,
            message: message.into(),
            reason: None,
        }
    }

    pub(crate) fn output(&self) -> Value {
        let mut error = Object::from_iter([
            ("code".into(), json!(self.code)),
            ("message".into(), json!(self.message)),
        ]);
        if let Some(reason) = self.reason {
            error.insert("reason".into(), json!(reason));
        }
        json!({"error": error})
    }

    pub(crate) fn retryable(&self) -> bool {
        self.exit == 4
    }

    pub(crate) fn status(&self) -> u8 {
        self.exit
    }

    pub(crate) fn has_reason(&self, reason: Reason) -> bool {
        self.reason == Some(reason.as_str())
    }

    pub(crate) fn is_reasonless(&self, code: ErrorCode) -> bool {
        self.code == code.as_str() && self.reason.is_none()
    }

    pub(crate) fn with_message(mut self, message: impl Into<String>) -> Self {
        self.message = message.into();
        self
    }

    pub(crate) fn with_context(mut self, unchanged: &str, inspect: &str) -> Self {
        self.message = format!("{unchanged} {} {inspect}", self.message);
        self
    }

    pub(crate) fn uncertain(&self) -> bool {
        self.exit == 5
    }

    fn version() -> Self {
        Self::new(
            3,
            "unsupported_version",
            "Use a CLI version supported by the running kernel.",
        )
    }

    pub(crate) fn unavailable() -> Self {
        Self::new(
            4,
            "kernel_unavailable",
            "Run swarm-kernel status, then try again.",
        )
    }

    pub(crate) fn unknown() -> Self {
        Self::new(
            5,
            "outcome_unknown",
            "The kernel may have revoked the credentials. Run swarm-kernel credential list.",
        )
    }

    fn bad_answer(changes: bool) -> Self {
        if changes {
            Self::unknown()
        } else {
            Self::new(
                3,
                "unexpected_answer",
                "The kernel returned an answer this CLI cannot read.",
            )
        }
    }

    pub(crate) fn refused(refusal: &Refusal, changes: bool) -> Self {
        use ErrorCode::*;
        let reason = refusal.reason.as_deref().and_then(Reason::parse);
        let (exit, message) = match (refusal.code, reason) {
            (Some(Forbidden), Some(Reason::ApprovalRequired)) => (
                7,
                "Obtain a new approval with swarm-kernel operator approve.",
            ),
            (_, Some(Reason::NotKernelAuthority)) => (
                3,
                "The Swarm is under external authority. Use the tool that manages its policy.",
            ),
            (_, Some(Reason::EpochAdvanced)) => (
                3,
                "The session changed. Run swarm-kernel session list before retrying.",
            ),
            (Some(Conflict), Some(Reason::TransitionInProgress)) => {
                (4, "Wait for the authority change to finish and try again.")
            }
            (Some(UnsupportedVersion), _) => return Self::version(),
            (Some(Unauthenticated), _) if changes => return Self::unknown(),
            (Some(Unauthenticated | UnsupportedCredential), _) => (
                6,
                "The kernel refused this operator token. Verify the file named by --token-file.",
            ),
            (Some(InvalidParams), _) => (2, "The kernel refused the request parameters."),
            (Some(Forbidden), _) => (3, "The operator does not have permission for this request."),
            (Some(NotFound), _) => (3, "The kernel cannot find the requested record."),
            (Some(Busy), _) => (4, "The kernel is busy. Try again later."),
            (Some(Conflict), _) if refusal.reason.is_none() => {
                (4, "The kernel is changing. Try again later.")
            }
            (Some(Internal), _) if changes => return Self::unknown(),
            (Some(Internal), _) => (4, "The kernel could not answer. Try again later."),
            (Some(CorruptStore), _) => (3, "The kernel cannot read the stored record."),
            (Some(ProtocolError | Conflict | StaleLease) | None, _) => {
                (3, "The kernel refused the request.")
            }
        };
        let code = refusal.code.map_or("unknown_error", ErrorCode::as_str);
        let mut result = Self::new(exit, code, message);
        result.reason = refusal
            .reason
            .as_ref()
            .map(|_| reason.map_or("unknown", Reason::as_str));
        result
    }
}
