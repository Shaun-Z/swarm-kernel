//! A generated command in one step at a terminal, or with a separate approval.

use std::collections::BTreeSet;
use std::io::Write as _;
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use swarm_kernel_client::connection::{CallError, Connection};
use swarm_kernel_client::escape;
use swarm_kernel_core::error::{ErrorCode, Reason};
use swarm_kernel_core::ids::{KernelInstanceId, MemberId, OperatorId, SwarmId};
use swarm_kernel_core::operator::GrantId;
use swarm_kernel_core::traits::RandomSource as _;
use swarm_kernel_proto::authority::OwnerWire;
use swarm_kernel_proto::envelope::Method;
use swarm_kernel_proto::text::{Cursor, Digest};
use swarm_kernel_proto::wire::{PolicyWire, SessionRef};

use crate::cli::{GatedCall, GatedInput, GatedTarget};
use crate::online_operator::{Failure, TIME_LIMIT, ask, connect, report, wait_for_busy};
use crate::operator::{MAX_REQUEST_BYTES, Request, parse_request};
use crate::{home, os};

pub const INLINE_GRANT_TTL_MS: u64 = 30_000;

/// Local approval is available only to the binary, which can open the ledger.
pub trait LocalApproval {
    fn issue(
        &self,
        home: &Path,
        request: &Request,
        instance: KernelInstanceId,
    ) -> Result<GrantId, String>;

    fn withdraw(&self, home: &Path, grant: &GrantId) -> Result<(), String>;
}

pub fn run(home_path: Option<&str>, call: GatedCall, local: &dyn LocalApproval) -> ExitCode {
    let changes = !matches!(
        call.input,
        GatedInput::File {
            prepare: Some(_),
            ..
        }
    );
    report(execute(home_path, &call, local), call.text, changes)
}

fn execute(
    home_path: Option<&str>,
    call: &GatedCall,
    local: &dyn LocalApproval,
) -> Result<Value, Failure> {
    if !cfg!(unix) {
        return Err(Failure::new(
            1,
            "unsupported_platform",
            "This command requires Unix.",
        ));
    }
    let dir = home::resolve(home_path).map_err(input)?;
    let deadline = new_deadline()?;
    let (mut connection, principal) = connect(&dir, &call.token_file, deadline)?;
    match &call.input {
        GatedInput::Request(path) => {
            let bytes = home::read_private_file(path, MAX_REQUEST_BYTES).map_err(input)?;
            let request = parse_request(&bytes).map_err(input)?;
            validate_target(&request, &call.target, principal)?;
            submit(&dir, call, &request, connection, deadline)
        }
        GatedInput::File { path, prepare } => {
            let bytes = home::read_private_file(path, MAX_REQUEST_BYTES).map_err(input)?;
            let (request, encoded) = build(
                &bytes,
                &call.target,
                principal,
                &operation_id()?,
                &mut connection,
                deadline,
            )?;
            fits_call(&connection, &request)?;
            let instance = connection.kernel_instance();
            drop(connection);
            if let Some(out) = prepare {
                let absolute = std::path::absolute(out)
                    .map_err(|_| input("Cannot resolve the request path."))?;
                let file = absolute
                    .to_str()
                    .ok_or_else(|| input("The request path is not UTF-8."))?;
                let home = dir
                    .to_str()
                    .ok_or_else(|| input("The kernel home path is not UTF-8."))?;
                let digest = Digest::sha256(&request.digest);
                let next = format!(
                    "swarm-kernel --home {} operator approve --request {} --expect-digest {}",
                    shell_word(home),
                    shell_word(file),
                    digest.as_str()
                );
                home::publish_private(&absolute, &encoded)
                    .map_err(|message| Failure::new(1, "output_failed", message))?;
                return Ok(json!({
                    "request_file": file,
                    "request_digest": digest,
                    "operation_id": request.operation_id().map(|id| id.to_string()),
                    "next": next,
                }));
            }
            let grant = local
                .issue(&dir, &request, instance)
                .map_err(approval_error)?;
            let attempt = (|| {
                let deadline = new_deadline()?;
                let (connection, principal) = connect(&dir, &call.token_file, deadline)?;
                validate_target(&request, &call.target, principal)?;
                if connection.kernel_instance() != instance {
                    return Err(Failure::new(
                        7,
                        "approval_required",
                        "The kernel has restarted. Run the command again for a new approval.",
                    ));
                }
                submit(&dir, call, &request, connection, deadline)
            })();
            if local.withdraw(&dir, &grant).is_err() {
                // If cleanup is unavailable, the grant expires within its original lifetime.
                let _ = writeln!(
                    std::io::stderr().lock(),
                    "swarm-kernel: an unused approval may remain until its original expiry"
                );
            }
            attempt
        }
    }
}

fn build(
    source: &[u8],
    target: &GatedTarget,
    principal: OperatorId,
    operation: &str,
    connection: &mut Connection,
    deadline: Instant,
) -> Result<(Request, String), Failure> {
    swarm_kernel_proto::strict::check(source)
        .map_err(|_| input("The input must be strict JSON."))?;
    let mut fields = serde_json::from_slice::<serde_json::Map<String, Value>>(source)
        .map_err(|_| input("The input must be a JSON object."))?;
    let params = match target {
        GatedTarget::Create => {
            if fields.contains_key("operation_id") {
                return Err(input("The CLI assigns the operation_id."));
            }
            fields.insert("operation_id".into(), json!(operation));
            Value::Object(fields)
        }
        GatedTarget::Commit(Some(swarm)) => {
            let rev = fields
                .remove("revision")
                .ok_or_else(|| input("The policy file needs revision."))?;
            let policy = fields
                .remove("policy")
                .ok_or_else(|| input("The policy file needs policy."))?;
            if !fields.is_empty() {
                return Err(input(
                    "The policy file must contain only revision and policy.",
                ));
            }
            let typed: PolicyWire = serde_json::from_value(policy.clone())
                .map_err(|_| input("The policy file contains an invalid policy."))?;
            typed
                .to_core()
                .map_err(|_| input("The policy file contains an invalid policy."))?;
            let digest = typed
                .digest()
                .map_err(|_| input("Cannot encode the policy digest."))?;
            let plan = archive_plan(connection, *swarm, &rev, &typed, operation, deadline)?;
            json!({"swarm_id": swarm.to_string(), "expected_revision": rev, "policy": policy,
                "digest": digest, "operation_id": operation, "plan": plan})
        }
        GatedTarget::Commit(None) => return Err(input("Give --swarm with policy commit --file.")),
    };
    let encoded = json!({
        "format": 1, "operator": principal.to_string(), "kind": "operation",
        "method": method(target).as_str(), "params": params,
    })
    .to_string();
    let encoded = escape::json(&encoded);
    let request = parse_generated(&encoded)?;
    Ok((request, encoded))
}

/// A removed member's driver session needs exactly one archive entry. Pull-only
/// sessions end as part of the policy change without an archive entry.
fn archive_plan(
    connection: &mut Connection,
    swarm: SwarmId,
    revision: &Value,
    next: &PolicyWire,
    operation: &str,
    deadline: Instant,
) -> Result<Vec<Value>, Failure> {
    let scope = json!({"swarm_id": swarm.to_string()});
    let mut live = ask(connection, Method::PolicyGet, &scope, deadline, false)?;
    if live.get("revision") != Some(revision) {
        return Err(revision_changed());
    }
    let live: PolicyWire = live
        .remove("policy")
        .and_then(|policy| serde_json::from_value(policy).ok())
        .ok_or_else(bad_status)?;
    let keeps: BTreeSet<_> = next
        .members
        .iter()
        .map(|member| &member.member_id.0)
        .collect();
    let mut removed: BTreeSet<_> = live
        .members
        .into_iter()
        .map(|member| member.member_id.0)
        .filter(|id| !keeps.contains(id))
        .collect();
    let mut plan = Vec::new();
    let mut params = scope;
    while !removed.is_empty() {
        let status = ask(connection, Method::SwarmStatus, &params, deadline, false)?;
        if status.get("policy_revision") != Some(revision) {
            return Err(revision_changed());
        }
        let members = status
            .get("members")
            .and_then(Value::as_array)
            .ok_or_else(bad_status)?;
        for row in members {
            let id = row
                .get("member_id")
                .and_then(Value::as_str)
                .and_then(|id| id.parse::<MemberId>().ok())
                .ok_or_else(bad_status)?;
            if !removed.remove(&id) {
                continue;
            }
            let Some(session) = row.get("session") else {
                continue;
            };
            let session: SessionRef =
                serde_json::from_value(session.clone()).map_err(|_| bad_status())?;
            let owner: OwnerWire = row
                .get("owner")
                .and_then(|owner| serde_json::from_value(owner.clone()).ok())
                .ok_or_else(bad_status)?;
            if matches!(owner, OwnerWire::Driver(_)) {
                plan.push(json!({"action": "archive", "member_id": id.to_string(),
                    "expected_session": session, "replay_key": format!("{operation}-{}", plan.len())}));
            }
        }
        let Some(cursor) = status.get("members_next_cursor") else {
            break;
        };
        let cursor: Cursor = serde_json::from_value(cursor.clone()).map_err(|_| bad_status())?;
        let fields = params.as_object_mut().ok_or_else(bad_status)?;
        let cursor = json!(cursor);
        if fields.get("member_cursor") == Some(&cursor) {
            return Err(bad_status());
        }
        fields.insert("member_cursor".into(), cursor);
    }
    Ok(plan)
}

fn revision_changed() -> Failure {
    Failure::new(
        3,
        "revision_changed",
        "The policy revision changed. Run swarm-kernel policy get --out to get the current policy.",
    )
}

fn bad_status() -> Failure {
    Failure::new(
        3,
        "unexpected_answer",
        "The kernel returned a policy or member record this CLI cannot read.",
    )
}

fn parse_generated(encoded: &str) -> Result<Request, Failure> {
    // publish_private appends a newline, which counts toward the file's limit.
    let size = encoded.len().saturating_add(1);
    if u64::try_from(size).map_or(true, |size| size > MAX_REQUEST_BYTES) {
        return Err(Failure::new(
            2,
            "request_too_large",
            format!(
                "The request is {size} bytes and the limit is {MAX_REQUEST_BYTES} bytes. Members that share a Role need much less space."
            ),
        ));
    }
    parse_request(encoded.as_bytes()).map_err(input)
}

fn validate_target(
    request: &Request,
    target: &GatedTarget,
    principal: OperatorId,
) -> Result<(), Failure> {
    if request.method != method(target) {
        return Err(input("The request file is for a different command."));
    }
    if request.operator != principal {
        return Err(Failure::new(
            6,
            "operator_mismatch",
            "Use the private token file of the operator named in the request.",
        ));
    }
    if let GatedTarget::Commit(Some(swarm)) = target
        && request.swarm().map_err(input)?.as_ref() != Some(swarm)
    {
        return Err(input("The request file names a different Swarm."));
    }
    Ok(())
}

fn method(target: &GatedTarget) -> Method {
    match target {
        GatedTarget::Create => Method::SwarmCreate,
        GatedTarget::Commit(_) => Method::PolicyCommit,
    }
}

fn fits_call(connection: &Connection, request: &Request) -> Result<(), Failure> {
    let (size, limit) =
        connection.call_size(request.method, &Value::Object(request.params.clone()));
    if u64::try_from(size).map_or(true, |size| size > u64::from(limit)) {
        return Err(Failure::new(
            2,
            "call_too_large",
            format!(
                "The call is {size} bytes and the running kernel accepts at most {limit} bytes. Members that share a Role need much less space."
            ),
        ));
    }
    Ok(())
}

fn submit(
    dir: &Path,
    call: &GatedCall,
    request: &Request,
    mut connection: Connection,
    deadline: Instant,
) -> Result<Value, Failure> {
    fits_call(&connection, request)?;
    let params = Value::Object(request.params.clone());
    let mut uncertain = false;
    loop {
        match connection.call(request.method, &params, deadline) {
            Ok(result) => return Ok(Value::Object(result)),
            Err(CallError::Refused(r)) if wait_for_busy(&r, deadline) => continue,
            Err(CallError::Refused(r)) if r.is(ErrorCode::Unauthenticated) => {}
            Err(CallError::Refused(r)) => {
                if uncertain && r.reason.as_deref() != Some(Reason::ApprovalRequired.as_str()) {
                    return Err(unknown(call));
                }
                if r.is(ErrorCode::Conflict) && r.reason.is_none() {
                    let message = match &call.target {
                        GatedTarget::Create => {
                            "The kernel refused to create the Swarm. Check the Swarm definition before making a new request."
                        }
                        GatedTarget::Commit(_) => {
                            "The policy changed after the request was made. Nothing was committed. Run swarm-kernel policy get --out, then make and approve a new request."
                        }
                    };
                    return Err(Failure::new(3, "conflict", message));
                }
                return Err(Failure::refused(&r, true));
            }
            Err(CallError::Lost) => {}
            Err(CallError::NotSent) if !uncertain => return Err(Failure::unavailable()),
            Err(CallError::TooLarge) if !uncertain => {
                return Err(input("The request is larger than the kernel accepts."));
            }
            Err(CallError::NotSent | CallError::TooLarge) => return Err(unknown(call)),
        }
        uncertain = true;
        // A replay uses the same parameters and operation ID. Never obtain another grant.
        connection = loop {
            let backoff = Duration::from_millis(50);
            if deadline.saturating_duration_since(Instant::now()) <= backoff {
                return Err(unknown(call));
            }
            std::thread::sleep(backoff);
            match connect(dir, &call.token_file, deadline) {
                Ok((connection, principal)) => {
                    validate_target(request, &call.target, principal).map_err(|_| unknown(call))?;
                    break connection;
                }
                Err(error) if error.retryable() => {}
                Err(_) => return Err(unknown(call)),
            }
        };
    }
}

fn shell_word(word: &str) -> String {
    format!("'{}'", word.replace('\'', "'\\''"))
}

fn operation_id() -> Result<String, Failure> {
    let mut nonce = [0; 16];
    os::OsRandom
        .fill(&mut nonce)
        .map_err(|_| Failure::new(1, "random_failed", "Cannot generate an operation ID."))?;
    Ok(nonce.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn new_deadline() -> Result<Instant, Failure> {
    Instant::now()
        .checked_add(TIME_LIMIT)
        .ok_or_else(Failure::unavailable)
}

fn input(message: impl Into<String>) -> Failure {
    Failure::new(2, "invalid_input", message)
}

fn unknown(call: &GatedCall) -> Failure {
    let next = match (&call.input, &call.target) {
        (GatedInput::Request(_), _) => {
            "Run the command again with the same request file to recover its outcome."
        }
        (_, GatedTarget::Create) => {
            "Run swarm-kernel principal list for the operator's Swarms before creating another."
        }
        (_, GatedTarget::Commit(_)) => {
            "Run swarm-kernel policy get before starting another policy change."
        }
    };
    Failure::new(
        5,
        "outcome_unknown",
        format!("The request may have completed. {next}"),
    )
}

fn approval_error(message: String) -> Failure {
    if message.starts_with("no_terminal:") {
        Failure::new(
            3,
            "no_terminal",
            format!(
                "{message}. Run this at a terminal or use --prepare followed by swarm-kernel operator approve --request."
            ),
        )
    } else if message.starts_with("kernel_not_running:") {
        Failure::unavailable()
    } else {
        Failure::new(3, "approval_failed", message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQUEST: &str = r#"{"format":1,"operator":"op_0123456789ABCDEFGHJKMNPQRS","kind":"operation","method":"swarm.create","params":{"registration":{"locator":"fixture","team_id":"fixture"},"policy":{"format":2,"roles":[{"role_id":"worker"}],"members":[{"member_id":"alice","role_id":"worker"}],"concurrency":{"pools":{},"expiry_minutes":30}},"operation_id":"limit-fixture"}}"#;

    #[test]
    fn the_generated_file_may_fill_the_limit_including_its_newline() {
        let limit = usize::try_from(MAX_REQUEST_BYTES).unwrap();
        let body = format!(
            "{REQUEST}{}",
            " ".repeat(limit.saturating_sub(REQUEST.len()).saturating_sub(1))
        );
        assert_eq!(body.len().saturating_add(1), limit);
        assert!(parse_generated(&body).is_ok());
    }

    #[test]
    fn a_generated_file_one_byte_over_the_limit_is_refused() {
        let limit = usize::try_from(MAX_REQUEST_BYTES).unwrap();
        let body = format!(
            "{REQUEST}{}",
            " ".repeat(limit.saturating_sub(REQUEST.len()))
        );
        assert_eq!(body.len(), limit);
        let failure = parse_generated(&body).unwrap_err();
        assert_eq!(failure.output()["error"]["code"], "request_too_large");
    }
    #[test]
    fn large_request_files_still_reject_duplicate_keys_and_deep_values() {
        let limit = usize::try_from(MAX_REQUEST_BYTES).unwrap();
        let deep = "[".repeat(64) + &"]".repeat(64);
        for prefix in [
            REQUEST.replacen(r#""format":1"#, r#""format":1,"format":1"#, 1),
            REQUEST.replacen(
                r#""operation_id":"limit-fixture""#,
                &format!(r#""operation_id":{deep}"#),
                1,
            ),
        ] {
            let out = format!(
                "{prefix}{}",
                " ".repeat(limit.saturating_sub(prefix.len()).saturating_sub(1))
            );
            assert_eq!(out.len().saturating_add(1), limit);
            let failure = parse_generated(&out).unwrap_err();
            assert_eq!(failure.output()["error"]["code"], "invalid_input");
        }
    }
}
