//! Browse Swarms and their work through the operator socket.

use std::process::ExitCode;
use std::time::Instant;

use serde_json::{Value, json};
use swarm_kernel_client::connection::{Connection, Object};
use swarm_kernel_client::tools::message_key;
use swarm_kernel_core::authority::AuthMethod;
use swarm_kernel_core::ids::OperatorId;
use swarm_kernel_core::lineage::{ProposalState, SpawnReason};
use swarm_kernel_proto::credential::CredentialListParams;
use swarm_kernel_proto::envelope::Method;
use swarm_kernel_proto::wire::MessageIdWire;

use crate::approvals_list::{array, bad_answer, pages};
use crate::cli::{OperatorRead, OperatorReadCall};
use crate::online_operator::{Failure, ask, connect, emit, report, socket_target};

/// As many credentials as a page can have.
const CREDENTIALS: u16 = CredentialListParams::MAX_LIMIT;

pub fn run(home: Option<&str>, call: OperatorReadCall) -> ExitCode {
    match execute(home, &call) {
        Ok((result, status)) => emit(result, status, call.text, false),
        Err(error) => report(Err(error), call.text, false),
    }
}

impl OperatorRead {
    pub(crate) fn method(&self) -> Method {
        match self {
            Self::Swarms => Method::SwarmList,
            Self::SwarmStatus(_) => Method::SwarmStatus,
            Self::Members(_) => Method::LineageGet,
            Self::Proposals(..) => Method::MemberProposals,
            Self::Intents(..) => Method::IntentList,
            Self::Messages(_) => Method::MessageList,
            Self::Message(_) => Method::MessageGet,
            Self::Audit(_) => Method::AuditList,
            Self::Credentials(..) => Method::CredentialList,
        }
    }
}

fn execute(home: Option<&str>, call: &OperatorReadCall) -> Result<(Value, u8), Failure> {
    let (dir, deadline) = socket_target(home)?;
    let (mut connection, _) = connect(&dir, &call.token_file, deadline)?;
    let method = call.read.method();
    let filtered = |swarm, state| {
        let mut params = Object::from_iter([("swarm_id".into(), json!(swarm))]);
        if let Some(state) = state {
            params.insert("state".into(), json!(state));
        }
        Value::Object(params)
    };
    let (params, rows) = match &call.read {
        OperatorRead::Swarms => (json!({}), Some("swarms")),
        OperatorRead::SwarmStatus(swarm) => {
            (json!({"swarm_id": swarm.to_string()}), Some("members"))
        }
        OperatorRead::Intents(swarm, state) => (
            filtered(swarm.to_string(), state.map(|state| state.as_str())),
            Some("intents"),
        ),
        OperatorRead::Proposals(swarm, state) => (
            filtered(swarm.to_string(), state.map(|state| state.as_str())),
            Some("proposals"),
        ),
        OperatorRead::Members(swarm) => (json!({"swarm_id": swarm.to_string()}), None),
        OperatorRead::Message(id) => (json!({"message_id": id}), None),
        OperatorRead::Messages(params) => (json!(params), None),
        OperatorRead::Audit(params) => (json!(params), None),
        OperatorRead::Credentials(swarm, all) => (
            json!({"swarm_id": swarm.to_string(), "all": all, "limit": CREDENTIALS}),
            Some("credentials"),
        ),
    };
    if let Some(rows) = rows {
        let Value::Object(params) = params else {
            return Err(Failure::new(1, "internal", "Cannot prepare the read."));
        };
        collect_pages(&mut connection, method, params, deadline, rows)
    } else {
        let mut result = ask(&mut connection, method, &params, deadline, false)?;
        match method {
            Method::MessageGet => message_keys(result.get_mut("message").ok_or_else(bad_answer)?)?,
            Method::MessageList => {
                let messages = result
                    .get_mut("messages")
                    .and_then(Value::as_array_mut)
                    .ok_or_else(bad_answer)?;
                for message in messages {
                    message_keys(message)?;
                }
            }
            Method::AuditList => drop(array(&result, "entries")?),
            _ => {}
        }
        Ok((Value::Object(result), 0))
    }
}

fn collect_pages(
    connection: &mut Connection,
    method: Method,
    params: Object,
    deadline: Instant,
    field: &str,
) -> Result<(Value, u8), Failure> {
    let mut first = None;
    let mut rows = Vec::new();
    let mut incomplete = false;
    let result = pages(connection, method, params, deadline, |mut page| {
        for row in array(&page, field)? {
            rows.push(if method == Method::MemberProposals {
                proposal(row)?
            } else {
                row.clone()
            });
        }
        incomplete |= page
            .remove("incomplete")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        // `usable` is that of the time of its page, so the time of the last one counts.
        if first.is_none() || method == Method::CredentialList {
            page.remove(field);
            first = Some(page);
        }
        Ok(())
    });
    let Some(mut output) = first else {
        return result.map(|()| (json!({}), 0));
    };
    if incomplete {
        output.insert("incomplete".into(), json!(true));
    }
    let damaged = method == Method::SwarmList
        && rows
            .iter()
            .any(|row| row.get("damaged").and_then(Value::as_bool) == Some(true));
    if method == Method::CredentialList {
        // The kernel promises no order. One that does not say which it is comes first.
        let text = |row: &Value, key: &str| row.get(key).and_then(Value::as_str).map(str::to_owned);
        rows.sort_by_cached_key(|row| (text(row, "member_id"), text(row, "credential_id")));
    }
    output.insert(field.into(), json!(rows));
    let status = match result {
        Err(error) => {
            if let Some(error) = error.output().get("error") {
                output.insert("error".into(), error.clone());
            }
            error.status()
        }
        Ok(()) if incomplete || damaged => 3,
        Ok(()) => 0,
    };
    Ok((Value::Object(output), status))
}

fn message_keys(message: &mut Value) -> Result<(), Failure> {
    let fields = message.as_object_mut().ok_or_else(bad_answer)?;
    for key in ["message_id", "reply_to"] {
        let Some(value) = fields.get_mut(key) else {
            if key == "message_id" {
                return Err(bad_answer());
            }
            continue;
        };
        let id = serde_json::from_value::<MessageIdWire>(std::mem::take(value))
            .map_err(|_| bad_answer())?;
        *value = json!(message_key(&id));
    }
    Ok(())
}

fn proposal(row: &Value) -> Result<Value, Failure> {
    const FIELDS: [&str; 14] = [
        "proposal_id",
        "parent_member_id",
        "member_id",
        "reasons",
        "state",
        "request_digest",
        "proposal_digest",
        "launch_digest",
        "prompt_digest",
        "created_at_ms",
        "expires_at_ms",
        "decided_at_ms",
        "decided_by",
        "decision_auth_method",
    ];
    let original = row.as_object().ok_or_else(bad_answer)?;
    let mut shown: Object = FIELDS
        .into_iter()
        .filter_map(|key| {
            original
                .get(key)
                .map(|value| (key.to_owned(), value.clone()))
        })
        .collect();
    if let Some(state) = shown.get_mut("state") {
        known(state, |text| ProposalState::parse(text).is_some());
    }
    if let Some(operator) = shown.get_mut("decided_by") {
        known(operator, |text| text.parse::<OperatorId>().is_ok());
        // A recorded decision need not include how the operator authenticated.
        shown
            .entry("decision_auth_method".to_owned())
            .or_insert_with(|| json!("unknown"));
    }
    if let Some(auth) = shown.get_mut("decision_auth_method") {
        known(auth, |text| AuthMethod::parse(text).is_some());
    }
    if let Some(reasons) = shown.get_mut("reasons").and_then(Value::as_array_mut) {
        for reason in reasons {
            known(reason, |text| SpawnReason::parse(text).is_some());
        }
    }
    Ok(Value::Object(shown))
}

fn known(value: &mut Value, accepts: impl FnOnce(&str) -> bool) {
    if !value.as_str().is_some_and(accepts) {
        *value = json!("unknown");
    }
}
