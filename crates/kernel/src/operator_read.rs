//! Browse Swarms and their work through the operator socket.

use std::process::ExitCode;
use std::time::Instant;

use serde_json::{Value, json};
use swarm_kernel_client::connection::{Connection, Object};
use swarm_kernel_proto::envelope::Method;

use crate::approvals_list::{array, pages};
use crate::cli::{OperatorRead, OperatorReadCall};
use crate::online_operator::{Failure, ask, connect, emit, report, socket_target};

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
    };
    if let Some(rows) = rows {
        let Value::Object(params) = params else {
            return Err(Failure::new(1, "internal", "Cannot prepare the read."));
        };
        collect_pages(&mut connection, method, params, deadline, rows)
    } else {
        let result = ask(&mut connection, method, &params, deadline, false)?;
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
        rows.extend_from_slice(array(&page, field)?);
        incomplete |= page
            .remove("incomplete")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if first.is_none() {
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
