//! List operator decisions through the socket, keeping partial results.

use std::path::Path;
use std::process::ExitCode;
use std::time::Instant;

use serde_json::{Value, json};
use swarm_kernel_client::connection::{Connection, Object};
use swarm_kernel_core::authority::Authority;
use swarm_kernel_core::error::Reason;
use swarm_kernel_core::ids::{DeliveryId, IntentId, ProposalId, SwarmId};
use swarm_kernel_proto::envelope::Method;
use swarm_kernel_proto::text::{Cursor, Uint53};

use crate::gated_operator::shell_word;
use crate::home;
use crate::online_operator::{Failure, TIME_LIMIT, ask, connect, emit, report};

pub fn run(home_path: Option<&str>, token: &Path, swarm: Option<SwarmId>, text: bool) -> ExitCode {
    match list(home_path, token, swarm) {
        Ok((answer, complete)) => emit(answer, if complete { 0 } else { 3 }, text, false),
        Err(error) => report(Err(error), text, false),
    }
}

enum Queue {
    Read,
    External(String),
    Damaged,
}

fn discover_queue(row: &Value) -> Result<(SwarmId, Queue), Failure> {
    let swarm = id(row, "swarm_id")?;
    let queue = if row.get("damaged").and_then(Value::as_bool) == Some(true) {
        Queue::Damaged
    } else {
        match row.get("authority").and_then(Value::as_str) {
            Some(authority) if authority == Authority::Kernel.as_str() => Queue::Read,
            Some(authority) => Queue::External(authority.to_owned()),
            None => return Err(bad_answer()),
        }
    };
    Ok((swarm, queue))
}

fn external(swarm: SwarmId, authority: &str) -> Value {
    json!({
        "swarm_id": swarm.to_string(),
        "authority": authority,
        "note": "The kernel does not decide for this Swarm. Its waiting work is not listed here."
    })
}

fn list(
    home_path: Option<&str>,
    token: &Path,
    selected: Option<SwarmId>,
) -> Result<(Value, bool), Failure> {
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
    let deadline = Instant::now()
        .checked_add(TIME_LIMIT)
        .ok_or_else(Failure::unavailable)?;
    let (mut connection, principal) = connect(&dir, token, deadline)?;
    let mut queues = Vec::new();
    let mut discovery_error = None;
    let mut incomplete = false;
    if let Some(id) = selected {
        queues.push((id, Queue::Read));
    } else {
        let found = pages(
            &mut connection,
            Method::SwarmList,
            Object::new(),
            deadline,
            |page| {
                for row in array(&page, "swarms")? {
                    queues.push(discover_queue(row)?);
                }
                incomplete |= page
                    .get("incomplete")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                Ok(())
            },
        );
        if let Err(error) = found {
            discovery_error = Some(error.output());
        }
    }

    let base = format!("swarm-kernel --home {}", shell_word(&dir.to_string_lossy()));
    let token_option = format!("--token-file {}", shell_word(&token.to_string_lossy()));
    let mut complete = !incomplete && discovery_error.is_none();
    let mut groups = Vec::new();
    for (swarm, queue) in queues {
        match queue {
            Queue::Read => {}
            Queue::External(authority) => {
                groups.push(external(swarm, &authority));
                continue;
            }
            Queue::Damaged => {
                complete = false;
                groups.push(json!({
                    "swarm_id": swarm.to_string(),
                    "error": {"code": "corrupt_store", "message": "The kernel cannot read the stored record."}
                }));
                continue;
            }
        }
        let (mut group, result) =
            read_queue(&mut connection, swarm, deadline, &base, &token_option);
        if selected.is_none()
            && result
                .as_ref()
                .is_err_and(|error| error.has_reason(Reason::NotKernelAuthority))
        {
            groups.push(external(swarm, Authority::Native.as_str()));
            continue;
        }
        if let Err(error) = result {
            complete = false;
            if let Some(error) = error.output().get("error") {
                group.insert("error".into(), error.clone());
            }
            if error.retryable()
                && let Ok((next, same)) = connect(&dir, token, deadline)
                && same == principal
            {
                connection = next;
            }
        }
        groups.push(Value::Object(group));
    }
    let mut answer = Object::from_iter([("swarms".into(), json!(groups))]);
    if incomplete {
        answer.insert("incomplete".into(), json!(true));
    }
    if let Some(error) =
        discovery_error.and_then(|mut error| error.as_object_mut()?.remove("error"))
    {
        answer.insert("error".into(), error);
    }
    Ok((Value::Object(answer), complete))
}

fn read_queue(
    connection: &mut Connection,
    swarm: SwarmId,
    deadline: Instant,
    base: &str,
    token_option: &str,
) -> (Object, Result<(), Failure>) {
    let mut items = Vec::new();
    let mut as_of = None;
    let params = Object::from_iter([("swarm_id".into(), json!(swarm.to_string()))]);
    let result = pages(connection, Method::ApprovalList, params, deadline, |page| {
        as_of = Some(
            serde_json::from_value::<Uint53>(page.get("as_of_ms").ok_or_else(bad_answer)?.clone())
                .map_err(|_| bad_answer())?,
        );
        for row in array(&page, "items")? {
            items.push(shown(row, swarm, base, token_option)?);
        }
        Ok(())
    });
    let mut group = Object::from_iter([
        ("swarm_id".into(), json!(swarm.to_string())),
        ("items".into(), json!(items)),
    ]);
    if let Some(at) = as_of {
        group.insert("as_of_ms".into(), json!(at));
    }
    (group, result)
}

pub(crate) fn pages(
    connection: &mut Connection,
    method: Method,
    mut params: Object,
    deadline: Instant,
    mut page_received: impl FnMut(Object) -> Result<(), Failure>,
) -> Result<(), Failure> {
    let (cursor_param, cursor_result) = if method == Method::SwarmStatus {
        ("member_cursor", "members_next_cursor")
    } else {
        ("cursor", "next_cursor")
    };
    loop {
        let mut page = ask(
            connection,
            method,
            &Value::Object(params.clone()),
            deadline,
            false,
        )?;
        let cursor = page.remove(cursor_result);
        page_received(page)?;
        let Some(cursor) = cursor else { return Ok(()) };
        if params.get(cursor_param) == Some(&cursor)
            || serde_json::from_value::<Cursor>(cursor.clone()).is_err()
        {
            return Err(bad_answer());
        }
        params.insert(cursor_param.into(), cursor);
    }
}

pub(crate) fn array<'a>(object: &'a Object, key: &str) -> Result<&'a [Value], Failure> {
    object
        .get(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(bad_answer)
}

fn id<T: std::str::FromStr>(row: &Value, name: &str) -> Result<T, Failure> {
    row.get(name)
        .and_then(Value::as_str)
        .and_then(|id| id.parse().ok())
        .ok_or_else(bad_answer)
}

fn shown(row: &Value, swarm: SwarmId, base: &str, token: &str) -> Result<Value, Failure> {
    let kind = row.get("kind").and_then(Value::as_str);
    let (fields, id, swarm_option): (&[&str], String, String) = match kind {
        Some("member_proposal") => (
            &[
                "proposal_id",
                "parent_member_id",
                "member_id",
                "proposal_digest",
                "created_at_ms",
                "expires_at_ms",
                "reasons",
            ],
            id::<ProposalId>(row, "proposal_id")?.to_string(),
            format!("--swarm {swarm}"),
        ),
        Some("intent") => (
            &[
                "intent_id",
                "intent_kind",
                "member_id",
                "created_at_ms",
                "outcome_unknown",
            ],
            id::<IntentId>(row, "intent_id")?.to_string(),
            String::new(),
        ),
        Some("delivery") => (
            &[
                "delivery_id",
                "sender",
                "recipient",
                "admitted_at_ms",
                "expires_at_ms",
                "outcome_unknown",
            ],
            id::<DeliveryId>(row, "delivery_id")?.to_string(),
            format!("--swarm {swarm}"),
        ),
        _ => return Ok(json!({"kind": "unknown"})),
    };
    let mut output: Object = fields
        .iter()
        .filter_map(|&key| row.get(key).map(|value| (key.to_owned(), value.clone())))
        .collect();
    output.insert("kind".into(), json!(kind));
    let decisions = array(row.as_object().ok_or_else(bad_answer)?, "decisions")?
        .iter()
        .map(|decision| {
            shown_decision(
                decision,
                kind.unwrap_or("unknown"),
                &id,
                &swarm_option,
                base,
                token,
            )
        })
        .collect::<Vec<_>>();
    output.insert("decisions".into(), json!(decisions));
    Ok(Value::Object(output))
}

fn shown_decision(
    row: &Value,
    kind: &str,
    id: &str,
    swarm: &str,
    base: &str,
    token: &str,
) -> Value {
    let method = row.get("method").and_then(Value::as_str);
    let action = row.get("action").and_then(Value::as_str);
    let command = match (kind, method, action) {
        ("member_proposal", Some("member.approve"), None) => "member approve --proposal",
        ("member_proposal", Some("member.reject"), None) => "member reject --proposal",
        ("intent", Some("intent.resolve"), Some("abandon")) => "intent abandon --intent",
        ("intent", Some("intent.resolve"), Some("retry")) => "intent retry --intent",
        ("delivery", Some("delivery.resolve"), Some("abandon")) => "delivery abandon --delivery",
        ("delivery", Some("delivery.resolve"), Some("requeue")) => "delivery requeue --delivery",
        _ => return json!({"method": "unknown", "action": "unknown"}),
    };
    let Some(approval) = row.get("approval").and_then(Value::as_bool) else {
        return json!({"method": "unknown", "action": "unknown"});
    };
    let mut output = Object::from_iter([
        ("method".into(), json!(method)),
        ("approval".into(), json!(approval)),
    ]);
    if let Some(action) = action {
        output.insert("action".into(), json!(action));
    }
    if row
        .get("requires_accept_duplicate")
        .and_then(Value::as_bool)
        == Some(true)
    {
        output.insert("requires_accept_duplicate".into(), json!(true));
        output.insert("note".into(), json!("The last driver did not declare idempotence. This CLI does not submit decisions that require accept_duplicate."));
    } else {
        let swarm = if swarm.is_empty() {
            String::new()
        } else {
            format!(" {swarm}")
        };
        output.insert(
            "command".into(),
            json!(format!("{base} {command} {id}{swarm} {token}")),
        );
    }
    Value::Object(output)
}

pub(crate) fn bad_answer() -> Failure {
    Failure::new(
        3,
        "unexpected_answer",
        "The kernel returned an answer this CLI cannot read.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_rows_and_decisions_make_no_command() {
        let swarm = SwarmId::from_u128(1);
        let future = json!({"kind": "future", "extra": "do not copy"});
        assert_eq!(
            shown(&future, swarm, "swarm-kernel", "").unwrap(),
            json!({"kind": "unknown"})
        );

        let row = json!({
            "kind": "intent",
            "intent_id": IntentId::from_u128(2).to_string(),
            "decisions": [
                {"method": "future_method", "action": "retry", "approval": true},
                {"method": "intent.resolve", "action": "future", "approval": true},
                {"method": "intent.resolve", "action": "abandon", "approval": true}
            ]
        });
        let shown = shown(&row, swarm, "swarm-kernel", "--token-file /operator").unwrap();
        let decisions = shown["decisions"].as_array().unwrap();
        for decision in &decisions[..2] {
            assert_eq!(decision, &json!({"method": "unknown", "action": "unknown"}));
        }
        assert!(
            decisions[2]["command"]
                .as_str()
                .unwrap()
                .contains("intent abandon")
        );
    }
}
