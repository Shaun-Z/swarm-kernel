//! Token-only operator changes. Lookups and retries share one deadline.

use std::path::Path;
use std::time::Instant;

use serde_json::{Value, json};
use swarm_kernel_client::connection::Connection;
use swarm_kernel_core::error::{ErrorCode, Reason};
use swarm_kernel_core::ids::{OperatorId, SwarmId};
use swarm_kernel_proto::envelope::Method;

use crate::cli::OperatorChange;
use crate::gated_operator::operation_id;
use crate::online_operator::{Failure, ask, connect, member_session};

impl OperatorChange {
    pub(crate) fn method(&self) -> Method {
        match self {
            Self::Cancel(_) => Method::DeliveryResolve,
            Self::Remove(_) | Self::Stop => Method::MemberTerminate,
            Self::Reset(_) => Method::MemberReset,
            Self::Release(_) => Method::MemberRelease,
            Self::End(_) => Method::SessionEnd,
        }
    }

    fn guidance(&self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Cancel(_) => (
                "No delivery was canceled.",
                "The delivery may have been canceled.",
                "Run swarm-kernel message list to inspect delivery state.",
            ),
            Self::Remove(_) => (
                "No member was removed.",
                "The member may have been removed.",
                "Run swarm-kernel member list to inspect lineage.",
            ),
            Self::Stop => (
                "The Swarm was not stopped.",
                "The Swarm may have been stopped.",
                "Run swarm-kernel swarm status and swarm-kernel policy get to inspect its state and spawn policy.",
            ),
            Self::Reset(_) => (
                "No member reset was issued.",
                "A reset may have been issued.",
                "Run swarm-kernel intent list to inspect open work.",
            ),
            Self::Release(_) => (
                "No member was released.",
                "The member may have been released.",
                "Run swarm-kernel swarm status to inspect its availability.",
            ),
            Self::End(_) => (
                "No session was ended.",
                "The session may have ended.",
                "Run swarm-kernel swarm status to inspect the member's current session.",
            ),
        }
    }

    pub(crate) fn refusal(&self, error: Failure) -> Failure {
        let (unchanged, _, inspect) = self.guidance();
        if matches!(self, Self::Cancel(_)) && error.is_reasonless(ErrorCode::Conflict) {
            return Failure::new(
                3,
                "conflict",
                format!("{unchanged} Only a waiting delivery can be canceled. {inspect}"),
            );
        }
        let next = if error.has_reason(Reason::NotKernelAuthority) {
            "Run swarm-kernel swarm list to see who decides for the Swarm."
        } else if error.has_reason(Reason::MemberBusy) {
            "Run swarm-kernel intent list to find the open work. Wait for it to finish or run swarm-kernel intent abandon with its ID."
        } else {
            inspect
        };
        error.with_context(unchanged, next)
    }

    fn unknown(&self) -> Failure {
        let (_, maybe, inspect) = self.guidance();
        Failure::new(5, "outcome_unknown", format!("{maybe} {inspect}"))
    }

    fn params(
        &self,
        connection: &mut Connection,
        swarm: SwarmId,
        deadline: Instant,
    ) -> Result<Value, Failure> {
        let operation = operation_id()?;
        let scope = swarm.to_string();
        Ok(match self {
            Self::Cancel(id) => json!({"swarm_id": scope, "delivery_id": id.to_string(),
                "action": "cancel", "operation_id": operation}),
            Self::Remove(member) => json!({"swarm_id": scope, "target_member_id": member.as_str(),
                "scope": "remove", "operation_id": operation}),
            Self::Stop => {
                json!({"swarm_id": scope, "scope": "stop_all", "operation_id": operation})
            }
            Self::Release(member) => json!({"swarm_id": scope, "member_id": member.as_str(),
                "operation_id": operation}),
            Self::Reset(member) | Self::End(member) => {
                let found = member_session(connection, swarm, member, deadline)?;
                let found = found.ok_or_else(no_session)?;
                let session = found.session.ok_or_else(no_session)?;
                if matches!(self, Self::Reset(_)) {
                    json!({"swarm_id": scope, "member_id": member.as_str(),
                        "expected_session": session, "replay_key": operation, "operation_id": operation})
                } else {
                    if !found.pull_only {
                        return Err(Failure::new(
                            3,
                            "driver_session",
                            "This session belongs to a driver; only the owning operator can end a pull-only session with this command.",
                        ));
                    }
                    json!({"swarm_id": scope, "session": session,
                        "reason": "exited", "operation_id": operation})
                }
            }
        })
    }
}

fn no_session() -> Failure {
    Failure::new(3, "no_session", "The member has no current session.")
}

pub(crate) fn execute(
    dir: &Path,
    token: &Path,
    principal: OperatorId,
    mut connection: Connection,
    deadline: Instant,
    swarm: SwarmId,
    change: &OperatorChange,
) -> Result<Value, Failure> {
    let method = change.method();
    let params = change
        .params(&mut connection, swarm, deadline)
        .map_err(|error| change.refusal(error))?;
    let mut result = match ask(&mut connection, method, &params, deadline, true) {
        Ok(result) => result,
        Err(error) if error.uncertain() => {
            let instance = connection.kernel_instance();
            drop(connection);
            let (mut replay, same) = connect(dir, token, deadline).map_err(|_| change.unknown())?;
            if principal != same || replay.kernel_instance() != instance {
                return Err(change.unknown());
            }
            ask(&mut replay, method, &params, deadline, true).map_err(|_| change.unknown())?
        }
        Err(error) => return Err(change.refusal(error)),
    };
    if matches!(change, OperatorChange::Stop) {
        result.insert("auto_approve".into(), json!(false));
        result.insert("note".into(), json!("Automatic spawn approvals are off. Run swarm-kernel policy get --out, enable spawn_policy.auto_approve, then use swarm-kernel policy commit."));
    }
    Ok(Value::Object(result))
}
