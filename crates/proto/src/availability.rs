//! Wire types of member availability (SPEC §14.15, `schema/availability.json`).

use serde::{Deserialize, Serialize};
use swarm_kernel_core::availability::{AvailabilityState, MAX_RETRY_AFTER_MS, OutageReason};
use swarm_kernel_core::ids::{ReportId, SwarmId};

use crate::text::{Str, Uint53, present};
use crate::wire::{Limits, SessionRef};

/// What a Driver may report. `probing` is the kernel's own state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportedState {
    Available,
    Unavailable,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriverAvailabilityParams {
    pub swarm_id: Str<SwarmId>,
    pub session: SessionRef,
    pub report_id: Str<ReportId>,
    pub state: ReportedState,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub reason: Option<Str<OutageReason>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub retry_after_ms: Option<Uint53>,
}

impl Limits for DriverAvailabilityParams {
    /// `reason` is required with `unavailable`; neither it nor `retry_after_ms` is
    /// allowed with `available`.
    fn within_limits(&self) -> bool {
        match self.state {
            ReportedState::Available => self.reason.is_none() && self.retry_after_ms.is_none(),
            ReportedState::Unavailable => {
                self.reason.is_some()
                    && self
                        .retry_after_ms
                        .is_none_or(|ms| ms.get() <= MAX_RETRY_AFTER_MS)
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriverAvailabilityResult {
    /// The member's state after the call.
    pub state: Str<AvailabilityState>,
    pub duplicate: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::{Method, Params, parse_params};
    use serde_json::{Value, json};

    fn parse(extra: Value) -> Result<Params, swarm_kernel_core::KernelError> {
        let mut p = json!({
            "swarm_id": SwarmId::from_u128(1).to_string(),
            "session": {
                "session_id": swarm_kernel_core::ids::SessionId::from_u128(2).to_string(),
                "epoch": 1
            },
            "report_id": "turn-1"
        });
        for (k, v) in extra.as_object().unwrap() {
            p[k] = v.clone();
        }
        parse_params(Method::DriverAvailability, p.as_object().unwrap().clone())
    }

    #[test]
    fn params_follow_the_schema() {
        for good in [
            json!({"state": "available"}),
            json!({"state": "unavailable", "reason": "usage_limit"}),
            json!({"state": "unavailable", "reason": "unknown", "retry_after_ms": 0}),
            json!({"state": "unavailable", "reason": "network", "retry_after_ms": 604_800_000}),
        ] {
            assert!(parse(good.clone()).is_ok(), "{good}");
        }
        for bad in [
            json!({"state": "probing"}),
            json!({"state": "available", "reason": "usage_limit"}),
            json!({"state": "available", "retry_after_ms": 0}),
            json!({"state": "unavailable"}),
            json!({"state": "unavailable", "reason": "tired"}),
            json!({"state": "unavailable", "reason": null}),
            json!({"state": "unavailable", "reason": "network", "retry_after_ms": null}),
            json!({"state": "unavailable", "reason": "network", "retry_after_ms": -1}),
            json!({"state": "unavailable", "reason": "network", "retry_after_ms": 604_800_001}),
            json!({"state": "unavailable", "reason": "network", "message": "provider text"}),
            json!({"state": "available", "report_id": ""}),
            json!({"state": "available", "report_id": "x".repeat(129)}),
        ] {
            assert!(parse(bad.clone()).is_err(), "{bad}");
        }
    }
}
