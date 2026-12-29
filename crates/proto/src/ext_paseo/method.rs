//! The methods of the extension (SPEC §15.12): their names, their roles and their params.
//! The envelope carries them as one variant each of [`crate::envelope::Method`] and
//! [`crate::envelope::Params`].

use serde::Serialize;
use serde::de::DeserializeOwned;
use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::ids::OperationId;

use crate::envelope::{Named, Object, Runs, checked_or, typed_or};
use crate::ext_paseo::{handback, plan, register, shadow, switch};
use crate::handshake::{CapabilityName, ClientRole};
use crate::text::Str;

/// Whether `accepted` capabilities serve the extension.
pub fn serves_extension(accepted: &[Str<CapabilityName>]) -> bool {
    accepted.iter().any(|c| c.0.as_str() == CAPABILITY)
}

/// The capability that serves the extension to a connection, once the kernel echoed it.
pub const CAPABILITY: &str = "ext.paseo";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExtMethod {
    SwarmRegister,
    ShadowWindowOpen,
    ShadowWindowClose,
    ShadowWindowDiscard,
    ShadowSubmit,
    ShadowGap,
    ShadowReport,
    ShadowWindows,
    ShadowStages,
    SwarmModeGet,
    PlacementChange,
    SwarmModeBegin,
    SwarmModeSettle,
    SwarmModeCommit,
    SwarmModeAbort,
    SwarmHandbackGet,
    SwarmHandbackConsume,
    SwarmModeManifest,
}

impl ExtMethod {
    pub const ALL: [ExtMethod; 18] = [
        ExtMethod::SwarmRegister,
        ExtMethod::ShadowWindowOpen,
        ExtMethod::ShadowWindowClose,
        ExtMethod::ShadowWindowDiscard,
        ExtMethod::ShadowSubmit,
        ExtMethod::ShadowGap,
        ExtMethod::ShadowReport,
        ExtMethod::ShadowWindows,
        ExtMethod::ShadowStages,
        ExtMethod::SwarmModeGet,
        ExtMethod::PlacementChange,
        ExtMethod::SwarmModeBegin,
        ExtMethod::SwarmModeSettle,
        ExtMethod::SwarmModeCommit,
        ExtMethod::SwarmModeAbort,
        ExtMethod::SwarmHandbackGet,
        ExtMethod::SwarmHandbackConsume,
        ExtMethod::SwarmModeManifest,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            ExtMethod::SwarmRegister => "paseo.swarm.register",
            ExtMethod::ShadowWindowOpen => "paseo.shadow.window.open",
            ExtMethod::ShadowWindowClose => "paseo.shadow.window.close",
            ExtMethod::ShadowWindowDiscard => "paseo.shadow.window.discard",
            ExtMethod::ShadowSubmit => "paseo.shadow.submit",
            ExtMethod::ShadowGap => "paseo.shadow.gap",
            ExtMethod::ShadowReport => "paseo.shadow.report",
            ExtMethod::ShadowWindows => "paseo.shadow.windows",
            ExtMethod::ShadowStages => "paseo.shadow.stages",
            ExtMethod::SwarmModeGet => "paseo.swarm.mode.get",
            ExtMethod::PlacementChange => "paseo.placement.change",
            ExtMethod::SwarmModeBegin => "paseo.swarm.mode.begin",
            ExtMethod::SwarmModeSettle => "paseo.swarm.mode.settle",
            ExtMethod::SwarmModeCommit => "paseo.swarm.mode.commit",
            ExtMethod::SwarmModeAbort => "paseo.swarm.mode.abort",
            ExtMethod::SwarmHandbackGet => "paseo.swarm.handback.get",
            ExtMethod::SwarmHandbackConsume => "paseo.swarm.handback.consume",
            ExtMethod::SwarmModeManifest => "paseo.swarm.mode.manifest",
        }
    }

    /// Principals allowed to call the method (`ext-paseo.json` `x-methods`). An observer
    /// may call only the two submissions (SPEC §13.2).
    pub fn allowed(self, role: ClientRole) -> bool {
        match self {
            ExtMethod::ShadowSubmit | ExtMethod::ShadowGap => role == ClientRole::Observer,
            ExtMethod::SwarmModeGet => {
                matches!(role, ClientRole::Operator | ClientRole::Driver)
            }
            _ => role == ClientRole::Operator,
        }
    }

    /// When a request runs, as [`crate::envelope::Method::runs`] says. Each method is named.
    pub const fn runs(self) -> Runs {
        match self {
            ExtMethod::SwarmRegister
            | ExtMethod::ShadowWindowOpen
            | ExtMethod::ShadowWindowClose
            | ExtMethod::ShadowWindowDiscard
            | ExtMethod::ShadowSubmit
            | ExtMethod::ShadowGap
            | ExtMethod::ShadowReport
            | ExtMethod::ShadowWindows
            | ExtMethod::ShadowStages
            | ExtMethod::SwarmModeGet
            | ExtMethod::PlacementChange
            | ExtMethod::SwarmModeBegin
            | ExtMethod::SwarmModeSettle
            | ExtMethod::SwarmModeCommit
            | ExtMethod::SwarmModeAbort
            | ExtMethod::SwarmHandbackGet
            | ExtMethod::SwarmHandbackConsume
            | ExtMethod::SwarmModeManifest => Runs::InItsTurn,
        }
    }

    /// Whether the method is answered from the shadow share of the request queue (SPEC
    /// §13.7): the observer methods.
    pub const fn is_submission(self) -> bool {
        matches!(self, ExtMethod::ShadowSubmit | ExtMethod::ShadowGap)
    }
}

/// The params of an extension method. Serializes as the params object itself.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(untagged)]
pub enum ExtParams {
    SwarmRegister(register::SwarmRegisterParams),
    ShadowWindowOpen(shadow::ShadowWindowOpenParams),
    ShadowWindowClose(shadow::ShadowWindowCloseParams),
    ShadowWindowDiscard(shadow::ShadowWindowDiscardParams),
    ShadowSubmit(shadow::ShadowSubmitParams),
    ShadowGap(shadow::ShadowGapParams),
    ShadowReport(shadow::ShadowReportParams),
    ShadowWindows(shadow::ShadowWindowsParams),
    ShadowStages(shadow::ShadowStagesParams),
    SwarmModeGet(switch::SwarmModeGetParams),
    PlacementChange(Box<plan::PlacementChangeParams>),
    SwarmModeBegin(Box<switch::SwarmModeBeginParams>),
    SwarmModeSettle(switch::SwarmModeSettleParams),
    SwarmModeCommit(switch::SwarmModeCommitParams),
    SwarmModeAbort(switch::SwarmModeAbortParams),
    SwarmHandbackGet(handback::SwarmHandbackGetParams),
    SwarmHandbackConsume(handback::SwarmHandbackConsumeParams),
    SwarmModeManifest(switch::SwarmModeManifestParams),
}

impl ExtParams {
    /// Parses the params of `method`: `invalid_params` when they do not match its schema.
    /// `unknown` as for [`crate::envelope::parse_params_or`].
    pub fn parse(
        method: ExtMethod,
        params: Object,
        unknown: &mut Option<String>,
    ) -> Result<Self, KernelError> {
        Ok(match method {
            ExtMethod::SwarmRegister => ExtParams::SwarmRegister(typed_or(params, unknown)?),
            ExtMethod::ShadowWindowOpen => ExtParams::ShadowWindowOpen(bounded(params, unknown)?),
            ExtMethod::ShadowWindowClose => ExtParams::ShadowWindowClose(bounded(params, unknown)?),
            ExtMethod::ShadowWindowDiscard => {
                ExtParams::ShadowWindowDiscard(bounded(params, unknown)?)
            }
            ExtMethod::ShadowSubmit => ExtParams::ShadowSubmit(typed_or(params, unknown)?),
            ExtMethod::ShadowGap => ExtParams::ShadowGap(bounded(params, unknown)?),
            ExtMethod::ShadowReport => ExtParams::ShadowReport(bounded(params, unknown)?),
            ExtMethod::ShadowWindows => ExtParams::ShadowWindows(bounded(params, unknown)?),
            ExtMethod::ShadowStages => ExtParams::ShadowStages(bounded(params, unknown)?),
            ExtMethod::SwarmModeGet => ExtParams::SwarmModeGet(typed_or(params, unknown)?),
            ExtMethod::PlacementChange => {
                ExtParams::PlacementChange(Box::new(checked_or(params, unknown)?))
            }
            ExtMethod::SwarmModeBegin => {
                ExtParams::SwarmModeBegin(Box::new(checked_or(params, unknown)?))
            }
            ExtMethod::SwarmModeSettle => ExtParams::SwarmModeSettle(checked_or(params, unknown)?),
            ExtMethod::SwarmModeCommit => ExtParams::SwarmModeCommit(checked_or(params, unknown)?),
            ExtMethod::SwarmModeAbort => ExtParams::SwarmModeAbort(typed_or(params, unknown)?),
            ExtMethod::SwarmHandbackGet => ExtParams::SwarmHandbackGet(typed_or(params, unknown)?),
            ExtMethod::SwarmHandbackConsume => {
                ExtParams::SwarmHandbackConsume(typed_or(params, unknown)?)
            }
            ExtMethod::SwarmModeManifest => {
                ExtParams::SwarmModeManifest(typed_or(params, unknown)?)
            }
        })
    }

    /// The Swarm the request names.
    pub fn named(&self) -> Named {
        match self {
            ExtParams::ShadowWindowOpen(p) => Named::Swarm(p.swarm_id.0),
            ExtParams::ShadowReport(p) => Named::Swarm(p.swarm_id.0),
            ExtParams::ShadowWindows(p) => Named::Swarm(p.swarm_id.0),
            ExtParams::ShadowStages(p) => Named::Swarm(p.swarm_id.0),
            ExtParams::SwarmModeGet(p) => Named::Swarm(p.swarm_id.0),
            ExtParams::PlacementChange(p) => Named::Swarm(p.swarm_id.0),
            ExtParams::SwarmModeBegin(p) => Named::Swarm(p.swarm_id.0),
            ExtParams::SwarmHandbackGet(p) => Named::Swarm(p.swarm_id.0),
            ExtParams::SwarmHandbackConsume(p) => Named::Swarm(p.swarm_id.0),
            ExtParams::SwarmModeManifest(p) => Named::Swarm(p.swarm_id.0),
            ExtParams::ShadowWindowClose(p) => Named::Window(p.window_id.0),
            ExtParams::ShadowWindowDiscard(p) => Named::Window(p.window_id.0),
            ExtParams::ShadowSubmit(p) => Named::Window(p.window_id.0),
            ExtParams::ShadowGap(p) => Named::Window(p.window_id.0),
            ExtParams::SwarmRegister(_)
            // Name their Swarm through the transition.
            | ExtParams::SwarmModeSettle(_)
            | ExtParams::SwarmModeCommit(_)
            | ExtParams::SwarmModeAbort(_) => Named::None,
        }
    }

    /// The `operation_id` of the request.
    pub fn operation(&self) -> Option<&OperationId> {
        Some(match self {
            ExtParams::SwarmRegister(p) => &p.operation_id.0,
            ExtParams::ShadowWindowOpen(p) => &p.operation_id.0,
            ExtParams::ShadowWindowClose(p) => &p.operation_id.0,
            ExtParams::ShadowWindowDiscard(p) => &p.operation_id.0,
            ExtParams::PlacementChange(p) => &p.operation_id.0,
            ExtParams::SwarmModeBegin(p) => &p.operation_id.0,
            ExtParams::SwarmModeSettle(p) => &p.operation_id.0,
            ExtParams::SwarmModeCommit(p) => &p.operation_id.0,
            ExtParams::SwarmModeAbort(p) => &p.operation_id.0,
            ExtParams::SwarmHandbackConsume(p) => &p.consumer_operation_id.0,
            _ => return None,
        })
    }
}

/// [`typed_or`] plus the shadow schema's list and range rules.
fn bounded<T: DeserializeOwned + shadow::Bounded>(
    object: Object,
    unknown: &mut Option<String>,
) -> Result<T, KernelError> {
    let value: T = typed_or(object, unknown)?;
    if value.within_limits() {
        Ok(value)
    } else {
        Err(KernelError::InvalidParams(
            "params are outside the schema limits".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;
    use crate::envelope::Method;

    /// `ext-paseo.json` names the same methods with the same roles, and what each replaces.
    #[test]
    fn the_methods_are_those_of_the_schema() {
        let schema = include_str!("../../../../protocol/schema/ext-paseo.json");
        let schema: Value = serde_json::from_str(schema).unwrap();
        let listed = schema["x-methods"].as_object().unwrap();
        assert_eq!(listed.len(), ExtMethod::ALL.len());
        for m in ExtMethod::ALL {
            let entry = &listed[m.as_str()];
            let method = Method::Extension(m);
            assert_eq!(Method::parse(m.as_str()), Some(method));
            assert!(method.is_extension() && Method::ALL.contains(&method));
            for role in [
                ClientRole::Operator,
                ClientRole::Driver,
                ClientRole::Session,
                ClientRole::Observer,
            ] {
                let named = entry["roles"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|r| r == role.as_str());
                assert_eq!(method.allowed(role), named, "{m:?} {role:?}");
            }
            // The old name is no method any more.
            assert_eq!(
                m.as_str().strip_prefix("paseo."),
                entry["replaces"].as_str()
            );
            assert_eq!(Method::parse(entry["replaces"].as_str().unwrap()), None);
        }
        for removed in schema["x-removed"].as_object().unwrap().keys() {
            assert_eq!(Method::parse(removed), None);
        }
        let core = Method::ALL.iter().filter(|m| !m.is_extension());
        assert!(core.clone().all(|m| !m.as_str().starts_with("paseo.")));
        assert_eq!(core.count(), Method::ALL.len() - ExtMethod::ALL.len());
    }
}
