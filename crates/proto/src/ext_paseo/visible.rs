//! What a connection without the `ext.paseo` echo neither gets nor may send in the methods
//! of the kernel (SPEC §15.12 "Without the echo"). The one place that knows which fields
//! these are; the server decides who has the echo.

use serde_json::{Map, Value};
use swarm_kernel_core::ids::IntentId;
use swarm_kernel_core::lineage::IntentOrigin;

use crate::authority::{AuthorityRecordWire, DriverAttachResult, SwarmListEntry};
use crate::envelope::{Method, Params};
use crate::lifecycle::{AsOf, IntentOutcomeWire, IntentWire};
use crate::text::Str;

/// A value of the wire that can hold data of the extension.
pub trait Hides {
    /// Takes the extension's data out.
    fn hide(&mut self);
}

impl Hides for AsOf {
    fn hide(&mut self) {
        self.mode_revision = None;
    }
}

impl Hides for AuthorityRecordWire {
    fn hide(&mut self) {
        self.native_mode = None;
        self.mode_revision = None;
        self.placement = None;
        self.transition = None;
    }
}

impl Hides for SwarmListEntry {
    fn hide(&mut self) {
        self.registration = None;
        self.registration_revision = None;
        self.native_mode = None;
        self.mode_revision = None;
    }
}

impl Hides for DriverAttachResult {
    fn hide(&mut self) {
        self.mode_revision = None;
    }
}

/// Of an intent of the kernel. Which of its `depends_on` are the extension's only the ledger
/// can say, so the server takes those out.
impl Hides for IntentWire {
    fn hide(&mut self) {
        self.placement = None;
        self.project_ref = None;
        self.publication_digest = None;
        // Only a plan with `workspace` gives `restore`. For the kernel it is an Apply plan.
        if self.origin.0 == IntentOrigin::Restore {
            self.origin = Str(IntentOrigin::Apply);
        }
    }
}

/// In a stored result, and in no answer: `true` when the operation was about work of the
/// extension, or the IDs in its `intents` that are such work. The intents themselves can be
/// gone when somebody asks again.
const MARK: &str = "ext_paseo";

/// Marks a result that is stored for an operation on work of the extension.
pub fn mark_extension(stored: &mut Map<String, Value>) {
    stored.insert(MARK.to_owned(), Value::Bool(true));
}

/// Marks the intents of the extension among the `intents` of a result that is stored.
pub fn mark_hidden_intents(stored: &mut Map<String, Value>, hidden: &[IntentId]) {
    if !hidden.is_empty() {
        let ids = hidden.iter().map(|id| Value::String(id.to_string()));
        stored.insert(MARK.to_owned(), Value::Array(ids.collect()));
    }
}

/// What a connection with or without the echo gets of the stored result of `method`, if
/// anything. The result is stored whole, and who asks for it again need not be who made it.
pub fn shown_of_stored(
    method: Method,
    mut result: Map<String, Value>,
    echo: bool,
) -> Option<Map<String, Value>> {
    let mark = result.remove(MARK);
    if echo {
        return Some(result);
    }
    if method == Method::DriverAttach {
        result.remove("mode_revision");
    }
    match mark {
        None => Some(result),
        Some(Value::Array(hidden)) => {
            if let Some(Value::Array(intents)) = result.get_mut("intents") {
                intents.retain(|id| !hidden.contains(id));
            }
            Some(result)
        }
        Some(_) => None,
    }
}

/// Whether the params of a method of the kernel carry data of the extension.
pub fn carries_extension(params: &Params) -> bool {
    match params {
        Params::PolicyCommit(p) => p.publication.is_some() || p.workspace.is_some(),
        Params::DriverIntentReport(p) => p.outcome.carries_extension(),
        _ => false,
    }
}

impl IntentOutcomeWire {
    /// Only a `workspace` intent has a `placement` to report.
    pub fn carries_extension(&self) -> bool {
        matches!(self, Self::Done { placement: Some(_) })
    }
}
