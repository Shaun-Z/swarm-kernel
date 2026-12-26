//! What a connection without the `ext.paseo` echo neither gets nor may send in the methods
//! of the kernel (SPEC §15.12 "Without the echo"). The one place that knows which fields
//! these are; the server decides who has the echo.

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use swarm_kernel_core::ids::IntentId;
use swarm_kernel_core::lineage::IntentOrigin;

use crate::authority::{AuthorityRecordWire, DriverAttachResult, SwarmListEntry};
use crate::envelope::{Method, Params};
use crate::lifecycle::{
    AsOf, IntentOutcomeWire, IntentStateResult, IntentWire, MemberIntentWire, MemberTerminateResult,
};
use crate::text::Str;
use crate::wire::{PolicyCommitResult, SwarmCreateResult};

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
        self.paseo_placement = None;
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
        self.paseo_placement = None;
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

/// Marks the intents of the extension among the `intents` of a result that is stored. `hidden`
/// may hold others, which the result does not name.
pub fn mark_hidden_intents(stored: &mut Map<String, Value>, hidden: &[IntentId]) {
    let named = stored.get("intents").and_then(Value::as_array);
    let named: Vec<&str> = named.into_iter().flatten().filter_map(entry_id).collect();
    let ids = hidden.iter().map(ToString::to_string);
    let ids: Vec<Value> = ids
        .filter(|id| named.contains(&id.as_str()))
        .map(Value::String)
        .collect();
    if !ids.is_empty() {
        stored.insert(MARK.to_owned(), Value::Array(ids));
    }
}

/// The ID in an entry of the `intents` of a result: the entry itself, or its `intent_id`.
fn entry_id(entry: &Value) -> Option<&str> {
    entry
        .as_str()
        .or_else(|| entry.get("intent_id").and_then(Value::as_str))
}

/// A stored result whose record of hidden work cannot be read, or that has a field its method
/// does not have, which can be that record under a damaged name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnreadableRecord;

/// The IDs in the `intents` of a stored result of `method`, read strictly. A method of the
/// kernel that gives `intents` and is not here has no readable result, so nobody can forget it.
fn intents_of(
    method: Method,
    result: &Map<String, Value>,
) -> Result<Vec<Str<IntentId>>, UnreadableRecord> {
    fn read<T: DeserializeOwned>(result: &Map<String, Value>) -> Result<T, UnreadableRecord> {
        T::deserialize(Value::Object(result.clone())).map_err(|_| UnreadableRecord)
    }
    let of_members = |all: Vec<MemberIntentWire>| all.into_iter().map(|i| i.intent_id).collect();
    Ok(match method {
        Method::MemberTerminate => read::<MemberTerminateResult>(result)?.intents,
        Method::PolicyCommit => {
            let intents = read::<PolicyCommitResult>(result)?.intents;
            of_members(intents.unwrap_or_default())
        }
        Method::SwarmCreate => of_members(read::<SwarmCreateResult>(result)?.intents),
        Method::IntentResolve => {
            read::<IntentStateResult>(result)?;
            Vec::new()
        }
        // It names no intent, but holds a field that only a connection with the echo gets.
        Method::DriverAttach => {
            read::<DriverAttachResult>(result)?;
            Vec::new()
        }
        // Only a connection with the echo asks for one of these.
        Method::Extension(_) => Vec::new(),
        _ if result.contains_key("intents") => return Err(UnreadableRecord),
        _ => Vec::new(),
    })
}

/// What a connection with or without the echo gets of the stored result of `method`, if
/// anything. The result is stored whole, and who asks for it again need not be who made it.
pub fn shown_of_stored(
    method: Method,
    mut result: Map<String, Value>,
    echo: bool,
) -> Result<Option<Map<String, Value>>, UnreadableRecord> {
    let mark = result.remove(MARK);
    let named = intents_of(method, &result)?;
    let hidden = match &mark {
        None => Vec::new(),
        Some(Value::Bool(true)) if method == Method::IntentResolve => Vec::new(),
        Some(ids) => {
            let ids = Vec::<Str<IntentId>>::deserialize(ids).map_err(|_| UnreadableRecord)?;
            if ids.is_empty() || !ids.iter().all(|id| named.contains(id)) {
                return Err(UnreadableRecord);
            }
            ids
        }
    };
    if echo {
        return Ok(Some(result));
    }
    if method == Method::DriverAttach {
        result.remove("mode_revision");
    }
    if hidden.is_empty() {
        return Ok(mark.is_none().then_some(result));
    }
    let hidden: Vec<String> = hidden.iter().map(|id| id.0.to_string()).collect();
    if let Some(Value::Array(intents)) = result.get_mut("intents") {
        intents.retain(|i| !entry_id(i).is_some_and(|id| hidden.iter().any(|h| h == id)));
    }
    Ok(Some(result))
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A method that gives `intents` has to be in `intents_of`. Until then its stored result
    /// is damage, and not an answer that can hold a hidden ID.
    #[test]
    fn a_method_with_intents_is_not_forgotten() {
        let result = json!({"intents": []}).as_object().cloned().unwrap();
        for method in [Method::MemberReset, Method::MemberTerminate] {
            for echo in [false, true] {
                let shown = shown_of_stored(method, result.clone(), echo);
                assert_eq!(shown, Err(UnreadableRecord), "{method:?}");
            }
        }
    }

    /// The revision in the result of an attach is the extension's, also under a damaged name.
    #[test]
    fn an_attach_is_read_strictly() {
        let result = |name: &str| {
            let r = json!({"driver_epoch": 2, "attach_epoch": 2, name: 3});
            r.as_object().cloned().unwrap()
        };
        let whole = result("mode_revision");
        let bare = json!({"driver_epoch": 2, "attach_epoch": 2})
            .as_object()
            .cloned();
        let shown =
            |r: &Map<String, Value>, echo| shown_of_stored(Method::DriverAttach, r.clone(), echo);
        assert_eq!(shown(&whole, true), Ok(Some(whole.clone())));
        assert_eq!(shown(&whole, false), Ok(bare));
        for echo in [false, true] {
            assert_eq!(shown(&result("mode_revisioo"), echo), Err(UnreadableRecord));
        }
    }
}
