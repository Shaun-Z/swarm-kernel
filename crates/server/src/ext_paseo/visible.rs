//! What a connection without the `ext.paseo` echo is not told (SPEC §15.12 "Without the
//! echo"). The fields are in `swarm_kernel_proto::ext_paseo::visible`; here is who has the
//! echo, and which intents a caller without it does not see. For such a caller a hidden
//! intent is an unknown one, in every method and with the same words.

use std::collections::BTreeMap;

use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::ids::IntentId;
use swarm_kernel_core::lineage::{Intent, IntentKind};
use swarm_kernel_proto::ext_paseo::visible::Hides;
use swarm_kernel_proto::lifecycle::IntentWire;

use crate::caller::Caller;
use crate::methods::lifecycle::intent_wire;
use crate::service::{Service, Store};

impl Caller {
    /// `value` as this caller gets it.
    pub(crate) fn shown<T: Hides>(&self, mut value: T) -> T {
        if !self.extension {
            value.hide();
        }
        value
    }

    /// Whether this caller sees intents of `kind`.
    pub(crate) fn sees(&self, kind: IntentKind) -> bool {
        self.extension || !kind.is_extension()
    }
}

/// The kinds of the intents that others depend on, each read once. `None`: not found.
pub(crate) type KnownKinds = BTreeMap<IntentId, Option<IntentKind>>;

impl<S: Store> Service<S> {
    /// The stored intent that `caller` names. A hidden one is not found.
    pub(crate) fn intent_for(
        &self,
        caller: &Caller,
        id: &IntentId,
    ) -> Result<Option<Intent>, KernelError> {
        Ok(self.store.intent(id)?.filter(|i| caller.sees(i.kind)))
    }

    /// The one place that writes an intent for the wire.
    pub(crate) fn intent_shown(
        &self,
        caller: &Caller,
        i: &Intent,
        known: &mut KnownKinds,
    ) -> Result<IntentWire, KernelError> {
        let mut wire = caller.shown(self.decoded(&i.swarm, "intent", intent_wire(i))?);
        if !caller.extension {
            let mut seen = Vec::new();
            for d in std::mem::take(&mut wire.depends_on) {
                let kind = match known.get(&d.0) {
                    Some(kind) => *kind,
                    None => {
                        let kind = self.store.intent(&d.0)?.map(|x| x.kind);
                        known.insert(d.0, kind);
                        kind
                    }
                };
                // One that is not there any more may have been hidden.
                if kind.is_some_and(|k| caller.sees(k)) {
                    seen.push(d);
                }
            }
            wire.depends_on = seen;
        }
        Ok(wire)
    }
}
