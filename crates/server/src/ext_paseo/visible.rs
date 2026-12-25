//! What a connection without the `ext.paseo` echo is not told (SPEC §15.12 "Without the
//! echo"). The fields are in `swarm_kernel_proto::ext_paseo::visible`; here is who has the
//! echo, and which intents a caller without it does not see. For such a caller a hidden
//! intent is an unknown one, in every method and with the same words.

use std::collections::BTreeMap;

use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::ids::IntentId;
use swarm_kernel_core::lineage::Intent;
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

    /// Whether this caller sees `i`.
    pub(crate) fn sees(&self, i: &Intent) -> bool {
        self.extension || !i.is_extension()
    }
}

/// Whether the caller sees the intents that others depend on, each read once.
pub(crate) type KnownSeen = BTreeMap<IntentId, bool>;

impl<S: Store> Service<S> {
    /// The stored intent that `caller` names. A hidden one is not found.
    pub(crate) fn intent_for(
        &self,
        caller: &Caller,
        id: &IntentId,
    ) -> Result<Option<Intent>, KernelError> {
        Ok(self.store.intent(id)?.filter(|i| caller.sees(i)))
    }

    /// The one place that writes an intent for the wire.
    pub(crate) fn intent_shown(
        &self,
        caller: &Caller,
        i: &Intent,
        known: &mut KnownSeen,
    ) -> Result<IntentWire, KernelError> {
        let mut wire = caller.shown(self.decoded(&i.swarm, "intent", intent_wire(i))?);
        if !caller.extension {
            let mut seen = Vec::new();
            for d in std::mem::take(&mut wire.depends_on) {
                let sees = match known.get(&d.0) {
                    Some(sees) => *sees,
                    None => {
                        // One that is not there any more may have been hidden.
                        let sees = self.store.intent(&d.0)?.is_some_and(|x| caller.sees(&x));
                        known.insert(d.0, sees);
                        sees
                    }
                };
                if sees {
                    seen.push(d);
                }
            }
            wire.depends_on = seen;
        }
        Ok(wire)
    }
}
