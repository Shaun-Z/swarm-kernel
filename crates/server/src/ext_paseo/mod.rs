//! The Paseo migration extension in the service (SPEC §15.12): registration, the switch, the
//! way back (online and offline), the adoption of a `native` Swarm and shadow comparison.
//! The kernel hands every request of an extension method over in [`Service::extension`], and
//! asks the functions here which of its own rules hold for the method.

pub(crate) mod adopt;
pub mod comparison;
pub(crate) mod downgrade;
pub(crate) mod manifest;
pub(crate) mod offline;
pub(crate) mod placement;
pub(crate) mod register;
pub(crate) mod shadow;
pub(crate) mod switch;
pub(crate) mod visible;

use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::ext_paseo::shadow::ShadowStore;
use swarm_kernel_core::ext_paseo::switch::SwitchStore;
use swarm_kernel_core::ids::{SwarmId, WindowId};
use swarm_kernel_core::traits::{MonoMs, WallMs};
use swarm_kernel_proto::ext_paseo::{ExtMethod, ExtParams};

use crate::caller::Caller;
use crate::methods::Outcome;
use crate::service::{Service, Store};

/// What the extension keeps in the store.
pub trait ExtStore: ShadowStore + SwitchStore {}
impl<T: ShadowStore + SwitchStore> ExtStore for T {}

/// What the extension keeps in memory.
#[derive(Clone, Default)]
pub(crate) struct ExtState {
    /// Shadow comparison rate buckets and pending counters (SPEC §13.7).
    shadow: shadow::ShadowState,
    /// The hand-back records whose items are not the ones that were written: they are shown to
    /// nobody. One that does not even read refuses by itself.
    changed_handbacks: std::collections::BTreeSet<swarm_kernel_core::ids::HandbackId>,
}

/// The method admits new work: refused while a switch is open (SPEC §14.2).
pub(crate) fn admits(method: ExtMethod) -> bool {
    method == ExtMethod::PlacementChange
}

/// `conflict` / `not_kernel_authority` unless the Swarm's authority is `kernel` (SPEC §14.2).
pub(crate) fn kernel_only(method: ExtMethod) -> bool {
    method == ExtMethod::PlacementChange
}

/// `conflict` / `not_native` on a `kernel` Swarm: no contrary Observer facts can enter there
/// (SPEC §14.12, Lead ruling #1661), so opening a window and both submissions refuse,
/// whatever the window's state. Closing or discarding an old window stays allowed: it adds
/// nothing.
pub(crate) fn native_only(method: ExtMethod) -> bool {
    matches!(
        method,
        ExtMethod::ShadowWindowOpen | ExtMethod::ShadowSubmit | ExtMethod::ShadowGap
    )
}

/// The request ends sessions, so it finds them in the tables (SPEC §15.11).
pub(crate) fn ends_sessions(params: &ExtParams) -> bool {
    matches!(params, ExtParams::SwarmModeCommit(_))
}

/// The request is recorded under its `operation_id`. A consumed hand-back record keeps its
/// `consumer_operation_id` itself.
pub(crate) fn takes_operation_id(params: &ExtParams) -> bool {
    params.operation().is_some() && !matches!(params, ExtParams::SwarmHandbackConsume(_))
}

impl<S: Store> Service<S> {
    /// What the extension does at a tick.
    pub(crate) fn ext_tick(&mut self, now: WallMs, mono: MonoMs) {
        self.shadow_tick(now, mono);
    }

    /// The check of the extension's rows when the ledger opens.
    pub(crate) fn check_ext_ledger(&mut self) -> Result<(), KernelError> {
        self.check_manifests();
        self.check_handbacks()
    }

    /// The Swarm of a comparison window; `None` when there is no such window.
    pub(crate) fn swarm_of_window(&self, id: &WindowId) -> Result<Option<SwarmId>, KernelError> {
        Ok(self.store.shadow_window(id)?.map(|w| w.swarm))
    }

    /// The gate of a request that names no Swarm by its ID. A registration names it by the
    /// natural key; the steps of a switch name it through the transition, and check it.
    pub(crate) fn unnamed_gate(
        &self,
        caller: &Caller,
        params: &ExtParams,
    ) -> Result<(), KernelError> {
        match params {
            ExtParams::SwarmRegister(p) => self.register_gate(caller, p),
            _ => Ok(()),
        }
    }

    pub(crate) fn extension(&mut self, caller: &Caller, params: ExtParams) -> Outcome {
        match params {
            ExtParams::SwarmRegister(p) => self.swarm_register(caller, p),
            ExtParams::ShadowWindowOpen(p) => self.shadow_window_open(caller, p),
            ExtParams::ShadowWindowClose(p) => self.shadow_window_close(caller, p),
            ExtParams::ShadowWindowDiscard(p) => self.shadow_window_discard(caller, p),
            ExtParams::ShadowSubmit(p) => self.shadow_submit(caller, p),
            ExtParams::ShadowGap(p) => self.shadow_gap(caller, p),
            ExtParams::ShadowReport(p) => self.shadow_report(caller, p),
            ExtParams::ShadowWindows(p) => self.shadow_windows(caller, p),
            ExtParams::ShadowStages(p) => self.shadow_stages(caller, p),
            ExtParams::SwarmModeGet(p) => self.swarm_mode_get(caller, p),
            ExtParams::PlacementChange(p) => self.placement_change(caller, *p),
            ExtParams::SwarmModeBegin(p) => self.swarm_mode_begin(caller, *p),
            ExtParams::SwarmModeSettle(p) => self.swarm_mode_settle(caller, p),
            ExtParams::SwarmModeCommit(p) => self.swarm_mode_commit(caller, p),
            ExtParams::SwarmModeAbort(p) => self.swarm_mode_abort(caller, p),
            ExtParams::SwarmHandbackGet(p) => self.swarm_handback_get(caller, p),
            ExtParams::SwarmHandbackConsume(p) => self.swarm_handback_consume(caller, p),
            ExtParams::SwarmModeManifest(p) => self.swarm_mode_manifest(caller, p),
        }
    }
}
