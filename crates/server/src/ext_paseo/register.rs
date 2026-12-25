//! `paseo.swarm.register` (SPEC §7.1, §15.12): a `native` Swarm, on the natural key of its
//! locator and team.

use swarm_kernel_core::error::{KernelError, Reason};
use swarm_kernel_core::ids::{ProjectId, SwarmId};
use swarm_kernel_core::traits::SwarmRecord;
use swarm_kernel_proto::envelope::Method;
use swarm_kernel_proto::ext_paseo::ExtMethod;
use swarm_kernel_proto::ext_paseo::register::{SwarmRegisterParams, SwarmRegisterResult};
use swarm_kernel_proto::ext_paseo::switch::RegistrationWire;
use swarm_kernel_proto::text::Str;

use crate::caller::Caller;
use crate::methods::Outcome;
use crate::methods::control::random_error;
use crate::service::{Service, Store, not_found, to_object};

impl<S: Store> Service<S> {
    pub(crate) fn swarm_register(&mut self, caller: &Caller, p: SwarmRegisterParams) -> Outcome {
        match self.register_once(caller, &p) {
            // Another connection registered this natural key or the first Swarm of
            // this locator, or committed this operation, after the checks: once
            // more, which answers as they do (the existing registered Swarm, the
            // refusal of a created one, `not_found` outside the scopes, or the
            // replay), never with a bare conflict, or registers the Swarm in that
            // Project (verifier #319, Lead #334 B1, #342).
            Err(KernelError::Conflict(_)) => self.register_once(caller, &p),
            other => other,
        }
    }

    fn register_once(&mut self, caller: &Caller, p: &SwarmRegisterParams) -> Outcome {
        let key = Self::op_key(
            caller,
            Method::Extension(ExtMethod::SwarmRegister),
            &p.operation_id.0,
        );
        let digest = Self::params_digest(p)?;
        if let Some(result) = self.replay(caller, &key, &digest)? {
            return Ok((result, Vec::new()));
        }
        let locator = p.locator.as_str();
        let team = p.team_id.0.clone();
        if let Some(existing) = self.store.swarm_id_by_key(locator, &team)? {
            // An existing swarm outside the caller's scopes is not revealed, and a
            // created one is never answered as registered.
            self.registrable(caller, &existing)?;
            let existing = self.store.swarm(&existing)?.ok_or_else(not_found)?;
            let result = to_object(&SwarmRegisterResult {
                project_id: Str(existing.project_id),
                swarm_id: Str(existing.swarm_id),
                created: false,
            })?;
            // Record the operation so a reuse with other params is a conflict.
            let op = self.operation(key, digest, &result)?;
            self.store.apply(&[], &[], Some(op))?;
            self.committed()?;
            return Ok((result, Vec::new()));
        }
        let project_id = match self.store.project_by_locator(locator)? {
            Some(project) => project,
            None => ProjectId::generate(self.random.as_ref()).map_err(random_error)?,
        };
        let swarm_id = SwarmId::generate(self.random.as_ref()).map_err(random_error)?;
        let result = to_object(&SwarmRegisterResult {
            project_id: Str(project_id),
            swarm_id: Str(swarm_id),
            created: true,
        })?;
        let record = SwarmRecord {
            swarm_id,
            project_id,
            locator: locator.to_owned(),
            team_id: team,
        };
        let op = self.operation(key, digest, &result)?;
        let registration = p.registration.as_ref().map(RegistrationWire::to_core);
        self.store
            .register_swarm(record, registration, caller.principal, op)?;
        self.committed()?;
        Ok((result, Vec::new()))
    }

    /// `paseo.swarm.register` on the natural key of a created Swarm in the caller's
    /// scopes: `conflict` / `not_extension_swarm`,
    /// before the replay and any passphrase. Out of scope it answers as before.
    pub(super) fn register_gate(
        &self,
        caller: &Caller,
        p: &SwarmRegisterParams,
    ) -> Result<(), KernelError> {
        let Some(existing) = self
            .store
            .swarm_id_by_key(p.locator.as_str(), &p.team_id.0)?
        else {
            return Ok(());
        };
        match self.registrable(caller, &existing) {
            Err(KernelError::NotFound) => Ok(()),
            other => other,
        }
    }

    /// Whether `paseo.swarm.register` may answer with the existing Swarm on its natural
    /// key: `not_found` outside the caller's scopes, and for a created Swarm
    /// `conflict` / `not_extension_swarm`. The gate and the method itself both decide
    /// here, so a register that loses the key to a concurrent `swarm.create` gets
    /// the answer the gate would have given (Lead #334 B1).
    pub(crate) fn registrable(
        &self,
        caller: &Caller,
        existing: &SwarmId,
    ) -> Result<(), KernelError> {
        self.in_scope(caller, existing)?;
        if !self.authority_of(existing)?.is_created() {
            return Ok(());
        }
        Err(KernelError::Refused(Reason::NotExtensionSwarm))
    }
}
