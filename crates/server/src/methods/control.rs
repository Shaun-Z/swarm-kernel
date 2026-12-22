//! `swarm.register`, `policy.commit`, `policy.get`, `session.bind` (SPEC §7.1).

use serde_json::{Map, Value};
use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::ids::{Epoch, ProjectId, SessionId, SwarmId};
use swarm_kernel_core::traits::{PolicyRecord, SessionRecord, SwarmRecord};
use swarm_kernel_proto::envelope::Method;
use swarm_kernel_proto::text::{Digest, Positive, Str, Uint53};
use swarm_kernel_proto::wire::{
    PolicyCommitParams, PolicyCommitResult, PolicyGetParams, PolicyGetResult, PolicyWire,
    SessionBindParams, SessionBindResult, SessionRef, SwarmRegisterParams, SwarmRegisterResult,
};

use super::Outcome;
use crate::caller::Caller;
use crate::service::{Service, Store, invalid, not_found, to_object};

fn random_error(_: swarm_kernel_core::traits::RandomError) -> KernelError {
    KernelError::Internal
}

impl<S: Store> Service<S> {
    pub(crate) fn swarm_register(&mut self, caller: &Caller, p: SwarmRegisterParams) -> Outcome {
        let key = Self::op_key(caller, Method::SwarmRegister, &p.operation_id.0);
        let digest = Self::params_digest(&p)?;
        if let Some(result) = self.replay(&key, &digest)? {
            return Ok((result, Vec::new()));
        }
        let locator = p.locator.as_str();
        let team = p.team_id.0.clone();
        if let Some(existing) = self.store.swarm_by_key(locator, &team)? {
            // An existing swarm outside the caller's scopes is not revealed.
            self.in_scope(caller, &existing.swarm_id)?;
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
        let registration = p
            .registration
            .as_ref()
            .map(swarm_kernel_proto::authority::RegistrationWire::to_core);
        self.store
            .register_swarm(record, registration, caller.principal, op)?;
        self.committed()?;
        Ok((result, Vec::new()))
    }

    pub(crate) fn policy_commit(&mut self, caller: &Caller, p: PolicyCommitParams) -> Outcome {
        let swarm = p.swarm_id.0;
        self.in_scope(caller, &swarm)?;
        let key = Self::op_key(caller, Method::PolicyCommit, &p.operation_id.0);
        let digest = Self::params_digest(&p)?;
        if let Some(result) = self.replay(&key, &digest)? {
            return Ok((result, Vec::new()));
        }
        let next = p
            .policy
            .to_core()
            .map_err(|_| invalid("the policy is not valid"))?;
        // `kernel` Swarms: lineage rules and the Apply plan, committed with the
        // policy (SPEC §14.5, §14.8).
        let lifecycle = self.kernel_policy_commit(&swarm, &next, &p, &Self::who(caller))?;
        let current = self.store.policy(&swarm)?.map_or(0, |r| r.revision);
        if p.expected_revision.get() != current {
            return Err(KernelError::Conflict("expected_revision is not current"));
        }
        let revision = current.checked_add(1).ok_or(KernelError::Internal)?;
        let policy_digest = p.policy.digest().map_err(|_| KernelError::Internal)?;
        let canonical = serde_json::to_vec(
            &serde_json::to_value(&p.policy).map_err(|_| KernelError::Internal)?,
        )
        .map_err(|_| KernelError::Internal)?;
        let result = to_object(&PolicyCommitResult {
            revision: Positive::try_from(revision).map_err(|_| KernelError::Internal)?,
            policy_digest: policy_digest.clone(),
            lineage_revision: lifecycle
                .as_ref()
                .map(|k| Uint53::try_from(k.write.lineage_revision))
                .transpose()
                .map_err(|_| KernelError::Internal)?,
            intents: lifecycle.as_ref().map(|k| k.intents.clone()),
        })?;
        let record = PolicyRecord {
            swarm,
            revision,
            digest: p.digest.as_str().to_owned(),
            policy_digest: policy_digest.as_str().to_owned(),
            policy: canonical,
            committed_at: self.now(),
        };
        // Every committed policy must be readable (SPEC §7.1, Lead ruling #1441): its
        // `policy.get` result, encoded as it will be served, must fit `max_frame`.
        let (_, size) = policy_get_result(record.clone())?;
        if size.saturating_add(super::driver::RESPONSE_OVERHEAD) > self.config.max_frame {
            return Err(invalid(
                "the policy.get result of this policy would exceed max_frame",
            ));
        }
        let op = self.operation(key, digest, &result)?;
        if let Some(kernel) = lifecycle {
            let mut write = kernel.write;
            write.policy = Some(record);
            write.operation = Some(op);
            self.commit_lifecycle_write(write)?;
            let events = self.committed_events(&kernel.deliveries)?;
            return Ok((result, events));
        }
        self.store.commit_policy(record, op)?;
        self.committed()?;
        Ok((result, Vec::new()))
    }

    pub(crate) fn policy_get(&mut self, caller: &Caller, p: PolicyGetParams) -> Outcome {
        let swarm = p.swarm_id.0;
        self.in_scope(caller, &swarm)?;
        let record = self.store.policy(&swarm)?.ok_or_else(not_found)?;
        let revision = record.revision;
        let (result, size) = policy_get_result(record)?;
        // Only possible after max_frame was lowered by configuration (SPEC §7.1):
        // `internal` with an operational note, as `message.get`.
        if size.saturating_add(super::driver::RESPONSE_OVERHEAD) > self.config.max_frame {
            self.notes.push(format!(
                "policy of {swarm} revision {revision} encodes to {size} bytes, above max_frame {}",
                self.config.max_frame
            ));
            return Err(KernelError::Internal);
        }
        Ok((result, Vec::new()))
    }

    pub(crate) fn session_bind(&mut self, caller: &Caller, p: SessionBindParams) -> Outcome {
        let swarm = p.swarm_id.0;
        self.in_scope(caller, &swarm)?;
        let driver = caller.driver_id().ok_or(KernelError::Forbidden)?;
        let key = Self::op_key(caller, Method::SessionBind, &p.operation_id.0);
        let digest = Self::params_digest(&p)?;
        if let Some(result) = self.replay(&key, &digest)? {
            return Ok((result, Vec::new()));
        }
        // `kernel` Swarms bind only by completing a lifecycle intent (SPEC §14.3).
        let authority = self.authority_of(&swarm)?;
        if authority.is_kernel() {
            return self.kernel_session_bind(caller, p, authority, key, digest);
        }
        if p.intent_id.is_some() {
            return Err(invalid("intent_id applies only to kernel Swarms"));
        }
        let member = p.member_id.0.clone();
        let policy = self.policy(&swarm)?.ok_or_else(not_found)?;
        if policy.member(&member).is_none() {
            return Err(not_found());
        }
        let previous = self.store.current_session(&swarm, &member)?;
        // The next epoch follows the latest session, also an ended one (SPEC §15.4).
        let epoch = match self.store.latest_session(&swarm, &member)? {
            None => Epoch::FIRST,
            Some(prev) => prev.epoch.next().ok_or(KernelError::Internal)?,
        };
        let session_id = SessionId::generate(self.random.as_ref()).map_err(random_error)?;
        let reference = |id: SessionId, epoch: Epoch| -> Result<SessionRef, KernelError> {
            Ok(SessionRef {
                session_id: Str(id),
                epoch: Positive::try_from(epoch.get()).map_err(|_| KernelError::Internal)?,
            })
        };
        let result = to_object(&SessionBindResult {
            session: reference(session_id, epoch)?,
            revoked: previous
                .as_ref()
                .map(|prev| reference(prev.session_id, prev.epoch))
                .transpose()?,
        })?;
        let record = SessionRecord {
            session_id,
            swarm,
            member,
            epoch,
            driver,
            binding: serde_json::to_vec(&p.binding).map_err(|_| KernelError::Internal)?,
            ended: None,
        };
        let op = self.operation(key, digest, &result)?;
        self.store.bind_session(record, op)?;
        self.committed()?;
        // The member's queued work is now leasable through this driver.
        self.mark_available_for(driver, &swarm);
        Ok((result, Vec::new()))
    }
}

/// The `policy.get` result for `record` and the length of its encoding.
fn policy_get_result(record: PolicyRecord) -> Result<(Map<String, Value>, usize), KernelError> {
    let result = to_object(&policy_view(record)?)?;
    let size = serde_json::to_vec(&result)
        .map_err(|_| KernelError::Internal)?
        .len();
    Ok((result, size))
}

/// The `policy.get` result for `record`.
pub(super) fn policy_view(record: PolicyRecord) -> Result<PolicyGetResult, KernelError> {
    let corrupt = |_| KernelError::CorruptStore;
    let policy: PolicyWire =
        serde_json::from_slice(&record.policy).map_err(|_| KernelError::CorruptStore)?;
    Ok(PolicyGetResult {
        revision: Positive::try_from(record.revision).map_err(corrupt)?,
        digest: Digest::try_from(record.digest).map_err(|_| KernelError::CorruptStore)?,
        policy_digest: Digest::try_from(record.policy_digest)
            .map_err(|_| KernelError::CorruptStore)?,
        policy,
        committed_at_ms: Uint53::try_from(record.committed_at.0).map_err(corrupt)?,
    })
}
