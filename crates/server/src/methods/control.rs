//! `swarm.register`, `policy.commit`, `policy.get`, `session.bind` (SPEC §7.1).

use serde_json::{Map, Value};
use swarm_kernel_core::authority::{AuthorityRecord, CreatedRegistration};
use swarm_kernel_core::binding::SessionOwner;
use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::error::Reason;
use swarm_kernel_core::ids::{Epoch, ProjectId, SessionId, SwarmId};
use swarm_kernel_core::lineage::LifecycleWrite;
use swarm_kernel_core::policy::PolicyFormat;
use swarm_kernel_core::traits::{NewSwarm, PrincipalRef};
use swarm_kernel_core::traits::{PolicyRecord, SessionRecord, SwarmRecord};
use swarm_kernel_proto::envelope::Method;
use swarm_kernel_proto::lifecycle::PlanAction;
use swarm_kernel_proto::text::{Digest, Positive, Str, Uint53};
use swarm_kernel_proto::wire::{
    PolicyCommitParams, PolicyCommitResult, PolicyGetParams, PolicyGetResult, PolicyWire,
    SessionBindParams, SessionBindResult, SessionRef, SwarmCreateParams, SwarmCreateResult,
    SwarmRegisterParams, SwarmRegisterResult,
};

use super::intents::PlanRequest;
use super::lifecycle::refused;

use super::Outcome;
use crate::caller::Caller;
use crate::service::{Service, Store, invalid, not_found, to_object};

fn random_error(_: swarm_kernel_core::traits::RandomError) -> KernelError {
    KernelError::Internal
}

impl<S: Store> Service<S> {
    pub(crate) fn swarm_register(&mut self, caller: &Caller, p: SwarmRegisterParams) -> Outcome {
        match self.register_once(caller, &p) {
            // Another connection registered this natural key or committed this
            // operation after the checks: once more, which answers as they do
            // (the existing registered Swarm, the refusal of a created one,
            // `not_found` outside the scopes, or the replay), never with a bare
            // conflict (verifier #319, Lead #334 B1).
            Err(KernelError::Conflict(_)) => self.register_once(caller, &p),
            other => other,
        }
    }

    fn register_once(&mut self, caller: &Caller, p: &SwarmRegisterParams) -> Outcome {
        let key = Self::op_key(caller, Method::SwarmRegister, &p.operation_id.0);
        let digest = Self::params_digest(p)?;
        if let Some(result) = self.replay(&key, &digest)? {
            return Ok((result, Vec::new()));
        }
        let locator = p.locator.as_str();
        let team = p.team_id.0.clone();
        if let Some(existing) = self.store.swarm_by_key(locator, &team)? {
            // An existing swarm outside the caller's scopes is not revealed, and a
            // created one is never answered as registered.
            self.registrable(caller, &existing.swarm_id)?;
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

    /// `swarm.create` (SPEC §15.5): a Swarm with kernel authority from birth, its
    /// policy revision 1 and its plan's `create` intents, in one transaction. The
    /// gate (a pre-creation grant) ran before; the order here is replay, natural
    /// key, policy and plan, then the write, whose store step re-reads the operator.
    pub(crate) fn swarm_create(&mut self, caller: &Caller, p: SwarmCreateParams) -> Outcome {
        let PrincipalRef::Operator(operator) = caller.principal else {
            return Err(KernelError::Forbidden);
        };
        let key = Self::op_key(caller, Method::SwarmCreate, &p.operation_id.0);
        let digest = Self::params_digest(&p)?;
        if let Some(result) = self.replay(&key, &digest)? {
            return Ok((result, Vec::new()));
        }
        // 1. The natural key: never an existing Swarm as success, and one outside
        // the caller's scopes is not revealed.
        let locator = p.registration.locator.as_str();
        let team = p.registration.team_id.0.clone();
        if let Some(existing) = self.store.swarm_by_key(locator, &team)? {
            self.in_scope(caller, &existing.swarm_id)?;
            return Err(KernelError::SwarmExists {
                swarm: existing.swarm_id,
            });
        }
        // 2. The policy, as `policy.commit` validates it on a `kernel` Swarm.
        let next = p
            .policy
            .to_core()
            .map_err(|_| invalid("the policy is not valid"))?;
        if next.format() != PolicyFormat::V2 {
            return Err(invalid("swarm.create takes policy format 2"));
        }
        if next.has_generated_members() {
            return Err(refused(Reason::GeneratedMemberInPolicy));
        }
        // The plan: `create` entries only, each naming its kind (no 0.3 input).
        let plan = p.plan.clone().unwrap_or_default();
        let creates_only = plan.iter().all(|e| {
            e.action == PlanAction::Create && e.binding_kind.is_some() && e.is_well_formed()
        });
        if !creates_only {
            return Err(refused(Reason::PlanInvalid));
        }
        // 3. The Swarm, its authority record and the write.
        let project_id = match self.store.project_by_locator(locator)? {
            Some(project) => project,
            None => ProjectId::generate(self.random.as_ref()).map_err(random_error)?,
        };
        let swarm = SwarmId::generate(self.random.as_ref()).map_err(random_error)?;
        let now = self.now();
        let created = CreatedRegistration {
            title: p.registration.title.as_ref().map(|t| t.as_str().to_owned()),
            placement: p
                .registration
                .placement
                .as_ref()
                .map(|r| r.as_str().to_owned()),
        };
        let mut write = LifecycleWrite::new(swarm, now, 0);
        write.create = Some(Box::new(NewSwarm {
            swarm: SwarmRecord {
                swarm_id: swarm,
                project_id,
                locator: locator.to_owned(),
                team_id: team,
            },
            authority: AuthorityRecord::created(swarm, now, created),
            operator,
            credential_epoch: caller.credential_epoch,
        }));
        // 4. Policy revision 1 and the plan's intents.
        self.apply_plan(
            &mut write,
            None,
            &next,
            PlanRequest {
                plan: Some(&plan),
                publication: None,
                workspace: None,
            },
        )?;
        if write.lineage_revision != 0 {
            return Err(KernelError::Internal);
        }
        let policy_digest = p.policy.digest().map_err(|_| KernelError::Internal)?;
        let canonical = serde_json::to_vec(
            &serde_json::to_value(&p.policy).map_err(|_| KernelError::Internal)?,
        )
        .map_err(|_| KernelError::Internal)?;
        let record = PolicyRecord {
            swarm,
            revision: 1,
            digest: policy_digest.as_str().to_owned(),
            policy_digest: policy_digest.as_str().to_owned(),
            policy: canonical,
            committed_at: now,
        };
        // Every committed policy must be readable (SPEC §7.1, Lead ruling #1441).
        let (_, size) = policy_get_result(record.clone())?;
        if size.saturating_add(super::driver::RESPONSE_OVERHEAD) > self.config.max_frame {
            return Err(invalid(
                "the policy.get result of this policy would exceed max_frame",
            ));
        }
        let result = to_object(&SwarmCreateResult {
            project_id: Str(project_id),
            swarm_id: Str(swarm),
            policy_revision: Positive::try_from(1).map_err(|_| KernelError::Internal)?,
            lineage_revision: Uint53::try_from(0).map_err(|_| KernelError::Internal)?,
            intents: super::intents::member_intents(&write),
        })?;
        write.policy = Some(record);
        write.operation = Some(self.operation(key.clone(), digest, &result)?);
        match self.commit_lifecycle_write(write) {
            Ok(()) => Ok((result, Vec::new())),
            // Another connection committed this operation or a Swarm with this
            // natural key after the checks above (verifier #319): answer as those
            // checks would have, never with a bare conflict.
            Err(KernelError::Conflict(_)) => {
                if let Some(result) = self.replay(&key, &digest)? {
                    return Ok((result, Vec::new()));
                }
                match self
                    .store
                    .swarm_by_key(locator, &p.registration.team_id.0)?
                {
                    Some(existing) => {
                        self.in_scope(caller, &existing.swarm_id)?;
                        Err(KernelError::SwarmExists {
                            swarm: existing.swarm_id,
                        })
                    }
                    None => Err(KernelError::Conflict("the stored state changed")),
                }
            }
            Err(e) => Err(e),
        }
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
            let events = self.committed_events(&kernel.deliveries);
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
            owner: SessionOwner::Driver(driver),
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
