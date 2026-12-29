//! The online switch (SPEC §14.9): `paseo.swarm.mode.begin`, `paseo.swarm.mode.settle`,
//! `paseo.swarm.mode.abort` and `paseo.swarm.mode.commit` toward `kernel`. Every step is one
//! store transaction, idempotent per `operation_id`. Only the operator that began a
//! transition may settle, commit or abort it; begin is gated (§12.4), and its grant
//! binds the canonical params the commit later relies on.
//!
//! `to: native` (the drain, the frozen manifest and the hand-back record) lives in
//! `downgrade.rs`.

use std::collections::{BTreeMap, BTreeSet};
use swarm_kernel_core::binding::SessionOwner;

use crate::approval::Everybody;
use crate::members::lineage_grants;
use swarm_kernel_core::authority::{Authority, AuthorityRecord, PlacementOrigin};
use swarm_kernel_core::authz::effective_grants;
use swarm_kernel_core::delivery::DeliveryState;
use swarm_kernel_core::error::{KernelError, Reason};
use swarm_kernel_core::ext_paseo::switch::{
    HandedBack, ModeChange, OwnCounter, Revisions, SettlementRecord, SwitchCommit, SwitchStep,
    SwitchWrite, TransitionDetail, TransitionPhase, TransitionRecord,
};
use swarm_kernel_core::ids::{
    DriverId, Epoch, MemberId, OperatorId, RoleId, SessionId, SwarmId, TransitionId,
};
use swarm_kernel_core::lineage::{
    Effective, IntentState, LifecycleWrite, LineageEntry, LineageMember, LineageState,
    MAX_EFFECTIVE, MAX_LINEAGE, MAX_LINEAGE_DEPTH, MAX_LINEAGE_GRANTS_BYTES, PlacementWrite,
    SettlementReason, TerminationReason,
};
use swarm_kernel_core::policy::{Grant, Policy};
use swarm_kernel_core::traits::{
    PolicyRecord, PrincipalRef, SessionRecord, StoreError, WallMs, policy_digest,
};
use swarm_kernel_proto::authority::{AuthorityRecordWire, DriverRow};
use swarm_kernel_proto::envelope::Method;
use swarm_kernel_proto::ext_paseo::ExtMethod;
use swarm_kernel_proto::ext_paseo::switch::{
    CommitBindingWire, CommitSessionWire, HandbackRefWire, PhaseWire, SettledCount, SettledKind,
    SwarmModeAbortParams, SwarmModeAbortResult, SwarmModeBeginParams, SwarmModeBeginResult,
    SwarmModeCommitParams, SwarmModeCommitResult, SwarmModeGetParams, SwarmModeGetResult,
    SwarmModeSettleParams, SwarmModeSettleResult, TransitionView, manifest_digest,
};
use swarm_kernel_proto::text::{Digest, Str, Uint53};
use swarm_kernel_proto::wire::{DriverBinding, MemberWire, PolicyWire};

use crate::caller::Caller;
use crate::damage::{Unreadable, unreadable};
use crate::ext_paseo::downgrade::{OPEN_DELIVERY, ended_by_switch};
use crate::methods::Outcome;
use crate::methods::intents::{Freed, settle, upsert};
use crate::methods::lifecycle::session_wire;
use crate::service::{Service, Store, audit, invalid, not_found, to_object};

/// The most settlement rows one transition may hold (SPEC §14.9; `busy` beyond).
pub(crate) const MAX_SETTLEMENTS: usize = 16_384;

/// What is open in a Swarm at one moment. Agents and drivers change it all the time, so an
/// approval is not bound to it: a switch ends whatever is open at the call (SPEC §12.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenNow {
    pub messages: usize,
    pub intents: usize,
    pub proposals: usize,
    /// Live generated members.
    pub generated: usize,
    pub sessions: usize,
}

/// A generated member of the native path as the commit toward `kernel` takes it over.
#[derive(Clone, Debug)]
pub struct Imported {
    pub member: LineageMember,
    /// What it and everybody above it hold; `None` stands for the default rules.
    pub grants: Option<Vec<Grant>>,
    /// The latest generation of an earlier `kernel` period under this ID.
    pub before: Option<LineageMember>,
}

fn refused(reason: Reason) -> KernelError {
    KernelError::Refused(reason)
}

fn uint(value: u64) -> Result<Uint53, KernelError> {
    Uint53::try_from(value).map_err(|_| KernelError::Internal)
}

/// The depth of every member with a parent in `policy`: 1 + the parent's depth,
/// configured members 0 (SPEC §14.4). `None` for a parent cycle or a missing parent,
/// which the policy schema never allows.
pub(crate) fn import_depths(policy: &PolicyWire) -> Option<BTreeMap<MemberId, u32>> {
    let parents: BTreeMap<&MemberId, Option<&MemberId>> = policy
        .members
        .iter()
        .map(|m| (&m.member_id.0, m.parent_member_id.as_ref().map(|p| &p.0)))
        .collect();
    let mut out = BTreeMap::new();
    for (id, parent) in &parents {
        if parent.is_none() {
            continue;
        }
        let mut depth = 0u32;
        let mut current = *id;
        let mut seen = BTreeSet::new();
        while let Some(Some(parent)) = parents.get(current) {
            if !seen.insert(current) {
                return None;
            }
            depth = depth.checked_add(1)?;
            current = *parent;
        }
        parents.get(current)?;
        out.insert((*id).clone(), depth);
    }
    Some(out)
}

/// A `(kind, handle)` is the current binding of at most one session per (Swarm, owner)
/// (SPEC §15.4 `binding_in_use`, §15.12, Lead #150), so the commit may not repeat one for
/// the same Driver. Every earlier session ends with the commit.
fn check_commit_bindings(
    bound: &BTreeMap<&MemberId, &CommitBindingWire>,
) -> Result<(), KernelError> {
    let mut seen: Vec<(DriverId, &DriverBinding)> = Vec::with_capacity(bound.len());
    for b in bound.values() {
        let key = (b.driver_id.0, &b.binding);
        if seen.contains(&key) {
            return Err(refused(Reason::BindingInUse));
        }
        seen.push(key);
    }
    Ok(())
}

impl<S: Store> Service<S> {
    pub(crate) fn swarm_mode_get(&mut self, caller: &Caller, p: SwarmModeGetParams) -> Outcome {
        let swarm = p.swarm_id.0;
        self.in_scope(caller, &swarm)?;
        Ok((to_object(&self.mode_view(&swarm)?)?, Vec::new()))
    }

    /// The `paseo.swarm.mode.get` result of `swarm`, for the caller to authorize.
    pub(crate) fn mode_view(&self, swarm: &SwarmId) -> Result<SwarmModeGetResult, KernelError> {
        let record = self.authority_of(swarm)?;
        let policy_revision = self.store.policy(swarm)?.map_or(0, |r| r.revision);
        let last_transition = self
            .store
            .last_transition(swarm)?
            .map(|t| self.decoded(swarm, "transition", TransitionView::from_core(&t)))
            .transpose()?;
        let last_handback = self.last_handback(swarm, &record)?;
        let handback_damaged = record.is_managed_native() && last_handback.is_none();
        let last_origin_seq = if handback_damaged {
            self.number_handed_back(swarm, &record)?
        } else {
            None
        };
        let drivers = self.driver_rows_if_sound(&record)?;
        // A host that finishes a hand-back needs the rest of the answer and not this number.
        let message_counter = self.record_apart(swarm, "message counter", |s| {
            Ok(s.store.message_counter(swarm, &s.config.node_id)?)
        })?;
        Ok(SwarmModeGetResult {
            record: self.decoded(swarm, "authority", AuthorityRecordWire::from_core(&record))?,
            policy_revision: uint(policy_revision)?,
            lineage_revision: uint(record.lineage_revision)?,
            last_transition,
            last_handback,
            handback_damaged,
            last_origin_seq,
            message_counter_damaged: message_counter.is_none(),
            message_counter: message_counter.map(uint).transpose()?,
            drivers_damaged: drivers.is_none(),
            drivers,
        })
    }

    /// The `last_origin_seq` of the hand-back that made a managed `native` Swarm `native`,
    /// when its record is lost: only when what the store kept beside it proves the number
    /// (SPEC §14.2).
    fn number_handed_back(
        &self,
        swarm: &SwarmId,
        record: &AuthorityRecord,
    ) -> Result<Option<Uint53>, KernelError> {
        let left = match self.store.handed_back(swarm) {
            Ok(left) => left,
            Err(StoreError::Corrupt(_)) => None,
            Err(e) => return Err(e.into()),
        };
        let own = |h: &HandedBack| {
            h.mode_revision == record.ext.mode_revision && h.node == self.config.node_id
        };
        let Some(left) = left.filter(own) else {
            return Ok(None);
        };
        // The damaged record can still say that it is the one of this revision. Then it has
        // to be the same one.
        for id in self.store.handbacks_of(swarm)? {
            if id == left.handback_id {
                continue;
            }
            match self.handback_place(swarm, &id) {
                Ok(Some((revisions, _)))
                    if revisions.mode_revision.after.get() == left.mode_revision =>
                {
                    return Ok(None);
                }
                Ok(_) | Err(KernelError::CorruptStore(_)) => {}
                // Nobody knows what this one says, so the number is not certain.
                Err(e) => return Err(e),
            }
        }
        uint(left.last_origin_seq).map(Some)
    }

    /// The hand-back record that made a managed `native` Swarm `native`: the one whose
    /// `mode_revision` after is the Swarm's, online or offline, whatever the wall clock
    /// did. A managed `native` Swarm has one, so `None` for it says that the record is lost or
    /// cannot be read. Another damaged record beside it changes nothing.
    fn last_handback(
        &self,
        swarm: &SwarmId,
        record: &AuthorityRecord,
    ) -> Result<Option<HandbackRefWire>, KernelError> {
        if !record.is_managed_native() {
            return Ok(None);
        }
        for id in self.store.handbacks_of(swarm)? {
            if self.ext.changed_handbacks.contains(&id) {
                continue;
            }
            let read = self.handback_place(swarm, &id).and_then(|found| {
                let Some((revisions, meta)) = found else {
                    return Ok(None);
                };
                if revisions.mode_revision.after.get() != record.ext.mode_revision {
                    return Ok(None);
                }
                let digest = Digest::try_from(meta.digest);
                self.decoded(swarm, "handback", digest).map(Some)
            });
            match read {
                Ok(Some(digest)) => {
                    return Ok(Some(HandbackRefWire {
                        handback_id: Str(id),
                        handback_digest: digest,
                    }));
                }
                Ok(None) | Err(KernelError::CorruptStore(_)) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(None)
    }

    /// The stored policy, when it is the one of its digest. A changed one would read as a client
    /// that computed another digest, or decide who comes under the kernel.
    fn whole_policy(&self, r: &PolicyRecord) -> Result<PolicyWire, KernelError> {
        if policy_digest(&r.policy) != r.policy_digest {
            return Err(self.damaged(&r.swarm, "policy"));
        }
        self.decoded(&r.swarm, "policy", serde_json::from_slice(&r.policy))
    }

    /// The transition `id` and its detail, for the operator that began it: unknown or
    /// out of scope is `not_found`; another operator gets `forbidden`.
    fn own_transition(
        &self,
        caller: &Caller,
        id: &TransitionId,
    ) -> Result<TransitionDetail, KernelError> {
        let detail = self.store.transition_detail(id)?.ok_or_else(not_found)?;
        self.in_scope(caller, &detail.swarm)?;
        if caller.operator_id() != Some(detail.principal) {
            return Err(KernelError::Forbidden);
        }
        Ok(detail)
    }

    /// The driver rows of a Swarm, or `None` when one of them is damaged. Nothing decides with
    /// them who may send, so that marks no Swarm, and a host still gets the rest of the record.
    fn driver_rows_if_sound(
        &self,
        record: &AuthorityRecord,
    ) -> Result<Option<Vec<DriverRow>>, KernelError> {
        self.record_apart(&record.swarm, "attachment", |s| s.driver_rows(record))
    }

    /// Under `kernel` an attach needs the rows and marks the Swarm for a damaged one, so the
    /// switch is refused while the Swarm is still `native`.
    fn check_driver_rows(&self, record: &AuthorityRecord) -> Result<(), KernelError> {
        let rows = self.driver_rows_if_sound(record)?;
        rows.map(drop).ok_or_else(|| self.already_met())
    }

    /// The checks of `begin` that SPEC §14.9 lists, for `operator approve` before it asks for the
    /// passphrase. The call makes them after the grant is consumed.
    pub fn check_begin(
        &self,
        operator: &OperatorId,
        p: &SwarmModeBeginParams,
    ) -> Result<(), KernelError> {
        // The call refuses this one before the gate.
        if self.authority_of(&p.swarm_id.0)?.is_created() {
            return Err(refused(Reason::NotExtensionSwarm));
        }
        let (record, _, policy) = self.check_expected(p)?;
        match p.to.0 {
            Authority::Native => self.open_rows_of(&p.swarm_id.0).map(drop),
            Authority::Kernel => self.check_kernel_begin(operator, p, &record, policy),
        }
    }

    /// What both directions compare first. Returns the record, the revisions and the policy
    /// that the switch starts from.
    #[allow(clippy::type_complexity)]
    fn check_expected(
        &self,
        p: &SwarmModeBeginParams,
    ) -> Result<(AuthorityRecord, Revisions, Option<PolicyRecord>), KernelError> {
        let swarm = p.swarm_id.0;
        let record = self.authority_of(&swarm)?;
        // 1. One open transition per Swarm.
        if record.open_phase().is_some() {
            return Err(refused(Reason::TransitionInProgress));
        }
        // 2. Every expected revision.
        let policy_record = self.store.policy(&swarm)?;
        let revisions = Revisions {
            mode: record.ext.mode_revision,
            policy: policy_record.as_ref().map_or(0, |r| r.revision),
            lineage: record.lineage_revision,
            placement: record.placement_revision,
        };
        let expected = Revisions {
            mode: p.expected_mode_revision.get(),
            policy: p.expected_policy_revision.get(),
            // Named only toward `kernel`: members and drivers change them while the Swarm is
            // `kernel`, and an approval must not end with the next spawn, attach or Restore.
            lineage: p
                .expected_lineage_revision
                .map_or(revisions.lineage, |r| r.get()),
            placement: p
                .expected_placement_revision
                .map_or(revisions.placement, |r| r.get()),
        };
        let epoch = p
            .expected_driver_epoch
            .map_or(record.driver_epoch, |e| e.get());
        if expected != revisions || epoch != record.driver_epoch {
            return Err(refused(Reason::RevisionMismatch));
        }
        // 3. The direction.
        if p.to.0 == record.authority {
            return Err(refused(Reason::AlreadyInMode));
        }
        Ok((record, revisions, policy_record))
    }

    /// The checks of `begin` toward `kernel` against the ledger.
    fn check_kernel_begin(
        &self,
        operator: &OperatorId,
        p: &SwarmModeBeginParams,
        record: &AuthorityRecord,
        policy_record: Option<PolicyRecord>,
    ) -> Result<(), KernelError> {
        let swarm = p.swarm_id.0;
        let k = p
            .kernel_fields()
            .ok_or_else(|| invalid("the to: kernel fields are required"))?;
        // Asked now, so that the host does not stop its Driver for a commit that refuses.
        self.store.may_leave_native(&swarm)?;
        self.check_driver_rows(record)?;
        // 4. The Drivers that may own imported sessions.
        for d in k.drivers {
            self.check_switch_driver(operator, &d.0)?;
        }
        // 5. The import, against the committed policy.
        let Some(policy_record) = policy_record else {
            // No policy: no resulting policy can match.
            return Err(refused(Reason::DigestDiffers));
        };
        let policy = self.whole_policy(&policy_record)?;
        let generated: BTreeSet<&MemberId> = policy
            .members
            .iter()
            .filter(|m| m.parent_member_id.is_some())
            .map(|m| &m.member_id.0)
            .collect();
        let import: BTreeSet<&MemberId> = k.import.iter().map(|m| &m.0).collect();
        if generated != import {
            return Err(refused(Reason::ImportMismatch));
        }
        self.have_records(&swarm, &policy)?;
        if !k.parentless_generated.is_empty() {
            return Err(refused(Reason::ParentlessMember));
        }
        let depths = import_depths(&policy).ok_or_else(|| self.damaged(&swarm, "policy"))?;
        if depths.values().any(|d| *d > MAX_LINEAGE_DEPTH) {
            return Err(refused(Reason::DepthExceeded));
        }
        // Every imported member's grants fit the lineage cap (Lead ruling #1438).
        for m in policy
            .members
            .iter()
            .filter(|m| import.contains(&m.member_id.0))
        {
            let bytes = self
                .decoded(&swarm, "policy", role_grants_json(&policy, &m.role_id.0))?
                .map_or(0, |g| g.len());
            if bytes > MAX_LINEAGE_GRANTS_BYTES {
                return Err(KernelError::InvalidParams(format!(
                    "imported member {} grants exceed {MAX_LINEAGE_GRANTS_BYTES} bytes",
                    m.member_id.0
                )));
            }
        }
        let mut resulting = policy.clone();
        resulting.members.retain(|m| m.parent_member_id.is_none());
        // The §14.4 caps on the membership the commit would create: every earlier
        // generation is retired, so the imports are the only live lineage members.
        if import.len() > MAX_LINEAGE
            || resulting.members.len().saturating_add(import.len()) > MAX_EFFECTIVE
        {
            return Err(self.busy());
        }
        // No exempt-intent gate here or at the commit: every open intent is of an
        // earlier kernel period, and the commit ends it (Lead ruling #2594).
        let resulting_digest = resulting.digest().map_err(|_| KernelError::Internal)?;
        if &resulting_digest != k.resulting_policy_digest {
            return Err(refused(Reason::DigestDiffers));
        }
        Ok(())
    }

    /// What is open in `swarm` now and ends with a switch.
    pub fn open_now(&self, swarm: &SwarmId) -> Result<OpenNow, KernelError> {
        Ok(OpenNow {
            messages: self.store.deliveries_in(swarm, &OPEN_DELIVERY)?.len(),
            intents: self.store.open_intents(swarm)?.len(),
            proposals: self.store.pending_proposals(swarm)?.len(),
            generated: self.store.live_lineage(swarm)?.len(),
            sessions: self.store.count_open_sessions(swarm)?,
        })
    }

    /// `paseo.swarm.mode.begin` (SPEC §14.9; gated, the grant is consumed before this runs).
    pub(crate) fn swarm_mode_begin(&mut self, caller: &Caller, p: SwarmModeBeginParams) -> Outcome {
        let swarm = p.swarm_id.0;
        self.in_scope(caller, &swarm)?;
        let operator = caller.operator_id().ok_or(KernelError::Forbidden)?;
        let key = Self::op_key(
            caller,
            Method::Extension(ExtMethod::SwarmModeBegin),
            &p.operation_id.0,
        );
        let digest = Self::params_digest(&p)?;
        if let Some(result) = self.replay(caller, &key, &digest)? {
            return Ok((result, Vec::new()));
        }
        let (record, revisions, policy) = self.check_expected(&p)?;
        if p.to.0 == Authority::Native {
            return self.begin_native(&p, &record, revisions, operator, key, digest);
        }
        self.check_kernel_begin(&operator, &p, &record, policy)?;
        let k = p
            .kernel_fields()
            .ok_or_else(|| invalid("the to: kernel fields are required"))?;
        // Commit the open transition.
        let transition_id =
            TransitionId::generate(self.random.as_ref()).map_err(|_| KernelError::Internal)?;
        let now = self.wall_now();
        let deadline = now
            .0
            .checked_add(p.drain_timeout_ms.get())
            .ok_or(KernelError::Internal)?;
        let auth = self.auth;
        let begin_params = swarm_kernel_proto::canonical::to_vec(
            &serde_json::to_value(&p).map_err(|_| KernelError::Internal)?,
        )
        .map_err(|_| KernelError::Internal)?;
        let detail = TransitionDetail {
            swarm,
            record: TransitionRecord {
                transition_id,
                operation_id: p.operation_id.0.clone(),
                from: record.authority,
                to: p.to.0,
                phase: TransitionPhase::FencingIn,
                started_at: now,
                drain_deadline: WallMs(deadline),
                committed_at: None,
                auth_method: auth.map(|a| a.method),
            },
            principal: operator,
            grant: auth.and_then(|a| a.grant),
            begin_params,
            revisions,
            policy_digest: None,
            closed_at: None,
            abort_reason: None,
        };
        let result = to_object(&SwarmModeBeginResult {
            transition_id: Str(transition_id),
            phase: PhaseWire::FencingIn,
            drain_deadline_ms: uint(deadline)?,
            manifest_digest: k.manifest_digest.clone(),
            manifest_count: uint(k.manifest_count)?,
            driver_epoch: uint(record.driver_epoch)?,
        })?;
        let confirmed: Vec<&str> = k
            .confirmed_differences
            .iter()
            .map(|c| c.0.as_str())
            .collect();
        let event = audit(
            "swarm.mode.begin",
            format!(
                "transition {transition_id} to {} by {operator} auth_method {} grant {} \
                 mode_revision {} policy_revision {} lineage_revision {} placement_revision {} \
                 driver_epoch {} manifest {} count {} import {} confirmed [{}] \
                 last_native_seq {} control_revision {} worker {} closed_at {} quiesced {}",
                p.to.0,
                auth.map_or("-", |a| a.method.as_str()),
                auth.and_then(|a| a.grant)
                    .map_or_else(|| "-".to_owned(), |g| g.to_string()),
                revisions.mode,
                revisions.policy,
                revisions.lineage,
                revisions.placement,
                record.driver_epoch,
                k.manifest_digest.as_str(),
                k.manifest_count,
                k.import.len(),
                confirmed.join(","),
                k.last_native_seq,
                p.host.control_revision.get(),
                p.host.worker_ref.as_str(),
                p.host.barrier.closed_at_ms.get(),
                p.host.barrier.workers_quiesced,
            ),
        );
        let op = self.operation(key, digest, &result)?;
        self.store.switch(SwitchWrite {
            swarm,
            at: now,
            step: SwitchStep::Begin {
                detail: Box::new(detail),
                expected_driver_epoch: record.driver_epoch,
                manifest: Vec::new(),
                lifecycle: None,
            },
            audit: vec![event],
            operation: Some(op),
        })?;
        self.committed()?;
        Ok((result, Vec::new()))
    }

    /// `paseo.swarm.mode.settle` (SPEC §14.9; `fencing_in` only): records the host's
    /// settlement of old-path items, idempotent per (transition, `item_ref`).
    pub(crate) fn swarm_mode_settle(
        &mut self,
        caller: &Caller,
        p: SwarmModeSettleParams,
    ) -> Outcome {
        let detail = self.own_transition(caller, &p.transition_id.0)?;
        let key = Self::op_key(
            caller,
            Method::Extension(ExtMethod::SwarmModeSettle),
            &p.operation_id.0,
        );
        let digest = Self::params_digest(&p)?;
        if let Some(result) = self.replay(caller, &key, &digest)? {
            return Ok((result, Vec::new()));
        }
        match detail.record.phase {
            TransitionPhase::FencingIn => {}
            TransitionPhase::DrainingOut => {
                return Err(invalid(
                    "paseo.swarm.mode.settle applies to fencing_in only",
                ));
            }
            TransitionPhase::Committed | TransitionPhase::Aborted => {
                return Err(refused(Reason::TransitionClosed));
            }
        }
        let now = self.wall_now();
        let stored: BTreeMap<String, SettlementRecord> = self
            .store
            .settlements(&p.transition_id.0)?
            .into_iter()
            .map(|r| (r.item_ref.clone(), r))
            .collect();
        let mut fresh: BTreeMap<String, SettlementRecord> = BTreeMap::new();
        let mut duplicates = 0u64;
        for item in &p.items {
            let row = SettlementRecord {
                item_ref: item.item_ref.as_str().to_owned(),
                kind: item.kind.0,
                disposition: item.disposition.0,
                recorded_at: now,
            };
            let same =
                |r: &SettlementRecord| r.kind == row.kind && r.disposition == row.disposition;
            match stored
                .get(&row.item_ref)
                .or_else(|| fresh.get(&row.item_ref))
            {
                Some(r) if same(r) => duplicates = duplicates.saturating_add(1),
                Some(_) => return Err(refused(Reason::OperationConflict)),
                None => {
                    fresh.insert(row.item_ref.clone(), row);
                }
            }
        }
        let total = stored.len().saturating_add(fresh.len());
        if total > MAX_SETTLEMENTS {
            return Err(self.busy());
        }
        let recorded = u64::try_from(fresh.len()).map_err(|_| KernelError::Internal)?;
        let result = to_object(&SwarmModeSettleResult {
            recorded: uint(recorded)?,
            duplicates: uint(duplicates)?,
            total: uint(u64::try_from(total).map_err(|_| KernelError::Internal)?)?,
        })?;
        let event = audit(
            "swarm.mode.settle",
            format!(
                "transition {} recorded {recorded} duplicates {duplicates} total {total}",
                p.transition_id.0
            ),
        );
        let op = self.operation(key, digest, &result)?;
        self.store.switch(SwitchWrite {
            swarm: detail.swarm,
            at: now,
            step: SwitchStep::Settle {
                transition: p.transition_id.0,
                items: fresh.into_values().collect(),
            },
            audit: vec![event],
            operation: Some(op),
        })?;
        self.committed()?;
        Ok((result, Vec::new()))
    }

    /// `paseo.swarm.mode.abort` (SPEC §14.9): closes an open transition without changing
    /// authority.
    pub(crate) fn swarm_mode_abort(&mut self, caller: &Caller, p: SwarmModeAbortParams) -> Outcome {
        let detail = self.own_transition(caller, &p.transition_id.0)?;
        let key = Self::op_key(
            caller,
            Method::Extension(ExtMethod::SwarmModeAbort),
            &p.operation_id.0,
        );
        let digest = Self::params_digest(&p)?;
        if let Some(result) = self.replay(caller, &key, &digest)? {
            return Ok((result, Vec::new()));
        }
        if !detail.record.phase.is_open() {
            return Err(refused(Reason::TransitionClosed));
        }
        let record = self.authority_of(&detail.swarm)?;
        let now = self.wall_now();
        let result = to_object(&SwarmModeAbortResult {
            mode_revision: uint(record.ext.mode_revision)?,
        })?;
        let event = audit(
            "swarm.mode.abort",
            format!(
                "transition {} phase {} by {} reason_bytes {}",
                p.transition_id.0,
                detail.record.phase,
                Self::who(caller),
                p.reason.as_str().len()
            ),
        );
        let op = self.operation(key, digest, &result)?;
        self.store.switch(SwitchWrite {
            swarm: detail.swarm,
            at: now,
            step: SwitchStep::Abort {
                transition: p.transition_id.0,
                reason: p.reason.as_str().to_owned(),
            },
            audit: vec![event],
            operation: Some(op),
        })?;
        // What was issued during the drain can be leased now, and not when its hint came.
        let freed = Freed {
            any: true,
            kernel: true,
        };
        self.mark_lifecycle_available(detail.swarm, freed);
        self.committed()?;
        Ok((result, Vec::new()))
    }
}

// ---------------------------------------------------------------- commit to kernel

/// Canonical JSON of an imported member's grants: its Role's grants, or `None` when
/// the Role omits them (the default rules, SPEC §14.9). Default rules are never
/// expanded into a list, so authorization answers stay as they were under the policy.
fn role_grants_json(policy: &PolicyWire, role: &RoleId) -> Result<Option<Vec<u8>>, Unreadable> {
    let Some(grants) = policy
        .roles
        .iter()
        .find(|r| r.role_id.0 == *role)
        .ok_or(Unreadable)?
        .grants
        .as_ref()
    else {
        return Ok(None);
    };
    let value = serde_json::to_value(grants).map_err(unreadable)?;
    swarm_kernel_proto::canonical::to_vec(&value)
        .map(Some)
        .map_err(unreadable)
}

impl<S: Store> Service<S> {
    /// `paseo.swarm.mode.commit` (SPEC §14.9). Toward `kernel`: the recorded settlement
    /// must match the begin manifest; then one transaction commits the policy
    /// without the imported members, retires every earlier lineage generation
    /// (`switch_retired`), ends every open intent of an earlier kernel period
    /// (`switch_abandoned`), imports the members as new generations, binds the given
    /// sessions, sets the placement, raises `mode_revision` and `driver_epoch`, closes
    /// any open shadow window and closes the transition.
    pub(crate) fn swarm_mode_commit(
        &mut self,
        caller: &Caller,
        p: SwarmModeCommitParams,
    ) -> Outcome {
        self.once_more(|s| s.mode_commit_once(caller, &p))
    }

    fn mode_commit_once(&mut self, caller: &Caller, p: &SwarmModeCommitParams) -> Outcome {
        let detail = self.own_transition(caller, &p.transition_id.0)?;
        let key = Self::op_key(
            caller,
            Method::Extension(ExtMethod::SwarmModeCommit),
            &p.operation_id.0,
        );
        let digest = Self::params_digest(p)?;
        if let Some(result) = self.replay(caller, &key, &digest)? {
            return Ok((result, Vec::new()));
        }
        if !detail.record.phase.is_open() {
            return Err(refused(Reason::TransitionClosed));
        }
        if detail.record.to == Authority::Native {
            return self.commit_native(caller, p, detail, key, digest);
        }
        let swarm = detail.swarm;
        let record = self.authority_of(&swarm)?;
        let policy_record = self
            .store
            .policy(&swarm)?
            .ok_or_else(|| self.missing("policy"))?;
        let current = Revisions {
            mode: record.ext.mode_revision,
            policy: policy_record.revision,
            lineage: record.lineage_revision,
            placement: record.placement_revision,
        };
        // 1. Nothing changed since begin (the transition stays open otherwise).
        if current != detail.revisions {
            return Err(refused(Reason::RevisionMismatch));
        }
        let begin: SwarmModeBeginParams = self.decoded(
            &swarm,
            "transition",
            serde_json::from_slice(&detail.begin_params),
        )?;
        // One without `last_native_seq` is damaged too: the kernel's own counter could repeat a
        // number of the host.
        let k = begin
            .kernel_fields()
            .ok_or_else(|| self.damaged(&swarm, "transition"))?;
        // 2. The settlement matches the manifest the human approved.
        let rows = self.store.settlements(&p.transition_id.0)?;
        let count = u64::try_from(rows.len()).map_err(|_| KernelError::Internal)?;
        if count != k.manifest_count
            || manifest_digest(rows.iter().map(|r| (r.item_ref.as_str(), r.kind)))
                .map_err(|_| KernelError::Internal)?
                != *k.manifest_digest
        {
            return Err(refused(Reason::SettlementIncomplete));
        }
        // 3. The resulting policy, recomputed.
        let policy = self.whole_policy(&policy_record)?;
        let mut resulting = policy.clone();
        resulting.members.retain(|m| m.parent_member_id.is_none());
        let resulting_digest = resulting.digest().map_err(|_| KernelError::Internal)?;
        if resulting_digest != *k.resulting_policy_digest {
            return Err(refused(Reason::DigestDiffers));
        }
        let imported: BTreeMap<&MemberId, &MemberWire> = policy
            .members
            .iter()
            .filter(|m| m.parent_member_id.is_some())
            .map(|m| (&m.member_id.0, m))
            .collect();
        // 4. Bindings: kept configured members and imported members only.
        let bindings = p.bindings.as_deref().unwrap_or_default();
        let mut bound: BTreeMap<&MemberId, &CommitBindingWire> = BTreeMap::new();
        for b in bindings {
            let id = &b.member_id.0;
            let known =
                imported.contains_key(id) || resulting.members.iter().any(|m| m.member_id.0 == *id);
            if !known {
                return Err(refused(Reason::BindingUnknown));
            }
            if bound.insert(id, b).is_some() {
                return Err(invalid("a member is bound twice"));
            }
            // The owner is one of begin's Drivers and is still live under the
            // operator that began (a revocation since begin refuses the commit).
            if !k.drivers.iter().any(|d| d.0 == b.driver_id.0) {
                return Err(invalid("a binding names a driver the begin did not list"));
            }
            self.check_switch_driver(&detail.principal, &b.driver_id.0)?;
        }
        check_commit_bindings(&bound)?;
        self.store.may_leave_native(&swarm)?;
        self.check_driver_rows(&record)?;
        // The transaction.
        let now = self.now();
        let by = Self::who(caller);
        let mut write = LifecycleWrite::new(swarm, now, record.lineage_revision);
        // The live generations are retired.
        let lineage = self.store.live_lineage(&swarm)?;
        let mut retired: BTreeSet<MemberId> = BTreeSet::new();
        for m in &lineage {
            if m.is_terminated() {
                continue;
            }
            let mut ended = m.clone();
            ended.state = LineageState::Terminated;
            ended.terminated_at = Some(now);
            ended.terminated_reason = Some(TerminationReason::SwitchRetired);
            ended.terminated_by = Some(by.clone());
            write.audit.push(audit(
                "member.terminated",
                format!(
                    "member {} generation {} reason {} by {by}",
                    m.member_id,
                    m.generation,
                    TerminationReason::SwitchRetired
                ),
            ));
            write.lineage.push(ended);
            retired.insert(m.member_id.clone());
        }
        let mut settled: BTreeMap<(SettledKind, String, Option<String>), u64> = BTreeMap::new();
        // Every open intent is of an earlier kernel period: a `native` Swarm issues
        // none, and this commit has issued none yet. The hand-back gave them to the
        // native host, so they end without a `cleanup` (SPEC §14.9, Lead ruling #2594).
        let old = self.store.open_intents(&swarm)?;
        let abandoned = SettlementReason::SwitchAbandoned;
        for i in &old {
            let mut next = settle(i, IntentState::Failed, Some(abandoned), now);
            next.outcome_unknown |= i.state == IntentState::Dispatching;
            write.audit.push(ended_by_switch(i, abandoned));
            write.intents.push(upsert(next, i));
        }
        if !old.is_empty() {
            settled.insert(
                (
                    SettledKind::Intent,
                    IntentState::Failed.as_str().to_owned(),
                    Some(abandoned.as_str().to_owned()),
                ),
                u64::try_from(old.len()).map_err(|_| KernelError::Internal)?,
            );
        }
        // Nothing waits and nothing is leased ([`SwitchStore::may_leave_native`]). What may have
        // been handed over stays `uncertain`.
        let uncertain = self
            .store
            .deliveries_in(&swarm, &[DeliveryState::Uncertain])?;
        // Then what is left of the earlier period ends (SPEC §14.9). A binding below makes
        // a new session, also for the same native object.
        self.end_period(&mut write, Authority::Kernel, &uncertain)?;
        // Imports, in policy order, each as its member's next generation.
        let mut sessions = Vec::new();
        let mut session_wires = Vec::new();
        for (mut member, _) in self.imports(&swarm, &policy, now)? {
            let id = member.member_id.clone();
            if let Some(b) = bound.get(&id) {
                let session = self.import_session(&swarm, &id, b)?;
                member.state = LineageState::Active;
                member.activated_at = Some(now);
                member.activated_epoch = Some(session.epoch.get());
                session_wires.push(CommitSessionWire {
                    member_id: Str(id),
                    session: session_wire(session.session_id, session.epoch.get())?,
                });
                sessions.push(session);
            }
            // Its number can be one that the log has of somebody else, whom retention removed.
            write.audit.push(audit(
                "member.imported",
                format!(
                    "member {} generation {} by {by}",
                    member.member_id, member.generation
                ),
            ));
            write.lineage.push(member);
        }
        // Kept configured members with a binding get a new session as well.
        for (id, b) in &bound {
            if imported.contains_key(id) {
                continue;
            }
            let session = self.import_session(&swarm, id, b)?;
            session_wires.push(CommitSessionWire {
                member_id: Str((*id).clone()),
                session: session_wire(session.session_id, session.epoch.get())?,
            });
            sessions.push(session);
        }
        if !write.lineage.is_empty() {
            write.raise_lineage()?;
        }
        // The policy revision without the imported members; the plugin's digest is
        // kept (a kernel-made revision, as Stop All's).
        let policy_revision = policy_record
            .revision
            .checked_add(1)
            .ok_or(KernelError::Internal)?;
        let canonical = serde_json::to_vec(
            &serde_json::to_value(&resulting).map_err(|_| KernelError::Internal)?,
        )
        .map_err(|_| KernelError::Internal)?;
        write.policy = Some(PolicyRecord {
            swarm,
            revision: policy_revision,
            digest: policy_record.digest.clone(),
            policy_digest: resulting_digest.as_str().to_owned(),
            policy: canonical,
            committed_at: now,
        });
        write.placement = Some(PlacementWrite {
            expected: record.placement_revision,
            placement: k.placement.to_core(),
            by: PlacementOrigin::Import,
        });
        let mode_revision = record
            .ext
            .mode_revision
            .checked_add(1)
            .ok_or(KernelError::Internal)?;
        let driver_epoch = record
            .driver_epoch
            .checked_add(1)
            .ok_or(KernelError::Internal)?;
        // Message numbers go on after both the host's and this node's highest.
        let counter = OwnCounter::take_over(
            self.config.node_id,
            self.own_seq(&swarm)?,
            k.last_native_seq,
        );
        let window = self.store.open_window_of(&swarm)?;
        let settled: Vec<SettledCount> = settled
            .into_iter()
            .map(|((kind, state, reason), n)| {
                Ok(SettledCount {
                    kind,
                    state,
                    reason,
                    count: uint(n)?,
                })
            })
            .collect::<Result<_, KernelError>>()?;
        let result = to_object(&SwarmModeCommitResult {
            mode_revision: uint(mode_revision)?,
            policy_revision: uint(policy_revision)?,
            lineage_revision: uint(write.lineage_revision)?,
            driver_epoch: uint(driver_epoch)?,
            sessions: session_wires,
            settled,
            handback_id: None,
            handback_digest: None,
        })?;
        let mut dispositions: BTreeMap<&str, u64> = BTreeMap::new();
        for r in &rows {
            let n = dispositions.entry(r.disposition.as_str()).or_insert(0);
            *n = n.saturating_add(1);
        }
        let confirmed: Vec<&str> = k
            .confirmed_differences
            .iter()
            .map(|c| c.0.as_str())
            .collect();
        let mut events = vec![audit(
            "swarm.mode.commit",
            format!(
                "transition {} to kernel by {by} auth_method {} grant {} mode_revision {mode_revision} \
                 policy_revision {policy_revision} lineage_revision {} placement_revision {} \
                 driver_epoch {driver_epoch} manifest {} count {count} settled {:?} \
                 imported {} retired {} ended_intents {} sessions {} confirmed [{}] \
                 last_native_seq {} message_counter {} control_revision {} worker {} \
                 closed_at {} quiesced {}",
                p.transition_id.0,
                detail.record.auth_method.map_or("-", |a| a.as_str()),
                detail
                    .grant
                    .map_or_else(|| "-".to_owned(), |g| g.to_string()),
                write.lineage_revision,
                record.placement_revision.saturating_add(1),
                k.manifest_digest.as_str(),
                dispositions,
                imported.len(),
                retired.len(),
                old.len(),
                sessions.len(),
                confirmed.join(","),
                k.last_native_seq,
                counter.after,
                begin.host.control_revision.get(),
                begin.host.worker_ref.as_str(),
                begin.host.barrier.closed_at_ms.get(),
                begin.host.barrier.workers_quiesced,
            ),
        )];
        if let Some(w) = &window {
            events.push(audit(
                "shadow.window.closed",
                format!("{} reason switched", w.window_id),
            ));
        }
        write.operation = Some(self.operation(key, digest, &result)?);
        let deliveries = write.deliveries.clone();
        self.store
            .switch(SwitchWrite {
                swarm,
                at: now,
                step: SwitchStep::Commit(Box::new(SwitchCommit {
                    transition: p.transition_id.0,
                    expected: current,
                    change: ModeChange {
                        authority: Authority::Kernel,
                        native_mode: record.ext.native_mode,
                        mode_revision,
                        driver_epoch,
                    },
                    lifecycle: write,
                    sessions,
                    close_window: window.map(|_| p.operation_id.0.as_str().to_owned()),
                    handback: None,
                    counter,
                })),
                audit: events,
                operation: None,
            })
            .map_err(|e| match e {
                // Lead #238: a Driver revoked after the pre-write check but before this
                // write is refused as the pre-write check refuses one revoked earlier.
                // The caller is the operator, who is not revoked, so the answer must not
                // depend on timing.
                StoreError::Revoked => invalid("a driver is not a live driver of the operator"),
                e => e.into(),
            })?;
        // The epoch advanced: no attachment survives the switch.
        self.attachments.revoke_all(&swarm);
        self.committed()?;
        let events = self.committed_events(&deliveries);
        Ok((result, events))
    }

    /// This node's message counter in `swarm`: its highest number, used or taken over
    /// at a switch, 0 for none (SPEC §14.9).
    pub(super) fn own_seq(&self, swarm: &SwarmId) -> Result<u64, KernelError> {
        Ok(self
            .store
            .last_seq(swarm, &self.config.node_id)?
            .map_or(0, |s| s.get()))
    }

    /// A switch Driver (begin `drivers`, commit `driver_id`) is a live Driver created
    /// under `operator`; anything else is `invalid_params`.
    fn check_switch_driver(
        &self,
        operator: &OperatorId,
        driver: &DriverId,
    ) -> Result<(), KernelError> {
        let record = self.store.live_principal(&PrincipalRef::Driver(*driver))?;
        match record {
            Some(r) if r.operator.as_ref() == Some(operator) => Ok(()),
            _ => Err(invalid("a driver is not a live driver of the operator")),
        }
    }

    /// Refuses a switch while a member of the committed `policy` has no record as a used ID:
    /// nobody can say any more who asked for that member.
    fn have_records(&self, swarm: &SwarmId, policy: &PolicyWire) -> Result<(), KernelError> {
        let ids: Vec<&MemberId> = policy.members.iter().map(|m| &m.member_id.0).collect();
        self.used_among(swarm, &ids).map(drop)
    }

    /// The members that a commit toward `kernel` imports from `policy`, by ID: each as its
    /// next generation, not bound yet, and its latest one until now, terminated or not (one
    /// indexed read per import, P3-10b3).
    fn imports(
        &self,
        swarm: &SwarmId,
        policy: &PolicyWire,
        now: WallMs,
    ) -> Result<Vec<(LineageMember, Option<LineageMember>)>, KernelError> {
        let depths = import_depths(policy).ok_or_else(|| self.damaged(swarm, "policy"))?;
        self.have_records(swarm, policy)?;
        let mut imports = Vec::new();
        for m in &policy.members {
            let Some(parent) = &m.parent_member_id else {
                continue;
            };
            let id = &m.member_id.0;
            let before = self.store.latest_lineage(swarm, id)?;
            let generation = before
                .as_ref()
                .map_or(0, |b| b.generation)
                .checked_add(1)
                .ok_or(KernelError::Internal)?;
            let member = LineageMember {
                swarm: *swarm,
                member_id: id.clone(),
                generation,
                parent: parent.0.clone(),
                pool: m.pool.as_ref().map(|p| p.0.clone()),
                grants_json: self.decoded(
                    swarm,
                    "policy",
                    role_grants_json(policy, &m.role_id.0),
                )?,
                depth: depths.get(id).copied().ok_or(KernelError::Internal)?,
                state: LineageState::Admitted,
                origin_node: self.config.node_id,
                admitted_at: now,
                activated_at: None,
                activated_epoch: None,
                terminated_at: None,
                terminated_reason: None,
                terminated_by: None,
            };
            imports.push((member, before));
        }
        imports.sort_by(|a, b| a.0.member_id.cmp(&b.0.member_id));
        Ok(imports)
    }

    /// The Swarm that a commit toward `kernel` would make of the committed policy, for the
    /// summary of `operator approve`: the policy without the generated members, and these.
    pub fn after_switch(&self, swarm: &SwarmId) -> Result<(Policy, Vec<Imported>), KernelError> {
        let record = self
            .store
            .policy(swarm)?
            .ok_or_else(|| self.missing("policy"))?;
        let mut wire: PolicyWire =
            self.decoded(swarm, "policy", serde_json::from_slice(&record.policy))?;
        let imports = self.imports(swarm, &wire, record.committed_at)?;
        wire.members.retain(|m| m.parent_member_id.is_none());
        let policy = self.decoded(swarm, "policy", wire.to_core())?;
        let mut lineage = BTreeMap::new();
        for (m, _) in &imports {
            let grants = m.grants_json.as_deref().map(lineage_grants).transpose();
            lineage.insert(
                m.member_id.clone(),
                LineageEntry {
                    parent: m.parent.clone(),
                    grants: self.decoded(swarm, "policy", grants)?,
                    state: LineageState::Active,
                    depth: m.depth,
                    generation: m.generation,
                },
            );
        }
        let effective = Effective::new(&policy, lineage);
        let imported = imports
            .into_iter()
            .map(|(member, before)| Imported {
                // A member whose chain is broken holds nothing.
                grants: effective_grants(&effective, &Everybody, &member.member_id, None)
                    .unwrap_or_else(|_| Some(Vec::new())),
                member,
                before,
            })
            .collect();
        Ok((policy, imported))
    }

    /// A new session for `member` at its current epoch + 1, owned by the binding's
    /// Driver.
    fn import_session(
        &self,
        swarm: &SwarmId,
        member: &MemberId,
        b: &CommitBindingWire,
    ) -> Result<SessionRecord, KernelError> {
        let driver = b.driver_id.0;
        // The next epoch follows the latest session, also an ended one (SPEC §15.4).
        let epoch = match self.store.latest_session(swarm, member)? {
            None => Epoch::FIRST,
            Some(prev) => prev.epoch.next().ok_or(KernelError::Internal)?,
        };
        Ok(SessionRecord {
            session_id: SessionId::generate(self.random.as_ref())
                .map_err(|_| KernelError::Internal)?,
            swarm: *swarm,
            member: member.clone(),
            epoch,
            owner: SessionOwner::Driver(driver),
            binding: serde_json::to_vec(&b.binding).map_err(|_| KernelError::Internal)?,
            ended: None,
            suspended: None,
        })
    }
}
