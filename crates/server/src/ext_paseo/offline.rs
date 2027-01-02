//! The offline downgrade and the local hand-back commands (SPEC §12.5): what
//! `swarm-kernel swarm downgrade`, `swarm show`, `swarm receipt show` and `swarm
//! receipt consume` run over the store, with no transport, no attachment and no listener. The
//! binary builds a [`Service`] over the store it opened (under the instance lock for
//! the downgrade) and calls these entry points; nothing here reads a socket.
//!
//! The downgrade shares the online commit's settlement and hand-back builder
//! (`settle_for_handback`, reason `downgraded`) and its digest. It differs in what
//! it starts from: no manifest, so every non-terminal delivery and intent of the
//! Swarm is settled and reported with its state now as `before`; an open
//! `draining_out` transition is closed as aborted (`offline_downgrade`); the header
//! names the offline `operation_id` and `offline: true`.

use serde_json::{Value, json};
use swarm_kernel_core::authority::{AuthMethod, Authority, AuthorityRecord};
use swarm_kernel_core::error::{KernelError, Reason};
use swarm_kernel_core::ext_paseo::switch::{
    HandbackMeta, HandbackPart as StorePart, HandbackRecord, ModeChange, OfflineDowngrade,
    OwnCounter, Revisions, SwitchStep, SwitchWrite, TransitionPhase, TransitionRecord,
};
use swarm_kernel_core::ids::{HandbackId, OperationId, OperatorId, SwarmId, TransitionId};
use swarm_kernel_core::lineage::{MAX_LINEAGE_GRANTS_BYTES, ProposalState, SettlementReason};
use swarm_kernel_core::operator::Verified;
use swarm_kernel_core::traits::{
    OperationKey, OperationRecord, PolicyRecord, PrincipalRef, SwarmRecord,
};
use swarm_kernel_proto::ext_paseo::handback::{
    DOWNGRADE_METHOD, DowngradeRequest, HandbackConsumedWire, HandbackDeliveryWire,
    HandbackHeaderWire, HandbackIntentWire, HandbackRecordOutput, HandbackRecordWire,
    HandbackRevisions, LineageRecordWire, MAX_HANDBACK_DELIVERIES, MAX_OPEN_INTENTS,
    SwarmShowOutput, handback_digest,
};
use swarm_kernel_proto::text::{Digest, Str};
use swarm_kernel_proto::wire::PolicyWire;

use super::downgrade::{
    KERNEL_VERSION, OPEN_DELIVERY, Place, Settled, before_after, canon, count_of, refused,
    stored_header, stored_place, uint,
};
use crate::damage::{Unreadable, unreadable};
use crate::methods::control::policy_view;
use crate::service::{Service, Store, Together, audit, not_found};

/// The consumer principal `swarm receipt consume` records (Lead ruling #1504 item
/// 10). Reserved: it can never parse as a principal ID (every principal ID is a
/// lowercase prefix, `_` and base32, with no `:`), so it cannot collide with one.
pub const LOCAL_CLI_CONSUMER: &str = "local:cli";

/// A validated offline downgrade request (SPEC §12.5): the request file's operator
/// and params, and its SPEC §12.4 request digest `sha256(C({method, params}))`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfflineRequest {
    pub operator: OperatorId,
    pub params: DowngradeRequest,
    pub request_digest: [u8; 32],
}

/// The checks before the passphrase (Lead ruling #1504 item 3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OfflineCheck {
    /// Nothing is committed for this `operation_id` and the compare-and-set holds now:
    /// read the passphrase, then run [`Service::offline_downgrade`] with this epoch.
    Proceed { operator_epoch: u64 },
    /// Committed earlier with the same request digest: the stored record. No
    /// passphrase is needed (ruling #1504 item 6).
    Replay(Box<HandbackRecordOutput>),
}

/// What `swarm downgrade prepare` finds for a Swarm and an `operation_id` (SPEC §12.5
/// "Preparing the request").
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OfflineView {
    /// A `kernel` Swarm of one live operator.
    State(Box<OfflineState>),
    /// No live operator has the Swarm.
    NoOperator,
    /// The operator already committed a downgrade with this `operation_id`.
    Committed(HandbackId),
}

/// The current state of the Swarm: what the request must expect, and what the human
/// sees.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfflineState {
    /// The one live operator that has the Swarm in its scopes.
    pub operator: OperatorId,
    pub swarm: SwarmRecord,
    /// The title given at registration (0.3), if any.
    pub team_title: Option<String>,
    pub revisions: Revisions,
    pub driver_epoch: u64,
    /// The open transition, which the downgrade aborts.
    pub transition: Option<TransitionRecord>,
    /// Non-terminal deliveries and lifecycle intents.
    pub open_deliveries: usize,
    pub open_intents: usize,
}

/// The Swarm as the offline downgrade finds it.
struct Found {
    record: AuthorityRecord,
    policy: PolicyRecord,
    current: Revisions,
    /// The open `draining_out` transition the downgrade closes.
    abort: Option<TransitionId>,
}

/// The hand-back a committed offline downgrade names in its operation record.
fn stored_handback(op: &OperationRecord) -> Result<HandbackId, Unreadable> {
    let stored: Value = serde_json::from_slice(&op.result).map_err(unreadable)?;
    stored
        .get("handback_id")
        .and_then(Value::as_str)
        .and_then(|s| s.parse().ok())
        .ok_or(Unreadable)
}

impl<S: Store> Service<S> {
    fn offline_key(r: &OfflineRequest) -> OperationKey {
        OperationKey {
            principal: PrincipalRef::Operator(r.operator),
            method: DOWNGRADE_METHOD,
            operation_id: r.params.operation_id.0.clone(),
        }
    }

    /// The live operator's credential epoch; `forbidden` when it is unknown or
    /// revoked, `not_found` when the Swarm is outside its scopes.
    fn offline_operator(&self, r: &OfflineRequest) -> Result<u64, KernelError> {
        let swarm = r.params.swarm_id.0;
        if (self.store).revoked_in_log(&PrincipalRef::Operator(r.operator)) {
            return Err(self.damaged_unnamed("principal"));
        }
        match self
            .store
            .live_principal(&PrincipalRef::Operator(r.operator))?
        {
            Some(p) => {
                // As `in_scope` (SPEC §7.1) for this operator.
                let granted =
                    p.scopes.contains(&swarm) || self.store.granted_swarms(p.id)?.contains(&swarm);
                if granted && self.store.swarm(&swarm)?.is_some() {
                    Ok(p.epoch)
                } else {
                    Err(not_found())
                }
            }
            None => Err(KernelError::Forbidden),
        }
    }

    /// The stored record of an earlier run of this operation, or `operation_conflict`
    /// when the same `operation_id` was used with another request digest.
    fn offline_replay(&self, r: &OfflineRequest) -> Result<Option<HandbackId>, KernelError> {
        let Some(op) = self.store.operation(&Self::offline_key(r))? else {
            return Ok(None);
        };
        if op.params_digest != r.request_digest {
            return Err(refused(Reason::OperationConflict));
        }
        self.decoded(&r.params.swarm_id.0, "operation", stored_handback(&op))
            .map(Some)
    }

    /// `swarm downgrade prepare`: the operator, an earlier commit of `operation`, and
    /// the state the request must expect, in the order of the SPEC §12.5 refusals.
    /// The caller still runs [`Service::offline_check`] on the request it builds.
    /// Writes nothing.
    pub fn offline_view(
        &self,
        swarm: &SwarmId,
        operation: &OperationId,
    ) -> Result<OfflineView, KernelError> {
        let record = self.store.swarm(swarm)?.ok_or_else(not_found)?;
        self.offline_not_created(swarm)?;
        let principals = self.store.principals()?;
        let mut live = principals.iter().filter_map(|p| match p.id {
            PrincipalRef::Operator(id) if !p.revoked && p.scopes.contains(swarm) => Some(id),
            _ => None,
        });
        let Some(operator) = live.next() else {
            return Ok(OfflineView::NoOperator);
        };
        // At most one live operator has a Swarm (SPEC §12.2).
        if live.next().is_some() {
            return Err(self.damaged(swarm, "grant"));
        }
        let key = OperationKey {
            principal: PrincipalRef::Operator(operator),
            method: DOWNGRADE_METHOD,
            operation_id: operation.clone(),
        };
        if let Some(op) = self.store.operation(&key)? {
            return self
                .decoded(swarm, "operation", stored_handback(&op))
                .map(OfflineView::Committed);
        }
        let (authority, _, revisions) = self.offline_now(swarm)?;
        Ok(OfflineView::State(Box::new(OfflineState {
            operator,
            swarm: record,
            team_title: authority.ext.registration.map(|r| r.team_title),
            revisions,
            driver_epoch: authority.driver_epoch,
            transition: authority.ext.transition,
            open_deliveries: self.store.deliveries_in(swarm, &OPEN_DELIVERY)?.len(),
            open_intents: self.store.open_intents(swarm)?.len(),
        })))
    }

    /// The authority, the policy and the revisions of a `kernel` Swarm as they are now.
    fn offline_now(
        &self,
        swarm: &SwarmId,
    ) -> Result<(AuthorityRecord, PolicyRecord, Revisions), KernelError> {
        // Another host can have the Swarm by now: nobody hands it back a second time.
        if self.store.authority_is_older(swarm)? {
            return Err(self.damaged(swarm, "authority"));
        }
        let record = self.store.authority(swarm)?.ok_or_else(not_found)?;
        if record.authority != Authority::Kernel {
            return Err(refused(Reason::AlreadyInMode));
        }
        // A `kernel` Swarm always has a committed policy; the hand-back needs it.
        let policy = self
            .store
            .policy(swarm)?
            .ok_or_else(|| self.missing("policy"))?;
        let current = Revisions {
            mode: record.ext.mode_revision,
            policy: policy.revision,
            lineage: record.lineage_revision,
            placement: record.placement_revision,
        };
        Ok((record, policy, current))
    }

    /// The compare-and-set (SPEC §12.5 step 3): a registered `kernel` Swarm at the
    /// expected revisions and epoch. A `native` Swarm (also one with an open
    /// `fencing_in` transition) is `already_in_mode` (ruling #1506 item 2).
    fn offline_find(&self, p: &DowngradeRequest) -> Result<Found, KernelError> {
        let (record, policy, current) = self.offline_now(&p.swarm_id.0)?;
        let expected = Revisions {
            mode: p.expected_mode_revision.get(),
            policy: p.expected_policy_revision.get(),
            lineage: p.expected_lineage_revision.get(),
            placement: p.expected_placement_revision.get(),
        };
        if current != expected || record.driver_epoch != p.expected_driver_epoch.get() {
            return Err(refused(Reason::RevisionMismatch));
        }
        let abort = match &record.ext.transition {
            None => None,
            Some(t) if t.phase == TransitionPhase::DrainingOut => Some(t.transition_id),
            // `fencing_in` belongs to a `native` Swarm: a `kernel` one with it is damaged.
            Some(_) => return Err(self.damaged(&p.swarm_id.0, "transition")),
        };
        Ok(Found {
            record,
            policy,
            current,
            abort,
        })
    }

    /// The defensive caps (ruling #1504 item 8): unreachable by construction, since
    /// the configuration bounds `per_swarm` at 4,096 and admission counts every
    /// non-terminal delivery against it, and T + L <= 1,791 (`MAX_OPEN_INTENTS`).
    /// Refused with the counts; nothing changes.
    fn offline_caps(&self, swarm: &SwarmId) -> Result<(), KernelError> {
        let deliveries = self.store.deliveries_in(swarm, &OPEN_DELIVERY)?.len();
        let intents = self.store.open_intents(swarm)?;
        let live = self.store.live_lineage(swarm)?;
        let (open, live_count) = (intents.len(), live.len());
        if deliveries > MAX_HANDBACK_DELIVERIES
            || open.saturating_add(live_count) > MAX_OPEN_INTENTS
        {
            return Err(KernelError::InvalidParams(format!(
                "the Swarm has {deliveries} open deliveries (at most \
                 {MAX_HANDBACK_DELIVERIES}) and {open} open intents with {live_count} live \
                 lineage members (together at most {MAX_OPEN_INTENTS}); a hand-back cannot \
                 hold them; nothing was changed"
            )));
        }
        // Lineage rows above the grants cap exist only in unreleased stores; the
        // hand-back could not carry them (as `paseo.swarm.mode.begin`, ruling #1438).
        for m in self.handback_lineage(swarm, live, &intents)? {
            if m.grants_json
                .as_ref()
                .is_some_and(|g| g.len() > MAX_LINEAGE_GRANTS_BYTES)
            {
                return Err(KernelError::InvalidParams(format!(
                    "lineage member {} generation {} has grants above \
                     {MAX_LINEAGE_GRANTS_BYTES} bytes; it cannot be handed back; nothing was \
                     changed",
                    m.member_id, m.generation
                )));
            }
        }
        Ok(())
    }

    /// A Swarm made by `swarm.create` never had a Paseo host, so the offline
    /// downgrade, the extension's way back to Paseo, refuses it first: before the
    /// replay lookup, the passphrase and any write (SPEC §15.12, R2 item 5).
    fn offline_not_created(&self, swarm: &SwarmId) -> Result<(), KernelError> {
        match self.store.authority(swarm)? {
            Some(a) if a.is_created() => Err(refused(Reason::NotExtensionSwarm)),
            _ => Ok(()),
        }
    }

    /// `swarm downgrade` before the passphrase (Lead ruling #1504 items 3 and 6): the
    /// re-run lookup first (the same request prints the stored record), then the
    /// operator, the compare-and-set and the defensive caps, so a stale request
    /// costs no passphrase attempt. Writes nothing.
    pub fn offline_check(&mut self, r: &OfflineRequest) -> Result<OfflineCheck, KernelError> {
        self.offline_not_created(&r.params.swarm_id.0)?;
        if let Some(id) = self.offline_replay(r)? {
            return Ok(OfflineCheck::Replay(Box::new(self.handback_record(&id)?)));
        }
        let operator_epoch = self.offline_operator(r)?;
        self.offline_find(&r.params)?;
        self.offline_caps(&r.params.swarm_id.0)?;
        Ok(OfflineCheck::Proceed { operator_epoch })
    }

    /// `swarm downgrade` after the passphrase (SPEC §12.5 step 3): every check again,
    /// then one store transaction that also re-checks the operator at
    /// `operator_epoch`. Returns the printed record. A concurrent re-run that
    /// committed first is answered from its record.
    pub fn offline_downgrade(
        &mut self,
        r: &OfflineRequest,
        operator_epoch: u64,
        approval: Verified,
    ) -> Result<HandbackRecordOutput, KernelError> {
        self.offline_not_created(&r.params.swarm_id.0)?;
        if let Some(id) = self.offline_replay(r)? {
            return self.handback_record(&id);
        }
        if self.offline_operator(r)? != operator_epoch {
            return Err(KernelError::Conflict("the operator changed meanwhile"));
        }
        let p = &r.params;
        let swarm = p.swarm_id.0;
        let Found {
            record,
            policy: policy_record,
            current,
            abort,
        } = self.offline_find(p)?;
        self.offline_caps(&swarm)?;
        let now = self.now();
        let deliveries = self.store.deliveries_in(&swarm, &OPEN_DELIVERY)?;
        let mut intents = self.store.open_intents(&swarm)?;
        intents.sort_by_key(|i| i.seq);
        let Settled {
            mut write,
            settled,
            lineage,
            intents: intent_items,
            deliveries: delivery_items,
        } = self.settle_for_handback(
            swarm,
            record.lineage_revision,
            now,
            &deliveries,
            &deliveries,
            &intents,
            None,
            SettlementReason::Downgraded,
        )?;
        self.end_period(&mut write, Authority::Native, &deliveries)?;
        // Pending proposals are superseded: admission ends with the downgrade.
        for proposal in self.store.pending_proposals(&swarm)? {
            if proposal.state != ProposalState::Pending {
                continue;
            }
            let mut closed = proposal.clone();
            closed.state = ProposalState::Superseded;
            closed.decided_at = Some(now);
            write.audit.push(audit(
                "member.proposal_superseded",
                format!(
                    "proposal {} member {} offline downgrade",
                    proposal.proposal_id, proposal.member_id
                ),
            ));
            write.proposals.push(closed);
        }
        let handback_id =
            HandbackId::generate(self.random.as_ref()).map_err(|_| KernelError::Internal)?;
        let mode_revision = record
            .ext
            .mode_revision
            .checked_add(1)
            .ok_or(KernelError::Internal)?;
        let driver_epoch = record
            .driver_epoch
            .checked_add(1)
            .ok_or(KernelError::Internal)?;
        let policy: PolicyWire = self.decoded(
            &swarm,
            "policy",
            serde_json::from_slice(&policy_record.policy),
        )?;
        let counter = OwnCounter::keep(self.config.node_id, self.own_seq(&swarm)?);
        let header = HandbackHeaderWire {
            handback_id: Str(handback_id),
            node_id: Str(self.config.node_id),
            kernel_version: KERNEL_VERSION.to_owned(),
            swarm_id: Str(swarm),
            transition_id: None,
            operation_id: Some(p.operation_id.clone()),
            offline: true,
            committed_at_ms: uint(now.0)?,
            revisions: HandbackRevisions {
                mode_revision: before_after(current.mode, mode_revision)?,
                policy_revision: before_after(current.policy, current.policy)?,
                lineage_revision: before_after(current.lineage, write.lineage_revision)?,
                placement_revision: before_after(current.placement, current.placement)?,
                driver_epoch: before_after(record.driver_epoch, driver_epoch)?,
            },
            settled,
            last_origin_seq: uint(counter.after)?,
            policy_digest: self.decoded(
                &swarm,
                "policy",
                Digest::try_from(policy_record.policy_digest.clone()),
            )?,
            handback_digest: None,
            consumed: None,
        };
        let header = canon(&header)?;
        let policy = canon(&policy)?;
        let digest = handback_digest(
            &header,
            &policy,
            lineage.iter().map(Vec::as_slice),
            intent_items.iter().map(Vec::as_slice),
            delivery_items.iter().map(Vec::as_slice),
        );
        let native_mode = p.native_mode.0;
        let by = PrincipalRef::Operator(r.operator).to_string();
        if let Some(t) = abort {
            write.audit.push(audit(
                "swarm.mode.abort",
                format!(
                    "transition {t} phase draining_out by {by} reason {} offline true",
                    swarm_kernel_core::ext_paseo::switch::OFFLINE_ABORT_REASON
                ),
            ));
        }
        // The online commit's event (ruling #1504 item 7): `offline true`, no grant.
        write.audit.push(audit(
            "swarm.mode.commit",
            format!(
                "operation {} to native native_mode {native_mode} by {by} auth_method {} \
                 grant - offline true mode_revision {mode_revision} driver_epoch \
                 {driver_epoch} aborted_transition {} intents {} deliveries {} \
                 last_origin_seq {} handback {handback_id} digest {}",
                p.operation_id.0.as_str(),
                AuthMethod::TokenPassphrase.as_str(),
                abort.map_or_else(|| "-".to_owned(), |t| t.to_string()),
                intent_items.len(),
                delivery_items.len(),
                counter.after,
                digest.as_str(),
            ),
        ));
        // The operation record keeps only the reference; a re-run reads the record.
        let stored = json!({
            "swarm_id": swarm.to_string(),
            "handback_id": handback_id.to_string(),
            "handback_digest": digest.as_str(),
        });
        write.operation = Some(OperationRecord {
            key: Self::offline_key(r),
            params_digest: r.request_digest,
            request_digest: Some(r.request_digest),
            result: serde_json::to_vec(&stored).map_err(|_| KernelError::Internal)?,
            at: now,
            auth: Some(swarm_kernel_core::operator::Auth {
                method: AuthMethod::TokenPassphrase,
                grant: None,
            }),
        });
        let settled_intents: Vec<swarm_kernel_core::ids::IntentId> =
            write.intents.iter().map(|u| u.intent.intent_id).collect();
        let meta = HandbackMeta {
            handback_id,
            swarm,
            transition: None,
            digest: digest.as_str().to_owned(),
            created_at: now,
            consumed: None,
            lineage: count_of(&lineage)?,
            intents: count_of(&intent_items)?,
            deliveries: count_of(&delivery_items)?,
        };
        self.store.switch(SwitchWrite {
            swarm,
            at: now,
            step: SwitchStep::Offline(Box::new(OfflineDowngrade {
                operator: r.operator,
                operator_epoch,
                by: approval,
                expected: current,
                expected_driver_epoch: record.driver_epoch,
                abort,
                change: ModeChange {
                    authority: Authority::Native,
                    native_mode,
                    mode_revision,
                    driver_epoch,
                },
                lifecycle: write,
                handback: HandbackRecord {
                    meta,
                    header,
                    policy,
                    lineage,
                    intents: intent_items,
                    deliveries: delivery_items,
                },
                counter,
            })),
            audit: Vec::new(),
            operation: None,
        })?;
        // The epoch advanced. The CLI's service has no attachment or lease; a service
        // that has them (the test runner) drops them as the online commit does.
        self.attachments.revoke_all(&swarm);
        for id in settled_intents {
            self.intent_leases.remove(&id);
        }
        self.committed()?;
        self.handback_record(&handback_id)
    }

    // ------------------------------------------------------------ receipts

    fn header_bytes(&self, id: &HandbackId) -> Result<Option<Vec<u8>>, KernelError> {
        let items = self.store.handback_items(id, StorePart::Header, 0, 1)?;
        Ok(items.into_iter().next())
    }

    /// The decoding of the header of record `id`: `known` is the Swarm whose record it
    /// is, `None` for a command that names the record alone. The header is what names the
    /// Swarm then, so a damaged one names none.
    fn header_decoded<T>(
        &self,
        known: Option<&SwarmId>,
        header: Result<T, Unreadable>,
    ) -> Result<T, KernelError> {
        header.map_err(|_| match known {
            Some(swarm) => self.damaged(swarm, "handback item"),
            None => self.damaged_unnamed("handback item"),
        })
    }

    /// The metadata of record `id`, whose stored header names `place`.
    fn meta_of(&self, id: &HandbackId, place: &Place) -> Result<HandbackMeta, KernelError> {
        let meta = self.store.handback(&place.swarm, id)?;
        let meta = meta.ok_or_else(|| self.missing("handback"))?;
        if Place::of(&meta) != *place {
            return Err(self.damaged(&place.swarm, "handback"));
        }
        Ok(meta)
    }

    /// The stored header of record `id` and its metadata, whatever its Swarm.
    fn local_handback(
        &self,
        id: &HandbackId,
    ) -> Result<(HandbackHeaderWire, HandbackMeta), KernelError> {
        let header = self.header_bytes(id)?.ok_or_else(not_found)?;
        let header = self.header_decoded(None, stored_header(&header))?;
        let meta = self.meta_of(id, &Place::named_by(&header))?;
        Ok((header, meta))
    }

    /// The revisions and the metadata of record `id` of `swarm`; `None` without a header.
    pub(crate) fn handback_place(
        &self,
        swarm: &SwarmId,
        id: &HandbackId,
    ) -> Result<Option<(HandbackRevisions, HandbackMeta)>, KernelError> {
        let Some(header) = self.header_bytes(id)? else {
            return Ok(None);
        };
        let (place, revisions) = self.header_decoded(Some(swarm), stored_place(&header))?;
        if place.swarm != *swarm {
            return Err(self.damaged(swarm, "handback item"));
        }
        let meta = self.meta_of(id, &place)?;
        Ok(Some((revisions, meta)))
    }

    /// Every item of `part`, exactly `n` of them.
    pub(super) fn all_items(
        &self,
        swarm: &SwarmId,
        id: &HandbackId,
        part: StorePart,
        n: u64,
    ) -> Result<Vec<Vec<u8>>, KernelError> {
        let n = self.decoded(swarm, "handback", usize::try_from(n))?;
        let items = self.store.handback_items(id, part, 0, n)?;
        if items.len() != n {
            return Err(self.damaged(swarm, "handback"));
        }
        Ok(items)
    }

    /// `swarm show --swarm <id>` (SPEC §12.3): the `paseo.swarm.mode.get` and `policy.get`
    /// results of any Swarm in the ledger. The caller's store gives one snapshot. Writes
    /// nothing.
    pub fn swarm_show(&self, swarm: &SwarmId) -> Result<SwarmShowOutput, KernelError> {
        if self.store.swarm(swarm)?.is_none() {
            return Err(not_found());
        }
        self.served(swarm)?;
        Ok(SwarmShowOutput {
            format: 1,
            mode: self.mode_view(swarm)?,
            policy: self.decoded(
                swarm,
                "policy",
                self.store.policy(swarm)?.map(policy_view).transpose(),
            )?,
        })
    }

    /// `swarm receipt show --receipt-id <id>` (EXT-PASEO §12.5): the whole record of any
    /// downgrade, online or offline, with its digest and consumption state. The
    /// digest is recomputed from the rows; a mismatch is `corrupt_store`. Writes
    /// nothing.
    pub fn handback_record(&self, id: &HandbackId) -> Result<HandbackRecordOutput, KernelError> {
        let (_, meta) = self.local_handback(id)?;
        self.whole_record(&meta)
    }

    /// The record whose row is `meta`, when every part of it reads and its items are the ones
    /// that its digest was made of; else `corrupt_store`.
    pub(super) fn whole_record(
        &self,
        meta: &HandbackMeta,
    ) -> Result<HandbackRecordOutput, KernelError> {
        let (id, swarm) = (&meta.handback_id, &meta.swarm);
        let header = self.handback_single(id, StorePart::Header)?;
        let policy = self.handback_single(id, StorePart::Policy)?;
        let lineage = self.all_items(swarm, id, StorePart::Lineage, meta.lineage)?;
        let intents = self.all_items(swarm, id, StorePart::Intents, meta.intents)?;
        let deliveries = self.all_items(swarm, id, StorePart::Deliveries, meta.deliveries)?;
        let digest = handback_digest(
            &header,
            &policy,
            lineage.iter().map(Vec::as_slice),
            intents.iter().map(Vec::as_slice),
            deliveries.iter().map(Vec::as_slice),
        );
        if digest.as_str() != meta.digest {
            return Err(self.damaged(swarm, "handback"));
        }
        fn parse<T: serde::de::DeserializeOwned>(b: &[u8]) -> Result<T, Unreadable> {
            serde_json::from_slice(b).map_err(unreadable)
        }
        fn parse_all<T: serde::de::DeserializeOwned>(
            items: &[Vec<u8>],
        ) -> Result<Vec<T>, Unreadable> {
            items.iter().map(|b| parse(b)).collect()
        }
        let consumed = meta
            .consumed
            .as_ref()
            .map(|c| {
                let by = c.consumer_operation_id.parse();
                Ok::<_, KernelError>(HandbackConsumedWire {
                    consumed_at_ms: uint(c.at.0)?,
                    consumer_operation_id: Str(self.decoded(swarm, "handback", by)?),
                })
            })
            .transpose()?;
        // The header as `paseo.swarm.handback.get` serves it: with its digest and
        // consumption state, which the stored canonical form leaves out.
        let item = "handback item";
        let mut header = self.decoded(swarm, item, stored_header(&header))?;
        header.handback_digest = Some(digest.clone());
        header.consumed = consumed.clone();
        Ok(HandbackRecordOutput {
            format: 1,
            handback: HandbackRecordWire {
                header,
                policy: self.decoded(swarm, item, parse(&policy))?,
                lineage: self.decoded(swarm, item, parse_all::<LineageRecordWire>(&lineage))?,
                intents: self.decoded(swarm, item, parse_all::<HandbackIntentWire>(&intents))?,
                deliveries: self.decoded(
                    swarm,
                    item,
                    parse_all::<HandbackDeliveryWire>(&deliveries),
                )?,
            },
            handback_digest: digest,
            consumed,
        })
    }

    /// `swarm receipt consume` (SPEC §12.5, §14.10): the `paseo.swarm.handback.consume`
    /// transaction for the reserved consumer [`LOCAL_CLI_CONSUMER`], after checking
    /// that record `id` belongs to `swarm` and to the downgrade `operation_id` (the
    /// offline `operation_id`, or the `paseo.swarm.mode.begin` `operation_id` of an online
    /// transition; ruling #1504 item 9). Returns the consumed record.
    pub fn handback_consume_local(
        &mut self,
        id: &HandbackId,
        swarm: &SwarmId,
        operation_id: &OperationId,
        digest: &Digest,
        consumer: &OperationId,
    ) -> Result<HandbackRecordOutput, KernelError> {
        // A kernel may run beside this.
        let service = Together::new(self);
        service
            .0
            .consume_local(id, swarm, operation_id, digest, consumer)
    }

    fn consume_local(
        &mut self,
        id: &HandbackId,
        swarm: &SwarmId,
        operation_id: &OperationId,
        digest: &Digest,
        consumer: &OperationId,
    ) -> Result<HandbackRecordOutput, KernelError> {
        let (header, meta) = self.local_handback(id)?;
        if header.swarm_id.0 != *swarm {
            return Err(not_found());
        }
        let downgrade_op = match (&header.operation_id, &header.transition_id) {
            (Some(op), None) => op.0.clone(),
            (None, Some(t)) => {
                self.store
                    .transition_detail(&t.0)?
                    .ok_or_else(|| self.missing("transition"))?
                    .record
                    .operation_id
            }
            _ => return Err(self.damaged(swarm, "handback item")),
        };
        if downgrade_op != *operation_id {
            return Err(refused(Reason::OperationConflict));
        }
        self.consume_as(
            &meta,
            digest,
            consumer.as_str(),
            LOCAL_CLI_CONSUMER.to_owned(),
        )?;
        self.handback_record(id)
    }
}

#[cfg(test)]
mod tests {
    use super::LOCAL_CLI_CONSUMER;
    use swarm_kernel_core::ids::{DriverId, ObserverId, OperatorId};

    /// SPEC §12.5: `local:cli` is reserved and can never be a principal's ID,
    /// so CLI and wire consumptions never share a consumer.
    #[test]
    fn local_cli_never_parses_as_a_principal_id() {
        assert!(OperatorId::parse(LOCAL_CLI_CONSUMER).is_err());
        assert!(DriverId::parse(LOCAL_CLI_CONSUMER).is_err());
        assert!(ObserverId::parse(LOCAL_CLI_CONSUMER).is_err());
    }
}
