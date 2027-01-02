//! The online downgrade (SPEC §14.9–§14.10): `paseo.swarm.mode.begin` and
//! `paseo.swarm.mode.commit` with `to: native`, and the hand-back record they leave
//! (`paseo.swarm.handback.get`, `paseo.swarm.handback.consume`).
//!
//! Begin freezes the Swarm's non-terminal deliveries and intents as the manifest
//! (phase `draining_out`): admission closes, pending proposals are superseded and the
//! attached Driver keeps leasing manifest items only. Commit waits for the drain
//! until `drain_deadline_ms`, then settles what remains without replay
//! (`switch_abandoned`), writes the immutable hand-back record, sets `native`
//! authority and advances `driver_epoch`, all in one transaction. Lineage stays
//! recorded; nothing is handed to the native path by the kernel.

use std::collections::{BTreeMap, BTreeSet};

use swarm_kernel_core::authority::{Authority, AuthorityRecord};
use swarm_kernel_core::availability::{AvailableCause, OutageState};
use swarm_kernel_core::delivery::{DeliveryState, DeliveryStatus, LossReason};
use swarm_kernel_core::error::{KernelError, Reason};
use swarm_kernel_core::ext_paseo::switch::{
    DrainAtStart, HandbackConsume, HandbackConsumption, HandbackMeta, HandbackPart as StorePart,
    HandbackRecord, ManifestItem, ModeChange, OwnCounter, Revisions, SettlementKind, SwitchCommit,
    SwitchStep, SwitchWrite, TransitionDetail, TransitionPhase, TransitionRecord,
};
use swarm_kernel_core::ids::{
    DeliveryId, HandbackId, IntentId, MemberId, OperatorId, SwarmId, TransitionId,
};
use swarm_kernel_core::lineage::{
    Intent, IntentState, IntentUpsert, LifecycleWrite, LineageMember, MAX_LINEAGE_GRANTS_BYTES,
    ProposalState, SettlementReason,
};
use swarm_kernel_core::traits::{AuditEvent, DeliveryRecord, OperationKey, PrincipalRef, WallMs};
use swarm_kernel_proto::ext_paseo::ExtMethod;
use swarm_kernel_proto::ext_paseo::handback::{
    BeforeAfter, HandbackConsumedWire, HandbackDeliveryWire, HandbackHeaderWire,
    HandbackIntentWire, HandbackPart, HandbackRevisions, LineageRecordWire,
    MAX_HANDBACK_DELIVERIES, MAX_HANDBACK_INTENTS, MAX_HANDBACK_LINEAGE, MAX_OPEN_INTENTS,
    SwarmHandbackConsumeParams, SwarmHandbackConsumeResult, SwarmHandbackGetParams,
    SwarmHandbackGetResult, handback_digest, item_canonical,
};
use swarm_kernel_proto::ext_paseo::switch::{
    PhaseWire, SettledCount, SettledKind, SwarmModeBeginParams, SwarmModeBeginResult,
    SwarmModeCommitParams, SwarmModeCommitResult, manifest_digest,
};
use swarm_kernel_proto::text::{Cursor, Digest, Str, Uint53};
use swarm_kernel_proto::wire::{MessageIdWire, PolicyWire, SessionRef, StateWire};

use crate::caller::Caller;
use crate::content::told;
use crate::cursor;
use crate::damage::{Unreadable, unreadable};
use crate::methods::Outcome;
use crate::methods::lifecycle::{grants_wire, stored_positive, stored_uint};
use crate::methods::page::PageBudget;
use crate::service::{Service, Store, audit, invalid, not_found, to_object};

/// The most items a `to: native` manifest may hold: the open deliveries (at most the
/// per-Swarm queue limit) plus the open intents (at most `MAX_OPEN_INTENTS`; the
/// derivation is next to `MAX_HANDBACK_INTENTS`). Both hold by construction, so the
/// begin refusal is defensive.
const MAX_NATIVE_MANIFEST: usize = 5_887;

/// Whether a manifest has the digest and the count that the answer to its begin gave. The
/// answer is the one to the request that the switch names, or the one that names the
/// switch; without either nothing follows.
fn as_begun(d: &DrainAtStart) -> bool {
    let parsed = |bytes: &[u8]| serde_json::from_slice::<SwarmModeBeginResult>(bytes).ok();
    let kinds = d
        .items
        .iter()
        .map(|(item, kind)| Some((item.as_str(), SettlementKind::parse(kind)?)))
        .collect::<Option<Vec<_>>>();
    let stored = kinds.and_then(|k| manifest_digest(k).ok());
    d.answers.iter().all(|(its_own, answer)| {
        let answer = parsed(answer);
        let names = answer
            .as_ref()
            .is_some_and(|a| a.transition_id.0 == d.transition);
        match answer {
            _ if !its_own && !names => true,
            Some(a) => {
                *its_own
                    && names
                    && Some(&a.manifest_digest) == stored.as_ref()
                    && u64::try_from(d.items.len()) == Ok(a.manifest_count.get())
            }
            None => false,
        }
    })
}

/// The kernel version recorded in hand-back records.
pub(super) const KERNEL_VERSION: &str = env!("CARGO_PKG_VERSION");

/// A hand-back part above its cap: unreachable by construction (the derivation next
/// to `MAX_HANDBACK_INTENTS`), refused explicitly with the counts, never written.
pub(super) fn over_cap(part: &str, count: usize, cap: usize) -> KernelError {
    KernelError::InvalidParams(format!(
        "the hand-back would hold {count} {part} entries (at most {cap}); nothing was changed"
    ))
}

pub(super) fn refused(reason: Reason) -> KernelError {
    KernelError::Refused(reason)
}

pub(super) fn uint(value: u64) -> Result<Uint53, KernelError> {
    Uint53::try_from(value).map_err(|_| KernelError::Internal)
}

pub(super) fn before_after(before: u64, after: u64) -> Result<BeforeAfter<Uint53>, KernelError> {
    Ok(BeforeAfter {
        before: uint(before)?,
        after: uint(after)?,
    })
}

/// Non-terminal deliveries: everything a downgrade freezes, settles or reports. The
/// store's open set (`state IN ('queued', 'dispatching', 'uncertain')`).
pub(super) const OPEN_DELIVERY: [DeliveryState; 3] = [
    DeliveryState::Queued,
    DeliveryState::Dispatching,
    DeliveryState::Uncertain,
];

/// A manifest item the drain still waits for: `queued`, `pending` or `dispatching`
/// (`uncertain` waits for evidence, not for the drain; ruling #1387 Q7).
fn draining(state: &str) -> bool {
    matches!(state, "queued" | "pending" | "dispatching")
}

/// The state of a delivery that begin froze. It freezes only what is open, so any other word
/// is damage, whoever reads it: the manifest or the hand-back.
pub(super) fn frozen_delivery(text: &str) -> Result<StateWire, Unreadable> {
    DeliveryState::parse(text)
        .filter(|state| OPEN_DELIVERY.contains(state))
        .map(StateWire::from)
        .ok_or(Unreadable)
}

/// The same for an intent.
pub(super) fn frozen_intent(text: &str) -> Result<IntentState, Unreadable> {
    IntentState::parse(text)
        .filter(|state| !state.is_terminal())
        .ok_or(Unreadable)
}

/// The canonical JSON of one hand-back item.
pub(super) fn canon<T: serde::Serialize>(item: &T) -> Result<Vec<u8>, KernelError> {
    item_canonical(item).map_err(|_| KernelError::Internal)
}

pub(super) fn count_of(items: &[Vec<u8>]) -> Result<u64, KernelError> {
    u64::try_from(items.len()).map_err(|_| KernelError::Internal)
}

/// A stored hand-back header. One without `last_origin_seq` is damaged and never read as 0: a
/// host that took 0 for it would assign numbers that the kernel already used (SPEC §14.10).
pub(super) fn stored_header(bytes: &[u8]) -> Result<HandbackHeaderWire, Unreadable> {
    serde_json::from_slice(bytes).map_err(unreadable)
}

/// What a stored header says of its record.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Place {
    id: HandbackId,
    pub(super) swarm: SwarmId,
    transition: Option<TransitionId>,
}

impl Place {
    pub(super) fn named_by(header: &HandbackHeaderWire) -> Self {
        Self {
            id: header.handback_id.0,
            swarm: header.swarm_id.0,
            transition: header.transition_id.as_ref().map(|t| t.0),
        }
    }

    pub(super) fn of(meta: &HandbackMeta) -> Self {
        Self {
            id: meta.handback_id,
            swarm: meta.swarm,
            transition: meta.transition,
        }
    }
}

/// Where a stored header belongs, and its revisions.
pub(super) fn stored_place(bytes: &[u8]) -> Result<(Place, HandbackRevisions), Unreadable> {
    let h = stored_header(bytes)?;
    Ok((Place::named_by(&h), h.revisions))
}

/// The lineage record of a generation, with its termination.
fn lineage_record(m: &LineageMember) -> Result<LineageRecordWire, Unreadable> {
    Ok(LineageRecordWire {
        member_id: Str(m.member_id.clone()),
        generation: stored_positive(m.generation)?,
        parent_member_id: Str(m.parent.clone()),
        pool: m.pool.clone().map(Str),
        grants: m.grants_json.as_deref().map(grants_wire).transpose()?,
        depth: m.depth,
        state: Str(m.state),
        origin_node: Str(m.origin_node),
        admitted_at_ms: stored_uint(m.admitted_at.0)?,
        activated_at_ms: m.activated_at.map(|t| stored_uint(t.0)).transpose()?,
        terminated_at_ms: m.terminated_at.map(|t| stored_uint(t.0)).transpose()?,
        terminated_reason: m.terminated_reason.map(Str),
    })
}

/// What a downgrade settles, and the canonical hand-back items it reports.
pub(super) struct Settled {
    pub(super) write: LifecycleWrite,
    pub(super) settled: Vec<SettledCount>,
    pub(super) lineage: Vec<Vec<u8>>,
    pub(super) intents: Vec<Vec<u8>>,
    pub(super) deliveries: Vec<Vec<u8>>,
}

/// What the log says of an intent that a switch or a hand-back ends. A start knows an older row
/// of the intent by it (SPEC §15.11).
pub(super) fn ended_by_switch(i: &Intent, reason: SettlementReason) -> AuditEvent {
    audit(
        "intent.superseded",
        format!("intent {} kind {} reason {reason}", i.intent_id, i.kind),
    )
}

impl<S: Store> Service<S> {
    /// The open deliveries and intents of `swarm`, when a hand-back can hold them and the
    /// lineage.
    /// Also the number of live generated members.
    pub(super) fn open_rows_of(
        &self,
        swarm: &SwarmId,
    ) -> Result<(Vec<DeliveryRecord>, Vec<Intent>, usize), KernelError> {
        // Lineage rows above the grants cap exist only in unreleased stores; the
        // hand-back could not page them (Lead ruling #1438).
        // Checked on the live rows and on the terminated generations the open intents
        // name: exactly the rows a hand-back can carry (P3-10b3: no history scan).
        let open_intent_rows = self.store.open_intents(swarm)?;
        let live = self.store.live_lineage(swarm)?;
        let live_lineage = live.len();
        let lineage = self.handback_lineage(swarm, live, &open_intent_rows)?;
        for m in &lineage {
            if m.grants_json
                .as_ref()
                .is_some_and(|g| g.len() > MAX_LINEAGE_GRANTS_BYTES)
            {
                return Err(KernelError::InvalidParams(format!(
                    "lineage member {} generation {} has grants above {MAX_LINEAGE_GRANTS_BYTES} \
                     bytes; it cannot be handed back",
                    m.member_id, m.generation
                )));
            }
        }
        let open_deliveries = self.store.deliveries_in(swarm, &OPEN_DELIVERY)?;
        let open_intents = open_intent_rows.len();
        // Unreachable by construction (the derivation next to `MAX_HANDBACK_INTENTS`);
        // refused explicitly, with the counts, before anything is frozen.
        if open_deliveries.len() > MAX_HANDBACK_DELIVERIES
            || open_intents.saturating_add(live_lineage) > MAX_OPEN_INTENTS
        {
            return Err(KernelError::InvalidParams(format!(
                "the Swarm has {} open deliveries (at most {MAX_HANDBACK_DELIVERIES}) and \
                 {open_intents} open intents with {live_lineage} live lineage members (together \
                 at most {MAX_OPEN_INTENTS}); a hand-back cannot hold them",
                open_deliveries.len()
            )));
        }
        Ok((open_deliveries, open_intent_rows, live_lineage))
    }

    /// `paseo.swarm.mode.begin` with `to: native` (SPEC §14.9), after the shared checks:
    /// freezes the manifest and opens the `draining_out` transition.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn begin_native(
        &mut self,
        p: &SwarmModeBeginParams,
        record: &AuthorityRecord,
        revisions: Revisions,
        operator: OperatorId,
        key: OperationKey,
        digest: [u8; 32],
    ) -> Outcome {
        let swarm = p.swarm_id.0;
        let native_mode = p
            .native_mode
            .as_ref()
            .ok_or_else(|| invalid("to: native needs native_mode"))?
            .0;
        // A `kernel` Swarm always has a committed policy; the hand-back needs it.
        let begin_policy = self
            .store
            .policy(&swarm)?
            .ok_or_else(|| self.missing("policy"))?;
        let (open_deliveries, open_intent_rows, generated) = self.open_rows_of(&swarm)?;
        let (messages, intents) = (open_deliveries.len(), open_intent_rows.len());
        let sessions = self.store.count_open_sessions(&swarm)?;
        // The frozen manifest: every non-terminal delivery and intent, with its state.
        let mut manifest: Vec<ManifestItem> = Vec::new();
        for d in open_deliveries {
            manifest.push(ManifestItem {
                item_ref: d.delivery_id.to_string(),
                kind: SettlementKind::Message,
                state: d.status.state.as_str().to_owned(),
                outcome_unknown: d.status.outcome_unknown,
            });
        }
        for i in open_intent_rows {
            manifest.push(ManifestItem {
                item_ref: i.intent_id.to_string(),
                kind: SettlementKind::Intent,
                state: i.state.as_str().to_owned(),
                outcome_unknown: i.outcome_unknown,
            });
        }
        if manifest.len() > MAX_NATIVE_MANIFEST {
            return Err(KernelError::Internal);
        }
        manifest.sort_by(|a, b| a.item_ref.as_bytes().cmp(b.item_ref.as_bytes()));
        let frozen_digest = manifest_digest(manifest.iter().map(|m| (m.item_ref.as_str(), m.kind)))
            .map_err(|_| KernelError::Internal)?;
        let count = u64::try_from(manifest.len()).map_err(|_| KernelError::Internal)?;
        // Pending proposals are superseded: admission is closed for the drain.
        let now = self.now();
        let mut lifecycle = LifecycleWrite::new(swarm, now, record.lineage_revision);
        for proposal in self.store.pending_proposals(&swarm)? {
            if proposal.state != ProposalState::Pending {
                continue;
            }
            let mut closed = proposal.clone();
            closed.state = ProposalState::Superseded;
            closed.decided_at = Some(now);
            lifecycle.audit.push(audit(
                "member.proposal_superseded",
                format!(
                    "proposal {} member {} switch to native",
                    proposal.proposal_id, proposal.member_id
                ),
            ));
            lifecycle.proposals.push(closed);
        }
        let superseded = lifecycle.proposals.len();
        let transition_id =
            TransitionId::generate(self.random.as_ref()).map_err(|_| KernelError::Internal)?;
        let deadline = now
            .0
            .checked_add(p.drain_timeout_ms.get())
            .ok_or(KernelError::Internal)?;
        let auth = self.auth;
        // The three values that the request may not name are kept with it as they are now: the
        // hand-back record reports them, and a start compares them with the switch.
        let mut begun = p.clone();
        begun.expected_lineage_revision = Some(uint(revisions.lineage)?);
        begun.expected_placement_revision = Some(uint(revisions.placement)?);
        begun.expected_driver_epoch = Some(uint(record.driver_epoch)?);
        let begin_params = swarm_kernel_proto::canonical::to_vec(
            &serde_json::to_value(&begun).map_err(|_| KernelError::Internal)?,
        )
        .map_err(|_| KernelError::Internal)?;
        let detail = TransitionDetail {
            swarm,
            record: TransitionRecord {
                transition_id,
                operation_id: p.operation_id.0.clone(),
                from: record.authority,
                to: Authority::Native,
                phase: TransitionPhase::DrainingOut,
                started_at: now,
                drain_deadline: WallMs(deadline),
                committed_at: None,
                auth_method: auth.map(|a| a.method),
            },
            principal: operator,
            grant: auth.and_then(|a| a.grant),
            begin_params,
            revisions,
            policy_digest: Some(begin_policy.digest),
            closed_at: None,
            abort_reason: None,
        };
        let result = to_object(&SwarmModeBeginResult {
            transition_id: Str(transition_id),
            phase: PhaseWire::DrainingOut,
            drain_deadline_ms: uint(deadline)?,
            manifest_digest: frozen_digest.clone(),
            manifest_count: uint(count)?,
            driver_epoch: uint(record.driver_epoch)?,
        })?;
        let event = audit(
            "swarm.mode.begin",
            format!(
                "transition {transition_id} to native native_mode {native_mode} by {operator} \
                 auth_method {} grant {} mode_revision {} policy_revision {} \
                 lineage_revision {} placement_revision {} driver_epoch {} manifest {} \
                 count {count} messages {messages} intents {intents} generated {generated} \
                 sessions {sessions} \
                 superseded {superseded} control_revision {} worker {} \
                 closed_at {} quiesced {}",
                auth.map_or("-", |a| a.method.as_str()),
                auth.and_then(|a| a.grant)
                    .map_or_else(|| "-".to_owned(), |g| g.to_string()),
                revisions.mode,
                revisions.policy,
                revisions.lineage,
                revisions.placement,
                record.driver_epoch,
                frozen_digest.as_str(),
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
                manifest,
                lifecycle: (superseded > 0).then(|| Box::new(lifecycle)),
            },
            audit: vec![event],
            operation: Some(op),
        })?;
        self.committed()?;
        Ok((result, Vec::new()))
    }

    /// The live lineage rows plus the terminated generations `intents` name: the
    /// rows a hand-back of these intents can carry (one point read per pair).
    pub(super) fn handback_lineage(
        &self,
        swarm: &SwarmId,
        mut live: Vec<LineageMember>,
        intents: &[Intent],
    ) -> Result<Vec<LineageMember>, KernelError> {
        let wanted: BTreeSet<(MemberId, u64)> = intents
            .iter()
            .filter_map(|i| Some((i.member.clone()?, i.generation?)))
            .filter(|(m, g)| !live.iter().any(|l| l.member_id == *m && l.generation == *g))
            .collect();
        let wanted: Vec<(MemberId, u64)> = wanted.into_iter().collect();
        live.extend(self.store.lineage_generations(swarm, &wanted)?);
        Ok(live)
    }

    /// The frozen manifest of an open `draining_out` transition of `swarm`, as the
    /// set of item references; `None` when no such transition is open. At most
    /// 16,384 rows, bounded in practice by the queue and intent caps.
    pub(crate) fn drain_manifest(
        &self,
        record: &AuthorityRecord,
    ) -> Result<Option<BTreeSet<String>>, KernelError> {
        match &record.ext.transition {
            Some(t) if t.phase == TransitionPhase::DrainingOut => Ok(Some(
                self.store
                    .manifest(&t.transition_id)?
                    .into_iter()
                    .map(|m| m.item_ref)
                    .collect(),
            )),
            _ => Ok(None),
        }
    }

    /// `paseo.swarm.mode.commit` with `to: native` (SPEC §14.9–§14.10), after replay and the
    /// closed-transition check.
    pub(crate) fn commit_native(
        &mut self,
        caller: &Caller,
        p: &SwarmModeCommitParams,
        detail: TransitionDetail,
        key: OperationKey,
        digest: [u8; 32],
    ) -> Outcome {
        if p.bindings.is_some() {
            return Err(invalid("bindings apply to a commit toward kernel only"));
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
        // 1. Mode and the plugin definition digest unchanged since begin. The placement
        // may have moved: `placement.change` is refused while a switch is open, so only a
        // Restore that a human approved before can do it, and the drain asks its driver
        // to finish. The policy and lineage revisions may have moved, too: during a drain only the
        // kernel's own narrowing paths (terminate, stop_all, never_bound) change them,
        // termination must always complete, and stop_all keeps the plugin digest
        // (rulings #1387 Q5, #1434). The hand-back records their before and after.
        let begin_digest = detail
            .policy_digest
            .as_deref()
            .ok_or_else(|| self.damaged(&swarm, "transition"))?;
        if current.mode != detail.revisions.mode || policy_record.digest != begin_digest {
            return Err(refused(Reason::RevisionMismatch));
        }
        let begin: SwarmModeBeginParams = self.decoded(
            &swarm,
            "transition",
            serde_json::from_slice(&detail.begin_params),
        )?;
        let native_mode = begin
            .native_mode
            .ok_or_else(|| self.damaged(&swarm, "transition"))?
            .0;
        let manifest = self.store.manifest(&detail.record.transition_id)?;
        let answer = self.store.operation(&OperationKey {
            principal: PrincipalRef::Operator(detail.principal),
            method: ExtMethod::SwarmModeBegin.as_str(),
            operation_id: detail.record.operation_id.clone(),
        })?;
        let begun = DrainAtStart {
            swarm,
            transition: detail.record.transition_id,
            items: manifest
                .iter()
                .map(|m| (m.item_ref.clone(), m.kind.as_str().to_owned()))
                .collect(),
            answers: answer.into_iter().map(|a| (true, a.result)).collect(),
        };
        if !as_begun(&begun) {
            return self.decoded(&swarm, "manifest item", Err::<_, ()>(()));
        }
        let frozen: BTreeMap<&str, &ManifestItem> =
            manifest.iter().map(|m| (m.item_ref.as_str(), m)).collect();
        // Current state of every item the downgrade settles or reports.
        let deliveries: Vec<DeliveryRecord> = self.store.deliveries_in(&swarm, &OPEN_DELIVERY)?;
        let mut frozen_deliveries: Vec<DeliveryRecord> = Vec::new();
        for m in manifest
            .iter()
            .filter(|m| m.kind == SettlementKind::Message)
        {
            let id: DeliveryId = self.decoded(&swarm, "manifest item", m.item_ref.parse())?;
            frozen_deliveries.push(
                self.store
                    .delivery(&id)?
                    .ok_or_else(|| self.missing("delivery"))?,
            );
        }
        // The open intents and the frozen ones (settled since begin), by ID; in issue
        // order, as the whole-Swarm read returned them (P3-10b3).
        let mut intents = self.store.open_intents(&swarm)?;
        let open_ids: BTreeSet<IntentId> = intents.iter().map(|i| i.intent_id).collect();
        for m in manifest.iter().filter(|m| m.kind == SettlementKind::Intent) {
            let id: IntentId = self.decoded(&swarm, "manifest item", m.item_ref.parse())?;
            if open_ids.contains(&id) {
                continue;
            }
            if let Some(i) = self.store.intent(&id)?.filter(|i| i.swarm == swarm) {
                intents.push(i);
            }
        }
        intents.sort_by_key(|i| i.seq);
        let now = self.now();
        // 2. Before the deadline the drain must be complete.
        if now.0 < detail.record.drain_deadline.0 {
            // A message for a member that is out cannot be delivered now, so the commit
            // does not wait for it (SPEC §14.9).
            let out: BTreeSet<MemberId> = self
                .store
                .availabilities(&swarm)?
                .into_iter()
                .filter(|r| r.state == OutageState::Unavailable)
                .map(|r| r.member)
                .collect();
            let pending_delivery = frozen_deliveries.iter().any(|d| {
                draining(d.status.state.as_str())
                    && !(d.status.state == DeliveryState::Queued && out.contains(&d.recipient))
            });
            let pending_intent = intents.iter().any(|i| {
                frozen.contains_key(i.intent_id.to_string().as_str()) && draining(i.state.as_str())
            });
            if pending_delivery || pending_intent {
                return Err(refused(Reason::DrainPending));
            }
        }
        // 3. Settle what remains, without replay (§8 authorization loss), and build
        // the hand-back items.
        let Settled {
            mut write,
            settled,
            lineage: lineage_items,
            intents: intent_items,
            deliveries: delivery_items,
        } = self.settle_for_handback(
            swarm,
            record.lineage_revision,
            now,
            &deliveries,
            &frozen_deliveries,
            &intents,
            Some(&frozen),
            SettlementReason::SwitchAbandoned,
        )?;
        self.end_period(&mut write, Authority::Native, &deliveries)?;
        // 4. The hand-back record.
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
        let begin_epoch = begin
            .expected_driver_epoch
            .ok_or_else(|| self.damaged(&swarm, "transition"))?
            .get();
        let counter = OwnCounter::keep(self.config.node_id, self.own_seq(&swarm)?);
        let header = HandbackHeaderWire {
            handback_id: Str(handback_id),
            node_id: Str(self.config.node_id),
            kernel_version: KERNEL_VERSION.to_owned(),
            swarm_id: Str(swarm),
            transition_id: Some(Str(detail.record.transition_id)),
            operation_id: None,
            offline: false,
            committed_at_ms: uint(now.0)?,
            revisions: HandbackRevisions {
                mode_revision: before_after(detail.revisions.mode, mode_revision)?,
                policy_revision: before_after(detail.revisions.policy, current.policy)?,
                lineage_revision: before_after(detail.revisions.lineage, current.lineage)?,
                placement_revision: before_after(detail.revisions.placement, current.placement)?,
                driver_epoch: before_after(begin_epoch, driver_epoch)?,
            },
            settled: settled.clone(),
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
        let handback_digest = handback_digest(
            &header,
            &policy,
            lineage_items.iter().map(Vec::as_slice),
            intent_items.iter().map(Vec::as_slice),
            delivery_items.iter().map(Vec::as_slice),
        );
        let result = to_object(&SwarmModeCommitResult {
            mode_revision: uint(mode_revision)?,
            policy_revision: uint(current.policy)?,
            lineage_revision: uint(current.lineage)?,
            driver_epoch: uint(driver_epoch)?,
            sessions: Vec::new(),
            settled,
            handback_id: Some(handback_id.to_string()),
            handback_digest: Some(handback_digest.clone()),
        })?;
        let by = Self::who(caller);
        write.audit.push(audit(
            "swarm.mode.commit",
            format!(
                "transition {} to native native_mode {native_mode} by {by} auth_method {} \
                 grant {} mode_revision {mode_revision} driver_epoch {driver_epoch} \
                 manifest {} intents {} deliveries {} last_origin_seq {} \
                 handback {handback_id} digest {}",
                detail.record.transition_id,
                detail.record.auth_method.map_or("-", |a| a.as_str()),
                detail
                    .grant
                    .map_or_else(|| "-".to_owned(), |g| g.to_string()),
                manifest.len(),
                intent_items.len(),
                delivery_items.len(),
                counter.after,
                handback_digest.as_str(),
            ),
        ));
        write.operation = Some(self.operation(key, digest, &result)?);
        let delivery_writes = write.deliveries.clone();
        let settled_intents: Vec<IntentId> =
            write.intents.iter().map(|u| u.intent.intent_id).collect();
        self.store.switch(SwitchWrite {
            swarm,
            at: now,
            step: SwitchStep::Commit(Box::new(SwitchCommit {
                transition: detail.record.transition_id,
                expected: current,
                change: ModeChange {
                    authority: Authority::Native,
                    native_mode,
                    mode_revision,
                    driver_epoch,
                },
                lifecycle: write,
                sessions: Vec::new(),
                close_window: None,
                handback: Some(HandbackRecord {
                    meta: HandbackMeta {
                        handback_id,
                        swarm,
                        transition: Some(detail.record.transition_id),
                        digest: handback_digest.as_str().to_owned(),
                        created_at: now,
                        consumed: None,
                        lineage: count_of(&lineage_items)?,
                        intents: count_of(&intent_items)?,
                        deliveries: count_of(&delivery_items)?,
                    },
                    header,
                    policy,
                    lineage: lineage_items,
                    intents: intent_items,
                    deliveries: delivery_items,
                }),
                counter,
            })),
            audit: Vec::new(),
            operation: None,
        })?;
        // The epoch advanced: no attachment and no intent lease survives.
        self.attachments.revoke_all(&swarm);
        for id in settled_intents {
            self.intent_leases.remove(&id);
        }
        self.committed()?;
        let events = self.committed_events(&delivery_writes);
        Ok((result, events))
    }

    /// Settles, without replay (§8 authorization loss, `reason`), every delivery of
    /// `open_deliveries` and every non-terminal intent of `intents` (in issue order),
    /// and builds the hand-back items: the intents (`frozen` ones even when they
    /// settled earlier), the deliveries of `reported_deliveries` and the lineage they
    /// carry. `frozen` is the online manifest by `item_ref`, which gives each frozen
    /// item its `before` state; `None` offline, where every item is open and `before`
    /// is its state now (SPEC §12.5, §14.10).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn settle_for_handback(
        &self,
        swarm: SwarmId,
        lineage_revision: u64,
        now: WallMs,
        open_deliveries: &[DeliveryRecord],
        reported_deliveries: &[DeliveryRecord],
        intents: &[Intent],
        frozen: Option<&BTreeMap<&str, &ManifestItem>>,
        reason: SettlementReason,
    ) -> Result<Settled, KernelError> {
        let (loss, note_kind, cause) = match reason {
            SettlementReason::SwitchAbandoned => (
                LossReason::SwitchAbandoned,
                "delivery.switch_abandoned",
                AvailableCause::Switched,
            ),
            SettlementReason::Downgraded => (
                LossReason::Downgraded,
                "delivery.downgraded",
                AvailableCause::Downgraded,
            ),
            _ => return Err(KernelError::Internal),
        };
        let frozen_state = |item_ref: &str| {
            frozen
                .and_then(|f| f.get(item_ref))
                .map(|m| m.state.as_str())
        };
        let mut write = LifecycleWrite::new(swarm, now, lineage_revision);
        // A `native` Swarm has no availability records (SPEC §14.15).
        write.availability = self.availability_end_all(&swarm, cause)?;
        let mut settled: BTreeMap<(SettledKind, String, Option<String>), u64> = BTreeMap::new();
        let mut abandoned: BTreeSet<DeliveryId> = BTreeSet::new();
        let mut count = |kind: SettledKind, state: &str| {
            let n = settled
                .entry((kind, state.to_owned(), Some(reason.as_str().to_owned())))
                .or_insert(0);
            *n = n.saturating_add(1);
        };
        for d in open_deliveries {
            // `uncertain` stays as it is (`plan_loss`); the hand-back reports it with
            // `before` = `after`.
            let note = audit(
                note_kind,
                format!("{} reason {}", d.delivery_id, reason.as_str()),
            );
            if let Some(w) = self.plan_loss(d, loss, note, false)? {
                count(SettledKind::Delivery, w.next.state.as_str());
                abandoned.insert(d.delivery_id);
                write.deliveries.push(w);
            }
        }
        // Intents: the frozen ones and any termination intent issued during the drain
        // (online); every open one (offline).
        let mut reported: Vec<(Intent, IntentState)> = Vec::new();
        for i in intents {
            let in_manifest =
                frozen.is_none_or(|f| f.contains_key(i.intent_id.to_string().as_str()));
            if !in_manifest && i.state.is_terminal() {
                continue;
            }
            let mut next = i.clone();
            match i.state {
                IntentState::Pending => {
                    next.state = IntentState::Failed;
                    next.reason = Some(reason);
                    next.settled_at = Some(now);
                }
                IntentState::Dispatching => {
                    next.state = IntentState::Uncertain;
                    next.outcome_unknown = true;
                    next.reason = Some(reason);
                    next.lease = None;
                }
                _ => {
                    reported.push((i.clone(), i.state));
                    continue;
                }
            }
            count(SettledKind::Intent, next.state.as_str());
            if next.state.is_terminal() {
                write.audit.push(ended_by_switch(i, reason));
            }
            write.intents.push(IntentUpsert {
                intent: next.clone(),
                expected: Some((i.state, i.lease_epoch)),
            });
            reported.push((next, i.state));
        }
        if reported.len() > MAX_HANDBACK_INTENTS {
            return Err(over_cap("intents", reported.len(), MAX_HANDBACK_INTENTS));
        }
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
        let mut referenced: BTreeSet<(MemberId, u64)> = BTreeSet::new();
        let mut intent_items: Vec<Vec<u8>> = Vec::with_capacity(reported.len());
        reported.sort_by_key(|(i, _)| i.seq);
        for (i, before) in &reported {
            if let (Some(m), Some(g)) = (&i.member, i.generation) {
                referenced.insert((m.clone(), g));
            }
            let state = frozen_state(i.intent_id.to_string().as_str());
            let state = state.map(frozen_intent).transpose();
            let before = self
                .decoded(&swarm, "manifest item", state)?
                .unwrap_or(*before);
            intent_items.push(canon(&HandbackIntentWire {
                intent_id: Str(i.intent_id),
                kind: Str(i.kind),
                member_id: i.member.clone().map(Str),
                generation: self.decoded(
                    &swarm,
                    "intent",
                    i.generation.map(stored_positive).transpose(),
                )?,
                expected_session: i
                    .expected_session
                    .map(|pin| {
                        let epoch = stored_positive(pin.epoch);
                        Ok::<_, KernelError>(SessionRef {
                            session_id: Str(pin.session_id),
                            epoch: self.decoded(&swarm, "intent", epoch)?,
                        })
                    })
                    .transpose()?,
                binding: i
                    .binding
                    .as_ref()
                    .map(|b| self.decoded(&swarm, "intent", serde_json::from_slice(b)))
                    .transpose()?,
                replay_key: Str(i.replay_key.clone()),
                state: BeforeAfter {
                    before: Str(before),
                    after: Str(i.state),
                },
                reason: i.reason.map(Str),
                outcome_unknown: i.outcome_unknown,
            })?);
        }
        let settled_now: BTreeMap<DeliveryId, DeliveryStatus> = write
            .deliveries
            .iter()
            .map(|w| (w.delivery_id, w.next))
            .collect();
        let mut delivery_items: Vec<Vec<u8>> = Vec::with_capacity(reported_deliveries.len());
        for d in reported_deliveries {
            let before = match frozen {
                // Every frozen delivery is a manifest item.
                Some(f) => {
                    let m = f
                        .get(d.delivery_id.to_string().as_str())
                        .ok_or(KernelError::Internal)?;
                    self.decoded(&swarm, "manifest item", frozen_delivery(&m.state))?
                }
                None => StateWire::from(d.status.state),
            };
            let after = settled_now.get(&d.delivery_id).copied();
            let after = told(after.unwrap_or(d.status), d.exposed);
            delivery_items.push(canon(&HandbackDeliveryWire {
                delivery_id: Str(d.delivery_id),
                message_id: MessageIdWire::from_core(d.message_id).ok_or(KernelError::Internal)?,
                from_member_id: Str(d.sender.clone()),
                to_member_id: Str(d.recipient.clone()),
                state: BeforeAfter {
                    before,
                    after: after.state,
                },
                reason: abandoned.contains(&d.delivery_id).then_some(Str(reason)),
                outcome_unknown: after.outcome_unknown,
                exposed: after.exposed,
            })?);
        }
        if delivery_items.len() > MAX_HANDBACK_DELIVERIES {
            return Err(over_cap(
                "deliveries",
                delivery_items.len(),
                MAX_HANDBACK_DELIVERIES,
            ));
        }
        let mut lineage_items: Vec<Vec<u8>> = Vec::new();
        // The live rows plus the referenced generations only (P3-10b3).
        let mut lineage = self.store.live_lineage(&swarm)?;
        let wanted: Vec<(MemberId, u64)> = referenced
            .iter()
            .filter(|(m, g)| {
                !lineage
                    .iter()
                    .any(|l| l.member_id == *m && l.generation == *g)
            })
            .cloned()
            .collect();
        lineage.extend(self.store.lineage_generations(&swarm, &wanted)?);
        lineage.sort_by(|a, b| {
            a.member_id
                .cmp(&b.member_id)
                .then(a.generation.cmp(&b.generation))
        });
        for m in &lineage {
            if !m.is_terminated() || referenced.contains(&(m.member_id.clone(), m.generation)) {
                lineage_items.push(canon(&self.decoded(
                    &swarm,
                    "lineage member",
                    lineage_record(m),
                )?)?);
            }
        }
        if lineage_items.len() > MAX_HANDBACK_LINEAGE {
            return Err(over_cap(
                "lineage",
                lineage_items.len(),
                MAX_HANDBACK_LINEAGE,
            ));
        }
        Ok(Settled {
            write,
            settled,
            lineage: lineage_items,
            intents: intent_items,
            deliveries: delivery_items,
        })
    }

    // ------------------------------------------------------------ hand-back reads

    /// The place that the header of record `h` names, when it is another one than the row
    /// says: the digest covers the header and not the row. A header that does not read is
    /// damage of the Swarm of the row.
    fn misplaced(&self, h: &HandbackMeta) -> Result<Option<Place>, KernelError> {
        let header = self.handback_single(&h.handback_id, StorePart::Header)?;
        let (place, _) = self.decoded(&h.swarm, "handback", stored_place(&header))?;
        Ok(Some(place).filter(|p| *p != Place::of(h)))
    }

    /// The stored record `id` of `swarm`; `not_found` when unknown there or the Swarm
    /// is outside the caller's scopes. A record whose header names another place is
    /// shown to nobody; the other Swarm is marked too if the caller has it.
    fn read_handback(
        &self,
        caller: &Caller,
        swarm: &swarm_kernel_core::ids::SwarmId,
        id: &HandbackId,
    ) -> Result<HandbackMeta, KernelError> {
        self.in_scope(caller, swarm)?;
        let meta = self.store.handback(swarm, id)?.ok_or_else(not_found)?;
        if self.ext.changed_handbacks.contains(id) {
            return Err(self.already_met());
        }
        let Some(place) = self.misplaced(&meta)? else {
            return Ok(meta);
        };
        // A Swarm that the caller does not have is concealed and stays unmarked.
        self.damaged(&place.swarm, "handback");
        Err(self.damaged(swarm, "handback"))
    }

    /// The single item of `part` (`header` or `policy`).
    pub(super) fn handback_single(
        &self,
        id: &HandbackId,
        part: StorePart,
    ) -> Result<Vec<u8>, KernelError> {
        self.store
            .handback_items(id, part, 0, 1)?
            .into_iter()
            .next()
            .ok_or_else(|| self.missing("handback item"))
    }

    /// `paseo.swarm.handback.get` (SPEC §14.10; operator, not gated): one part per page,
    /// read from the item rows (Lead ruling #1438).
    pub(crate) fn swarm_handback_get(
        &mut self,
        caller: &Caller,
        p: SwarmHandbackGetParams,
    ) -> Outcome {
        let (swarm, id) = (p.swarm_id.0, p.handback_id.0);
        let r = self.handback_part(caller, p);
        self.met_in_record(&swarm, &id, r)
    }

    fn handback_part(&mut self, caller: &Caller, p: SwarmHandbackGetParams) -> Outcome {
        caller.operator_id().ok_or(KernelError::Forbidden)?;
        let swarm = p.swarm_id.0;
        let id = p.handback_id.0;
        let meta = self.read_handback(caller, &swarm, &id)?;
        let handback_digest =
            self.decoded(&swarm, "handback", Digest::try_from(meta.digest.clone()))?;
        let mut unbound = p.clone();
        unbound.cursor = None;
        let tag = cursor::params_tag(
            b"swarm-kernel/handback-cursor/2",
            &caller.principal,
            &unbound,
        )?;
        let start: u64 = match &p.cursor {
            None => 0,
            Some(c) => {
                if matches!(p.part, HandbackPart::Header | HandbackPart::Policy) {
                    return Err(invalid("header and policy are single-page"));
                }
                let position = cursor::decode_position(c, tag)?;
                let at = <[u8; 8]>::try_from(position.as_slice())
                    .map_err(|_| invalid("cursor is not valid for these params"))?;
                u64::from_be_bytes(at)
            }
        };
        let result = match p.part {
            HandbackPart::Header => {
                let header = stored_header(&self.handback_single(&id, StorePart::Header)?);
                let mut header = self.decoded(&swarm, "handback item", header)?;
                header.handback_digest = Some(handback_digest.clone());
                header.consumed = meta
                    .consumed
                    .as_ref()
                    .map(|c| {
                        let by = c.consumer_operation_id.parse();
                        Ok::<_, KernelError>(HandbackConsumedWire {
                            consumed_at_ms: uint(c.at.0)?,
                            consumer_operation_id: Str(self.decoded(&swarm, "handback", by)?),
                        })
                    })
                    .transpose()?;
                SwarmHandbackGetResult::Header {
                    handback_digest,
                    header: Box::new(header),
                }
            }
            HandbackPart::Policy => {
                let policy = self.handback_single(&id, StorePart::Policy)?;
                let policy: PolicyWire =
                    self.decoded(&swarm, "handback item", serde_json::from_slice(&policy))?;
                SwarmHandbackGetResult::Policy {
                    handback_digest,
                    policy: Box::new(policy),
                }
            }
            HandbackPart::Lineage => self.page(
                &swarm,
                &id,
                StorePart::Lineage,
                meta.lineage,
                start,
                tag,
                |items, next| SwarmHandbackGetResult::Lineage {
                    handback_digest: handback_digest.clone(),
                    lineage: items,
                    next_cursor: next,
                },
            )?,
            HandbackPart::Intents => self.page(
                &swarm,
                &id,
                StorePart::Intents,
                meta.intents,
                start,
                tag,
                |items, next| SwarmHandbackGetResult::Intents {
                    handback_digest: handback_digest.clone(),
                    intents: items,
                    next_cursor: next,
                },
            )?,
            HandbackPart::Deliveries => self.page(
                &swarm,
                &id,
                StorePart::Deliveries,
                meta.deliveries,
                start,
                tag,
                |items, next| SwarmHandbackGetResult::Deliveries {
                    handback_digest: handback_digest.clone(),
                    deliveries: items,
                    next_cursor: next,
                },
            )?,
        };
        let result = to_object(&result)?;
        // A policy fits one frame at commit time; it can fail to only after
        // `max_frame` was lowered by configuration: `internal` with an operational
        // note, as `message.get` (SPEC §7.1); the other parts stay readable.
        let size = serde_json::to_vec(&result)
            .map_err(|_| KernelError::Internal)?
            .len();
        if size.saturating_add(crate::methods::driver::RESPONSE_OVERHEAD) > self.config.max_frame {
            self.notes.push(format!(
                "handback {id} part {} encodes to {size} bytes, above max_frame {}",
                p.part.to_core().as_str(),
                self.config.max_frame
            ));
            return Err(KernelError::Internal);
        }
        Ok((result, Vec::new()))
    }

    /// The page of `part` from `start`, as `wrap` builds it from the items and the
    /// cursor: the items that fit in `max_frame` (at least one when any remain), read
    /// from the store in batches, and a cursor when more remain.
    #[allow(clippy::too_many_arguments)]
    fn page<T: serde::de::DeserializeOwned>(
        &self,
        swarm: &SwarmId,
        id: &HandbackId,
        part: StorePart,
        total: u64,
        start: u64,
        tag: [u8; 8],
        wrap: impl Fn(Vec<T>, Option<Cursor>) -> SwarmHandbackGetResult,
    ) -> Result<SwarmHandbackGetResult, KernelError> {
        const BATCH: usize = 64;
        if start > total {
            return Err(invalid("cursor is not valid for these params"));
        }
        let cursor_at = |at: u64| cursor::encode_position(tag, &at.to_be_bytes());
        // Everything around the items is counted first, so the caller's check of the
        // whole result never refuses a page cut here. Cursors have one length.
        let around = wrap(Vec::new(), Some(cursor_at(total)?));
        let mut budget = PageBudget::new(&around, self.config.max_frame)?;
        let mut items = Vec::new();
        let mut next = start;
        'fill: while next < total {
            let batch = self.store.handback_items(id, part, next, BATCH)?;
            if batch.is_empty() {
                // The stored count promised more rows.
                return Err(self.damaged(swarm, "handback"));
            }
            for bytes in batch {
                if !budget.take(bytes.len()) {
                    break 'fill;
                }
                items.push(self.decoded(swarm, "handback item", serde_json::from_slice(&bytes))?);
                next = next.saturating_add(1);
            }
        }
        let cursor = if next < total {
            Some(cursor_at(next)?)
        } else {
            None
        };
        Ok(wrap(items, cursor))
    }

    /// Marks the Swarms with an open drain whose manifest is not the one that the answer to
    /// `paseo.swarm.mode.begin` names (SPEC §15.11): the commit would not wait for an item that
    /// is still open.
    pub(crate) fn check_manifests(&mut self) {
        match self.store.drains_at_start() {
            Ok(drains) => {
                for d in drains.iter().filter(|d| !as_begun(d)) {
                    // Recorded here and marked below.
                    let _ = self.decoded(&d.swarm, "manifest item", Err::<(), ()>(()));
                }
            }
            Err(e) => self.notes.push(format!(
                "the check of the open switches failed ({})",
                KernelError::from(e).code().as_str()
            )),
        }
        self.contain_damage();
    }

    /// Keeps back every hand-back record whose items are not the ones its digest was made of
    /// (SPEC §15.11), or whose row says another place than its header: the log names both
    /// Swarms then. `paseo.swarm.handback.get` shows the items without another comparison, so a check that
    /// fails is an error of the start.
    pub(crate) fn check_handbacks(&mut self) -> Result<(), KernelError> {
        let checked = self
            .store
            .handbacks_at_start()
            .map_err(KernelError::from)
            .and_then(|all| {
                for h in all {
                    if self.changed_record(&h)? {
                        // Recorded here and logged below.
                        self.damaged(&h.swarm, "handback");
                        self.ext.changed_handbacks.insert(h.handback_id);
                    }
                }
                Ok(())
            });
        self.contain_damage();
        checked
    }

    /// Whether record `h` is not the one that a hand-back wrote: an item or a value of its row
    /// does not read, its digest is not that of its items, or its header names another place.
    /// The other Swarm is recorded as damaged then. An error is a read that failed for another
    /// reason and says nothing about the record.
    fn changed_record(&self, h: &HandbackMeta) -> Result<bool, KernelError> {
        let changed = match self.whole_record(h) {
            Ok(_) => false,
            Err(KernelError::CorruptStore(_)) => true,
            Err(e) => return Err(e),
        };
        match self.misplaced(h) {
            Ok(None) | Err(KernelError::CorruptStore(_)) => Ok(changed),
            Ok(Some(place)) => {
                // An unknown Swarm has nothing to stop.
                if !matches!(self.store.swarm(&place.swarm), Ok(None)) {
                    self.damaged(&place.swarm, "handback");
                }
                Ok(true)
            }
            Err(e) => Err(e),
        }
    }

    /// The answer `r` of a request for record `id` of `swarm`. When it met damage, the running
    /// kernel says from now on of this record what it would say after a restart (SPEC §15.11):
    /// the record is checked as at the start, and a changed one is kept back.
    fn met_in_record(&mut self, swarm: &SwarmId, id: &HandbackId, r: Outcome) -> Outcome {
        if !matches!(r, Err(KernelError::CorruptStore(_)))
            || self.ext.changed_handbacks.contains(id)
        {
            return r;
        }
        // A record whose row does not read is refused by every read of it.
        let Ok(Some(meta)) = self.store.handback(swarm, id) else {
            return r;
        };
        let changed = self.recheck(swarm, |s| {
            let changed = matches!(s.changed_record(&meta), Ok(true));
            if changed {
                s.damaged(swarm, "handback");
            }
            changed
        });
        if changed {
            self.ext.changed_handbacks.insert(*id);
        }
        r
    }

    /// The single-use consumption of record `h` by `consumer` (SPEC §14.10), shared by
    /// `paseo.swarm.handback.consume` and `swarm receipt consume` (`principal` is
    /// `local:cli` there). Idempotency is keyed on `consumer` alone (Lead ruling #1504
    /// item 10): the same one gets the stored consumption back and nothing is
    /// written; another gets `already_consumed`; a different digest
    /// `digest_differs`, unless the stored one is not that of the items. The first consumption
    /// verifies the whole record.
    pub(super) fn consume_as(
        &mut self,
        h: &HandbackMeta,
        digest: &Digest,
        consumer: &str,
        principal: String,
    ) -> Result<HandbackConsumption, KernelError> {
        if digest.as_str() != h.digest {
            // Either the caller or the stored row has another one than the hand-back gave.
            self.whole_record(h)?;
            return Err(refused(Reason::DigestDiffers));
        }
        match &h.consumed {
            Some(c) if c.consumer_operation_id == consumer => Ok(c.clone()),
            Some(_) => Err(refused(Reason::AlreadyConsumed)),
            None => {
                // The record is verified once, when it is consumed: the stored items
                // must still hash to the digest the consumer names.
                self.whole_record(h)?;
                let consumption = HandbackConsumption {
                    at: self.now(),
                    consumer_operation_id: consumer.to_owned(),
                    principal,
                };
                self.store.consume_handback(HandbackConsume {
                    swarm: h.swarm,
                    handback_id: h.handback_id,
                    digest: h.digest.clone(),
                    consumption: consumption.clone(),
                    audit: vec![audit(
                        "swarm.handback.consumed",
                        format!(
                            "handback {} by {} consumer_operation_id {}",
                            h.handback_id, consumption.principal, consumption.consumer_operation_id
                        ),
                    )],
                })?;
                self.committed()?;
                Ok(consumption)
            }
        }
    }

    /// `paseo.swarm.handback.consume` (SPEC §14.10; operator, not gated): single use. The
    /// first consumer wins; the same `consumer_operation_id` replays the stored result;
    /// another gets `already_consumed`; a different digest `digest_differs`.
    pub(crate) fn swarm_handback_consume(
        &mut self,
        caller: &Caller,
        p: SwarmHandbackConsumeParams,
    ) -> Outcome {
        let (swarm, id) = (p.swarm_id.0, p.handback_id.0);
        let r = self.handback_consumed(caller, p);
        self.met_in_record(&swarm, &id, r)
    }

    fn handback_consumed(&mut self, caller: &Caller, p: SwarmHandbackConsumeParams) -> Outcome {
        caller.operator_id().ok_or(KernelError::Forbidden)?;
        let swarm = p.swarm_id.0;
        let h = self.read_handback(caller, &swarm, &p.handback_id.0)?;
        let consumption = self.consume_as(
            &h,
            &p.handback_digest,
            p.consumer_operation_id.0.as_str(),
            Self::who(caller),
        )?;
        let result = to_object(&SwarmHandbackConsumeResult {
            handback_id: p.handback_id,
            handback_digest: p.handback_digest,
            consumed_at_ms: uint(consumption.at.0)?,
            consumer_operation_id: p.consumer_operation_id,
        })?;
        Ok((result, Vec::new()))
    }
}
