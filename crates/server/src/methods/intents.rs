//! Lifecycle intents after issue (SPEC §14.7–§14.8; P3-9b): `driver.intent_report`,
//! the intent evidence of `driver.reconcile`, lease lapse and revocation,
//! `intent.resolve`, `intent.list`, dependencies (`dependency_failed`, `workspace`
//! placement), `lifecycle.available`, the Apply plan of `policy.commit`,
//! `member.reset` and `paseo.placement.change`.
//!
//! Every write goes through [`Service::commit_intents`], which cancels the
//! dependents of failed or cancelled intents in the same transaction and wakes the
//! attached Driver when something may have become leasable.

use std::collections::{BTreeMap, BTreeSet};

use swarm_kernel_core::authority::{AuthorityRecord, PlacementRecord};
use swarm_kernel_core::binding::{
    EffectDomain, intent_may_have_run, kind_from_0_3_input, may_abandon_intent, may_act_on_intent,
};
use swarm_kernel_core::error::{KernelError, Reason};
use swarm_kernel_core::ids::{BindingKind, DriverId, IntentId, MemberId, ReplayKey, SwarmId};
use swarm_kernel_core::lineage::{
    ApprovedLaunch, Intent, IntentFilter, IntentKind, IntentOrigin, IntentState, IntentUpsert,
    LaunchDigests, LifecycleWrite, LineageState, MAX_INTENTS_PER_SWARM, PlacementWrite, SessionPin,
    SettlementReason, exempt_gate_closed,
};
use swarm_kernel_core::policy::Policy;
use swarm_kernel_core::traits::{MonoMs, SessionRecord, StoreError, TransitionWrite, WallMs};
use swarm_kernel_proto::envelope::Method;
use swarm_kernel_proto::ext_paseo::ExtMethod;
use swarm_kernel_proto::ext_paseo::plan::{PlacementChangeParams, PlacementChangeResult};
use swarm_kernel_proto::ext_paseo::visible::mark_extension;
use swarm_kernel_proto::lifecycle::{
    DriverIntentReportParams, IntentEvidence, IntentEvidenceWire, IntentListParams,
    IntentListResult, IntentOutcomeWire, IntentResolveParams, IntentStateResult, MemberIntentWire,
    MemberResetParams, MemberResetResult, PlanAction, PlanEntryWire, ResolveAction,
};
use swarm_kernel_proto::text::Str;
use swarm_kernel_proto::wire::{DriverBinding, PolicyCommitParams, SessionRef};

use super::Outcome;
use super::domain::Stranded;
use super::lifecycle::{after, digest_bytes, next_seq, refused, replay_in_use, uint};
use super::page::{PageBudget, encoded_len};
use crate::caller::Caller;
use crate::cursor;
use crate::damage::{Unreadable, unreadable};
use crate::ext_paseo::visible::KnownSeen;
use crate::members::Members;
use crate::service::{Service, Store, audit, extension_data, invalid, not_found, to_object};

// ------------------------------------------------------------------ helpers

/// The current `seq`, advancing it for the next intent.
pub(super) fn bump(seq: &mut u64) -> Result<u64, KernelError> {
    let current = *seq;
    *seq = seq.checked_add(1).ok_or(KernelError::Internal)?;
    Ok(current)
}

/// What a new intent carries; [`Service::issue`] fills in the bookkeeping.
pub(super) struct Spec {
    pub kind: IntentKind,
    pub member: Option<MemberId>,
    pub generation: Option<u64>,
    pub origin: IntentOrigin,
    pub expected_session: Option<SessionPin>,
    pub binding: Option<Vec<u8>>,
    pub launch: Option<LaunchDigests>,
    pub placement: Option<PlacementRecord>,
    pub project_ref: Option<String>,
    pub publication_digest: Option<[u8; 32]>,
    pub depends_on: Vec<IntentId>,
    pub replay_key: ReplayKey,
    pub exempt: bool,
    /// The intent's `binding_kind` (SPEC §15.8); `None` takes the kind of `binding`.
    /// Every other intent names its kind: [`Service::issue`] refuses one without.
    pub binding_kind: Option<BindingKind>,
    /// A routing pin set at issue: a `cleanup` carries the pin of the intent it
    /// cleans up (§15.8).
    pub pin: Option<EffectDomain>,
}

impl Spec {
    pub fn new(kind: IntentKind, origin: IntentOrigin, replay_key: ReplayKey) -> Self {
        Self {
            kind,
            member: None,
            generation: None,
            origin,
            expected_session: None,
            binding: None,
            launch: None,
            placement: None,
            project_ref: None,
            publication_digest: None,
            depends_on: Vec::new(),
            replay_key,
            exempt: false,
            binding_kind: None,
            pin: None,
        }
    }
}

/// Whether an `archive` of the session `pinned` is open once `write` commits (Lead
/// #224 N2): one the write plans counts, and a stored one only if the write does not
/// settle it. `stored` is the Swarm's open intents as read for this write.
pub(super) fn archiving(write: &LifecycleWrite, stored: &[Intent], pinned: SessionPin) -> bool {
    let open_archive = |i: &Intent| {
        i.is_open() && i.kind == IntentKind::Archive && i.expected_session == Some(pinned)
    };
    write.intents.iter().any(|u| open_archive(&u.intent))
        || stored.iter().any(|i| {
            open_archive(i)
                && !write
                    .intents
                    .iter()
                    .any(|u| u.intent.intent_id == i.intent_id)
        })
}

pub(super) fn pin(s: &SessionRecord) -> SessionPin {
    SessionPin {
        session_id: s.session_id,
        epoch: s.epoch.get(),
    }
}

pub(super) fn pin_of(r: &SessionRef) -> SessionPin {
    SessionPin {
        session_id: r.session_id.0,
        epoch: r.epoch.get(),
    }
}

/// The lapse rule (SPEC §14.7): `pending` with `outcome_unknown` when the lease
/// declared `idempotent_lifecycle`, else `uncertain`. The outcome is unknown either
/// way, and a later retry keeps that.
fn lapsed(i: &Intent) -> Intent {
    let mut next = i.clone();
    next.outcome_unknown = true;
    next.state = if i.lease.is_some_and(|l| l.idempotent) {
        IntentState::Pending
    } else {
        IntentState::Uncertain
    };
    next
}

/// Whether ending the open intent `i` can leave a native session nobody owns: a
/// `create`, `reset` or `rebind` that is `dispatching`, `uncertain`, or `pending` with
/// `outcome_unknown`. Its `replay_key` then needs a `cleanup` (SPEC §14.7).
pub(super) fn may_have_run(i: &Intent) -> bool {
    i.kind.completes_by_bind()
        && match i.state {
            IntentState::Dispatching | IntentState::Uncertain => true,
            IntentState::Pending => i.outcome_unknown,
            _ => false,
        }
}

/// Whether an earlier lease of `i` may have created a native session although the Driver
/// definitely refused the current one (SPEC §14.7): that refusal speaks for its own
/// lease only. While `dispatching`, `outcome_unknown` still says how the earlier leases
/// ended; the lapse to `uncertain` overwrote it, so there any earlier lease counts.
fn earlier_lease_may_have_run(i: &Intent) -> bool {
    i.kind.completes_by_bind()
        && match i.state {
            IntentState::Dispatching => i.outcome_unknown,
            IntentState::Uncertain => i.lease_epoch > 1,
            _ => false,
        }
}

pub(crate) fn settle(
    i: &Intent,
    state: IntentState,
    reason: Option<SettlementReason>,
    now: WallMs,
) -> Intent {
    let mut next = i.clone();
    next.state = state;
    next.reason = reason;
    next.settled_at = Some(now);
    next
}

pub(crate) fn upsert(next: Intent, stored: &Intent) -> IntentUpsert {
    IntentUpsert {
        intent: next,
        expected: Some((stored.state, stored.lease_epoch)),
    }
}

fn state_result(
    state: IntentState,
) -> Result<serde_json::Map<String, serde_json::Value>, KernelError> {
    to_object(&IntentStateResult { state: Str(state) })
}

/// The result `intents` of a plan or placement write: the new intents that name a
/// member, in issue order.
pub(super) fn member_intents(write: &LifecycleWrite) -> Vec<MemberIntentWire> {
    let mut new: Vec<&Intent> = write
        .intents
        .iter()
        .filter(|u| u.expected.is_none())
        .map(|u| &u.intent)
        .collect();
    new.sort_by_key(|i| i.seq);
    new.into_iter()
        .filter_map(|i| {
            i.member.as_ref().map(|m| MemberIntentWire {
                member_id: Str(m.clone()),
                intent_id: Str(i.intent_id),
            })
        })
        .collect()
}

/// Whose `driver.intents` may give more after a write: `any` of the Swarm's intents, and
/// `kernel` for a connection that sees only those of the kernel (SPEC §15.12).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Freed {
    pub any: bool,
    pub kernel: bool,
}

/// What the Apply plan adds to a `kernel` `policy.commit` (SPEC §14.8).
pub(crate) struct KernelCommit {
    pub write: LifecycleWrite,
    pub deliveries: Vec<TransitionWrite>,
    pub intents: Vec<MemberIntentWire>,
}

/// The plan fields of a request that issues an Apply plan (SPEC §14.8):
/// `policy.commit`, and `swarm.create` with its `create` entries (§15.5).
#[derive(Clone, Copy)]
pub(crate) struct PlanRequest<'a> {
    pub plan: Option<&'a [swarm_kernel_proto::lifecycle::PlanEntryWire]>,
    pub publication: Option<&'a swarm_kernel_proto::ext_paseo::plan::PublicationWire>,
    pub workspace: Option<&'a swarm_kernel_proto::ext_paseo::plan::WorkspaceWire>,
}

impl<'a> From<&'a PolicyCommitParams> for PlanRequest<'a> {
    fn from(p: &'a PolicyCommitParams) -> Self {
        Self {
            plan: p.plan.as_deref(),
            publication: p.publication.as_ref(),
            workspace: p.workspace.as_ref(),
        }
    }
}

impl<S: Store> Service<S> {
    // ------------------------------------------------------------ commit

    /// Commits `write` after cancelling, transitively and in the same transaction,
    /// every `pending` dependent of an intent the write fails or cancels
    /// (`dependency_failed`). Marks `lifecycle.available` when an intent leaves
    /// `dispatching` or is issued, since that can make another one leasable.
    pub(crate) fn commit_intents(&mut self, mut write: LifecycleWrite) -> Result<(), KernelError> {
        let (stranded, wake) = self.prepare_lifecycle_write(&mut write)?;
        let swarm = write.swarm;
        self.store.commit_lifecycle(write)?;
        self.stranded.extend(stranded);
        self.mark_lifecycle_available(swarm, wake);
        Ok(())
    }

    /// What [`Self::commit_intents`] adds to `write` before the store commits it: the
    /// cascade, the strands and the pins that end. Returns the stranded deliveries and
    /// for whom the commit may make another intent leasable.
    pub(crate) fn prepare_lifecycle_write(
        &self,
        write: &mut LifecycleWrite,
    ) -> Result<(Vec<Stranded>, Freed), KernelError> {
        if !write.intents.is_empty() {
            self.cascade_dependencies(write)?;
        }
        // A change of a member's current session strands its bound deliveries in
        // the same transaction (SPEC §15.9).
        let stranded = self.strand_for_session_changes(write)?;
        // The pin ends when the intent is proven not to have run (SPEC §15.8 "Proven no
        // effect"). A `cleanup`'s pin is a routing rule and stays.
        for u in &mut write.intents {
            let i = &mut u.intent;
            if i.kind != IntentKind::Cleanup
                && !i.state.is_terminal()
                && !intent_may_have_run(i.state, i.outcome_unknown)
            {
                i.pin = None;
            }
        }
        let freed = self.freed_by(write)?;
        Ok((stranded, freed))
    }

    /// For whom `write` may make an intent leasable.
    fn freed_by(&self, write: &LifecycleWrite) -> Result<Freed, KernelError> {
        let idle = |u: &&IntentUpsert| u.intent.state != IntentState::Dispatching;
        let mut freed = Freed {
            any: write.intents.iter().any(|u| idle(&u)),
            kernel: false,
        };
        let changed = |u: &&IntentUpsert| u.expected.map(|(s, _)| s) != Some(u.intent.state);
        let (hidden, own): (Vec<_>, Vec<_>) = write
            .intents
            .iter()
            .filter(idle)
            .filter(changed)
            .partition(|u| u.intent.is_extension());
        freed.kernel = !own.is_empty();
        // An intent of the extension counts only when one of the kernel waits for it.
        // Anything else would tell when the extension works.
        let hidden: Vec<&Intent> = hidden
            .iter()
            .filter(|u| u.expected.is_some())
            .map(|u| &u.intent)
            .collect();
        if !freed.kernel && !hidden.is_empty() {
            freed.kernel = self.store.open_intents(&write.swarm)?.iter().any(|i| {
                !i.is_extension()
                    && i.state == IntentState::Pending
                    && hidden.iter().any(|h| {
                        i.depends_on.contains(&h.intent_id)
                            || (i.member.is_some() && i.member == h.member)
                    })
            });
        }
        Ok(freed)
    }

    /// [`Self::commit_intents`] for a request: the after-commit fault point follows.
    pub(crate) fn commit_lifecycle_write(
        &mut self,
        write: LifecycleWrite,
    ) -> Result<(), KernelError> {
        self.commit_intents(write)?;
        self.committed()
    }

    pub(crate) fn mark_lifecycle_available(&mut self, swarm: SwarmId, freed: Freed) {
        for (extension, pending) in [(true, freed.any), (false, freed.kernel)] {
            if pending {
                self.lifecycle_available
                    .entry((swarm, extension))
                    .or_insert((None, false))
                    .1 = true;
            }
        }
    }

    fn cascade_dependencies(&self, write: &mut LifecycleWrite) -> Result<(), KernelError> {
        let ended: BTreeSet<IntentId> = write
            .intents
            .iter()
            .filter(|u| matches!(u.intent.state, IntentState::Failed | IntentState::Cancelled))
            .map(|u| u.intent.intent_id)
            .collect();
        if ended.is_empty() {
            return Ok(());
        }
        // Only pending intents are cancelled: the open ones are enough (P3-10b3).
        let stored = self.store.open_intents(&write.swarm)?;
        let now = write.at;
        let touched: BTreeSet<IntentId> =
            write.intents.iter().map(|u| u.intent.intent_id).collect();
        for i in waiting_for(&stored, ended, &touched) {
            write.audit.push(audit(
                "intent.dependency_failed",
                format!("intent {} kind {}", i.intent_id, i.kind),
            ));
            write.intents.push(upsert(
                settle(
                    i,
                    IntentState::Cancelled,
                    Some(SettlementReason::DependencyFailed),
                    now,
                ),
                i,
            ));
        }
        Ok(())
    }

    /// The intents that end with `intent` when it is abandoned now, for the summary of
    /// `operator approve`.
    pub fn ends_with(&self, intent: &Intent) -> Result<Vec<Intent>, KernelError> {
        let stored = self.store.open_intents(&intent.swarm)?;
        let ended = BTreeSet::from([intent.intent_id]);
        let waiting = waiting_for(&stored, ended.clone(), &ended);
        Ok(waiting.into_iter().cloned().collect())
    }

    /// A new `pending` intent at `seq`; `create` intents of admitted lineage members
    /// use `create_intent` (their admission deadline), everything else expires with
    /// its kind's lifetime.
    pub(super) fn issue(
        &self,
        spec: Spec,
        swarm: SwarmId,
        seq: u64,
        now: WallMs,
    ) -> Result<Intent, KernelError> {
        let kind = spec.kind;
        let binding_kind = match spec.binding_kind {
            Some(k) => k,
            None => match &spec.binding {
                Some(b) => {
                    serde_json::from_slice::<DriverBinding>(b)
                        .map_err(|_| KernelError::Internal)?
                        .kind
                }
                // Every caller names the kind; none is ever guessed (Lead #201).
                None => return Err(KernelError::Internal),
            },
        };
        Ok(Intent {
            intent_id: self.new_intent_id()?,
            swarm,
            seq,
            kind,
            member: spec.member,
            generation: spec.generation,
            origin: spec.origin,
            expected_session: spec.expected_session,
            binding: spec.binding,
            launch: spec.launch,
            placement: spec.placement,
            project_ref: spec.project_ref,
            publication_digest: spec.publication_digest,
            depends_on: spec.depends_on,
            replay_key: spec.replay_key,
            state: IntentState::Pending,
            lease_epoch: 0,
            outcome_unknown: false,
            lease: None,
            binding_kind,
            pin: spec.pin,
            issued_at: now,
            expires_at: after(now, kind.ttl_ms()),
            settled_at: None,
            reason: None,
            exempt: spec.exempt,
        })
    }

    /// Ends the open `create`, `reset` or `rebind` `i`, which can no longer be bound,
    /// inside `write` (SPEC §14.7): when it may have run it becomes `failed` with
    /// `reason`, and a `cleanup` under its `replay_key` takes its place, at `seq`.
    /// Returns that cleanup's ID, or `None` (and writes nothing) when `i` never ran.
    pub(super) fn end_with_cleanup(
        &self,
        write: &mut LifecycleWrite,
        i: &Intent,
        reason: SettlementReason,
        origin: IntentOrigin,
        seq: &mut u64,
    ) -> Result<Option<IntentId>, KernelError> {
        if !may_have_run(i) {
            return Ok(None);
        }
        write.intents.push(upsert(
            settle(i, IntentState::Failed, Some(reason), write.at),
            i,
        ));
        self.push_cleanup(write, i, origin, seq).map(Some)
    }

    /// Issues the `cleanup` that takes over the `replay_key` of `i`, which ends earlier
    /// in `write`, at `seq`. Returns its ID.
    fn push_cleanup(
        &self,
        write: &mut LifecycleWrite,
        i: &Intent,
        origin: IntentOrigin,
        seq: &mut u64,
    ) -> Result<IntentId, KernelError> {
        // Cleaning up after the extension is its work too (SPEC §15.12). The row keeps that:
        // the intent it cleans up may be gone long before it.
        let origin = if i.is_extension() {
            IntentOrigin::Placement
        } else {
            origin
        };
        let mut spec = Spec::new(IntentKind::Cleanup, origin, i.replay_key.clone());
        spec.member = i.member.clone();
        spec.generation = i.generation;
        spec.exempt = true;
        // Only the driver and kind that may have acted know the native object under
        // the `replay_key` (SPEC §15.8): the cleanup is pinned there.
        spec.binding_kind = Some(intent_kind(i));
        spec.pin = effect_domain(i);
        let cleanup = self.issue(spec, write.swarm, bump(seq)?, write.at)?;
        let id = cleanup.intent_id;
        write.intents.push(IntentUpsert {
            intent: cleanup,
            expected: None,
        });
        Ok(id)
    }

    /// The `archive` of the native object behind `session`, for its owner (SPEC §15.8).
    pub(super) fn archive_of(
        &self,
        session: &SessionRecord,
        generation: Option<u64>,
        origin: IntentOrigin,
        seq: u64,
        now: WallMs,
    ) -> Result<Intent, KernelError> {
        let key = ReplayKey::parse(&format!(
            "kernel-archive:{}:{}",
            session.session_id,
            session.epoch.get()
        ))
        .map_err(super::lifecycle::internal)?;
        let mut spec = Spec::new(IntentKind::Archive, origin, key);
        spec.member = Some(session.member.clone());
        spec.generation = generation;
        spec.expected_session = Some(pin(session));
        spec.binding = Some(session.binding.clone());
        spec.exempt = true;
        self.issue(spec, session.swarm, seq, now)
    }

    /// After a definite refusal ended `i` (its stored form) as `failed` in `write`: when
    /// an earlier lease may have run, a `cleanup` follows, because nothing else will bind
    /// or end what that lease created (SPEC §14.7).
    fn clean_up_after_refusal(
        &self,
        write: &mut LifecycleWrite,
        i: &Intent,
    ) -> Result<(), KernelError> {
        if !earlier_lease_may_have_run(i) {
            return Ok(());
        }
        // After the intents that this write already issues.
        let issued = write.intents.iter().map(|u| u.intent.seq).max();
        let mut seq = next_seq(self.store.intent_max_seq(&write.swarm)?.max(issued))?;
        let id = self.push_cleanup(write, i, IntentOrigin::Superseded, &mut seq)?;
        write.audit.push(audit(
            "intent.refused.cleanup",
            format!(
                "intent {} kind {} lease_epoch {} cleanup {id}",
                i.intent_id, i.kind, i.lease_epoch
            ),
        ));
        Ok(())
    }

    /// The intent named by a driver or operator request: unknown or outside the
    /// caller's scopes is `not_found`; a non-`kernel` Swarm `not_kernel_primary`.
    fn named_intent(
        &self,
        caller: &Caller,
        id: &IntentId,
    ) -> Result<(Intent, AuthorityRecord), KernelError> {
        let intent = self.intent_for(caller, id)?.ok_or_else(not_found)?;
        self.in_scope(caller, &intent.swarm)?;
        let record = self.kernel_record(&intent.swarm)?;
        Ok((intent, record))
    }

    /// A policy member or a lineage member with any retained generation, live or
    /// terminated (the `not_found` / `revision_mismatch` split of reset and
    /// placement). A live member needs no read; otherwise one indexed point read.
    pub(super) fn known_member(
        &self,
        swarm: &SwarmId,
        members: &Members,
        member: &MemberId,
    ) -> Result<bool, KernelError> {
        Ok(members.policy.member(member).is_some()
            || members.latest.contains_key(member)
            || (members.kernel && self.latest_lineage(swarm, member)?.is_some()))
    }

    /// The member's current session and generation for an intent that acts on it:
    /// a policy member, or an `active` lineage member whose session is of its active
    /// generation. `None` when it has no such session.
    fn current_of(
        &self,
        swarm: &SwarmId,
        members: &Members,
        member: &MemberId,
    ) -> Result<(Option<SessionRecord>, Option<u64>), KernelError> {
        let generation = if members.policy.member(member).is_some() {
            None
        } else {
            Some(
                members
                    .latest
                    .get(member)
                    .filter(|m| m.state == LineageState::Active)
                    .ok_or_else(|| refused(Reason::RevisionMismatch))?
                    .generation,
            )
        };
        let session = self
            .store
            .current_session(swarm, member)?
            .filter(|s| members.owns(s));
        Ok((session, generation))
    }

    // ------------------------------------------------------------ lapse and revocation

    /// Lapses intent leases whose TTL ran out (SPEC §14.7, lease TTL as §8). Timers
    /// stay until the lapse commits, so a failed write is retried next tick.
    pub(crate) fn intent_lease_tick(&mut self, now: WallMs, mono: MonoMs) {
        let due: Vec<(IntentId, u64)> = self
            .intent_leases
            .iter()
            .filter(|(_, (_, deadline))| mono >= *deadline)
            .map(|(id, (epoch, _))| (*id, *epoch))
            .collect();
        for (id, lease_epoch) in due {
            let spent = match self.store.intent(&id) {
                // Nothing lapses in a Swarm that is not served; after a restart no
                // attachment has the lease, and it lapses for that.
                Ok(Some(i)) if self.is_damaged(&i.swarm) => true,
                Ok(Some(i))
                    if i.state == IntentState::Dispatching && i.lease_epoch == lease_epoch =>
                {
                    self.lapse_intents(&i.swarm, std::slice::from_ref(&i), "lease_ttl", now)
                        .is_ok()
                }
                Ok(_) => true,
                Err(StoreError::Corrupt(_)) => true,
                Err(_) => false,
            };
            self.contain_damage();
            if spent {
                self.intent_leases.remove(&id);
            }
        }
    }

    /// Lapses every `dispatching` intent of `swarm` leased under a `driver_epoch`
    /// other than the current attachment's (SPEC §14.2 revocation, §14.7).
    pub(crate) fn revoke_intent_leases(&mut self, swarm: &SwarmId) -> Result<(), KernelError> {
        // Per driver (SPEC §15.4): only leases whose attachment is gone or superseded.
        let stale: Vec<Intent> = self
            .store
            .open_intents(swarm)?
            .into_iter()
            .filter(|i| {
                i.state == IntentState::Dispatching
                    && !i
                        .lease
                        .is_some_and(|l| self.issued_to_current(swarm, l.principal, l.attach_epoch))
            })
            .collect();
        if stale.is_empty() {
            return Ok(());
        }
        let now = self.wall_now();
        self.lapse_intents(swarm, &stale, "attachment_revoked", now)
    }

    fn lapse_intents(
        &mut self,
        swarm: &SwarmId,
        intents: &[Intent],
        why: &str,
        now: WallMs,
    ) -> Result<(), KernelError> {
        let record = self.kernel_record(swarm)?;
        let mut write = LifecycleWrite::new(*swarm, now, record.lineage_revision);
        for i in intents {
            let next = lapsed(i);
            write.audit.push(audit(
                "intent.lapsed",
                format!(
                    "intent {} lease_epoch {} {why} state {}",
                    i.intent_id, i.lease_epoch, next.state
                ),
            ));
            write.intents.push(upsert(next, i));
        }
        self.commit_intents(write)?;
        for i in intents {
            self.intent_leases.remove(&i.intent_id);
        }
        Ok(())
    }

    // ------------------------------------------------------------ driver.intent_report

    pub(crate) fn driver_intent_report(
        &mut self,
        caller: &Caller,
        p: DriverIntentReportParams,
    ) -> Outcome {
        caller.driver_id().ok_or(KernelError::Forbidden)?;
        let i = self
            .intent_for(caller, &p.intent_id.0)?
            .ok_or_else(not_found)?;
        self.in_scope(caller, &i.swarm)?;
        // A pinned intent, live or settled, belongs to its effect domain (SPEC §15.8
        // "Unknown outcomes never cross domains"). Only a caller that can act in the
        // domain now passes: the pinned principal, on the connection that holds its
        // current attachment to a `kernel` Swarm, which declares the pinned kind.
        // Everyone else (another principal; the pinned principal on a superseded or
        // a second connection, or without an attachment; any caller once the Swarm
        // is no longer `kernel`) gets the answer for an unknown intent before any
        // authority, state or epoch answer (Lead #195 item 3, #228 N4, #256 option B,
        // #275 D3): the report names no Swarm, so any other answer would tell a known
        // ID from an unknown one. Callers in the domain meet the fencing below.
        // Unpinned intents keep `not_kernel_primary` and `not_attached` (their
        // existence is listed by `intent.list`, §14.7).
        if let Some(pin) = &i.pin {
            let record = self.authority_of(&i.swarm)?;
            let in_domain = caller.driver_id() == Some(pin.principal)
                && record.is_kernel()
                && self.check_attached(caller, &record).is_ok()
                && self.may_act_pinned(caller, &i);
            if !in_domain {
                return Err(not_found());
            }
        }
        // The params name no Swarm, so the gate could not tell a created one, which takes no
        // data of the extension (SPEC §15.12). Not before the domain, for the same reason.
        if p.outcome.carries_extension() && self.authority_of(&i.swarm)?.is_created() {
            return Err(extension_data());
        }
        let record = self.kernel_record(&i.swarm)?;
        self.check_attached(caller, &record)?;
        let now = self.now();
        // The terminal rule (§7.1): a repeat of the outcome that settled it answers
        // with its state; anything else on a terminal intent is `conflict`.
        // An abandoned intent's last lessee reporting on its last lease meets the
        // terminal rule whatever the outcome, with an audit event: the report may be
        // evidence of a native effect (SPEC §15.8 "abandon", R4 precedence).
        if i.reason == Some(SettlementReason::Abandoned)
            && p.lease_epoch.get() == i.lease_epoch
            && i.lease.is_some_and(|l| l.principal == caller.driver_id())
        {
            let mut write = LifecycleWrite::new(i.swarm, now, record.lineage_revision);
            write.audit.push(audit(
                "intent.report_after_abandon",
                format!(
                    "intent {} kind {} lease_epoch {} outcome {} by {}",
                    i.intent_id,
                    i.kind,
                    i.lease_epoch,
                    outcome_name(&p.outcome),
                    Self::who(caller)
                ),
            ));
            self.commit_lifecycle_write(write)?;
            return Err(KernelError::Conflict("the intent was abandoned"));
        }
        if i.state.is_terminal() && p.lease_epoch.get() == i.lease_epoch {
            let repeat = match (&p.outcome, i.state) {
                (IntentOutcomeWire::Done { .. }, IntentState::Done) => true,
                (
                    IntentOutcomeWire::Refused {
                        retryable: false, ..
                    },
                    IntentState::Failed,
                ) => i.reason.is_none(),
                _ => false,
            };
            return if repeat {
                Ok((state_result(i.state)?, Vec::new()))
            } else {
                Err(KernelError::Conflict(
                    "the intent is already in another final state",
                ))
            };
        }
        if p.lease_epoch.get() != i.lease_epoch || i.state != IntentState::Dispatching {
            return Err(KernelError::StaleLease);
        }
        // Issued to this attachment, which still declares the intent's kind (a reattach
        // that dropped the kind lapsed the lease, SPEC §15.4 "Kinds").
        if !i
            .lease
            .is_some_and(|l| self.issued_to_caller(caller, &i.swarm, l.principal, l.attach_epoch))
            || !self.may_act_pinned(caller, &i)
        {
            return Err(refused(Reason::EpochAdvanced));
        }
        let mut write = LifecycleWrite::new(i.swarm, now, record.lineage_revision);
        let detail = format!(
            "intent {} kind {} lease_epoch {} by {}",
            i.intent_id,
            i.kind,
            i.lease_epoch,
            Self::who(caller)
        );
        let next = match &p.outcome {
            IntentOutcomeWire::Done { placement } => {
                if i.kind.completes_by_bind() {
                    return Err(refused(Reason::BindRequired));
                }
                match (i.kind, placement) {
                    (IntentKind::Workspace, Some(placement)) => {
                        let placement = placement.to_core();
                        // Dependents carry the new placement (§14.7).
                        for d in self.store.open_intents(&i.swarm)? {
                            if d.state == IntentState::Pending
                                && d.depends_on.contains(&i.intent_id)
                            {
                                let mut carried = d.clone();
                                carried.placement = Some(PlacementRecord::Paseo(placement.clone()));
                                write.intents.push(upsert(carried, &d));
                            }
                        }
                        write.placement = Some(PlacementWrite {
                            expected: record.placement_revision,
                            placement,
                        });
                    }
                    (IntentKind::Workspace, None) => {
                        return Err(invalid("a workspace intent's done report needs placement"));
                    }
                    (_, Some(_)) => {
                        return Err(invalid("placement is reported only for a workspace intent"));
                    }
                    (_, None) => {}
                }
                write.audit.push(audit("intent.done", detail));
                self.end_archived(&mut write, &i)?;
                settle(&i, IntentState::Done, None, now)
            }
            IntentOutcomeWire::Refused { retryable, reason } => {
                write.audit.push(audit(
                    "intent.refused",
                    format!(
                        "{detail} retryable {retryable} reason_bytes {}",
                        reason.as_str().len()
                    ),
                ));
                if *retryable {
                    let mut next = i.clone();
                    next.state = IntentState::Pending;
                    if i.lease.is_some_and(|l| l.idempotent) {
                        next.outcome_unknown = false;
                    }
                    next
                } else {
                    settle(&i, IntentState::Failed, None, now)
                }
            }
            IntentOutcomeWire::Uncertain {} => {
                write.audit.push(audit("intent.uncertain", detail));
                lapsed(&i)
            }
        };
        let state = next.state;
        write.intents.push(upsert(next, &i));
        // Only a final refusal fails an intent here.
        if state == IntentState::Failed {
            self.clean_up_after_refusal(&mut write, &i)?;
        }
        self.commit_lifecycle_write(write)?;
        self.intent_leases.remove(&i.intent_id);
        Ok((state_result(state)?, Vec::new()))
    }

    // ------------------------------------------------------------ driver.reconcile

    /// The `intents` evidence of `driver.reconcile` (SPEC §14.7): applied only for a
    /// `kernel` Swarm the caller's connection is attached to, and only with the
    /// intent's current `lease_epoch`, to
    ///
    /// - a `dispatching` intent leased at the current `driver_epoch`;
    /// - an `uncertain` one, whatever `driver_epoch` and Driver leased it: a lost
    ///   connection has already lapsed the lease when the Driver reconnects. Every
    ///   new lease raises `lease_epoch`, so a matching one names the lapsed lease.
    ///
    /// Other entries are ignored. One transaction per Swarm, after the deliveries.
    pub(crate) fn reconcile_intents(
        &mut self,
        caller: &Caller,
        entries: &[IntentEvidenceWire],
    ) -> Result<(), KernelError> {
        let now = self.now();
        let mut by_swarm: BTreeMap<SwarmId, (AuthorityRecord, Vec<(Intent, IntentEvidence)>)> =
            BTreeMap::new();
        for e in entries {
            let (i, record) = match self.named_intent(caller, &e.intent_id.0) {
                Ok(found) => found,
                Err(_) => continue,
            };
            if self.check_attached(caller, &record).is_err() {
                continue;
            }
            // Evidence counts only from the pinned principal's current attachment that
            // declares the kind (SPEC §15.4 "Who may give evidence", §15.8), whatever
            // `attach_epoch` leased it; an unpinned intent that may have run takes none.
            let live = i.lease_epoch == e.lease_epoch.get()
                && self.may_act_pinned(caller, &i)
                && match i.state {
                    IntentState::Dispatching => i.lease.is_some_and(|l| {
                        self.issued_to_caller(caller, &i.swarm, l.principal, l.attach_epoch)
                    }),
                    // Only a Driver that can lease intents can have evidence for one.
                    IntentState::Uncertain => caller.lifecycle,
                    _ => false,
                };
            let entry = by_swarm
                .entry(i.swarm)
                .or_insert_with(|| (record, Vec::new()));
            // A second entry for one intent: the first one decides.
            if live && !entry.1.iter().any(|(x, _)| x.intent_id == i.intent_id) {
                entry.1.push((i, e.evidence));
            }
        }
        for (swarm, (record, items)) in by_swarm {
            if self.is_damaged(&swarm) {
                continue;
            }
            // Damage of one Swarm keeps no evidence from another.
            let done = self.reconcile_swarm(swarm, &record, items, now);
            self.contained(done)?;
        }
        Ok(())
    }

    /// The evidence for the intents of one Swarm, in one transaction.
    fn reconcile_swarm(
        &mut self,
        swarm: SwarmId,
        record: &AuthorityRecord,
        items: Vec<(Intent, IntentEvidence)>,
        now: WallMs,
    ) -> Result<(), KernelError> {
        let mut write = LifecycleWrite::new(swarm, now, record.lineage_revision);
        let mut ended: Vec<IntentId> = Vec::new();
        let mut archived: Vec<Intent> = Vec::new();
        for (i, evidence) in items {
            let next = match evidence {
                IntentEvidence::Done
                    if matches!(
                        i.kind,
                        IntentKind::Archive | IntentKind::Cleanup | IntentKind::Publish
                    ) =>
                {
                    if i.kind == IntentKind::Archive {
                        archived.push(i.clone());
                    }
                    settle(&i, IntentState::Done, None, now)
                }
                // `done` for a bind-completed or workspace intent proves nothing
                // the kernel can apply: it needs the bind or the report.
                IntentEvidence::Done => {
                    write.audit.push(audit(
                        "intent.reconcile.ignored",
                        format!("intent {} kind {} evidence done", i.intent_id, i.kind),
                    ));
                    continue;
                }
                IntentEvidence::Refused => settle(&i, IntentState::Failed, None, now),
                // `not_attempted` speaks for this lease only, `unknown` for none:
                // the outcome stays unknown, and only the operator can retry.
                IntentEvidence::NotAttempted | IntentEvidence::Unknown
                    if i.state == IntentState::Uncertain =>
                {
                    continue;
                }
                IntentEvidence::NotAttempted => {
                    let mut next = i.clone();
                    next.state = IntentState::Pending;
                    next
                }
                IntentEvidence::Unknown => lapsed(&i),
            };
            write.audit.push(audit(
                "intent.reconcile",
                format!(
                    "intent {} kind {} lease_epoch {} state {}",
                    i.intent_id, i.kind, i.lease_epoch, next.state
                ),
            ));
            ended.push(i.intent_id);
            let failed = next.state == IntentState::Failed;
            write.intents.push(upsert(next, &i));
            // Only `refused` evidence fails an intent here.
            if failed {
                self.clean_up_after_refusal(&mut write, &i)?;
            }
        }
        // After every entry: an end supersedes only intents this write leaves alone.
        for i in &archived {
            self.end_archived(&mut write, i)?;
        }
        if !write.intents.is_empty() || !write.audit.is_empty() {
            self.commit_intents(write)?;
        }
        // Only now: a lease whose evidence was not stored still has to lapse.
        for id in ended {
            self.intent_leases.remove(&id);
        }
        Ok(())
    }

    // ------------------------------------------------------------ intent.resolve

    pub(crate) fn intent_resolve(&mut self, caller: &Caller, p: IntentResolveParams) -> Outcome {
        let operator = caller.operator_id().ok_or(KernelError::Forbidden)?;
        let (i, record) = self.named_intent(caller, &p.intent_id.0)?;
        let key = Self::op_key(caller, Method::IntentResolve, &p.operation_id.0);
        let digest = Self::params_digest(&p)?;
        if let Some(result) = self.replay(caller, &key, &digest)? {
            return Ok((result, Vec::new()));
        }
        // `abandon` accepts every non-terminal intent; `retry` only an `uncertain` one
        // (SPEC §15.8).
        let open = match p.action {
            ResolveAction::Abandon => may_abandon_intent(i.state),
            ResolveAction::Retry => i.state == IntentState::Uncertain,
        };
        if !open {
            return Err(refused(Reason::IntentClosed));
        }
        let now = self.now();
        let accept = p.accept_duplicate == Some(true);
        let next = match p.action {
            ResolveAction::Abandon => settle(
                &i,
                IntentState::Failed,
                Some(SettlementReason::Abandoned),
                now,
            ),
            ResolveAction::Retry => {
                let idempotent = i.lease.is_some_and(|l| l.idempotent);
                if !idempotent && !accept {
                    return Err(refused(Reason::AcceptDuplicateRequired));
                }
                let mut next = i.clone();
                next.state = IntentState::Pending;
                // A new lifetime, except where the admission deadline decides (§14.4).
                if i.kind != IntentKind::Create || i.generation.is_none() {
                    next.expires_at = after(now, i.kind.ttl_ms());
                }
                next
            }
        };
        let state = next.state;
        let result = state_result(state)?;
        let mut write = LifecycleWrite::new(i.swarm, now, record.lineage_revision);
        write.audit.push(audit(
            "intent.resolve",
            format!(
                "intent {} kind {} action {} accept_duplicate {accept} by {operator}",
                i.intent_id,
                i.kind,
                match p.action {
                    ResolveAction::Abandon => "abandon",
                    ResolveAction::Retry => "retry",
                }
            ),
        ));
        if p.action == ResolveAction::Abandon {
            let ran = intent_may_have_run(i.state, i.outcome_unknown);
            let domain = i.pin.as_ref().map_or_else(
                || "none".to_owned(),
                |d| format!("{} {}", d.principal, d.kind),
            );
            write.audit.push(audit(
                "intent.abandoned",
                format!(
                    "intent {} kind {} member {} domain {domain} may_have_run {ran}{} by {operator}",
                    i.intent_id,
                    i.kind,
                    i.member.as_ref().map_or("-", |m| m.as_str()),
                    if ran {
                        " operator accepts a possible native leftover or duplicate"
                    } else {
                        ""
                    }
                ),
            ));
        }
        write.intents.push(upsert(next, &i));
        // Who looks this operation up names no intent, so the result says it (SPEC §15.12).
        let mut stored = result.clone();
        if i.is_extension() {
            mark_extension(&mut stored);
        }
        write.operation = Some(self.operation(key, digest, &stored)?);
        self.commit_lifecycle_write(write)?;
        // Its open lease, if any, closes with it.
        self.intent_leases.remove(&i.intent_id);
        Ok((result, Vec::new()))
    }

    // ------------------------------------------------------------ routing (§15.8)

    /// Whether `caller` may act on `i` under its pin (SPEC §15.8): its attachment
    /// declares the intent's kind, and a pinned intent stays with its principal and
    /// kind. An intent that may have run without a recorded pin takes no one.
    pub(crate) fn may_act_pinned(&self, caller: &Caller, i: &Intent) -> bool {
        caller.driver_id().is_some_and(|d| self.is_in_domain(&d, i))
    }

    fn is_in_domain(&self, driver: &DriverId, i: &Intent) -> bool {
        let Some(a) = self.attachments.get(&i.swarm, driver) else {
            return false;
        };
        may_act_on_intent(
            intent_may_have_run(i.state, i.outcome_unknown),
            i.pin.as_ref(),
            &intent_kind(i),
            driver,
            &a.kinds,
        )
    }

    /// Whether `driver` may lease the `pending` intent `i` (SPEC §15.8 routing): the
    /// pin rule, then by kind. `archive` goes only to the owner of the session it
    /// names. `reset` goes to nobody once its expected session stopped being current;
    /// until then only to that session's owner when the kinds match, else to any
    /// attachment that declared the kind. `cleanup` goes only where its pin says;
    /// `create` and the extension's kinds to any attachment that declared the kind.
    pub(crate) fn may_lease_intent(
        &self,
        driver: &DriverId,
        i: &Intent,
    ) -> Result<bool, KernelError> {
        if !self.is_in_domain(driver, i) {
            return Ok(false);
        }
        let named = |pin: Option<SessionPin>| -> Result<Option<SessionRecord>, KernelError> {
            let Some(pin) = pin else {
                return Ok(None);
            };
            Ok(self
                .store
                .session(&pin.session_id)?
                .filter(|s| s.swarm == i.swarm && s.epoch.get() == pin.epoch))
        };
        if self.replaces_ended(i)?.is_some() {
            return Ok(false);
        }
        Ok(match i.kind {
            IntentKind::Archive => {
                named(i.expected_session)?.is_some_and(|s| s.owner.is_driver(*driver))
            }
            IntentKind::Reset => match named(i.expected_session)? {
                Some(s) => {
                    let kind = self.decoded(&s.swarm, "session", session_kind(&s))?;
                    kind != intent_kind(i) || s.owner.is_driver(*driver)
                }
                None => true,
            },
            // The pin (checked above) is the cleanup's whole routing rule.
            _ => true,
        })
    }

    /// The session an open `reset` or `rebind` was to replace, when it is no longer the
    /// member's current one, so that the intent can never bind. The end of a session
    /// settles these with it (§15.4), except where a revocation met damaged records:
    /// then the tick settles them once the records are readable (Lead #391).
    fn replaces_ended(&self, i: &Intent) -> Result<Option<SessionRecord>, KernelError> {
        if !matches!(i.kind, IntentKind::Reset | IntentKind::Rebind) || !i.is_open() {
            return Ok(None);
        }
        let (Some(named), Some(member)) = (i.expected_session, &i.member) else {
            return Ok(None);
        };
        let current = self.store.current_session(&i.swarm, member)?;
        if current.is_some_and(|s| pin(&s) == named) {
            return Ok(None);
        }
        let named_one = self.store.session(&named.session_id)?;
        let named_one = named_one.filter(|s| s.swarm == i.swarm);
        // A session keeps its epoch, so one of the two rows is damaged, and nobody can say
        // whether the intent may still run.
        if named_one.as_ref().is_some_and(|s| pin(s) != named) {
            return Err(self.damaged(&i.swarm, "intent"));
        }
        Ok(named_one)
    }

    /// The sessions that [`Self::replaces_ended`] finds for `open`, each once.
    pub(super) fn replaced_by_nothing(
        &self,
        open: &[Intent],
    ) -> Result<Vec<SessionRecord>, KernelError> {
        let mut ended: Vec<SessionRecord> = Vec::new();
        for i in open {
            if let Some(s) = self.replaces_ended(i)?
                && !ended.iter().any(|e| e.session_id == s.session_id)
            {
                ended.push(s);
            }
        }
        Ok(ended)
    }

    // ------------------------------------------------------------ intent.list

    pub(crate) fn intent_list(&mut self, caller: &Caller, p: IntentListParams) -> Outcome {
        let swarm = p.swarm_id.0;
        self.in_scope(caller, &swarm)?;
        let now = self.now();
        let record = self.kernel_record(&swarm)?;
        let limit = usize::from(p.limit.unwrap_or(IntentListParams::DEFAULT_LIMIT));
        if !(1..=usize::from(IntentListParams::MAX_LIMIT)).contains(&limit) {
            return Err(invalid("limit must be 1-200"));
        }
        let mut unbound = p.clone();
        unbound.cursor = None;
        let tag = cursor::params_tag(
            b"swarm-kernel/intent-list-cursor/3",
            &caller.principal,
            &unbound,
        )?;
        // The position is the last intent returned, by its ID: its `seq` would show how many
        // hidden intents are between two rows (SPEC §15.12). One that this caller cannot
        // name is no position, whatever the reason.
        let before: Option<u64> = match &p.cursor {
            None => None,
            Some(c) => {
                let position = cursor::decode_position(c, tag)?;
                let last = <[u8; 16]>::try_from(position.as_slice())
                    .ok()
                    .map(|id| IntentId::from_u128(u128::from_be_bytes(id)))
                    .map(|id| self.intent_for(caller, &id))
                    .transpose()?
                    .flatten()
                    .filter(|i| i.swarm == swarm)
                    .ok_or_else(cursor::invalid)?;
                Some(last.seq)
            }
        };
        let policy_revision = self.store.policy(&swarm)?.map_or(0, |r| r.revision);
        // Newest first; one row past the page shows whether another follows
        // (P3-10b3: the store reads one page, not the history).
        let filter = IntentFilter {
            state: p.state.as_ref().map(|s| s.0),
            member: p.member_id.as_ref().map(|m| m.0.clone()),
            kernel_only: !caller.extension,
            before,
        };
        let rows: Vec<Intent> =
            self.store
                .intents_page(&swarm, &filter, limit.saturating_add(1))?;
        let cursor_at =
            |row: &Intent| cursor::encode_position(tag, &row.intent_id.as_u128().to_be_bytes());
        let mut result = IntentListResult {
            intents: Vec::new(),
            next_cursor: rows.first().map(cursor_at).transpose()?,
            as_of: self.as_of(caller, &record, policy_revision, now)?,
        };
        // Fewer intents than asked when the result would not fit in `max_frame`.
        let mut budget = PageBudget::new(&result, self.config.max_frame)?;
        let mut known = KnownSeen::new();
        let mut last: Option<&Intent> = None;
        let mut more = false;
        for row in &rows {
            if result.intents.len() >= limit {
                more = true;
                break;
            }
            let wire = self.intent_shown(caller, row, &mut known)?;
            if !budget.take(encoded_len(&wire)?) {
                more = true;
                break;
            }
            result.intents.push(wire);
            last = Some(row);
        }
        result.next_cursor = last.filter(|_| more).map(cursor_at).transpose()?;
        Ok((to_object(&result)?, Vec::new()))
    }

    // ------------------------------------------------------------ member.reset

    pub(crate) fn member_reset(&mut self, caller: &Caller, p: MemberResetParams) -> Outcome {
        let swarm = p.swarm_id.0;
        self.in_scope(caller, &swarm)?;
        let operator = caller.operator_id().ok_or(KernelError::Forbidden)?;
        let key = Self::op_key(caller, Method::MemberReset, &p.operation_id.0);
        let digest = Self::params_digest(&p)?;
        if let Some(result) = self.replay(caller, &key, &digest)? {
            return Ok((result, Vec::new()));
        }
        let now = self.now();
        let record = self.kernel_record(&swarm)?;
        let members = self.members(&swarm)?.ok_or_else(not_found)?;
        let member = p.member_id.0.clone();
        if !self.known_member(&swarm, &members, &member)? {
            return Err(not_found());
        }
        let (session, generation) = self.current_of(&swarm, &members, &member)?;
        let session = session
            .filter(|s| pin(s) == pin_of(&p.expected_session))
            .ok_or_else(|| refused(Reason::RevisionMismatch))?;
        // Whatever launch an earlier driver session left behind (SPEC §15.4 "Resets").
        if session.owner.driver().is_none() {
            return Err(refused(Reason::KindChangeGated));
        }
        let launch = self
            .launch_of(&swarm, &member, generation)?
            .ok_or_else(|| refused(Reason::LaunchUnknown))?;
        // A token-only reset never changes a member's kind (SPEC §15.8): the approved
        // launch's kind must be the expected session's, which a pull-only session
        // (`none`) never is. A kind change goes through a gated plan.
        if launch.binding_kind != self.decoded(&swarm, "session", session_kind(&session))? {
            return Err(refused(Reason::KindChangeGated));
        }
        let intents = self.store.open_intents(&swarm)?;
        if replay_in_use(&intents, &p.replay_key.0) {
            return Err(refused(Reason::ReplayKeyInUse));
        }
        self.intent_caps(&intents, Some(&member))?;
        let mut spec = Spec::new(
            IntentKind::Reset,
            IntentOrigin::Reset,
            p.replay_key.0.clone(),
        );
        spec.member = Some(member.clone());
        spec.generation = generation;
        spec.expected_session = Some(pin(&session));
        spec.launch = Some(launch.launch);
        spec.placement = record.placement();
        spec.binding_kind = Some(launch.binding_kind);
        let seq = next_seq(self.store.intent_max_seq(&swarm)?)?;
        let intent = self.issue(spec, swarm, seq, now)?;
        let result = to_object(&MemberResetResult {
            intent_id: Str(intent.intent_id),
        })?;
        let mut write = LifecycleWrite::new(swarm, now, record.lineage_revision);
        write.audit.push(audit(
            "member.reset",
            format!(
                "member {member} session {} epoch {} intent {} by {operator}",
                session.session_id,
                session.epoch.get(),
                intent.intent_id
            ),
        ));
        write.intents.push(IntentUpsert {
            intent,
            expected: None,
        });
        let result = self.store_result(caller, key, digest, &mut write, result)?;
        self.commit_lifecycle_write(write)?;
        Ok((result, Vec::new()))
    }

    /// The launch that `member` was last bound with (SPEC §14.8 `member.reset`).
    /// `generation` is `None` for a policy member. One that the policy adopted has it under its
    /// live generation or under 0, whichever was bound last: a bind removes the other. A ledger
    /// from an older kernel can hold both when nothing says which is right, and then there is
    /// none.
    fn launch_of(
        &self,
        swarm: &SwarmId,
        member: &MemberId,
        generation: Option<u64>,
    ) -> Result<Option<ApprovedLaunch>, KernelError> {
        let of = |g: u64| self.store.approved_launch(swarm, member, g);
        if let Some(g) = generation {
            return Ok(of(g)?);
        }
        let configured = of(0)?;
        let Some(live) = self.adopted(swarm, member)? else {
            return Ok(configured);
        };
        Ok(match (configured, of(live.generation)?) {
            (Some(_), Some(_)) => None,
            (one, other) => one.or(other),
        })
    }

    // ------------------------------------------------------------ placement.change

    pub(crate) fn placement_change(
        &mut self,
        caller: &Caller,
        p: PlacementChangeParams,
    ) -> Outcome {
        let swarm = p.swarm_id.0;
        self.in_scope(caller, &swarm)?;
        let operator = caller.operator_id().ok_or(KernelError::Forbidden)?;
        let key = Self::op_key(
            caller,
            Method::Extension(ExtMethod::PlacementChange),
            &p.operation_id.0,
        );
        let digest = Self::params_digest(&p)?;
        if let Some(result) = self.replay(caller, &key, &digest)? {
            return Ok((result, Vec::new()));
        }
        let now = self.now();
        let record = self.kernel_record(&swarm)?;
        if p.expected_placement_revision.get() != record.placement_revision {
            return Err(refused(Reason::RevisionMismatch));
        }
        let members = self.members(&swarm)?.ok_or_else(not_found)?;
        let intents = self.store.open_intents(&swarm)?;
        let placement = p.placement.to_core();
        let mut seen_members = BTreeSet::new();
        let mut seen_keys = BTreeSet::new();
        let mut planned = Vec::with_capacity(p.rebind.len());
        for e in &p.rebind {
            let member = e.member_id.0.clone();
            if !seen_members.insert(member.clone()) || !seen_keys.insert(e.replay_key.0.clone()) {
                return Err(invalid("rebind names a member or replay_key twice"));
            }
            if !self.known_member(&swarm, &members, &member)? {
                return Err(not_found());
            }
            let (session, generation) = self.current_of(&swarm, &members, &member)?;
            let session = session
                .filter(|s| pin(s) == pin_of(&e.expected_session))
                .ok_or_else(|| refused(Reason::RevisionMismatch))?;
            if replay_in_use(&intents, &e.replay_key.0) {
                return Err(refused(Reason::ReplayKeyInUse));
            }
            self.intent_caps(&intents, Some(&member))?;
            planned.push((member, generation, session, e.replay_key.0.clone()));
        }
        let open = intents.iter().filter(|i| i.is_open() && !i.exempt).count();
        if open.saturating_add(planned.len()) > MAX_INTENTS_PER_SWARM {
            return Err(self.busy());
        }
        let mut write = LifecycleWrite::new(swarm, now, record.lineage_revision);
        let mut seq = next_seq(self.store.intent_max_seq(&swarm)?)?;
        for (member, generation, session, replay_key) in planned {
            let mut spec = Spec::new(IntentKind::Rebind, IntentOrigin::Placement, replay_key);
            spec.member = Some(member);
            spec.generation = generation;
            spec.expected_session = Some(pin(&session));
            spec.placement = Some(PlacementRecord::Paseo(placement.clone()));
            // A rebind moves the session's own native object.
            spec.binding_kind = Some(self.decoded(&swarm, "session", session_kind(&session))?);
            let intent = self.issue(spec, swarm, seq, now)?;
            seq = seq.checked_add(1).ok_or(KernelError::Internal)?;
            write.intents.push(IntentUpsert {
                intent,
                expected: None,
            });
        }
        let revision = record
            .placement_revision
            .checked_add(1)
            .ok_or(KernelError::Internal)?;
        write.placement = Some(PlacementWrite {
            expected: record.placement_revision,
            placement,
        });
        let issued = member_intents(&write);
        let result = to_object(&PlacementChangeResult {
            placement_revision: uint(revision)?,
            intents: issued,
        })?;
        write.audit.push(audit(
            "placement.change",
            format!(
                "placement_revision {revision} rebind {} by {operator}",
                p.rebind.len()
            ),
        ));
        write.operation = Some(self.operation(key, digest, &result)?);
        self.commit_lifecycle_write(write)?;
        Ok((result, Vec::new()))
    }

    // ------------------------------------------------------------ Apply plan

    /// The Apply plan of a `kernel` `policy.commit` (SPEC §14.8), added to `write`
    /// (which already holds the `parent_removed` cascade). Checks every entry before
    /// issuing anything: `plan_invalid`, then `plan_incomplete`, then `member_busy`,
    /// `replay_key_in_use` and the caps.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn apply_plan(
        &mut self,
        write: &mut LifecycleWrite,
        members: Option<&Members>,
        next: &Policy,
        p: PlanRequest<'_>,
    ) -> Result<(), KernelError> {
        let swarm = write.swarm;
        let now = write.at;
        let plan = p.plan.ok_or_else(|| refused(Reason::PlanInvalid))?;
        let restore = p.workspace.is_some();
        // 1. Shape: one entry per member, unique replay keys, no archive/reset in a
        // Restore.
        let mut keys: BTreeSet<&ReplayKey> = BTreeSet::new();
        let mut planned: BTreeSet<&MemberId> = BTreeSet::new();
        for e in plan {
            if !planned.insert(&e.member_id.0) || !keys.insert(&e.replay_key.0) {
                return Err(refused(Reason::PlanInvalid));
            }
            if restore && e.action != PlanAction::Create {
                return Err(refused(Reason::PlanInvalid));
            }
        }
        for extra in [
            p.publication.as_ref().map(|x| &x.replay_key.0),
            p.workspace.as_ref().map(|x| &x.replay_key.0),
        ]
        .into_iter()
        .flatten()
        {
            if !keys.insert(extra) {
                return Err(refused(Reason::PlanInvalid));
            }
        }
        // 2. Each entry against the current sessions and the new policy.
        let current_policy = members.map(|m| m.policy.clone());
        // One point read for each member of the current policy and of the plan (P3-10b3).
        // The plan can name a member that this policy adopts, and it may be running.
        let ids: BTreeSet<&MemberId> = current_policy
            .iter()
            .flat_map(|c| c.members())
            .map(|m| &m.id)
            .chain(planned.iter().copied())
            .collect();
        let sessions: BTreeMap<MemberId, SessionRecord> = self.current_sessions_of(&swarm, ids)?;
        let in_current = |id: &MemberId| {
            current_policy
                .as_ref()
                .is_some_and(|c| c.member(id).is_some())
        };
        for e in plan {
            let id = &e.member_id.0;
            let kept = next.member(id).is_some();
            let session = sessions.get(id).filter(|_| in_current(id));
            // A pull-only session has nothing to archive, and only a named driver's kind
            // replaces it (SPEC §15.4).
            let pull_only = session.is_some_and(|s| s.owner.driver().is_none());
            let ok = match e.action {
                PlanAction::Create => kept && !sessions.contains_key(id),
                PlanAction::Reset => {
                    kept && !(pull_only && e.binding_kind.is_none())
                        && session.is_some_and(|s| {
                            e.expected_session
                                .as_ref()
                                .is_some_and(|x| pin(s) == pin_of(x))
                        })
                }
                PlanAction::Archive => {
                    (kept || in_current(id))
                        && !pull_only
                        && session.is_some_and(|s| {
                            e.expected_session
                                .as_ref()
                                .is_some_and(|x| pin(s) == pin_of(x))
                        })
                }
            };
            if !ok {
                return Err(refused(Reason::PlanInvalid));
            }
        }
        // 3. Every removed configured member with a driver's current session is archived.
        // A pull-only one only ends (`end_removed_sessions`).
        if let Some(current) = &current_policy {
            for m in current.members() {
                let removed = next.member(&m.id).is_none();
                let archived = plan
                    .iter()
                    .any(|e| e.action == PlanAction::Archive && e.member_id.0 == m.id);
                let native = sessions
                    .get(&m.id)
                    .is_some_and(|s| s.owner.driver().is_some());
                if removed && native && !archived {
                    return Err(refused(Reason::PlanIncomplete));
                }
            }
        }
        // 4. Busy members, replay keys in use, caps.
        let intents = self.store.open_intents(&swarm)?;
        let closing: BTreeSet<IntentId> =
            write.intents.iter().map(|u| u.intent.intent_id).collect();
        let open: Vec<&Intent> = intents
            .iter()
            .filter(|i| i.is_open() && !closing.contains(&i.intent_id))
            .collect();
        if plan.iter().any(|e| {
            open.iter()
                .any(|i| i.member.as_ref() == Some(&e.member_id.0))
        }) {
            return Err(refused(Reason::MemberBusy));
        }
        let pending_new: Vec<&Intent> = write
            .intents
            .iter()
            .filter(|u| u.expected.is_none())
            .map(|u| &u.intent)
            .collect();
        if keys.iter().any(|k| {
            open.iter().any(|i| i.replay_key == **k)
                || pending_new.iter().any(|i| i.replay_key == **k)
        }) {
            return Err(refused(Reason::ReplayKeyInUse));
        }
        let extra = plan
            .len()
            .saturating_add(usize::from(p.publication.is_some()))
            .saturating_add(usize::from(p.workspace.is_some()));
        let counted = open.iter().filter(|i| !i.exempt).count();
        // The exempt-intent gate holds for a plan that issues any counted intent
        // (Lead ruling #1516); a plan that issues none cannot grow the open set.
        if counted.saturating_add(extra) > MAX_INTENTS_PER_SWARM
            || (extra > 0 && exempt_gate_closed(&intents))
        {
            return Err(self.busy());
        }
        // 5. Issue: workspace, publication, then the entries in plan order.
        let mut seq = next_seq(self.store.intent_max_seq(&swarm)?)?;
        if let Some(max) = pending_new.iter().map(|i| i.seq).max() {
            seq = seq.max(max.checked_add(1).ok_or(KernelError::Internal)?);
        }
        // The bind-completing intents of a removed configured member can no longer be
        // bound (§14.3). It has no plan entry, so no current session either: with one,
        // its open intents were `member_busy` above. A member that the policy adopted
        // before it bound has a `create` of its lineage generation.
        let removed = |i: &&&Intent| {
            i.kind.completes_by_bind()
                && i.member
                    .as_ref()
                    .is_some_and(|id| in_current(id) && next.member(id).is_none())
        };
        for i in open.iter().filter(removed) {
            let superseded = SettlementReason::Superseded;
            let origin = IntentOrigin::Superseded;
            if self
                .end_with_cleanup(write, i, superseded, origin, &mut seq)?
                .is_none()
            {
                write.intents.push(upsert(
                    settle(i, IntentState::Cancelled, Some(superseded), now),
                    i,
                ));
            }
            write.audit.push(audit(
                "intent.superseded",
                format!("intent {} kind {} member removed", i.intent_id, i.kind),
            ));
        }
        let origin = if restore {
            IntentOrigin::Restore
        } else {
            IntentOrigin::Apply
        };
        // The placement at issue (SPEC §15.8); a Swarm that this write creates has no
        // stored record yet.
        let placement = match &write.create {
            Some(new) => new.authority.placement(),
            None => self.authority_of(&swarm)?.placement(),
        };
        let mut roots: Vec<IntentId> = Vec::new();
        if let Some(w) = &p.workspace {
            let mut spec = Spec::new(
                IntentKind::Workspace,
                IntentOrigin::Restore,
                w.replay_key.0.clone(),
            );
            spec.project_ref = Some(w.project_ref.as_str().to_owned());
            spec.binding_kind = Some(w.binding_kind.0.clone());
            let intent = self.issue(spec, swarm, bump(&mut seq)?, now)?;
            roots.push(intent.intent_id);
            write.intents.push(IntentUpsert {
                intent,
                expected: None,
            });
        }
        if let Some(pb) = &p.publication {
            let mut spec = Spec::new(IntentKind::Publish, origin, pb.replay_key.0.clone());
            spec.publication_digest = Some(digest_bytes(&pb.publication_digest)?);
            spec.binding_kind = Some(pb.binding_kind.0.clone());
            spec.depends_on = roots.clone();
            let intent = self.issue(spec, swarm, bump(&mut seq)?, now)?;
            roots.push(intent.intent_id);
            write.intents.push(IntentUpsert {
                intent,
                expected: None,
            });
        }
        for e in plan {
            write.intents.push(IntentUpsert {
                intent: self.plan_intent(
                    e,
                    &sessions,
                    &roots,
                    &placement,
                    origin,
                    swarm,
                    bump(&mut seq)?,
                    now,
                )?,
                expected: None,
            });
        }
        write.audit.push(audit(
            "policy.plan",
            format!(
                "entries {} publication {} workspace {}",
                plan.len(),
                p.publication.is_some(),
                restore
            ),
        ));
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn plan_intent(
        &self,
        e: &PlanEntryWire,
        sessions: &BTreeMap<MemberId, SessionRecord>,
        roots: &[IntentId],
        placement: &Option<PlacementRecord>,
        origin: IntentOrigin,
        swarm: SwarmId,
        seq: u64,
        now: WallMs,
    ) -> Result<Intent, KernelError> {
        let kind = match e.action {
            PlanAction::Create => IntentKind::Create,
            PlanAction::Reset => IntentKind::Reset,
            PlanAction::Archive => IntentKind::Archive,
        };
        let mut spec = Spec::new(kind, origin, e.replay_key.0.clone());
        spec.member = Some(e.member_id.0.clone());
        if let (Some(l), Some(pr)) = (&e.launch_digest, &e.prompt_digest) {
            spec.launch = Some(LaunchDigests {
                launch: digest_bytes(l)?,
                prompt: digest_bytes(pr)?,
            });
        }
        let session = sessions.get(&e.member_id.0);
        let named = e.binding_kind.as_ref().map(|k| k.0.clone());
        match e.action {
            // Every create and reset waits for the publication (and the Workspace).
            PlanAction::Create | PlanAction::Reset => {
                spec.depends_on = roots.to_vec();
                spec.placement.clone_from(placement);
            }
            PlanAction::Archive => spec.binding = session.map(|s| s.binding.clone()),
        }
        // The kind of the new session (SPEC §15.8, Lead #201): the entry's; absent,
        // a `reset` keeps the expected session's kind and a `create` is 0.3 input. A
        // reset naming another kind is the gated kind change.
        spec.binding_kind = match e.action {
            PlanAction::Create => Some(named.unwrap_or_else(kind_from_0_3_input)),
            PlanAction::Reset => match named {
                Some(k) => Some(k),
                None => session
                    .map(|s| self.decoded(&swarm, "session", session_kind(s)))
                    .transpose()?,
            },
            PlanAction::Archive => None,
        };
        if e.action != PlanAction::Create {
            spec.expected_session = session.map(pin);
        }
        self.issue(spec, swarm, seq, now)
    }

    // ------------------------------------------------------------ bind supersession

    /// A bind that replaces `previous` (SPEC §14.7 revocation): the member's other open
    /// intents pinned to it are superseded inside `write`. A `reset` or `rebind` that
    /// may have run is `failed` with a `cleanup` intent under its `replay_key`; one that
    /// never ran is `cancelled`. An `archive` stays open, since nothing else ends the
    /// replaced native session, unless the new session uses that `same_object`. A
    /// session that ends without a new bind (SPEC §15.4 "A session ends") uses the
    /// same rule with no `completing` intent. `seq` is the next free intent sequence
    /// number, shared by every call that adds to one `write`.
    pub(crate) fn supersede_pinned(
        &self,
        write: &mut LifecycleWrite,
        previous: &SessionRecord,
        same_object: bool,
        completing: Option<&IntentId>,
        seq: &mut u64,
        now: WallMs,
    ) -> Result<(), KernelError> {
        let old = pin(previous);
        let intents = self.store.open_intents(&write.swarm)?;
        for i in &intents {
            // An intent this write already settles is left to that settlement.
            let settled_here = write
                .intents
                .iter()
                .any(|u| u.intent.intent_id == i.intent_id);
            if Some(&i.intent_id) == completing
                || settled_here
                || !i.is_open()
                || i.expected_session != Some(old)
            {
                continue;
            }
            let superseded = SettlementReason::Superseded;
            let origin = IntentOrigin::Superseded;
            if self
                .end_with_cleanup(write, i, superseded, origin, seq)?
                .is_none()
            {
                let archive_wanted = i.kind == IntentKind::Archive && !same_object;
                if i.state != IntentState::Pending || archive_wanted {
                    continue;
                }
                write.intents.push(upsert(
                    settle(i, IntentState::Cancelled, Some(superseded), now),
                    i,
                ));
            }
            write.audit.push(audit(
                "intent.superseded",
                format!(
                    "intent {} kind {} session {}",
                    i.intent_id, i.kind, previous.session_id
                ),
            ));
        }
        Ok(())
    }
}

/// The `pending` intents of `stored` that wait for one of `ended`, directly or through
/// another one, without those that the same write settles already (`touched`).
fn waiting_for<'a>(
    stored: &'a [Intent],
    mut ended: BTreeSet<IntentId>,
    touched: &BTreeSet<IntentId>,
) -> Vec<&'a Intent> {
    let mut found = Vec::new();
    // Bounded: every pass finds at least one stored `pending` intent or is the last, so
    // there are at most as many passes as open intents in the Swarm (1,024 capped, plus
    // cap-exempt termination intents; a plan adds at most 512 + 2).
    loop {
        let next: Vec<&Intent> = stored
            .iter()
            .filter(|i| {
                i.state == IntentState::Pending
                    && !touched.contains(&i.intent_id)
                    && !ended.contains(&i.intent_id)
                    && i.depends_on.iter().any(|d| ended.contains(d))
            })
            .collect();
        if next.is_empty() {
            return found;
        }
        ended.extend(next.iter().map(|i| i.intent_id));
        found.extend(next);
    }
}

/// The `binding_kind` of an intent (SPEC §15.8).
pub(crate) fn intent_kind(i: &Intent) -> BindingKind {
    i.binding_kind.clone()
}

/// The effect domain an intent may have acted in (SPEC §15.8): its pin, else the
/// principal of its last lease with its kind.
pub(crate) fn effect_domain(i: &Intent) -> Option<EffectDomain> {
    i.pin.clone().or_else(|| {
        i.lease
            .and_then(|l| l.principal)
            .map(|principal| EffectDomain {
                principal,
                kind: intent_kind(i),
            })
    })
}

/// The kind of a stored session's binding.
pub(crate) fn session_kind(s: &SessionRecord) -> Result<BindingKind, Unreadable> {
    Ok(serde_json::from_slice::<DriverBinding>(&s.binding)
        .map_err(unreadable)?
        .kind)
}

fn outcome_name(o: &IntentOutcomeWire) -> &'static str {
    match o {
        IntentOutcomeWire::Done { .. } => "done",
        IntentOutcomeWire::Refused { .. } => "refused",
        IntentOutcomeWire::Uncertain {} => "uncertain",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use swarm_kernel_core::ids::{IntentId, SessionId, SwarmId};

    fn archive_of(n: u128, pinned: SessionPin, state: IntentState) -> Intent {
        Intent {
            intent_id: IntentId::from_u128(n),
            swarm: SwarmId::from_u128(1),
            seq: 1,
            kind: IntentKind::Archive,
            member: None,
            generation: None,
            origin: IntentOrigin::Terminate,
            expected_session: Some(pinned),
            binding: None,
            launch: None,
            placement: None,
            project_ref: None,
            publication_digest: None,
            depends_on: Vec::new(),
            replay_key: ReplayKey::parse("rk").expect("replay key"),
            state,
            lease_epoch: 0,
            outcome_unknown: false,
            lease: None,
            binding_kind: BindingKind::paseo(),
            pin: None,
            issued_at: WallMs(0),
            expires_at: WallMs(1),
            settled_at: None,
            reason: None,
            exempt: true,
        }
    }

    /// Lead #224 N2: the archive check sees the write's own plans, both an archive
    /// it issues and a stored one it settles.
    #[test]
    fn archiving_sees_what_the_write_plans() {
        let pinned = SessionPin {
            session_id: SessionId::from_u128(7),
            epoch: 1,
        };
        let other = SessionPin {
            session_id: SessionId::from_u128(8),
            epoch: 1,
        };
        let empty = LifecycleWrite::new(SwarmId::from_u128(1), WallMs(0), 0);
        let stored = vec![archive_of(1, pinned, IntentState::Pending)];
        assert!(archiving(&empty, &stored, pinned));
        assert!(!archiving(&empty, &stored, other));
        assert!(!archiving(&empty, &[], pinned));

        let mut planned = LifecycleWrite::new(SwarmId::from_u128(1), WallMs(0), 0);
        planned.intents.push(IntentUpsert {
            intent: archive_of(2, pinned, IntentState::Pending),
            expected: None,
        });
        assert!(archiving(&planned, &[], pinned));

        let mut settling = LifecycleWrite::new(SwarmId::from_u128(1), WallMs(0), 0);
        settling.intents.push(IntentUpsert {
            intent: archive_of(1, pinned, IntentState::Cancelled),
            expected: Some((IntentState::Pending, 0)),
        });
        assert!(!archiving(&settling, &stored, pinned));
    }
}
