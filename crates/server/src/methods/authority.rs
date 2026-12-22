//! Protocol 0.3 authority methods and gates (SPEC §14.1, §14.2): `swarm.mode.get`,
//! `swarm.list`, `operation.lookup`, `driver.attach`, the single attached Driver
//! connection per `kernel` Swarm, lease revocation, and the version, managed-native,
//! attachment and admission gates in front of the 0.1/0.2 methods.
//!
//! No production path makes a Swarm `kernel` yet (P3-10); only test fixtures do.

use std::collections::{BTreeMap, BTreeSet};

use swarm_kernel_core::authority::{
    AttachRefusal, AttachmentRecord, AuthorityRecord, decide_attach,
};
use swarm_kernel_core::availability::AvailableCause;
use swarm_kernel_core::delivery::{DeliveryEvent, DeliveryState};
use swarm_kernel_core::error::{KernelError, Reason};
use swarm_kernel_core::ids::{BindingKind, SwarmId};
use swarm_kernel_core::lineage::TerminateScope;
use swarm_kernel_core::traits::{AttachWrite, DriverRef, OperationKey, SwarmRecord};
use swarm_kernel_proto::authority::{
    AuthorityRecordWire, DriverAttachParams, DriverAttachResult, HandbackRefWire,
    OperationLookupParams, OperationLookupResult, RegistrationWire, StoredMismatch, SwarmListEntry,
    SwarmListParams, SwarmListResult, SwarmModeGetParams, SwarmModeGetResult, TransitionView,
};
use swarm_kernel_proto::envelope::{Method, Named, Params};
use swarm_kernel_proto::handshake::Version;
use swarm_kernel_proto::text::{Digest, Str, Uint53};

use super::Outcome;
use super::page::{PageBudget, encoded_len};
use crate::caller::{Caller, ConnectionId};
use crate::event::Event;
use crate::service::{Service, Store, audit, holder_traits, to_object};

/// The Driver connection attached to a `kernel` Swarm, at the epoch its attach set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Attachment {
    pub connection: ConnectionId,
    pub epoch: u64,
    /// The attaching principal's `attach_epoch` (SPEC §15.4), stored per principal.
    pub attach_epoch: u64,
}

/// Volatile attachment state. Attachments belong to live connections, so a restart
/// starts with none: every lease issued to an attachment lapses (no revival).
#[derive(Debug, Default)]
pub(crate) struct Attachments {
    pub by_swarm: BTreeMap<SwarmId, Attachment>,
    /// Connections whose attachment to a Swarm was superseded while they stayed open
    /// (`attachment_revoked` rather than `not_attached`).
    pub revoked: BTreeSet<(ConnectionId, SwarmId)>,
}

fn refused(reason: Reason) -> KernelError {
    KernelError::Refused(reason)
}

fn stored(_: StoredMismatch) -> KernelError {
    KernelError::CorruptStore
}

fn uint(value: u64) -> Result<Uint53, KernelError> {
    Uint53::try_from(value).map_err(|_| KernelError::CorruptStore)
}

/// Methods that admit new work: refused while a switch is open (SPEC §14.2
/// admission gate).
fn is_admission(method: Method) -> bool {
    matches!(
        method,
        Method::MessageSend
            | Method::PolicyCommit
            | Method::MemberSpawn
            | Method::MemberApprove
            | Method::MemberReset
            | Method::PlacementChange
    )
}

/// The member and lifecycle methods (SPEC §14.6, §14.7): `conflict` /
/// `not_kernel_primary` unless the Swarm's authority is `kernel` (§14.2 admission
/// gate; design ruling 3: one authority per Swarm).
fn is_kernel_only(method: Method) -> bool {
    matches!(
        method,
        Method::MemberSpawn
            | Method::MemberApprove
            | Method::MemberReject
            | Method::MemberTerminate
            | Method::LineageGet
            | Method::MemberProposals
            | Method::DriverIntents
            | Method::DriverIntentReport
            | Method::IntentResolve
            | Method::IntentList
            | Method::MemberReset
            | Method::PlacementChange
            // SPEC §14.11 reads of kernel state (P3-11b: fail closed on `native`).
            | Method::CapabilityCheck
            | Method::SwarmStatus
            | Method::DriverAvailability
    )
}

/// Driver binding and admission methods that name their Swarm: refused on a managed
/// `native` Swarm at every version (SPEC §14.2). Leases, reports and
/// reconcile/occupancy entries are gated per item.
fn is_driver_write(method: Method) -> bool {
    matches!(method, Method::SessionBind | Method::MessageSend)
}

/// A driver's member-scoped Feed read: `message.get` / `message.list` with a
/// `viewer` (SPEC §14.11). Refused on a managed `native` Swarm like a write.
fn is_driver_feed_read(params: &Params) -> bool {
    match params {
        Params::MessageGet(p) => p.viewer.is_some(),
        Params::MessageList(p) => p.viewer.is_some(),
        _ => false,
    }
}

/// Methods accepted on a `kernel` Swarm only from its attached connection, among
/// those that name their Swarm (SPEC §14.2).
fn is_attached_only(params: &Params) -> bool {
    match params {
        Params::SessionBind(_)
        | Params::MessageSend(_)
        | Params::MemberSpawn(_)
        | Params::DriverIntents(_)
        | Params::DriverAvailability(_) => true,
        Params::MemberTerminate(p) => p.scope.0 == TerminateScope::One,
        Params::MessageGet(p) => p.viewer.is_some(),
        Params::MessageList(p) => p.viewer.is_some(),
        _ => false,
    }
}

/// How a Driver may act on one Swarm's deliveries and sessions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DriverAccess {
    /// 0.1/0.2 rules: a never-switched `native` Swarm.
    Native,
    /// The caller's connection is attached at this `driver_epoch`.
    Attached(u64),
    /// Refused, with the error a request naming only this Swarm would get.
    Refused(DriverRefusal),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DriverRefusal {
    /// The record could not be read: fail closed.
    Corrupt,
    Error(Reason),
    /// A lower session on a `kernel` or managed `native` Swarm.
    Forbidden,
}

impl DriverRefusal {
    pub fn error(self) -> KernelError {
        match self {
            DriverRefusal::Corrupt => KernelError::CorruptStore,
            DriverRefusal::Error(r) => refused(r),
            DriverRefusal::Forbidden => KernelError::Forbidden,
        }
    }
}

impl<S: Store> Service<S> {
    /// The authority record of a registered Swarm; a registered Swarm without a
    /// readable record is corrupt (fail closed).
    pub(crate) fn authority_of(&self, swarm: &SwarmId) -> Result<AuthorityRecord, KernelError> {
        self.store
            .authority(swarm)?
            .ok_or(KernelError::CorruptStore)
    }

    /// `not_attached` or `attachment_revoked` unless `caller`'s connection holds the
    /// Swarm's attachment at its current `driver_epoch`.
    pub(crate) fn check_attached(
        &self,
        caller: &Caller,
        record: &AuthorityRecord,
    ) -> Result<u64, KernelError> {
        let Some(connection) = caller.connection else {
            return Err(refused(Reason::NotAttached));
        };
        match self.attachments.by_swarm.get(&record.swarm) {
            Some(a) if a.connection == connection && a.epoch == record.driver_epoch => Ok(a.epoch),
            // Attached, but the epoch moved on without this connection.
            Some(a) if a.connection == connection => Err(refused(Reason::AttachmentRevoked)),
            _ if self
                .attachments
                .revoked
                .contains(&(connection, record.swarm)) =>
            {
                Err(refused(Reason::AttachmentRevoked))
            }
            _ => Err(refused(Reason::NotAttached)),
        }
    }

    /// How `caller` (a Driver) may act on `swarm`'s deliveries and sessions: leases,
    /// reports and reconcile/occupancy entries (SPEC §14.1, §14.2). A `draining_out`
    /// switch leases only its frozen manifest; `driver.lease` filters by it
    /// (`_lease_only` asks for leasing and is kept for that call site's clarity).
    pub(crate) fn driver_access(
        &self,
        caller: &Caller,
        swarm: &SwarmId,
        _lease_only: bool,
    ) -> DriverAccess {
        let record = match self.store.authority(swarm) {
            Ok(Some(r)) => r,
            _ => return DriverAccess::Refused(DriverRefusal::Corrupt),
        };
        let managed = record.is_managed_native();
        if caller.version < Version::V0_3 {
            return if record.is_kernel() || managed {
                DriverAccess::Refused(DriverRefusal::Forbidden)
            } else {
                DriverAccess::Native
            };
        }
        if managed {
            return DriverAccess::Refused(DriverRefusal::Error(Reason::NotKernelPrimary));
        }
        if !record.is_kernel() {
            return DriverAccess::Native;
        }
        match self.check_attached(caller, &record) {
            Ok(epoch) => DriverAccess::Attached(epoch),
            Err(KernelError::Refused(r)) => DriverAccess::Refused(DriverRefusal::Error(r)),
            Err(_) => DriverAccess::Refused(DriverRefusal::Corrupt),
        }
    }

    /// The `attach_epoch` of the caller's attachment to `swarm`, if it holds one.
    pub(crate) fn attach_epoch_of(&self, caller: &Caller, swarm: &SwarmId) -> Option<u64> {
        let connection = caller.connection?;
        self.attachments
            .by_swarm
            .get(swarm)
            .filter(|a| a.connection == connection)
            .map(|a| a.attach_epoch)
    }

    /// The lease holder for a lease of `swarm` under `access`.
    pub(crate) fn holder_for(
        caller: &Caller,
        access: DriverAccess,
        attach_epoch: Option<u64>,
    ) -> Option<DriverRef> {
        let driver = caller.driver_id()?;
        let driver_epoch = match access {
            DriverAccess::Native => None,
            DriverAccess::Attached(epoch) => Some(epoch),
            DriverAccess::Refused(_) => return None,
        };
        Some(DriverRef {
            driver,
            idempotent_deliver: caller.idempotent_deliver,
            driver_epoch,
            attach_epoch: driver_epoch.and(attach_epoch),
        })
    }

    /// A report or reconcile entry on a lease of `swarm`: the Driver access rules,
    /// then, for a report (`require_epoch`), `epoch_advanced` when the lease was issued
    /// under an older `driver_epoch` (SPEC §14.2 old epochs).
    pub(crate) fn lease_gate(
        &self,
        caller: &Caller,
        swarm: &SwarmId,
        holder: Option<DriverRef>,
        require_epoch: bool,
    ) -> Result<(), KernelError> {
        match self.driver_access(caller, swarm, false) {
            DriverAccess::Native => Ok(()),
            DriverAccess::Refused(r) => Err(r.error()),
            DriverAccess::Attached(epoch) => {
                let issued = holder.and_then(|h| h.driver_epoch);
                if require_epoch && issued != Some(epoch) {
                    Err(refused(Reason::EpochAdvanced))
                } else {
                    Ok(())
                }
            }
        }
    }

    /// The gates in front of every method that names a Swarm (SPEC §14.1, §14.2,
    /// §14.12). Requests about Swarms outside the caller's scopes pass through, so
    /// the method answers `not_found` exactly as before.
    pub(crate) fn authority_gate(
        &self,
        caller: &Caller,
        method: Method,
        params: &Params,
    ) -> Result<(), KernelError> {
        // `driver.intents` requires the `lifecycle` capability (SPEC §14.7), a role
        // check that precedes every resource and attachment gate.
        if matches!(params, Params::DriverIntents(_)) && !caller.lifecycle {
            return Err(KernelError::Forbidden);
        }
        // Role authorization per scope (SPEC §14.6): `one` is a driver call,
        // `remove` and `stop_all` operator calls.
        if let Params::MemberTerminate(p) = params {
            let driver_scope = p.scope.0 == TerminateScope::One;
            if driver_scope != caller.driver_id().is_some() {
                return Err(KernelError::Forbidden);
            }
        }
        let swarm = match params.named() {
            Named::Swarm(s) => s,
            Named::Window(w) => match self.store.shadow_window(&w)? {
                Some(window) => window.swarm,
                None => return Ok(()),
            },
            Named::None => return Ok(()),
        };
        match self.in_scope(caller, &swarm) {
            Ok(()) => {}
            Err(KernelError::NotFound) => return Ok(()),
            Err(e) => return Err(e),
        }
        let record = self.authority_of(&swarm)?;
        // A driver's Feed read (a `viewer`) counts as a write here: on a managed
        // `native` Swarm drivers cannot read (SPEC §14.11 Feed view proof).
        let managed_write =
            record.is_managed_native() && (is_driver_write(method) || is_driver_feed_read(params));
        if caller.version < Version::V0_3 {
            // A lower client cannot follow the 0.3 rules: `forbidden`, no `data`.
            if record.is_kernel() || managed_write {
                return Err(KernelError::Forbidden);
            }
        } else {
            if managed_write || (is_kernel_only(method) && !record.is_kernel()) {
                return Err(refused(Reason::NotKernelPrimary));
            }
            // No contrary Observer facts can enter for a `kernel` Swarm (§14.12,
            // Lead ruling #1661): opening a window and both submissions refuse,
            // whatever the window's state. Closing or discarding an old window
            // stays allowed: it adds nothing.
            if record.is_kernel()
                && matches!(
                    method,
                    Method::ShadowWindowOpen | Method::ShadowSubmit | Method::ShadowGap
                )
            {
                return Err(refused(Reason::NotNative));
            }
            if record.is_kernel() && is_attached_only(params) {
                self.check_attached(caller, &record)?;
            }
        }
        if is_admission(method) && record.open_phase().is_some() {
            return Err(refused(Reason::TransitionInProgress));
        }
        Ok(())
    }

    // ------------------------------------------------------------ revocation

    /// Lapses every `dispatching` lease of `swarm` issued under a `driver_epoch` that
    /// is not the current attachment's (SPEC §14.2 revocation): `uncertain`, or
    /// `queued` with `outcome_unknown`, by the lease's recorded capability. Nothing is
    /// re-issued without that flag and no lease is ever revived.
    pub(crate) fn revoke_leases(&mut self, swarm: &SwarmId) -> Result<Vec<Event>, KernelError> {
        // Intent leases follow the same rule (§14.7).
        if self.authority_of(swarm)?.is_kernel() {
            self.revoke_intent_leases(swarm)?;
        }
        let current = self.attachments.by_swarm.get(swarm).map(|a| a.epoch);
        let mut writes = Vec::new();
        for d in self
            .store
            .deliveries_in(swarm, &[DeliveryState::Dispatching])?
        {
            let Some(issued) = d.lease_holder.and_then(|h| h.driver_epoch) else {
                continue;
            };
            if Some(issued) == current {
                continue;
            }
            let note = audit(
                "delivery.lapsed",
                format!("{} attachment epoch {issued} revoked", d.delivery_id),
            );
            if let Some(w) = self.plan(&d, DeliveryEvent::LeaseLapsed, holder_traits(&d), note)? {
                writes.push(w);
            }
        }
        if writes.is_empty() {
            return Ok(Vec::new());
        }
        self.commit_transitions(&writes, Vec::new(), None)?;
        self.committed_events(&writes)
    }

    /// A transport connection closed: its attachments end and their leases lapse at
    /// once (SPEC §14.2). Failed lapses are retried by [`Service::tick`].
    pub fn connection_closed(&mut self, connection: ConnectionId) -> Vec<Event> {
        let swarms: Vec<SwarmId> = self
            .attachments
            .by_swarm
            .iter()
            .filter(|(_, a)| a.connection == connection)
            .map(|(s, _)| *s)
            .collect();
        self.attachments.revoked.retain(|(c, _)| *c != connection);
        let mut events = Vec::new();
        for swarm in swarms {
            self.attachments.by_swarm.remove(&swarm);
            match self.revoke_leases(&swarm) {
                Ok(e) => events.extend(e),
                Err(e) => self.notes.push(format!(
                    "lease revocation for {swarm} failed ({}); retried by the timer",
                    e.code()
                )),
            }
        }
        events
    }

    /// The timer's revocation pass: every Swarm that has or had kernel authority.
    pub(crate) fn revoke_tick(&mut self) -> Vec<Event> {
        let Ok(swarms) = self.store.swarms() else {
            return Vec::new();
        };
        let mut events = Vec::new();
        for s in swarms {
            let switched =
                matches!(self.store.authority(&s.swarm_id), Ok(Some(r)) if r.mode_revision > 0);
            if switched && let Ok(e) = self.revoke_leases(&s.swarm_id) {
                events.extend(e);
            }
        }
        events
    }

    // ------------------------------------------------------------ methods

    pub(crate) fn swarm_mode_get(&mut self, caller: &Caller, p: SwarmModeGetParams) -> Outcome {
        let swarm = p.swarm_id.0;
        self.in_scope(caller, &swarm)?;
        Ok((to_object(&self.mode_view(&swarm)?)?, Vec::new()))
    }

    /// The `swarm.mode.get` result of `swarm`, for the caller to authorize.
    pub(crate) fn mode_view(&self, swarm: &SwarmId) -> Result<SwarmModeGetResult, KernelError> {
        let record = self.authority_of(swarm)?;
        let policy_revision = self.store.policy(swarm)?.map_or(0, |r| r.revision);
        let last_transition = self
            .store
            .last_transition(swarm)?
            .map(|t| TransitionView::from_core(&t).map_err(stored))
            .transpose()?;
        Ok(SwarmModeGetResult {
            record: AuthorityRecordWire::from_core(&record).map_err(stored)?,
            policy_revision: uint(policy_revision)?,
            lineage_revision: uint(record.lineage_revision)?,
            last_transition,
            last_handback: self.last_handback(swarm, &record)?,
        })
    }

    /// The hand-back record that made a managed `native` Swarm `native`: the one whose
    /// `mode_revision` after is the Swarm's, online or offline, whatever the wall clock
    /// did. A managed `native` Swarm without one is a damaged store.
    fn last_handback(
        &self,
        swarm: &SwarmId,
        record: &AuthorityRecord,
    ) -> Result<Option<HandbackRefWire>, KernelError> {
        if !record.is_managed_native() {
            return Ok(None);
        }
        for id in self.store.handbacks_of(swarm)? {
            let (revisions, meta) = self.handback_place(&id).map_err(|e| match e {
                KernelError::NotFound => KernelError::CorruptStore,
                e => e,
            })?;
            if revisions.mode_revision.after.get() == record.mode_revision {
                let digest =
                    Digest::try_from(meta.digest).map_err(|_| KernelError::CorruptStore)?;
                return Ok(Some(HandbackRefWire {
                    handback_id: Str(id),
                    handback_digest: digest,
                }));
            }
        }
        Err(KernelError::CorruptStore)
    }

    fn list_entry(
        &self,
        s: &SwarmRecord,
        r: &AuthorityRecord,
    ) -> Result<SwarmListEntry, KernelError> {
        let policy_revision = self.store.policy(&s.swarm_id)?.map_or(0, |p| p.revision);
        Ok(SwarmListEntry {
            swarm_id: Str(s.swarm_id),
            project_id: Str(s.project_id),
            team_id: Str(s.team_id.clone()),
            registration: r
                .registration
                .as_ref()
                .map(RegistrationWire::from_core)
                .transpose()
                .map_err(stored)?,
            registration_revision: uint(r.registration_revision)?,
            registered_at_ms: uint(r.registered_at.0)?,
            authority: Str(r.authority),
            native_mode: Str(r.native_mode),
            mode_revision: uint(r.mode_revision)?,
            policy_revision: uint(policy_revision)?,
            lineage_revision: uint(r.lineage_revision)?,
        })
    }

    /// `swarm.list`: the caller's Swarms, oldest first (registration time, then
    /// `swarm_id`). Read-only: it never creates, matches or rebinds (SPEC §14.2).
    pub(crate) fn swarm_list(&mut self, caller: &Caller, p: SwarmListParams) -> Outcome {
        let limit = usize::from(p.limit.unwrap_or(SwarmListParams::DEFAULT_LIMIT));
        let tag = crate::cursor::list_tag(&caller.principal, &p)?;
        let after = p
            .cursor
            .as_ref()
            .map(|c| crate::cursor::decode_swarm_position(c, tag))
            .transpose()?;
        let mut rows: Vec<(SwarmRecord, AuthorityRecord)> = Vec::new();
        for swarm in self.scoped_swarms(caller)? {
            let Some(s) = self.store.swarm(&swarm)? else {
                continue;
            };
            if p.team_id.as_ref().is_some_and(|t| t.0 != s.team_id) {
                continue;
            }
            let r = self.authority_of(&swarm)?;
            rows.push((s, r));
        }
        rows.sort_by_key(|(s, r)| (r.registered_at, s.swarm_id));
        let start = match after {
            Some(pos) => rows
                .iter()
                .position(|(s, r)| (r.registered_at.0, s.swarm_id) > pos)
                .unwrap_or(rows.len()),
            None => 0,
        };
        let cursor_at = |(s, r): &(SwarmRecord, AuthorityRecord)| {
            crate::cursor::encode_swarm_position(tag, r.registered_at.0, s.swarm_id)
        };
        let mut result = SwarmListResult {
            swarms: Vec::new(),
            next_cursor: rows.first().map(cursor_at).transpose()?,
        };
        // Fewer Swarms than asked when the result would not fit in `max_frame`.
        let mut budget = PageBudget::new(&result, self.config.max_frame)?;
        let mut last = None;
        let mut more = false;
        for row in rows.iter().skip(start) {
            if result.swarms.len() == limit {
                more = true;
                break;
            }
            let entry = self.list_entry(&row.0, &row.1)?;
            if !budget.take(encoded_len(&entry)?) {
                more = true;
                break;
            }
            result.swarms.push(entry);
            last = Some(row);
        }
        result.next_cursor = last.filter(|_| more).map(cursor_at).transpose()?;
        Ok((to_object(&result)?, Vec::new()))
    }

    /// `operation.lookup`: whether the caller's own operation committed (SPEC §14.2).
    pub(crate) fn operation_lookup(
        &mut self,
        caller: &Caller,
        p: OperationLookupParams,
    ) -> Outcome {
        let absent = || to_object(&OperationLookupResult::Absent {});
        // A name that is no method has no operations.
        let Some(method) = Method::parse(p.method.as_str()) else {
            return Ok((absent()?, Vec::new()));
        };
        let key = OperationKey {
            principal: caller.principal,
            method: method.as_str(),
            operation_id: p.operation_id.0.clone(),
        };
        let Some(op) = self.store.operation(&key)? else {
            return Ok((absent()?, Vec::new()));
        };
        // Committed before store v6: its request digest was never recorded, and the
        // kernel will not present another digest as the one it was given.
        let Some(digest) = op.request_digest else {
            return Err(refused(Reason::OperationConflict));
        };
        let result = match serde_json::from_slice(&op.result) {
            Ok(serde_json::Value::Object(map)) => map,
            _ => return Err(KernelError::CorruptStore),
        };
        let out = OperationLookupResult::Committed {
            params_digest: Digest::sha256(&digest),
            result,
        };
        Ok((to_object(&out)?, Vec::new()))
    }

    /// `driver.attach` (SPEC §14.2): makes the calling connection the Swarm's only
    /// attached Driver connection, advancing `driver_epoch`; the previous attachment
    /// is revoked and its leases lapse.
    pub(crate) fn driver_attach(&mut self, caller: &Caller, p: DriverAttachParams) -> Outcome {
        let swarm = p.swarm_id.0;
        self.in_scope(caller, &swarm)?;
        let key = Self::op_key(caller, Method::DriverAttach, &p.operation_id.0);
        let digest = Self::params_digest(&p)?;
        // Never replayed (SPEC §14.2): a stored result would tell a new connection it
        // holds a permit it does not hold. The same params are evaluated afresh; the
        // operation_id with other params is a conflict.
        if self
            .store
            .operation(&key)?
            .is_some_and(|op| op.params_digest != digest)
        {
            return Err(refused(Reason::OperationConflict));
        }
        // In-process callers have no connection to attach.
        let Some(connection) = caller.connection else {
            return Err(refused(Reason::NotAttached));
        };
        let record = self.authority_of(&swarm)?;
        let generation = p.worker_generation.get();
        let attach = match decide_attach(&record, generation, p.expected_mode_revision.get()) {
            Ok(a) => a,
            Err(AttachRefusal::Conflict(Reason::StaleWorker)) => {
                let note = audit(
                    "driver.attach.stale_worker",
                    format!(
                        "{} worker_generation {generation} below {}",
                        Self::who(caller),
                        record.worker_generation
                    ),
                );
                let now = self.wall_now();
                self.store.authority_audit(&swarm, note, now)?;
                return Err(refused(Reason::StaleWorker));
            }
            Err(AttachRefusal::Conflict(reason)) => return Err(refused(reason)),
            Err(AttachRefusal::Exhausted) => return Err(KernelError::Internal),
        };
        // The principal's own attachment record (SPEC §15.4): its `attach_epoch` only
        // ever rises. 0.3 attaches declare no kinds and bind only kind `paseo`.
        let driver = caller.driver_id().ok_or(KernelError::Internal)?;
        let own = self.store.attachment(&swarm, &driver)?;
        let attach_epoch = own
            .as_ref()
            .map_or(0, |a| a.attach_epoch)
            .checked_add(1)
            .filter(|e| *e <= swarm_kernel_core::ids::MAX_SAFE_INTEGER)
            .ok_or(KernelError::Internal)?;
        let attachment = AttachmentRecord {
            attach_epoch,
            worker_generation: generation,
            kinds: vec![BindingKind::paseo()],
        };
        let result = to_object(&DriverAttachResult {
            driver_epoch: uint(attach.driver_epoch)?,
            mode_revision: uint(record.mode_revision)?,
        })?;
        let op = self.operation(key, digest, &result)?;
        // This Driver cannot report that a member works again, so none may wait for it.
        let availability = if caller.availability {
            Vec::new()
        } else {
            self.availability_end_all(&swarm, AvailableCause::DriverWithoutAvailability)?
        };
        self.store.attach(AttachWrite {
            swarm,
            expected_driver_epoch: record.driver_epoch,
            expected_worker_generation: record.worker_generation,
            expected_mode_revision: record.mode_revision,
            driver_epoch: attach.driver_epoch,
            worker_generation: attach.worker_generation,
            driver,
            expected_attach_epoch: own.map(|a| a.attach_epoch),
            attachment,
            availability: availability.clone(),
            audit: audit(
                "driver.attached",
                format!(
                    "{} worker_generation {generation} driver_epoch {}{}",
                    Self::who(caller),
                    attach.driver_epoch,
                    if attach.reattach { " reattach" } else { "" }
                ),
            ),
            operation: op,
        })?;
        let previous = self.attachments.by_swarm.insert(
            swarm,
            Attachment {
                connection,
                epoch: attach.driver_epoch,
                attach_epoch,
            },
        );
        if let Some(prev) = previous
            && prev.connection != connection
        {
            self.attachments.revoked.insert((prev.connection, swarm));
        }
        self.attachments.revoked.remove(&(connection, swarm));
        // The attach is durable; a failed lapse is retried by the timer, and reports
        // under the old epoch are refused meanwhile.
        let events = match self.revoke_leases(&swarm) {
            Ok(e) => e,
            Err(e) => {
                self.notes.push(format!(
                    "lease revocation for {swarm} failed ({}); retried by the timer",
                    e.code()
                ));
                Vec::new()
            }
        };
        self.mark_leasable(&availability);
        self.committed()?;
        Ok((result, events))
    }
}
