//! Protocol 0.3 authority methods and gates (SPEC §14.1, §14.2): `swarm.mode.get`,
//! `swarm.list`, `operation.lookup`, `driver.attach`, the attached Driver connections
//! of a `kernel` Swarm (one per driver principal, SPEC §15.4), lease revocation, and
//! the version, managed-native, attachment and admission gates in front of the
//! 0.1/0.2 methods.
//!
//! No production path makes a Swarm `kernel` yet (P3-10); only test fixtures do.

use std::collections::{BTreeMap, BTreeSet};

use swarm_kernel_core::authority::{
    AuthorityRecord, DriverAttachRefusal, KindsError, decide_driver_attach, validate_binding_kinds,
};
use swarm_kernel_core::availability::AvailableCause;
use swarm_kernel_core::binding::kind_from_0_3_input;
use swarm_kernel_core::delivery::{DeliveryEvent, DeliveryState};
use swarm_kernel_core::error::{KernelError, Reason};
use swarm_kernel_core::ids::{BindingKind, DriverId, SwarmId};
use swarm_kernel_core::lineage::TerminateScope;
use swarm_kernel_core::traits::{
    AttachWrite, Damage, DriverRef, OperationKey, PrincipalRef, SwarmRecord, Whose,
};
use swarm_kernel_proto::authority::{
    AuthorityRecordWire, DriverAttachParams, DriverAttachResult, HandbackRefWire,
    OperationLookupParams, OperationLookupResult, RegistrationWire, SwarmListEntry,
    SwarmListParams, SwarmListResult, SwarmModeGetParams, SwarmModeGetResult, TransitionView,
};
use swarm_kernel_proto::envelope::{Method, Named, Params};
use swarm_kernel_proto::handshake::Version;
use swarm_kernel_proto::text::{Digest, Str, Uint53};

use super::Outcome;
use super::intents::session_kind;
use super::page::{PageBudget, encoded_len};
use crate::caller::{Caller, ConnectionId};
use crate::damage::only_removes_power;
use crate::event::Event;
use crate::service::{Service, Store, audit, holder_traits, invalid, to_object};

/// A driver principal's attached connection to a `kernel` Swarm (SPEC §15.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Attachment {
    pub connection: ConnectionId,
    /// The Swarm-level `driver_epoch` this attachment is valid under. Its own attach
    /// sets it, and every later attach of another principal carries it forward (that
    /// attach never touches this one, §15.4). A switch, hand-back or downgrade raises
    /// the Swarm's `driver_epoch` without carrying it, which revokes every attachment
    /// at once (§14.2).
    pub epoch: u64,
    /// The principal's `attach_epoch` (SPEC §15.4), which fences its leases.
    pub attach_epoch: u64,
    /// The binding kinds this attachment declared.
    pub kinds: Vec<BindingKind>,
}

/// Volatile attachment state. Attachments belong to live connections, so a restart
/// starts with none: every lease issued to an attachment lapses (no revival). The
/// principals' `attach_epoch` counters are stored (`driver_attachments`).
#[derive(Debug, Default)]
pub(crate) struct Attachments {
    pub by_swarm: BTreeMap<SwarmId, BTreeMap<DriverId, Attachment>>,
    /// Connections whose attachment to a Swarm was superseded while they stayed open
    /// (`attachment_revoked` rather than `not_attached`).
    pub revoked: BTreeSet<(ConnectionId, SwarmId)>,
}

impl Attachments {
    /// The principal's attachment to `swarm`, whatever its connection.
    pub fn get(&self, swarm: &SwarmId, driver: &DriverId) -> Option<&Attachment> {
        self.by_swarm.get(swarm).and_then(|m| m.get(driver))
    }

    /// The attachments of `swarm` still valid under its `driver_epoch`.
    pub fn current<'a>(
        &'a self,
        swarm: &SwarmId,
        driver_epoch: u64,
    ) -> impl Iterator<Item = (&'a DriverId, &'a Attachment)> + 'a {
        self.by_swarm
            .get(swarm)
            .into_iter()
            .flat_map(|m| m.iter())
            .filter(move |(_, a)| a.epoch == driver_epoch)
    }

    /// Ends every attachment of `swarm` (a switch, hand-back or downgrade committed):
    /// their connections get `attachment_revoked`.
    pub fn revoke_all(&mut self, swarm: &SwarmId) {
        if let Some(all) = self.by_swarm.remove(swarm) {
            for a in all.into_values() {
                self.revoked.insert((a.connection, *swarm));
            }
        }
    }
}

fn refused(reason: Reason) -> KernelError {
    KernelError::Refused(reason)
}

fn uint(value: u64) -> Result<Uint53, KernelError> {
    Uint53::try_from(value).map_err(|_| KernelError::Internal)
}

/// The methods of the Paseo migration extension (SPEC §15.12), under their 0.3
/// names until H1-6 moves them to `paseo.*`: the switch and hand-back, the
/// observer, placement and registration.
fn is_extension(method: Method) -> bool {
    matches!(
        method,
        Method::SwarmModeGet
            | Method::SwarmModeBegin
            | Method::SwarmModeSettle
            | Method::SwarmModeCommit
            | Method::SwarmModeAbort
            | Method::SwarmModeManifest
            | Method::SwarmHandbackGet
            | Method::SwarmHandbackConsume
            | Method::PlacementChange
            | Method::SwarmRegister
            | Method::ShadowWindowOpen
            | Method::ShadowWindowClose
            | Method::ShadowWindowDiscard
            | Method::ShadowSubmit
            | Method::ShadowGap
            | Method::ShadowReport
            | Method::ShadowWindows
            | Method::ShadowStages
    )
}

/// The viewer of a session's read is its credential's member (SPEC §15.3).
pub(super) const SESSION_VIEWER: &str = "sessions must not send viewer";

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
            // SPEC §15.4. `driver.detach` checks its attachment after its repeat.
            | Method::DriverDetach
            | Method::SessionEnd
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
fn is_attached_only(caller: &Caller, params: &Params) -> bool {
    match params {
        Params::SessionBind(_)
        | Params::MessageSend(_)
        | Params::MemberSpawn(_)
        | Params::DriverIntents(_)
        | Params::DriverAvailability(_) => true,
        // An operator ends its pull-only sessions without an attachment (§15.4).
        Params::SessionEnd(_) => caller.driver_id().is_some(),
        Params::MemberTerminate(p) => p.scope.0 == TerminateScope::One,
        Params::MessageGet(p) => p.viewer.is_some(),
        Params::MessageList(p) => p.viewer.is_some(),
        _ => false,
    }
}

/// How a Driver may act on one Swarm's deliveries and sessions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DriverAccess {
    /// 0.1/0.2 rules: a never-switched `native` Swarm.
    Native,
    /// The caller's connection is attached at this `driver_epoch`.
    Attached(u64),
    /// Refused, with the error a request naming only this Swarm would get.
    Refused(DriverRefusal),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DriverRefusal {
    /// The record could not be read: fail closed.
    Unread(KernelError),
    Error(Reason),
    /// A lower session on a `kernel` or managed `native` Swarm.
    Forbidden,
}

impl DriverRefusal {
    pub fn error(self) -> KernelError {
        match self {
            DriverRefusal::Unread(e) => e,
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
            .ok_or_else(|| self.missing("authority"))
    }

    /// `not_attached` or `attachment_revoked` unless `caller`'s connection holds its
    /// principal's attachment to the Swarm, still valid under the current
    /// `driver_epoch`. Returns that `driver_epoch`.
    pub(crate) fn check_attached(
        &self,
        caller: &Caller,
        record: &AuthorityRecord,
    ) -> Result<u64, KernelError> {
        let (Some(connection), Some(driver)) = (caller.connection, caller.driver_id()) else {
            return Err(refused(Reason::NotAttached));
        };
        match self.attachments.get(&record.swarm, &driver) {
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
        let record = match self.authority_of(swarm) {
            Ok(r) => r,
            Err(e) => return DriverAccess::Refused(DriverRefusal::Unread(e)),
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
            Err(e) => DriverAccess::Refused(DriverRefusal::Unread(e)),
        }
    }

    /// The `attach_epoch` of the caller's attachment to `swarm`, if its connection
    /// holds one.
    pub(crate) fn attach_epoch_of(&self, caller: &Caller, swarm: &SwarmId) -> Option<u64> {
        let connection = caller.connection?;
        self.attachments
            .get(swarm, &caller.driver_id()?)
            .filter(|a| a.connection == connection)
            .map(|a| a.attach_epoch)
    }

    /// Whether `caller` is attached to `swarm` with an attachment that does not
    /// declare `session`'s binding kind (SPEC §15.4 "Kinds"): the session is then
    /// treated as if its owner were detached. An unreadable binding counts as
    /// undeclared. Without an attachment (a `native` Swarm) nothing is undeclared.
    pub(crate) fn kind_undeclared(
        &self,
        caller: &Caller,
        swarm: &SwarmId,
        session: &swarm_kernel_core::traits::SessionRecord,
    ) -> bool {
        let Some(a) = caller
            .driver_id()
            .and_then(|d| self.attachments.get(swarm, &d))
        else {
            return false;
        };
        !self
            .decoded(swarm, "session", session_kind(session))
            .is_ok_and(|kind| a.kinds.contains(&kind))
    }

    /// Whether a lease or intent lease recorded as issued to `(principal,
    /// attach_epoch)` was issued to `caller`'s current attachment to `swarm` (SPEC
    /// §15.4 "Fencing per driver"). A lease without an `attach_epoch` predates the
    /// per-driver attachments and was issued to a superseded attachment.
    pub(crate) fn issued_to_caller(
        &self,
        caller: &Caller,
        swarm: &SwarmId,
        principal: Option<DriverId>,
        attach_epoch: Option<u64>,
    ) -> bool {
        principal.is_some()
            && principal == caller.driver_id()
            && attach_epoch.is_some()
            && attach_epoch == self.attach_epoch_of(caller, swarm)
    }

    /// Whether a lease recorded as issued to `(principal, attach_epoch)` still
    /// belongs to that principal's attachment to `swarm` (revocation, §15.4).
    pub(crate) fn issued_to_current(
        &self,
        swarm: &SwarmId,
        principal: Option<DriverId>,
        attach_epoch: Option<u64>,
    ) -> bool {
        let Some(principal) = principal else {
            return false;
        };
        attach_epoch.is_some()
            && self
                .attachments
                .get(swarm, &principal)
                .map(|a| a.attach_epoch)
                == attach_epoch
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
    /// then, for a report (`require_epoch`), `epoch_advanced` when the lease was not
    /// issued to the caller's current attachment (SPEC §14.2 old epochs, per driver
    /// by `attach_epoch`, §15.4).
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
            DriverAccess::Attached(_) => {
                let current = holder.is_some_and(|h| {
                    self.issued_to_caller(caller, swarm, Some(h.driver), h.attach_epoch)
                });
                if require_epoch && !current {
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
        // A shape error comes before every state gate, also for the methods a session
        // shares with drivers (SPEC §15.3).
        if caller.credential_id().is_some() && is_driver_feed_read(params) {
            return Err(invalid(SESSION_VIEWER));
        }
        let swarm = match params.named() {
            Named::Swarm(s) => s,
            Named::Window(w) => match self.store.shadow_window(&w)? {
                Some(window) => window.swarm,
                None => return Ok(()),
            },
            // `swarm.register` names its Swarm by the natural key: on the key of a
            // created Swarm in scope it is refused as the extension's method (SPEC
            // §15.12); every other register keeps its 0.1 answer.
            Named::None => {
                if let Params::SwarmRegister(p) = params {
                    return self.register_gate(caller, p);
                }
                // A session's own calls act in its credential's one Swarm.
                match (caller.credential_id(), caller.scopes.first()) {
                    (Some(_), Some(s)) => *s,
                    _ => return Ok(()),
                }
            }
        };
        let to_end = only_removes_power(params);
        let scope = if to_end {
            self.in_scope_to_end(caller, &swarm)
        } else {
            self.in_scope(caller, &swarm)
        };
        match scope {
            Ok(()) => {}
            Err(KernelError::NotFound) => return Ok(()),
            Err(e) => return Err(e),
        }
        let record = match self.authority_of(&swarm) {
            // A credential dies without the authority record (SPEC §15.11).
            Err(KernelError::CorruptStore(_))
                if matches!(params, Params::SessionCredentialRevoke(_)) =>
            {
                return Ok(());
            }
            record => record?,
        };
        // Created Swarms never had a Paseo host: the extension's methods refuse them
        // before the operation replay, any passphrase and any effect (SPEC §15.12,
        // R2 item 5). A lower session gets its usual `forbidden` below.
        if record.is_created() && is_extension(method) && caller.version >= Version::V0_3 {
            return Err(refused(Reason::NotExtensionSwarm));
        }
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
            // Nobody can attach to a marked Swarm. A driver still ends its own sessions
            // there: the owner in their rows is enough (SPEC §15.11).
            let ends_in_damage = matches!(params, Params::SessionEnd(_)) && self.is_damaged(&swarm);
            if record.is_kernel() && is_attached_only(caller, params) && !ends_in_damage {
                self.check_attached(caller, &record)?;
            }
        }
        if is_admission(method) && record.open_phase().is_some() {
            return Err(refused(Reason::TransitionInProgress));
        }
        Ok(())
    }

    /// `swarm.register` on the natural key of a created Swarm in the caller's
    /// scopes: `conflict` / `not_extension_swarm` (`forbidden` in a lower session),
    /// before the replay and any passphrase. Out of scope it answers as before.
    fn register_gate(
        &self,
        caller: &Caller,
        p: &swarm_kernel_proto::wire::SwarmRegisterParams,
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

    /// Whether `swarm.register` may answer with the existing Swarm on its natural
    /// key: `not_found` outside the caller's scopes, and for a created Swarm
    /// `conflict` / `not_extension_swarm` (`forbidden` in a lower session, as for
    /// every `kernel` Swarm, §14.1). The gate and the method itself both decide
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
        if caller.version < Version::V0_3 {
            return Err(KernelError::Forbidden);
        }
        Err(refused(Reason::NotExtensionSwarm))
    }

    // ------------------------------------------------------------ revocation

    /// Lapses every `dispatching` lease of `swarm` that was issued to an attachment
    /// that is no longer its principal's current one (SPEC §14.2 revocation, per
    /// driver by `attach_epoch`, §15.4): `uncertain`, or `queued` with
    /// `outcome_unknown`, by the lease's recorded capability. Other drivers' leases
    /// are untouched. Nothing is re-issued without that flag and no lease is ever
    /// revived.
    pub(crate) fn revoke_leases(&mut self, swarm: &SwarmId) -> Result<Vec<Event>, KernelError> {
        // Intent leases follow the same rule (§14.7).
        if self.authority_of(swarm)?.is_kernel() {
            self.revoke_intent_leases(swarm)?;
        }
        let mut writes = Vec::new();
        for d in self
            .store
            .deliveries_in(swarm, &[DeliveryState::Dispatching])?
        {
            // Only leases of the `kernel` authority carry a `driver_epoch`.
            let Some(h) = d.lease_holder.filter(|h| h.driver_epoch.is_some()) else {
                continue;
            };
            if self.issued_to_current(swarm, Some(h.driver), h.attach_epoch) {
                continue;
            }
            let issued = h.attach_epoch.map_or("none".to_owned(), |e| e.to_string());
            let note = audit(
                "delivery.lapsed",
                format!(
                    "{} attachment {} attach_epoch {issued} revoked",
                    d.delivery_id, h.driver
                ),
            );
            if let Some(w) = self.plan(&d, DeliveryEvent::LeaseLapsed, holder_traits(&d), note)? {
                writes.push(w);
            }
        }
        if writes.is_empty() {
            return Ok(Vec::new());
        }
        self.commit_transitions(&writes, Vec::new(), None)?;
        Ok(self.committed_events(&writes))
    }

    /// A transport connection closed: its attachments end and their leases lapse at
    /// once (SPEC §14.2); other drivers' attachments stay (§15.4). Failed lapses are
    /// retried by [`Service::tick`].
    pub fn connection_closed(&mut self, connection: ConnectionId) -> Vec<Event> {
        let mut swarms = Vec::new();
        for (swarm, by_driver) in &mut self.attachments.by_swarm {
            let before = by_driver.len();
            by_driver.retain(|_, a| a.connection != connection);
            if by_driver.len() != before {
                swarms.push(*swarm);
            }
        }
        self.attachments.by_swarm.retain(|_, m| !m.is_empty());
        self.attachments.revoked.retain(|(c, _)| *c != connection);
        let mut events = Vec::new();
        for swarm in swarms {
            if self.is_damaged(&swarm) {
                continue;
            }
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
        self.drop_revoked_attachments();
        let mut events = Vec::new();
        self.contain_damage();
        for s in swarms {
            if self.is_damaged(&s.swarm_id) {
                continue;
            }
            // Switched Swarms, and created ones, which are `kernel` with
            // `mode_revision` 0 (SPEC §15.5, Lead #224).
            let leased = matches!(
                self.store.authority(&s.swarm_id),
                Ok(Some(r)) if r.mode_revision > 0 || r.is_created()
            );
            if leased && let Ok(e) = self.revoke_leases(&s.swarm_id) {
                events.extend(e);
            }
            self.contain_damage();
        }
        events
    }

    /// Ends the attachments of revoked driver principals (SPEC §12.2,
    /// §15.4 "Revoking a driver principal", Lead #154 first step). Their requests are
    /// already refused by the credential check; this pass ends the attachments
    /// themselves, so the lease revocation that follows lapses their leases. A
    /// principal that cannot be read keeps its attachment until the next pass.
    /// Ending the sessions it owns is H1-2g.
    fn drop_revoked_attachments(&mut self) {
        let drivers: BTreeSet<DriverId> = self
            .attachments
            .by_swarm
            .values()
            .flat_map(|m| m.keys().copied())
            .collect();
        for driver in drivers {
            // Only a stored revocation counts. An unstored principal is an in-process
            // caller, which `credential_current` also lets through.
            let gone = matches!(
                self.store.principal(&PrincipalRef::Driver(driver)),
                Ok(Some(p)) if p.revoked
            );
            if !gone {
                continue;
            }
            for by_driver in self.attachments.by_swarm.values_mut() {
                by_driver.remove(&driver);
            }
            self.notes
                .push(format!("driver {driver} is revoked: its attachments end"));
        }
        self.attachments.by_swarm.retain(|_, m| !m.is_empty());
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
            .map(|t| self.decoded(swarm, "transition", TransitionView::from_core(&t)))
            .transpose()?;
        Ok(SwarmModeGetResult {
            record: self.decoded(swarm, "authority", AuthorityRecordWire::from_core(&record))?,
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
            let (revisions, meta) = self
                .handback_place(swarm, &id)?
                .ok_or_else(|| self.missing("handback"))?;
            if revisions.mode_revision.after.get() == record.mode_revision {
                let digest = self.decoded(swarm, "handback", Digest::try_from(meta.digest))?;
                return Ok(Some(HandbackRefWire {
                    handback_id: Str(id),
                    handback_digest: digest,
                }));
            }
        }
        Err(self.missing("handback"))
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
            registration: self.decoded(
                &s.swarm_id,
                "authority",
                r.registration
                    .as_ref()
                    .map(RegistrationWire::from_core)
                    .transpose(),
            )?,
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
        self.contain_damage();
        let scoped = self.scoped_swarms(caller)?;
        let granted = self.store.granted_swarms(caller.principal)?;
        let unnamed = |met: &BTreeSet<Damage>, kind| {
            met.contains(&Damage {
                whose: Whose::Nobody,
                kind,
            })
        };
        let met = self.contain_damage();
        // Never a list that leaves out a Swarm of the caller without saying so.
        let left_out =
            |s: &SwarmId| self.is_damaged(s) || (unnamed(&met, "swarm") && !scoped.contains(s));
        if unnamed(&met, "grant") || granted.iter().chain(&caller.scopes).any(left_out) {
            return Err(self.already_met());
        }
        for swarm in scoped {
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
            _ => return Err(self.damaged_unnamed("operation")),
        };
        let out = OperationLookupResult::Committed {
            params_digest: Digest::sha256(&digest),
            result,
        };
        Ok((to_object(&out)?, Vec::new()))
    }

    /// `driver.attach` (SPEC §14.2, §15.4): makes the calling connection its driver
    /// principal's one attachment to the Swarm, advancing the principal's
    /// `attach_epoch` and the Swarm-level `driver_epoch`. The principal's previous
    /// attachment is revoked and its leases lapse; other principals' attachments and
    /// leases are untouched.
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
        // Both shapes until H1-7 (Lead #119 Q1): 0.3 names the mode revision and
        // declares kind `paseo` (SPEC §14.2); 0.4 declares its kinds and names no
        // revision (§15.4). The shapes are exclusive (Lead #160 item 4).
        let kinds: Vec<BindingKind> = match (&p.binding_kinds, &p.expected_mode_revision) {
            (Some(_), Some(_)) => {
                return Err(KernelError::InvalidParams(
                    "binding_kinds and expected_mode_revision are exclusive".into(),
                ));
            }
            (Some(kinds), None) => kinds.iter().map(|k| k.0.clone()).collect(),
            (None, Some(_)) => vec![kind_from_0_3_input()],
            (None, None) => {
                return Err(KernelError::InvalidParams(
                    "binding_kinds or expected_mode_revision is required".into(),
                ));
            }
        };
        validate_binding_kinds(&kinds).map_err(|e| {
            KernelError::InvalidParams(
                match e {
                    KindsError::Count => "binding_kinds must hold 1-8 kinds",
                    KindsError::Duplicate => "binding_kinds must be distinct",
                    KindsError::ReservedNone => "binding kind none is reserved",
                }
                .into(),
            )
        })?;
        // In-process callers have no connection to attach.
        let Some(connection) = caller.connection else {
            return Err(refused(Reason::NotAttached));
        };
        let driver = caller.driver_id().ok_or(KernelError::Forbidden)?;
        let record = self.authority_of(&swarm)?;
        let generation = p.worker_generation.get();
        // The principal's own record (SPEC §15.4): its worker generation and its
        // `attach_epoch`, which only ever rises, survive restarts.
        let own = self.store.attachment(&swarm, &driver)?;
        // The cap counts stored records, attached or not, so a restart or a closed
        // connection frees nothing; only revoking the principal deletes its records
        // (SPEC §15.4, Lead #160).
        let records = self.store.attachments(&swarm)?.len();
        let expected = p.expected_mode_revision.map(|r| r.get());
        let attach = match decide_driver_attach(
            &record,
            own.as_ref(),
            records,
            generation,
            &kinds,
            expected,
        ) {
            Ok(a) => a,
            Err(DriverAttachRefusal::Conflict(Reason::StaleWorker)) => {
                let below = own.as_ref().map_or(0, |a| a.worker_generation);
                let note = audit(
                    "driver.attach.stale_worker",
                    format!(
                        "{} worker_generation {generation} below {below}",
                        Self::who(caller),
                    ),
                );
                let now = self.wall_now();
                self.store.authority_audit(&swarm, note, now)?;
                return Err(refused(Reason::StaleWorker));
            }
            Err(DriverAttachRefusal::Conflict(reason)) => return Err(refused(reason)),
            Err(DriverAttachRefusal::Full) => return Err(self.busy()),
            Err(DriverAttachRefusal::Exhausted) => return Err(KernelError::Internal),
        };
        let attach_epoch = attach.attachment.attach_epoch;
        let result = to_object(&DriverAttachResult {
            driver_epoch: uint(attach.swarm.driver_epoch)?,
            mode_revision: uint(record.mode_revision)?,
        })?;
        let op = self.operation(key, digest, &result)?;
        // This Driver cannot report that a member works again, so none of its members
        // may wait for it (SPEC §15.4 "Availability on attach").
        let availability = if caller.availability {
            Vec::new()
        } else {
            self.availability_end_owned(&swarm, &driver, AvailableCause::DriverWithoutAvailability)?
        };
        let names: Vec<&str> = kinds.iter().map(BindingKind::as_str).collect();
        self.store.attach(AttachWrite {
            swarm,
            expected_driver_epoch: record.driver_epoch,
            expected_worker_generation: record.worker_generation,
            expected_mode_revision: record.mode_revision,
            driver_epoch: attach.swarm.driver_epoch,
            worker_generation: attach.swarm.worker_generation,
            driver,
            expected_attach_epoch: own.as_ref().map(|a| a.attach_epoch),
            attachment: attach.attachment.clone(),
            availability: availability.clone(),
            audit: audit(
                "driver.attached",
                format!(
                    "{} worker_generation {generation} driver_epoch {} attach_epoch \
                     {attach_epoch} kinds {}{}",
                    Self::who(caller),
                    attach.swarm.driver_epoch,
                    names.join(","),
                    if attach.reattach { " reattach" } else { "" }
                ),
            ),
            operation: op,
        })?;
        let by_driver = self.attachments.by_swarm.entry(swarm).or_default();
        // The other principals' attachments stay valid: carried to the new epoch.
        for a in by_driver.values_mut() {
            if a.epoch == record.driver_epoch {
                a.epoch = attach.swarm.driver_epoch;
            }
        }
        let previous = by_driver.insert(
            driver,
            Attachment {
                connection,
                epoch: attach.swarm.driver_epoch,
                attach_epoch,
                kinds,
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
