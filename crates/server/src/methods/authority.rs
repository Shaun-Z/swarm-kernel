//! Authority methods and gates (SPEC §14.1, §14.2):
//! `swarm.list`, `operation.lookup`, `driver.attach`, the attached Driver connections
//! of a `kernel` Swarm (one per driver principal, SPEC §15.4), lease revocation, and
//! the managed-native, attachment and admission gates in front of the other methods.

use std::collections::{BTreeMap, BTreeSet};

use swarm_kernel_core::authority::{
    AuthorityRecord, DriverAttachRefusal, KindsError, decide_driver_attach, validate_binding_kinds,
};
use swarm_kernel_core::availability::AvailableCause;
use swarm_kernel_core::binding::DedupDomain;
use swarm_kernel_core::delivery::{DeliveryEvent, DeliveryState};
use swarm_kernel_core::error::{KernelError, Reason};
use swarm_kernel_core::ids::{BindingKind, DriverId, MemberId, SwarmId};
use swarm_kernel_core::lineage::TerminateScope;
use swarm_kernel_core::traits::{
    AttachWrite, Damage, DeliveryRecord, DriverRef, OperationKey, PrincipalRef, SwarmRecord,
    TransitionWrite, Whose,
};
use swarm_kernel_proto::authority::{
    DamagedSwarm, DriverAttachParams, DriverAttachResult, OperationLookupParams,
    OperationLookupResult, SwarmListEntry, SwarmListId, SwarmListItem, SwarmListParams,
    SwarmListResult,
};
use swarm_kernel_proto::envelope::{Method, Named, Params};

use swarm_kernel_proto::ext_paseo::switch::RegistrationWire;
use swarm_kernel_proto::text::{Digest, Str, Uint53};

use super::Outcome;
use super::intents::session_kind;
use super::page::{PageBudget, encoded_len};
use crate::caller::{Caller, ConnectionId};
use crate::damage::only_removes_power;
use crate::event::Event;
use crate::ext_paseo;
use crate::service::{Service, Store, audit, extension_data, holder_traits, to_object};
use swarm_kernel_proto::ext_paseo::visible::carries_extension;

/// Where the damaged Swarms stand in `swarm.list`: after every registration time (at most
/// 2^53 - 1), because their own may not be readable.
const DAMAGED_LAST: u64 = u64::MAX;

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
    /// The connection has the `ext.paseo` echo (SPEC §15.12).
    pub extension: bool,
}

/// Volatile attachment state. Attachments belong to live connections, so a restart
/// starts with none: every lease issued to an attachment lapses (no revival). The
/// principals' `attach_epoch` numbers are stored (`grants`).
#[derive(Clone, Debug, Default)]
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
    ) || matches!(method, Method::Extension(m) if ext_paseo::admits(m))
}

/// The member and lifecycle methods (SPEC §14.6, §14.7): `conflict` /
/// `not_kernel_authority` unless the Swarm's authority is `kernel` (§14.2 admission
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
            | Method::ApprovalList
            | Method::MemberReset
            // SPEC §14.11 reads of kernel state (P3-11b: fail closed on `native`).
            | Method::CapabilityCheck
            | Method::SwarmStatus
            | Method::DriverAvailability
            // SPEC §15.4. `driver.detach` checks its attachment after its repeat.
            | Method::DriverDetach
            | Method::SessionEnd
            | Method::SessionOpen
    ) || matches!(method, Method::Extension(m) if ext_paseo::kernel_only(m))
}

/// Driver binding and admission methods that name their Swarm: refused on a `native`
/// Swarm (SPEC §14.2, §15.9). Leases, reports and
/// reconcile/occupancy entries are gated per item.
fn is_driver_write(method: Method) -> bool {
    matches!(method, Method::SessionBind | Method::MessageSend)
}

/// A driver's member-scoped Feed read: `message.get` / `message.list` with a
/// `viewer` (SPEC §14.11). Refused on a `native` Swarm like a write. A `viewer` of
/// anybody else is a mistake in the request, which the method refuses.
fn is_driver_feed_read(caller: &Caller, params: &Params) -> bool {
    let viewer = match params {
        Params::MessageGet(p) => p.viewer.as_ref(),
        Params::MessageList(p) => p.viewer.as_ref(),
        _ => None,
    };
    viewer.is_some() && caller.driver_id().is_some()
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
        _ => is_driver_feed_read(caller, params),
    }
}

/// How a Driver may act on one Swarm's deliveries and sessions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DriverAccess {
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
}

impl DriverRefusal {
    pub fn error(self) -> KernelError {
        match self {
            DriverRefusal::Unread(e) => e,
            DriverRefusal::Error(r) => refused(r),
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
    /// switch leases only its frozen manifest; `driver.lease` filters by it.
    pub(crate) fn driver_access(&self, caller: &Caller, swarm: &SwarmId) -> DriverAccess {
        let record = match self.authority_of(swarm) {
            Ok(r) => r,
            Err(e) => return DriverAccess::Refused(DriverRefusal::Unread(e)),
        };
        if !record.is_kernel() {
            return DriverAccess::Refused(DriverRefusal::Error(Reason::NotKernelAuthority));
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
    /// §15.4 "Fencing per driver").
    pub(crate) fn issued_to_caller(
        &self,
        caller: &Caller,
        swarm: &SwarmId,
        principal: DriverId,
        attach_epoch: u64,
    ) -> bool {
        Some(principal) == caller.driver_id()
            && self.attach_epoch_of(caller, swarm) == Some(attach_epoch)
    }

    /// Whether a lease recorded as issued to `(principal, attach_epoch)` still
    /// belongs to that principal's attachment to `swarm` (revocation, §15.4).
    pub(crate) fn issued_to_current(
        &self,
        swarm: &SwarmId,
        principal: DriverId,
        attach_epoch: u64,
    ) -> bool {
        self.attachments
            .get(swarm, &principal)
            .is_some_and(|a| a.attach_epoch == attach_epoch)
    }

    /// The lease holder for a lease of `swarm` under `access`.
    pub(crate) fn holder_for(
        caller: &Caller,
        access: DriverAccess,
        attach_epoch: Option<u64>,
    ) -> Option<DriverRef> {
        let driver = caller.driver_id()?;
        let DriverAccess::Attached(driver_epoch) = access else {
            return None;
        };
        Some(DriverRef {
            driver,
            idempotent_deliver: caller.idempotent_deliver,
            driver_epoch,
            attach_epoch: attach_epoch?,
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
        match self.driver_access(caller, swarm) {
            DriverAccess::Refused(r) => Err(r.error()),
            DriverAccess::Attached(_) => {
                let current = holder.is_some_and(|h| {
                    self.issued_to_caller(caller, swarm, h.driver, h.attach_epoch)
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
        // Any authority, and a marked Swarm too. The method checks the scope itself.
        if crate::damage::is_diagnostic(params) {
            return Ok(());
        }
        let swarm = match params.named() {
            Named::Swarm(s) => s,
            Named::Window(w) => match self.swarm_of_window(&w)? {
                Some(swarm) => swarm,
                None => return Ok(()),
            },
            Named::None => {
                if let Params::Extension(p) = params {
                    return self.unnamed_gate(caller, p);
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
        // R2 item 5).
        if record.is_created() && method.is_extension() {
            return Err(refused(Reason::NotExtensionSwarm));
        }
        // Nor does a created Swarm take data of the extension in a method of the kernel,
        // from whoever has the echo (SPEC §15.12).
        if record.is_created() && carries_extension(params) {
            return Err(extension_data());
        }
        // The policy of a `native` Swarm belongs to the extension (SPEC §15.12): before the
        // replay and the gate, so that nothing stored is answered and no grant is spent.
        // Nothing else decides this rule.
        if !record.is_kernel()
            && !caller.extension
            && matches!(method, Method::PolicyCommit | Method::PolicyGet)
        {
            return Err(refused(Reason::NotKernelAuthority));
        }
        // The host of a `native` Swarm carries its messages, so the kernel takes none and
        // binds nobody there. Nor does a driver read there (SPEC §14.11 Feed view proof).
        if !record.is_kernel()
            && (is_kernel_only(method)
                || is_driver_write(method)
                || is_driver_feed_read(caller, params))
        {
            return Err(refused(Reason::NotKernelAuthority));
        }
        if let Method::Extension(m) = method
            && ext_paseo::native_only(m)
            && record.is_kernel()
        {
            return Err(refused(Reason::NotNative));
        }
        // Nobody can attach to a marked Swarm. A driver still ends its own sessions
        // there: the owner in their rows is enough (SPEC §15.11).
        let ends_in_damage = matches!(params, Params::SessionEnd(_)) && self.is_damaged(&swarm);
        if record.is_kernel() && is_attached_only(caller, params) && !ends_in_damage {
            self.check_attached(caller, &record)?;
        }
        if is_admission(method) && record.open_phase().is_some() {
            return Err(refused(Reason::TransitionInProgress));
        }
        Ok(())
    }

    // ------------------------------------------------------------ revocation

    /// Lapses every `dispatching` lease of `swarm` that was issued to an attachment
    /// that is no longer its principal's current one (SPEC §14.2 revocation, per
    /// driver by `attach_epoch`, §15.4): `uncertain`, or `queued` with
    /// `outcome_unknown`, by the lease's recorded capability. Other drivers' leases
    /// are untouched. Nothing is re-issued without that flag and no lease is ever
    /// revived.
    ///
    /// It applies to every authority: after a restart nothing else ends a lease. A
    /// failure holds up no other lease; it is noted, and the timer tries again.
    ///
    /// `ended` are the attachments that the current call ended, each with its
    /// `attach_epoch`. The lapse of their leases is the caller's; that of any other lease is
    /// the kernel's, which only noticed it now (SPEC §8 "Audit").
    pub(crate) fn revoke_leases(
        &mut self,
        swarm: &SwarmId,
        ended: &[(DriverId, u64)],
    ) -> Vec<Event> {
        let (writes, failed) = self.lapse_revoked(swarm, ended);
        let events = self.committed_events(&writes);
        if let Some(e) = failed {
            self.notes.push(format!(
                "lease revocation for {swarm} failed ({}); retried by the timer",
                e.code()
            ));
        }
        events
    }

    /// [`Self::revoke_leases`], with what it committed instead of the events, and with its first
    /// error instead of a note.
    pub(crate) fn lapse_revoked(
        &mut self,
        swarm: &SwarmId,
        ended: &[(DriverId, u64)],
    ) -> (Vec<TransitionWrite>, Option<KernelError>) {
        // Intent leases follow the same rule (§14.7).
        let intents = self.authority_of(swarm).and_then(|a| match a.is_kernel() {
            true => self.revoke_intent_leases(swarm, ended),
            false => Ok(()),
        });
        let mut failed = intents.err();
        let open = match self
            .store
            .deliveries_open(swarm, &[DeliveryState::Dispatching])
        {
            Ok(open) => open,
            Err(e) => return (Vec::new(), Some(failed.unwrap_or(e.into()))),
        };
        let (mut callers, mut kernels) = (Vec::new(), Vec::new());
        let mut domains = BTreeMap::new();
        let mut recipients = BTreeSet::new();
        for d in open {
            let by_call = d
                .lease_holder
                .is_some_and(|h| ended.contains(&(h.driver, h.attach_epoch)));
            if !recipients.contains(&d.recipient) {
                recipients.insert(d.recipient.clone());
            }
            match self.plan_revoked(swarm, &d, by_call, &mut domains) {
                Ok(w) if by_call => callers.extend(w),
                Ok(w) => kernels.extend(w),
                Err(e) => failed = failed.or(Some(e)),
            }
        }
        let (mut writes, e) = self.commit_lapses(swarm, &recipients, callers);
        failed = failed.or(e);
        let (more, e) = self.as_kernel(|s| s.commit_lapses(swarm, &recipients, kernels));
        writes.extend(more);
        (writes, failed.or(e))
    }

    /// Runs `f`, whose writes are the kernel's own although a request makes them.
    pub(crate) fn as_kernel<T>(&mut self, f: impl FnOnce(&mut Self) -> T) -> T {
        self.store.kernel_acts(true);
        let out = f(self);
        self.store.kernel_acts(false);
        out
    }

    /// Commits `writes`, all of `recipients` in `swarm`, together or, when that fails, each on its own, so that one that
    /// cannot be written does not hold up the others. Gives back what it committed.
    fn commit_lapses(
        &mut self,
        swarm: &SwarmId,
        recipients: &BTreeSet<MemberId>,
        mut writes: Vec<TransitionWrite>,
    ) -> (Vec<TransitionWrite>, Option<KernelError>) {
        if writes.is_empty() {
            return (Vec::new(), None);
        }
        let Err(e) = self.commit_transitions_of(swarm, recipients, &writes) else {
            return (writes, None);
        };
        if writes.len() > 1 {
            writes.retain(|w| {
                self.commit_transitions(std::slice::from_ref(w), Vec::new(), None)
                    .is_ok()
            });
        } else {
            writes.clear();
        }
        (writes, Some(e))
    }

    /// The lapse of `d` when its lease is of no current attachment. `domains` keeps what was
    /// read of the recipients: many deliveries have the same one.
    fn plan_revoked(
        &self,
        swarm: &SwarmId,
        d: &DeliveryRecord,
        by_call: bool,
        domains: &mut BTreeMap<MemberId, Option<DedupDomain>>,
    ) -> Result<Option<TransitionWrite>, KernelError> {
        // The stores refuse a `dispatching` delivery without a holder.
        let h = d.lease_holder.ok_or(KernelError::Internal)?;
        if self.issued_to_current(swarm, h.driver, h.attach_epoch) {
            return Ok(None);
        }
        let note = audit(
            "delivery.lapsed",
            format!(
                "{} attachment {} attach_epoch {} {}",
                d.delivery_id,
                h.driver,
                h.attach_epoch,
                if by_call { "revoked" } else { "gone" }
            ),
        );
        let recipient = || {
            if let Some(known) = domains.get(&d.recipient) {
                return Ok(known.clone());
            }
            let read = self.recipient_domain(d)?;
            domains.insert(d.recipient.clone(), read.clone());
            Ok(read)
        };
        self.plan_beside(
            d,
            DeliveryEvent::LeaseLapsed,
            holder_traits(d),
            note,
            false,
            recipient,
        )
    }

    /// The connections with an attachment.
    pub fn attached(&self) -> BTreeSet<ConnectionId> {
        let all = self
            .attachments
            .by_swarm
            .values()
            .flat_map(BTreeMap::values);
        all.map(|a| a.connection).collect()
    }

    /// Whether the Swarm is under this kernel's authority. One that cannot be read is not.
    pub fn serves_swarm(&self, swarm: &SwarmId) -> bool {
        !self.is_damaged(swarm)
            && matches!(self.store.authority(swarm), Ok(Some(r)) if r.authority == swarm_kernel_core::authority::Authority::Kernel)
    }

    /// How many Swarms under this kernel's authority are not in `but`, counted up to `most`.
    pub fn served_beside(&self, but: &BTreeSet<SwarmId>, most: usize) -> usize {
        let all = self.store.swarms().unwrap_or_default();
        (all.iter().map(|s| s.swarm_id))
            .filter(|s| !but.contains(s) && self.serves_swarm(s))
            .take(most)
            .count()
    }

    /// Ends the attachments of `connection` (SPEC §14.2) and names their Swarms; other drivers'
    /// attachments stay (§15.4).
    pub(crate) fn end_attachments(&mut self, connection: ConnectionId) -> Vec<SwarmId> {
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
        swarms
    }

    /// The timer's revocation in one Swarm of this pass. It ends only leases, and a Swarm with
    /// one is in every pass, so one where this failed is in the next too.
    /// It does nothing when the last try failed less than `pause` ago.
    pub(crate) fn revoked_over(&mut self, s: &SwarmId, pause: u64) -> Vec<Event> {
        if self.is_damaged(s) || self.unsettled.tried(s, self.mono(), pause) {
            return Vec::new();
        }
        // No note: a failure repeats until it is over.
        let (writes, failed) = self.lapse_revoked(s, &[]);
        self.unsettled.again(s, self.mono(), failed);
        let events = self.committed_events(&writes);
        self.contain_damage();
        events
    }

    /// Ends the attachments of revoked driver principals (SPEC §12.2,
    /// §15.4 "Revoking a driver principal", Lead #154 first step). Their requests are
    /// already refused by the credential check; this pass ends the attachments
    /// themselves, so the lease revocation that follows lapses their leases. A
    /// principal that cannot be read keeps its attachment until the next pass.
    /// Ending the sessions it owns is H1-2g. In the Swarms of `without` it is for the next pass.
    pub(crate) fn drop_revoked_attachments(&mut self, without: &BTreeSet<SwarmId>) {
        let drivers: BTreeSet<DriverId> = (self.attachments.by_swarm.iter())
            .filter(|(s, _)| !without.contains(s))
            .flat_map(|(_, m)| m.keys().copied())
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
            for (swarm, by_driver) in &mut self.attachments.by_swarm {
                if !without.contains(swarm) {
                    by_driver.remove(&driver);
                }
            }
            self.notes
                .push(format!("driver {driver} is revoked: its attachments end"));
        }
        self.attachments.by_swarm.retain(|_, m| !m.is_empty());
    }

    // ------------------------------------------------------------ methods

    /// The records that say where a Swarm stands in `swarm.list`.
    fn list_records(&self, swarm: &SwarmId) -> Result<(SwarmRecord, AuthorityRecord), KernelError> {
        let s = self.store.swarm(swarm)?;
        let s = s.ok_or_else(|| self.missing("swarm"))?;
        Ok((s, self.authority_of(swarm)?))
    }

    /// What an operator reads of a sound Swarm in `swarm.list`.
    fn list_entry(
        &self,
        caller: &Caller,
        s: &SwarmRecord,
        r: &AuthorityRecord,
    ) -> Result<SwarmListEntry, KernelError> {
        let policy_revision = self.store.policy(&s.swarm_id)?.map_or(0, |p| p.revision);
        Ok(caller.shown(SwarmListEntry {
            origin: super::status::origin_wire(r),
            swarm_id: Str(s.swarm_id),
            project_id: Str(s.project_id),
            team_id: Str(s.team_id.clone()),
            registration: self.decoded(
                &s.swarm_id,
                "authority",
                r.ext
                    .registration
                    .as_ref()
                    .map(RegistrationWire::from_core)
                    .transpose(),
            )?,
            registration_revision: Some(uint(r.ext.registration_revision)?),
            registered_at_ms: uint(r.registered_at.0)?,
            authority: Str(r.authority),
            native_mode: Some(Str(r.ext.native_mode)),
            mode_revision: Some(uint(r.ext.mode_revision)?),
            policy_revision: uint(policy_revision)?,
            lineage_revision: uint(r.lineage_revision)?,
        }))
    }

    /// `swarm.list`: the caller's Swarms, oldest first (registration time, then
    /// `swarm_id`), and after them the damaged ones by ID. Read-only: it never creates,
    /// matches or rebinds (SPEC §14.2).
    pub(crate) fn swarm_list(&mut self, caller: &Caller, p: SwarmListParams) -> Outcome {
        let limit = usize::from(p.limit.unwrap_or(SwarmListParams::DEFAULT_LIMIT));
        if caller.operator_id().is_none() && p.team_id.is_some() {
            return Err(KernelError::InvalidParams(
                "team_id is only for an operator".into(),
            ));
        }
        let tag = crate::cursor::list_tag(&caller.principal, &p)?;
        let after = p
            .cursor
            .as_ref()
            .map(|c| crate::cursor::decode_swarm_position(c, tag))
            .transpose()?;
        if caller.operator_id().is_none() {
            return self.swarm_ids(caller, limit, tag, after.map(|(_, swarm)| swarm));
        }
        self.contain_damage();
        let scoped: BTreeSet<SwarmId> = self.scoped_swarms(caller)?.into_iter().collect();
        let stored: BTreeSet<SwarmId> = self
            .store
            .granted_swarms(caller.principal)?
            .into_iter()
            .collect();
        let granted: BTreeSet<SwarmId> = caller.scopes.union(&stored).copied().collect();
        let unnamed = |met: &BTreeSet<Damage>, kind| {
            met.contains(&Damage {
                whose: Whose::Nobody,
                kind,
            })
        };
        let met = self.contain_damage();
        // By position; `None` for a damaged Swarm. It is named, never left out in silence.
        let mut rows: BTreeMap<(u64, SwarmId), Option<(SwarmRecord, AuthorityRecord)>> =
            BTreeMap::new();
        for swarm in granted {
            let found = if self.is_damaged(&swarm) {
                None
            } else if scoped.contains(&swarm) {
                let read = self.list_records(&swarm);
                self.contained(read)?
            } else if unnamed(&met, "swarm") || stored.contains(&swarm) {
                // Its record may be the one that cannot be read, or it is lost.
                None
            } else {
                continue;
            };
            let at = found
                .as_ref()
                .map_or(DAMAGED_LAST, |(_, r)| r.registered_at.0);
            let other = |(s, _): &(SwarmRecord, AuthorityRecord)| {
                p.team_id.as_ref().is_some_and(|t| t.0 != s.team_id)
            };
            if !found.as_ref().is_some_and(other) {
                rows.insert((at, swarm), found);
            }
        }
        let cursor_at =
            |&(at, swarm): &(u64, SwarmId)| crate::cursor::encode_swarm_position(tag, at, swarm);
        let mut result = SwarmListResult {
            swarms: Vec::new(),
            incomplete: unnamed(&met, "grant"),
            next_cursor: rows.keys().next().map(cursor_at).transpose()?,
        };
        // Fewer Swarms than asked when the result would not fit in `max_frame`.
        let mut budget = PageBudget::new(&result, self.config.max_frame)?;
        let mut last = None;
        let mut more = false;
        while let Some((at, found)) = rows.pop_first() {
            if after.is_some_and(|after| at <= after) {
                continue;
            }
            if result.swarms.len() == limit {
                more = true;
                break;
            }
            // The rest is read only for this page. Damage that it meets moves the Swarm back.
            let entry = if let Some((s, r)) = &found {
                let read = self.list_entry(caller, s, r);
                let Some(entry) = self.contained(read)? else {
                    rows.insert((DAMAGED_LAST, at.1), None);
                    continue;
                };
                SwarmListItem::Swarm(Box::new(entry))
            } else {
                SwarmListItem::Damaged(DamagedSwarm::new(at.1))
            };
            if !budget.take(encoded_len(&entry)?) {
                more = true;
                break;
            }
            result.swarms.push(entry);
            last = Some(at);
        }
        result.next_cursor = last.as_ref().filter(|_| more).map(cursor_at).transpose()?;
        Ok((to_object(&result)?, Vec::new()))
    }

    /// `swarm.list` for a driver and an observer: only the IDs, by ID. It reads no row of a
    /// Swarm, so it names a damaged one too and hides none beside it. Only a grant that names
    /// no Swarm refuses it: nobody knows whose it was.
    fn swarm_ids(
        &mut self,
        caller: &Caller,
        limit: usize,
        tag: [u8; 8],
        after: Option<SwarmId>,
    ) -> Outcome {
        self.contain_damage();
        let mut all: BTreeSet<SwarmId> = caller.scopes.clone();
        all.extend(self.store.granted_swarms(caller.principal)?);
        let unnamed = Damage {
            whose: Whose::Nobody,
            kind: "grant",
        };
        if self.contain_damage().contains(&unnamed) {
            return Err(self.already_met());
        }
        let cursor_at = |swarm: SwarmId| crate::cursor::encode_swarm_position(tag, 0, swarm);
        let mut result = SwarmListResult {
            swarms: Vec::new(),
            incomplete: false,
            next_cursor: all.first().copied().map(cursor_at).transpose()?,
        };
        let mut budget = PageBudget::new(&result, self.config.max_frame)?;
        let mut more = false;
        for swarm in all {
            if after.is_some_and(|a| swarm <= a) {
                continue;
            }
            let entry = SwarmListId {
                swarm_id: Str(swarm),
            };
            if result.swarms.len() == limit || !budget.take(encoded_len(&entry)?) {
                more = true;
                break;
            }
            result.swarms.push(entry);
        }
        let last = result.swarms.last().filter(|_| more).map(|e| e.swarm_id.0);
        result.next_cursor = last.map(cursor_at).transpose()?;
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
        // Nor has a method that the caller may not use, whoever made its operations.
        if method.is_extension() && !caller.extension {
            return Ok((absent()?, Vec::new()));
        }
        let key = OperationKey {
            principal: caller.principal,
            method: method.as_str(),
            operation_id: p.operation_id.0.clone(),
        };
        let Some(op) = self.store.operation(&key)? else {
            if self.store.lost_answers(&key.principal, key.method) {
                return Err(self.missing("operation"));
            }
            return Ok((absent()?, Vec::new()));
        };
        // Committed before store v6: its request digest was never recorded, and the
        // kernel will not present another digest as the one it was given.
        let Some(digest) = op.request_digest else {
            return Err(refused(Reason::OperationConflict));
        };
        // One on work of the extension is not there for a caller without the echo.
        let Some(result) = self.stored_answer(caller, method, &op.result)? else {
            return Ok((absent()?, Vec::new()));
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
        let kinds: Vec<BindingKind> = p.binding_kinds.iter().map(|k| k.0.clone()).collect();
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
        let attach = match decide_driver_attach(&record, own.as_ref(), records, generation, &kinds)
        {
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
        let whole = DriverAttachResult {
            attach_epoch: uint(attach_epoch)?,
            driver_epoch: uint(attach.swarm.driver_epoch)?,
            mode_revision: Some(uint(record.ext.mode_revision)?),
        };
        // Stored whole: who looks the operation up may have the echo or not.
        let op = self.operation(key, digest, &to_object(&whole)?)?;
        let result = to_object(&caller.shown(whole))?;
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
                extension: caller.extension,
            },
        );
        let superseded = previous.as_ref().map(|a| a.attach_epoch);
        if let Some(prev) = previous
            && prev.connection != connection
        {
            self.attachments.revoked.insert((prev.connection, swarm));
        }
        self.attachments.revoked.remove(&(connection, swarm));
        // The attach is durable; a failed lapse is retried by the timer, and reports
        // under the old epoch are refused meanwhile.
        let ended: Vec<(DriverId, u64)> = superseded.map(|e| (driver, e)).into_iter().collect();
        let events = self.revoke_leases(&swarm, &ended);
        self.mark_leasable(&availability);
        self.committed()?;
        Ok((result, events))
    }
}
