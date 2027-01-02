//! Damage stays in its Swarm (SPEC §15.11 "A damaged Swarm"). When a read meets an
//! unreadable or contradictory stored row, the service marks the row's Swarm and stops
//! serving it, and every other Swarm goes on. The mark is in memory only: a restart
//! serves the Swarm again until the row is met again.
//!
//! What only removes power stays allowed in a marked Swarm: `session.credential.revoke`,
//! `session.end`, `member.terminate` with the scopes `stop_all` and `remove`, the expiry
//! of credentials and the closing of their connections. So do the two reads that show what
//! happened ([`is_diagnostic`]), which never mark a Swarm themselves.
//!
//! This is the one place in `server` that answers `corrupt_store`: whoever meets a
//! stored value it cannot use says here whose it is ([`Service::damaged`],
//! [`Service::damaged_unnamed`]) or that a row is absent ([`Service::missing`]).
//! `clippy.toml` refuses [`KernelError::corrupt_store`] everywhere else.

#![allow(clippy::disallowed_methods)]

use std::cell::RefCell;
use std::collections::BTreeSet;

use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::ids::SwarmId;
use swarm_kernel_core::lineage::TerminateScope;
use swarm_kernel_core::traits::{Damage, Whose};
use swarm_kernel_proto::envelope::Params;

use crate::caller::Caller;
use crate::event::Event;
use crate::service::{Service, Store, Together, not_found};

/// The damage this process has met.
#[derive(Clone, Debug, Default)]
pub(crate) struct Damaged {
    /// The marked Swarms.
    swarms: BTreeSet<SwarmId>,
    /// What marks no Swarm by itself, each kind or credential logged once.
    unnamed: BTreeSet<Damage>,
    /// The lines of [`DamageStore::take_details`] that the log has.
    details: BTreeSet<String>,
    /// Rows whose content the service could not decode, since the last
    /// [`Service::contain_damage`]. The store keeps its own list.
    met: RefCell<BTreeSet<Damage>>,
}

/// A stored value that cannot be used, from a helper that does not know whose it is. It
/// becomes a [`KernelError`] only through [`Service::decoded`] and its siblings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Unreadable;

pub(crate) fn unreadable<E>(_: E) -> Unreadable {
    Unreadable
}

/// A request that only removes power is served in a marked Swarm too.
pub(crate) fn only_removes_power(params: &Params) -> bool {
    match params {
        Params::SessionCredentialRevoke(_) | Params::SessionEnd(_) | Params::DriverDetach(_) => {
            true
        }
        Params::MemberTerminate(p) => {
            matches!(p.scope.0, TerminateScope::StopAll | TerminateScope::Remove)
        }
        _ => false,
    }
}

/// A read that is served in a marked Swarm too: an operator looks there for what happened.
pub(crate) const fn is_diagnostic(params: &Params) -> bool {
    matches!(params, Params::AuditList(_) | Params::CredentialList(_))
}

impl Damaged {
    pub(crate) fn contains(&self, swarm: &SwarmId) -> bool {
        self.swarms.contains(swarm)
    }
}

impl<S: Store> Service<S> {
    pub(crate) fn is_damaged(&self, swarm: &SwarmId) -> bool {
        self.damaged.contains(swarm)
    }

    /// A stored `kind` row of `swarm` is unreadable or contradicts another one: the Swarm
    /// is marked. A caller without the Swarm gets the answer for a missing row instead,
    /// and nothing is marked or logged: what a stranger asks for never stops a Swarm.
    pub(crate) fn damaged(&self, swarm: &SwarmId, kind: &'static str) -> KernelError {
        if self.store.conceals(swarm) {
            return not_found();
        }
        self.met(Damage::of(*swarm, kind))
    }

    /// As [`Self::damaged`] for a row that belongs to no Swarm: one log line, no mark.
    pub(crate) fn damaged_unnamed(&self, kind: &'static str) -> KernelError {
        self.met(Damage {
            whose: Whose::Nobody,
            kind,
        })
    }

    /// A stored row needs a `kind` row that is absent. Nothing says which of the two is
    /// wrong, or that anything else of the Swarm is: the request fails, no mark.
    pub(crate) fn missing(&self, _kind: &'static str) -> KernelError {
        KernelError::corrupt_store()
    }

    fn met(&self, damage: Damage) -> KernelError {
        self.damaged.met.borrow_mut().insert(damage);
        KernelError::corrupt_store()
    }

    /// `corrupt_store` for damage that was recorded before.
    pub(crate) fn already_met(&self) -> KernelError {
        KernelError::corrupt_store()
    }

    /// Whether no damage is known of `swarm`. A command asks after
    /// [`mark_damaged`](Self::mark_damaged).
    pub fn serves(&self, swarm: &SwarmId) -> bool {
        self.served(swarm).is_ok()
    }

    /// `corrupt_store` when damage of `swarm` was met before.
    pub(crate) fn served(&self, swarm: &SwarmId) -> Result<(), KernelError> {
        if self.is_damaged(swarm) {
            return Err(self.already_met());
        }
        Ok(())
    }

    /// The decoding of a stored `kind` row of `swarm`: a row that does not decode is
    /// damage of that Swarm. Only for what a stored row holds, never for a missing row
    /// or a value of a request.
    pub(crate) fn decoded<T, E>(
        &self,
        swarm: &SwarmId,
        kind: &'static str,
        row: Result<T, E>,
    ) -> Result<T, KernelError> {
        row.map_err(|_| self.damaged(swarm, kind))
    }

    /// Runs `check` on a record of `swarm` after a request. The damage that it meets counts only
    /// when the request itself recorded none of such a record, so the log says it once.
    pub(crate) fn recheck<T>(&self, swarm: &SwarmId, check: impl FnOnce(&Self) -> T) -> T {
        let mut before = self.damaged.met.take();
        before.append(&mut self.store.take_damage());
        let out = check(self);
        let mut found = self.damaged.met.take();
        found.append(&mut self.store.take_damage());
        if !before.iter().any(|d| d.whose == Whose::Record(*swarm)) {
            before.append(&mut found);
        }
        self.damaged.met.replace(before);
        out
    }

    /// Reads the `kind` rows of `swarm` for a caller that can go on, or refuse, without a mark.
    /// `None` when one is damaged: that marks no Swarm, and the log says it once. Damage of any
    /// other kind keeps its mark, and any other error stays one.
    pub(crate) fn record_apart<T>(
        &self,
        swarm: &SwarmId,
        kind: &'static str,
        read: impl FnOnce(&Self) -> Result<T, KernelError>,
    ) -> Result<Option<T>, KernelError> {
        let mut met = self.damaged.met.take();
        met.append(&mut self.store.take_damage());
        let out = read(self);
        let mut here = self.damaged.met.take();
        here.append(&mut self.store.take_damage());
        met.extend(here.into_iter().map(|d| match d.whose {
            Whose::Swarm(s) if s == *swarm && d.kind == kind => Damage {
                whose: Whose::Record(s),
                ..d
            },
            _ => d,
        }));
        self.damaged.met.replace(met);
        match out {
            Ok(value) => Ok(Some(value)),
            Err(KernelError::CorruptStore(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Runs `read` for a caller that has `swarm`, marked or not ([`is_diagnostic`]), and forgets
    /// the damage that it meets: no mark and no line in the log. Its answer names the damage.
    /// What was met before the read is settled first and keeps its effect.
    pub(crate) fn diagnostic<T>(
        &mut self,
        caller: &Caller,
        swarm: &SwarmId,
        read: impl FnOnce(&Self) -> Result<T, KernelError>,
    ) -> Result<T, KernelError> {
        self.contain_damage();
        let out = (self.store).as_one_read(|| {
            self.in_scope_to_look(caller, swarm)?;
            read(self)
        });
        self.store.take_damage();
        self.store.take_details();
        self.damaged.met.borrow_mut().clear();
        out
    }

    /// Marks the Swarms whose damaged rows were met since the last call, with one log
    /// line for each new mark: the Swarm and the kind of row, never its content. Returns
    /// what was met.
    pub(crate) fn contain_damage(&mut self) -> BTreeSet<Damage> {
        let mut met = self.store.take_damage();
        met.append(&mut self.damaged.met.borrow_mut());
        let mut marked = false;
        for &damage in &met {
            let kind = damage.kind;
            match damage.whose {
                Whose::Swarm(swarm) => {
                    if self.damaged.swarms.insert(swarm) {
                        marked = true;
                        self.notes.push(format!(
                            "swarm {swarm}: a stored {kind} row is damaged; \
                             this swarm is not served until it is repaired and the kernel restarts"
                        ));
                    }
                }
                Whose::Record(swarm) => {
                    if self.damaged.unnamed.insert(damage) {
                        self.notes.push(format!(
                            "swarm {swarm}: a stored {kind} row is damaged; that record is not \
                             shown, and the swarm is served"
                        ));
                    }
                }
                Whose::Nobody => {
                    if self.damaged.unnamed.insert(damage) {
                        self.notes.push(format!(
                            "a stored {kind} row is damaged and names no swarm; it is passed over"
                        ));
                    }
                }
                Whose::All => {
                    if self.damaged.unnamed.insert(damage) {
                        self.notes.push(format!(
                            "the stored {kind} rows cannot be read; no swarm is marked for it"
                        ));
                    }
                }
                Whose::Unproven(swarm, credential) => {
                    if self.damaged.unnamed.insert(damage) {
                        self.notes.push(format!(
                            "swarm {swarm}: a write was refused, because it ends credential \
                             {credential} and the stored rows do not prove that end"
                        ));
                    }
                }
                Whose::Login => {
                    if self.damaged.unnamed.insert(damage) {
                        self.notes.push(format!(
                            "a login met a damaged stored {kind} row and was refused; no swarm is \
                             marked for it"
                        ));
                    }
                }
            }
        }
        for line in self.store.take_details() {
            if self.damaged.details.insert(line.clone()) {
                self.notes.push(line);
            }
        }
        if marked {
            self.store.leave_out(&self.damaged.swarms);
        }
        met
    }

    /// Stops serving `swarm`, because what earlier ends passed over could not be settled
    /// (SPEC §15.11). Without a second log line when that met damage.
    pub(crate) fn not_settled(&mut self, swarm: &SwarmId, e: &KernelError) {
        if self.damaged.swarms.insert(*swarm) {
            self.notes.push(format!(
                "swarm {swarm}: what earlier ends had passed over could not be settled ({}); \
                 this swarm is not served until the kernel restarts",
                e.code().as_str()
            ));
            self.store.leave_out(&self.damaged.swarms);
        }
    }

    /// Whether a session `caller` whose token was just verified may log in. It reads more
    /// than the token's own row, and what it meets damaged marks no Swarm, because the
    /// caller is not authenticated yet.
    ///
    /// # Errors
    /// `unauthenticated`, or [`KernelError::NOT_READ`] while nobody can read it.
    pub fn login_check(&mut self, caller: &Caller) -> Result<(), KernelError> {
        Together::new(self).0.login_reads_current(caller)
    }

    /// Whether [`Self::login_check`] lets it in.
    pub fn login_current(&mut self, caller: &Caller) -> bool {
        self.login_check(caller).is_ok()
    }

    fn login_reads_current(&mut self, caller: &Caller) -> Result<(), KernelError> {
        let earlier = (
            self.store.take_damage(),
            std::mem::take(&mut *self.damaged.met.borrow_mut()),
        );
        let current = self.caller_stands(caller);
        let mut met = self.store.take_damage();
        met.append(&mut self.damaged.met.borrow_mut());
        let mut keep = earlier.1;
        keep.extend(earlier.0);
        keep.extend(met.into_iter().map(|d| Damage {
            whose: Whose::Login,
            ..d
        }));
        *self.damaged.met.borrow_mut() = keep;
        current
    }

    /// `None` when stored records of one Swarm are damaged or missing, so that the
    /// caller goes on with the other Swarms. Any other error stays one.
    pub(crate) fn contained<T>(
        &mut self,
        read: Result<T, KernelError>,
    ) -> Result<Option<T>, KernelError> {
        match read {
            Ok(value) => Ok(Some(value)),
            Err(KernelError::CorruptStore(_)) => {
                self.contain_damage();
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    /// Nothing is sent for a marked Swarm.
    pub(crate) fn keep_served(&self, events: &mut Vec<Event>) {
        events.retain(|e| match e {
            Event::MessageState { swarm, .. } | Event::InboxAvailable { swarm, .. } => {
                !self.is_damaged(swarm)
            }
            Event::DeliveryAvailable { .. } | Event::LifecycleAvailable { .. } => true,
        });
    }

    /// Whether no damage of `swarm` was met since the start.
    pub fn is_served(&self, swarm: &SwarmId) -> bool {
        !self.is_damaged(swarm)
    }

    /// The diagnostics gathered since the last request or call: identifiers and
    /// lengths only.
    pub fn take_notes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notes)
    }
}
