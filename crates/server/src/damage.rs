//! Damage stays in its Swarm (SPEC §15.11 "A damaged Swarm"). When a read meets an
//! unreadable or contradictory stored row, the service marks the row's Swarm and stops
//! serving it, and every other Swarm goes on. The mark is in memory only: a restart
//! serves the Swarm again until the row is met again.
//!
//! What only removes power stays allowed in a marked Swarm: `session.credential.revoke`,
//! `session.end`, `member.terminate` with the scopes `stop_all` and `remove`, the expiry
//! of credentials and the closing of their connections.

use std::cell::RefCell;
use std::collections::BTreeSet;

use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::ids::SwarmId;
use swarm_kernel_core::lineage::TerminateScope;
use swarm_kernel_core::traits::{Damage, Whose};
use swarm_kernel_proto::envelope::Params;

use crate::caller::Caller;
use crate::event::Event;
use crate::service::{Service, Store};

/// The damage this process has met.
#[derive(Debug, Default)]
pub(crate) struct Damaged {
    /// The marked Swarms.
    swarms: BTreeSet<SwarmId>,
    /// The damage that marks no Swarm, each kind logged once.
    unnamed: BTreeSet<Damage>,
    /// Rows whose content the service could not decode, since the last
    /// [`Service::contain_damage`]. The store keeps its own list.
    met: RefCell<BTreeSet<Damage>>,
}

/// A request that only removes power is served in a marked Swarm too.
pub(crate) fn only_removes_power(params: &Params) -> bool {
    match params {
        Params::SessionCredentialRevoke(_) | Params::SessionEnd(_) => true,
        Params::MemberTerminate(p) => {
            matches!(p.scope.0, TerminateScope::StopAll | TerminateScope::Remove)
        }
        _ => false,
    }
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

    /// The decoding of a stored `kind` row of `swarm`: a row that does not decode is
    /// damage of that Swarm. Only for what a stored row holds, never for a missing row
    /// or a value of a request.
    pub(crate) fn decoded<T, E>(
        &self,
        swarm: &SwarmId,
        kind: &'static str,
        row: Result<T, E>,
    ) -> Result<T, KernelError> {
        row.map_err(|_| {
            self.damaged.met.borrow_mut().insert(Damage {
                whose: Whose::Swarm(*swarm),
                kind,
            });
            KernelError::CorruptStore
        })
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
                Whose::Nobody => {
                    if self.damaged.unnamed.insert(damage) {
                        self.notes.push(format!(
                            "a stored {kind} row is damaged and names no swarm; it is passed over"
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
        if marked {
            self.store.leave_out(&self.damaged.swarms);
        }
        met
    }

    /// Whether a session `caller` whose token was just verified may log in. It reads more
    /// than the token's own row, and what it meets damaged marks no Swarm, because the
    /// caller is not authenticated yet.
    pub fn login_current(&mut self, caller: &Caller) -> bool {
        let earlier = (
            self.store.take_damage(),
            std::mem::take(&mut *self.damaged.met.borrow_mut()),
        );
        let current = matches!(self.credential_current(caller), Ok(true));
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
            Err(KernelError::CorruptStore) => {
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
