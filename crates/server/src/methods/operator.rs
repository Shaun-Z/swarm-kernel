//! The operator grant gate (SPEC §12.4): decides whether a request needs a grant,
//! finds a usable one by request digest (`operation`) or by Swarm (`read`), and
//! consumes an operation grant in its own committed transaction before the request
//! executes. Every way of not having a usable grant is the same refusal.

use swarm_kernel_core::authority::{AuthMethod, AuthorityRecord};
use swarm_kernel_core::error::{KernelError, Reason};
use swarm_kernel_core::ids::{OperationId, SwarmId};
use swarm_kernel_core::operator::{Auth, GateKind, Grant, gate_kind, needs_grant};
use swarm_kernel_core::traits::{PrincipalRef, StoreError, WallMs};
use swarm_kernel_proto::envelope::{Method, Named, Params};
use swarm_kernel_proto::wire::ResolveAction;

use crate::Caller;
use crate::approval::Facts;
use crate::service::{Service, Store, Together, audit};

fn approval_required() -> KernelError {
    KernelError::Refused(Reason::ApprovalRequired)
}

/// What the used grant of a request is bound to (SPEC §12.4 "Bound facts").
#[derive(Clone)]
pub(crate) struct ApprovedFacts {
    method: Method,
    facts: [u8; 32],
    /// The event when they have changed.
    detail: String,
}

fn grant_detail(g: &Grant, outcome: &str) -> String {
    format!(
        "grant_id {} method {} operation_id {} outcome {outcome}",
        g.grant_id,
        g.method,
        g.operation_id.as_ref().map_or("-", |o| o.as_str())
    )
}

/// The `operation_id` of a gated operation's params.
fn operation_id(params: &Params) -> Option<&OperationId> {
    match params {
        Params::Extension(p) => p.operation(),
        Params::SwarmCreate(p) => Some(&p.operation_id.0),
        Params::PolicyCommit(p) => Some(&p.operation_id.0),
        Params::DeliveryResolve(p) => Some(&p.operation_id.0),
        Params::MemberApprove(p) => Some(&p.operation_id.0),
        Params::IntentResolve(p) => Some(&p.operation_id.0),
        Params::SessionOpen(p) => Some(&p.operation_id.0),
        Params::SessionCredentialIssue(p) => p.operation_id.as_ref().map(|o| &o.0),
        _ => None,
    }
}

impl<S: Store> Service<S> {
    /// The Swarm a gated request names and its authority record, when the caller
    /// may see it. An unknown or out-of-scope Swarm has none: its resource check
    /// comes later, and a passphrase operator is refused before it either way.
    fn gated_swarm(
        &self,
        caller: &Caller,
        params: &Params,
    ) -> Result<Option<(SwarmId, AuthorityRecord)>, KernelError> {
        let Some(swarm) = self.swarm_named(Some(caller), params)? else {
            return Ok(None);
        };
        match self.in_scope(caller, &swarm) {
            Ok(()) => Ok(Some((swarm, self.authority_of(&swarm)?))),
            Err(KernelError::NotFound) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// A `native` Swarm that was never switched is the only one on which `method` may need no
    /// grant. So one that looks like that must not have a switch behind it (SPEC §15.11).
    fn never_switched(
        &self,
        swarm: &SwarmId,
        authority: &AuthorityRecord,
        method: Method,
        has_passphrase: bool,
    ) -> Result<(), KernelError> {
        let mut switched = authority.clone();
        switched.ext.mode_revision = switched.ext.mode_revision.max(1);
        if needs_grant(method.as_str(), Some(&switched), has_passphrase)
            && self.store.was_switched(swarm)?
        {
            return Err(self.damaged(swarm, "authority"));
        }
        Ok(())
    }

    /// The Swarm that a gated request names, itself or through a record of the Swarm.
    /// For `caller` an intent that it does not see is an unknown one (SPEC §15.12).
    pub(crate) fn swarm_named(
        &self,
        caller: Option<&Caller>,
        params: &Params,
    ) -> Result<Option<SwarmId>, KernelError> {
        Ok(match params.named() {
            Named::Swarm(s) => Some(s),
            Named::Window(w) => self.swarm_of_window(&w)?,
            // `intent.resolve` names its Swarm through the intent (§12.4: gated on
            // `kernel` and managed `native` Swarms).
            Named::None => match params {
                Params::IntentResolve(p) => {
                    let intent = match caller {
                        Some(caller) => self.intent_for(caller, &p.intent_id.0)?,
                        None => self.store.intent(&p.intent_id.0)?,
                    };
                    intent.map(|i| i.swarm)
                }
                _ => None,
            },
        })
    }

    /// The damaged Swarm that a gated request names, for `operator approve`: a kernel
    /// refuses the request, so it is not approved either (SPEC §12.4). It reads all that
    /// a starting kernel reads, because each of these reads can mark a Swarm.
    pub fn damaged_swarm_named(&mut self, params: &Params) -> Result<Option<SwarmId>, KernelError> {
        let service = Together::new(self);
        service.0.marked()?;
        let named = service.0.swarm_named(None, params);
        service.0.contain_damage();
        Ok(named?.filter(|s| service.0.is_damaged(s)))
    }

    /// Marks every Swarm that a kernel would not serve, for a command that asks beside it.
    ///
    /// # Errors
    /// The ledger cannot be read.
    pub fn mark_damaged(&mut self) -> Result<(), KernelError> {
        Together::new(self).0.marked()
    }

    fn marked(&mut self) -> Result<(), KernelError> {
        self.leased_at_start()?;
        self.check_ledger()?;
        self.store.waiting(None)?;
        self.contain_damage();
        Ok(())
    }

    /// `intent.resolve` of an intent that is hidden from `caller` is refused as one that
    /// nobody approved, which is also the answer for an unknown intent. The grant stays as
    /// it is, for a connection with the `ext.paseo` echo (SPEC §15.12).
    fn names_nothing_hidden(&self, caller: &Caller, params: &Params) -> Result<(), KernelError> {
        if let Params::IntentResolve(p) = params {
            let named = self.store.intent(&p.intent_id.0)?;
            if named.is_some_and(|i| !caller.sees(&i)) {
                return Err(approval_required());
            }
        }
        Ok(())
    }

    /// Consumes the grant in its own transaction. The audit event says why.
    fn consume(&mut self, g: &Grant, outcome: &str, now: WallMs) -> Result<(), KernelError> {
        let event = audit("operator.grant.consumed", grant_detail(g, outcome));
        match self.store.consume_grant(&g.grant_id, event, now) {
            Err(StoreError::Conflict) => Err(approval_required()),
            other => Ok(other?),
        }
    }

    /// Refuses the request when `facts`, read for this run of it, are not those that its grant
    /// is bound to (SPEC §12.4 "Bound facts"). The caller has read before what its write
    /// compares. Without a grant there is nothing to compare.
    pub(crate) fn still_approved(&mut self, facts: &Facts) -> Result<(), KernelError> {
        let Some(approved) = &self.approved else {
            return Ok(());
        };
        if facts.digest(approved.method)? == approved.facts {
            return Ok(());
        }
        let event = audit("operator.grant.consumed", approved.detail.clone());
        self.store.operator_audit(event, self.wall_now())?;
        Err(approval_required())
    }

    /// SPEC §12.4 "When a request needs a grant". Sets `self.auth` for the
    /// request's operation record: `token` when a gated method needed no grant,
    /// `token+passphrase` with the grant when it used one. `member.terminate` is not
    /// gated, but it changes a `kernel` Swarm, so it records `token` too (§14.6).
    pub(crate) fn operator_gate(
        &mut self,
        caller: &Caller,
        method: Method,
        params: &Params,
    ) -> Result<(), KernelError> {
        self.auth = None;
        self.approved = None;
        let PrincipalRef::Operator(operator) = caller.principal else {
            return Ok(());
        };
        let token = Some(Auth {
            method: AuthMethod::Token,
            grant: None,
        });
        let Some(kind) = gate_kind(method.as_str()) else {
            if method == Method::MemberTerminate {
                self.auth = token;
            }
            return Ok(());
        };
        // To end one waiting message only takes something away, as `member.terminate`.
        if let Params::DeliveryResolve(p) = params
            && p.action == ResolveAction::Cancel
        {
            self.auth = token;
            return Ok(());
        }
        let has_passphrase = self.store.has_passphrase(&operator)?;
        // With a passphrase `intent.resolve` needs a grant on every Swarm. So the intent is
        // read only for a caller that has one, and nobody else learns that it is damaged.
        let named = if method == Method::IntentResolve && has_passphrase {
            None
        } else {
            self.gated_swarm(caller, params)?
        };
        if !needs_grant(
            method.as_str(),
            named.as_ref().map(|(_, a)| a),
            has_passphrase,
        ) {
            if let Some((swarm, authority)) = &named {
                self.never_switched(swarm, authority, method, has_passphrase)?;
            }
            if kind == GateKind::Operation {
                self.auth = token;
            }
            return Ok(());
        }
        let now = self.wall_now();
        let node = self.config.node_id;
        let instance = self.config.kernel_instance.ok_or_else(approval_required)?;
        match kind {
            GateKind::Read => {
                let (swarm, _) = named.ok_or_else(approval_required)?;
                let usable = self
                    .store
                    .read_grants(&operator, &swarm)?
                    .iter()
                    .any(|g| g.usable(now, node, instance));
                if usable {
                    Ok(())
                } else {
                    Err(approval_required())
                }
            }
            GateKind::Operation => {
                // A retry of a committed operation returns its stored result and
                // needs no grant (SPEC §12.4, §7.1); the method replays it.
                if let Some(op) = operation_id(params) {
                    let key = Self::op_key(caller, method, op);
                    if let Some(stored) = self.store.operation(&key)? {
                        self.names_nothing_hidden(caller, params)?;
                        self.auth = stored.auth;
                        return Ok(());
                    }
                }
                let digest = self.request_digest.ok_or_else(approval_required)?;
                // The digest covers method and params; the stored method, the Swarm
                // the params name (none for `paseo.swarm.register` and window-addressed
                // methods, as `operator approve` records it) and operation_id must
                // agree as well, so a grant never authorizes another method or Swarm.
                let swarm = match params.named() {
                    Named::Swarm(s) => Some(s),
                    Named::Window(_) | Named::None => None,
                };
                let op = operation_id(params);
                let mut usable = self.store.operation_grants(&operator, &digest)?;
                usable.retain(|g| {
                    g.usable(now, node, instance)
                        && g.method == method.as_str()
                        && g.swarm == swarm
                        && g.operation_id.as_ref() == op
                });
                if usable.is_empty() {
                    return Err(approval_required());
                }
                self.names_nothing_hidden(caller, params)?;
                // Facts that cannot be read cannot be compared: the only refusal that
                // leaves the grant as it is.
                let facts = self.approval_facts(params)?;
                let facts = facts.map(|f| f.digest(method)).transpose()?;
                let Some(grant) = usable
                    .iter()
                    .find(|g| facts.is_some() && g.facts_digest == facts)
                else {
                    // None of them may count later either, when the facts are back.
                    for g in &usable {
                        self.consume(g, "facts_changed", now)?;
                    }
                    return Err(approval_required());
                };
                // Consumed before the operation runs, and whatever its outcome.
                self.consume(grant, "consumed", now)?;
                self.auth = Some(Auth {
                    method: AuthMethod::TokenPassphrase,
                    grant: Some(grant.grant_id),
                });
                self.approved = grant.facts_digest.map(|facts| ApprovedFacts {
                    method,
                    facts,
                    detail: grant_detail(grant, "facts_changed"),
                });
                Ok(())
            }
        }
    }
}
