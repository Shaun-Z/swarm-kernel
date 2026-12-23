//! The operator grant gate (SPEC §12.4): decides whether a request needs a grant,
//! finds a usable one by request digest (`operation`) or by Swarm (`read`), and
//! consumes an operation grant in its own committed transaction before the request
//! executes. Every way of not having a usable grant is the same refusal.

use swarm_kernel_core::authority::{AuthMethod, AuthorityRecord};
use swarm_kernel_core::error::{KernelError, Reason};
use swarm_kernel_core::ids::{OperationId, SwarmId};
use swarm_kernel_core::operator::{Auth, GateKind, gate_kind, needs_grant};
use swarm_kernel_core::traits::{PrincipalRef, StoreError};
use swarm_kernel_proto::envelope::{Method, Named, Params};

use crate::Caller;
use crate::service::{Service, Store, audit};

fn approval_required() -> KernelError {
    KernelError::Refused(Reason::ApprovalRequired)
}

/// The `operation_id` of a gated operation's params.
fn operation_id(params: &Params) -> Option<&OperationId> {
    match params {
        Params::SwarmRegister(p) => Some(&p.operation_id.0),
        Params::SwarmCreate(p) => Some(&p.operation_id.0),
        Params::PolicyCommit(p) => Some(&p.operation_id.0),
        Params::DeliveryResolve(p) => Some(&p.operation_id.0),
        Params::ShadowWindowOpen(p) => Some(&p.operation_id.0),
        Params::ShadowWindowClose(p) => Some(&p.operation_id.0),
        Params::ShadowWindowDiscard(p) => Some(&p.operation_id.0),
        Params::MemberApprove(p) => Some(&p.operation_id.0),
        Params::PlacementChange(p) => Some(&p.operation_id.0),
        Params::IntentResolve(p) => Some(&p.operation_id.0),
        Params::SwarmModeBegin(p) => Some(&p.operation_id.0),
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
        let Some(swarm) = self.swarm_named(params)? else {
            return Ok(None);
        };
        match self.in_scope(caller, &swarm) {
            Ok(()) => Ok(Some((swarm, self.authority_of(&swarm)?))),
            Err(KernelError::NotFound) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// The Swarm that a gated request names, itself or through a record of the Swarm.
    fn swarm_named(&self, params: &Params) -> Result<Option<SwarmId>, KernelError> {
        Ok(match params.named() {
            Named::Swarm(s) => Some(s),
            Named::Window(w) => self.store.shadow_window(&w)?.map(|w| w.swarm),
            // `intent.resolve` names its Swarm through the intent (§12.4: gated on
            // `kernel` and managed `native` Swarms).
            Named::None => match params {
                Params::IntentResolve(p) => {
                    let intent = self.store.intent(&p.intent_id.0)?;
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
        self.leased_at_start()?;
        self.check_ledger()?;
        self.store.waiting(None)?;
        let named = self.swarm_named(params);
        self.contain_damage();
        Ok(named?.filter(|s| self.is_damaged(s)))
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
        let named = self.gated_swarm(caller, params)?;
        let has_passphrase = self.store.has_passphrase(&operator)?;
        if !needs_grant(
            method.as_str(),
            named.as_ref().map(|(_, a)| a),
            has_passphrase,
        ) {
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
                        self.auth = stored.auth;
                        return Ok(());
                    }
                }
                let digest = self.request_digest.ok_or_else(approval_required)?;
                // The digest covers method and params; the stored method, the Swarm
                // the params name (none for `swarm.register` and window-addressed
                // methods, as `operator approve` records it) and operation_id must
                // agree as well, so a grant never authorizes another method or Swarm.
                let swarm = match params.named() {
                    Named::Swarm(s) => Some(s),
                    Named::Window(_) | Named::None => None,
                };
                let op = operation_id(params);
                let grant = self
                    .store
                    .operation_grants(&operator, &digest)?
                    .into_iter()
                    .find(|g| {
                        g.usable(now, node, instance)
                            && g.method == method.as_str()
                            && g.swarm == swarm
                            && g.operation_id.as_ref() == op
                    })
                    .ok_or_else(approval_required)?;
                let event = audit(
                    "operator.grant.consumed",
                    format!(
                        "grant_id {} method {} operation_id {} outcome consumed",
                        grant.grant_id,
                        method.as_str(),
                        operation_id(params).map_or("-", |o| o.as_str())
                    ),
                );
                // Consumed before the operation runs, and whatever its outcome.
                match self.store.consume_grant(&grant.grant_id, event, now) {
                    Ok(()) => {}
                    Err(StoreError::Conflict) => return Err(approval_required()),
                    Err(e) => return Err(e.into()),
                }
                self.auth = Some(Auth {
                    method: AuthMethod::TokenPassphrase,
                    grant: Some(grant.grant_id),
                });
                Ok(())
            }
        }
    }
}
