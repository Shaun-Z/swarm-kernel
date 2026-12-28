//! The offline adoption (SPEC §12.6, ADR 261212-104500 §2): what `swarm-kernel swarm
//! adopt` runs over the store, under the instance lock, with no transport. It gives a
//! Swarm that no live operator has to another live operator and changes nothing else,
//! except that an open transition is aborted.

use std::collections::BTreeSet;

use swarm_kernel_core::authority::{AuthMethod, Authority};
use swarm_kernel_core::error::{KernelError, Reason};
use swarm_kernel_core::ext_paseo::switch::{
    ADOPTED_ABORT_REASON, ADOPTED_EVENT, Adoption, Revisions, SwitchStep, SwitchWrite,
    TransitionRecord,
};
use swarm_kernel_core::ids::{OperatorId, SwarmId};
use swarm_kernel_core::operator::Verified;
use swarm_kernel_core::traits::{PrincipalRecord, PrincipalRef, StoreError, SwarmRecord};
use swarm_kernel_proto::adopt::{AdoptRecord, ClosedTransition};
use swarm_kernel_proto::text::Str;

use super::downgrade::{refused, uint};
use crate::service::{Service, Store, audit, not_found};

/// The Swarm and the adopter as [`Service::adopt_check`] found them: what the human
/// sees before typing the passphrase, and what the transaction compares.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdoptView {
    pub swarm: SwarmRecord,
    /// The title given at registration (0.3), if any.
    pub team_title: Option<String>,
    pub operator: OperatorId,
    pub operator_epoch: u64,
    /// Who got the Swarm last: `operator` itself, or one that is revoked.
    pub previous_operator: OperatorId,
    /// The live drivers and observers under `operator`.
    pub granted: BTreeSet<PrincipalRef>,
    pub authority: Authority,
    pub revisions: Revisions,
    pub driver_epoch: u64,
    pub transition: Option<TransitionRecord>,
}

/// The checks before the passphrase.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdoptCheck {
    /// No live operator has the Swarm: read the passphrase, then run
    /// [`Service::adopt`] with this view.
    Proceed(Box<AdoptView>),
    /// The operator already has it; nothing to do.
    Already(Box<AdoptRecord>),
}

impl AdoptView {
    fn record(&self, adopted: bool) -> Result<AdoptRecord, KernelError> {
        Ok(AdoptRecord {
            format: 1,
            adopted,
            swarm_id: Str(self.swarm.swarm_id),
            operator: Str(self.operator),
            previous_operator: None,
            granted: None,
            authority: Str(self.authority),
            mode_revision: uint(self.revisions.mode)?,
            policy_revision: uint(self.revisions.policy)?,
            lineage_revision: uint(self.revisions.lineage)?,
            placement_revision: uint(self.revisions.placement)?,
            driver_epoch: uint(self.driver_epoch)?,
            closed_transition: None,
            adopted_at_ms: None,
        })
    }
}

impl<S: Store> Service<S> {
    /// Every check of SPEC §12.6, in its order. `epoch` is the credential epoch read
    /// before the passphrase, when there was one.
    fn adopt_view(
        &self,
        operator: OperatorId,
        swarm: &SwarmId,
        epoch: Option<u64>,
    ) -> Result<AdoptCheck, KernelError> {
        let principals = self.store.principals_to_adopt(swarm, &operator)?;
        let adopter = principals
            .iter()
            .find(|p| p.id == PrincipalRef::Operator(operator) && !p.revoked)
            .filter(|p| epoch.is_none_or(|e| e == p.epoch))
            .ok_or(KernelError::Forbidden)?;
        let record = self.store.swarm(swarm)?.ok_or_else(not_found)?;
        // At most one live operator has a Swarm (SPEC §12.2); if a damaged store has
        // two, neither of them adopts either.
        let held = principals.iter().any(|p| {
            matches!(p.id, PrincipalRef::Operator(_))
                && !p.revoked
                && p.id != adopter.id
                && p.scopes.contains(swarm)
        });
        if held {
            return Err(refused(Reason::OperatorLive));
        }
        let previous_operator = self.last_operator(operator, swarm, &principals)?;
        let authority = self
            .store
            .authority(swarm)?
            .ok_or_else(|| self.missing("authority"))?;
        let view = AdoptView {
            swarm: record,
            team_title: authority.ext.registration.map(|r| r.team_title),
            operator,
            operator_epoch: adopter.epoch,
            previous_operator,
            granted: principals
                .iter()
                .filter(|p| !p.revoked && p.operator == Some(operator))
                .map(|p| p.id)
                .collect(),
            authority: authority.authority,
            revisions: Revisions {
                mode: authority.ext.mode_revision,
                policy: self.store.policy(swarm)?.map_or(0, |p| p.revision),
                lineage: authority.lineage_revision,
                placement: authority.placement_revision,
            },
            driver_epoch: authority.driver_epoch,
            transition: authority.ext.transition,
        };
        if adopter.scopes.contains(swarm) {
            return Ok(AdoptCheck::Already(Box::new(view.record(false)?)));
        }
        Ok(AdoptCheck::Proceed(Box::new(view)))
    }

    /// Who got the Swarm last, by the audit: `operator` itself, or one that is revoked. Only a
    /// revocation takes a Swarm away from an operator. So one that is live has lost its grant,
    /// and so may one that nobody can name: no other operator gets the Swarm then. An operator
    /// is revoked only when nothing says otherwise, and a grant does.
    fn last_operator(
        &self,
        operator: OperatorId,
        swarm: &SwarmId,
        principals: &[PrincipalRecord],
    ) -> Result<OperatorId, KernelError> {
        let last = self.store.previous_operator(swarm)?;
        let last = last.ok_or_else(|| self.damaged(swarm, "audit"))?;
        let doubtful = principals.iter().any(|p| {
            matches!(p.id, PrincipalRef::Operator(_)) && p.revoked && p.scopes.contains(swarm)
        });
        let over = |p: &PrincipalRecord| {
            p.id == PrincipalRef::Operator(last) && p.revoked && p.scopes.is_empty()
        };
        if doubtful || last != operator && !principals.iter().any(over) {
            return Err(self.damaged(swarm, "grant"));
        }
        Ok(last)
    }

    /// `swarm adopt` before the passphrase (SPEC §12.6 step 2): every check, so a run
    /// that cannot succeed costs no attempt. Writes nothing.
    pub fn adopt_check(
        &self,
        operator: OperatorId,
        swarm: &SwarmId,
    ) -> Result<AdoptCheck, KernelError> {
        if (self.store).revoked_in_log(&PrincipalRef::Operator(operator)) {
            return Err(self.damaged_unnamed("principal"));
        }
        self.adopt_view(operator, swarm, None)
    }

    /// `swarm adopt` after the passphrase (SPEC §12.6 step 4): the checks again, the
    /// comparison with what was shown, then one store transaction that repeats them.
    pub fn adopt(
        &mut self,
        shown: &AdoptView,
        approval: Verified,
    ) -> Result<AdoptRecord, KernelError> {
        let swarm = shown.swarm.swarm_id;
        let view = match self.adopt_view(shown.operator, &swarm, Some(shown.operator_epoch))? {
            AdoptCheck::Proceed(view) => *view,
            // Not under the instance lock: another run for the same operator.
            AdoptCheck::Already(record) => return Ok(*record),
        };
        if (view.authority, view.revisions, view.driver_epoch)
            != (shown.authority, shown.revisions, shown.driver_epoch)
            || view.transition != shown.transition
        {
            return Err(refused(Reason::RevisionMismatch));
        }
        let now = self.now();
        let by = PrincipalRef::Operator(view.operator);
        let mut events = Vec::new();
        if let Some(t) = &view.transition {
            events.push(audit(
                "swarm.mode.abort",
                format!(
                    "transition {} phase {} by {by} reason {ADOPTED_ABORT_REASON} offline true",
                    t.transition_id, t.phase
                ),
            ));
        }
        let names: Vec<String> = view.granted.iter().map(ToString::to_string).collect();
        let dash = |text: Option<String>| text.unwrap_or_else(|| "-".to_owned());
        // `operator_given` reads the operator back for the next adoption.
        events.push(audit(
            ADOPTED_EVENT,
            format!(
                "operator {} previous_operator {} granted {} authority {} mode_revision {} \
                 policy_revision {} lineage_revision {} placement_revision {} driver_epoch {} \
                 closed_transition {} auth_method {} offline true",
                view.operator,
                view.previous_operator,
                dash((!names.is_empty()).then(|| names.join(","))),
                view.authority,
                view.revisions.mode,
                view.revisions.policy,
                view.revisions.lineage,
                view.revisions.placement,
                view.driver_epoch,
                dash(view.transition.as_ref().map(|t| format!(
                    "{} to {} phase {} operation {}",
                    t.transition_id,
                    t.to,
                    t.phase,
                    t.operation_id.as_str()
                ))),
                AuthMethod::TokenPassphrase.as_str(),
            ),
        ));
        let write = SwitchWrite {
            swarm,
            at: now,
            step: SwitchStep::Adopt(Box::new(Adoption {
                operator: view.operator,
                operator_epoch: view.operator_epoch,
                by: approval,
                authority: view.authority,
                expected: view.revisions,
                expected_driver_epoch: view.driver_epoch,
                open: view.transition.as_ref().map(|t| (t.transition_id, t.phase)),
                granted: view.granted.clone(),
            })),
            audit: events,
            operation: None,
        };
        match self.store.switch(write) {
            Ok(()) => {}
            // A `principal` command in another process won the race since the checks
            // above: the human looks again.
            Err(StoreError::Conflict) => return Err(refused(Reason::RevisionMismatch)),
            Err(e) => return Err(e.into()),
        }
        self.committed()?;
        Ok(AdoptRecord {
            previous_operator: Some(Str(view.previous_operator)),
            granted: Some(view.granted.iter().copied().map(Str).collect()),
            closed_transition: view.transition.as_ref().map(|t| ClosedTransition {
                transition_id: Str(t.transition_id),
                to: Str(t.to),
                phase: Str(t.phase),
                operation_id: Str(t.operation_id.clone()),
            }),
            adopted_at_ms: Some(uint(now.0)?),
            ..view.record(true)?
        })
    }
}
