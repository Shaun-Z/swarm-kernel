//! The placement of a registered Swarm and the intents of the extension (SPEC §14.7, §14.8,
//! §15.12): `paseo.placement.change` with its `rebind` intents, and the `workspace` and
//! `publish` intents of an Apply plan.

use std::collections::BTreeSet;

use swarm_kernel_core::authority::{AuthorityRecord, PlacementOrigin, PlacementRecord};
use swarm_kernel_core::error::{KernelError, Reason};
use swarm_kernel_core::ids::{IntentId, ReplayKey};
use swarm_kernel_core::lineage::{
    Intent, IntentKind, IntentOrigin, IntentState, IntentUpsert, LifecycleWrite,
    MAX_INTENTS_PER_SWARM, PlacementWrite,
};
use swarm_kernel_proto::envelope::Method;
use swarm_kernel_proto::ext_paseo::ExtMethod;
use swarm_kernel_proto::ext_paseo::plan::{
    PlacementChangeParams, PlacementChangeResult, PublicationWire, WorkspaceWire,
};
use swarm_kernel_proto::ext_paseo::switch::PlacementWire;

use crate::caller::Caller;
use crate::methods::Outcome;
use crate::methods::intents::{Spec, bump, member_intents, pin, pin_of, session_kind, upsert};
use crate::methods::lifecycle::{digest_bytes, next_seq, refused, replay_in_use, uint};
use crate::service::{Service, Store, audit, invalid, not_found, to_object};

/// What the extension adds to an Apply plan.
#[derive(Clone, Copy, Default)]
pub(crate) struct PlanPart<'a> {
    pub publication: Option<&'a PublicationWire>,
    pub workspace: Option<&'a WorkspaceWire>,
}

impl<'a> PlanPart<'a> {
    /// One for each intent that it issues.
    pub fn replay_keys(self) -> impl Iterator<Item = &'a ReplayKey> {
        let publish = self.publication.map(|x| &x.replay_key.0);
        let workspace = self.workspace.map(|x| &x.replay_key.0);
        publish.into_iter().chain(workspace)
    }
}

impl<S: Store> Service<S> {
    pub(crate) fn placement_change(
        &mut self,
        caller: &Caller,
        p: PlacementChangeParams,
    ) -> Outcome {
        self.once_more(|s| s.placement_change_once(caller, &p))
    }

    fn placement_change_once(&mut self, caller: &Caller, p: &PlacementChangeParams) -> Outcome {
        let swarm = p.swarm_id.0;
        self.in_scope(caller, &swarm)?;
        let operator = caller.operator_id().ok_or(KernelError::Forbidden)?;
        let key = Self::op_key(
            caller,
            Method::Extension(ExtMethod::PlacementChange),
            &p.operation_id.0,
        );
        let digest = Self::params_digest(p)?;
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
            // It has no native object to move, and no driver declares its kind (SPEC §15.4).
            if session.owner.driver().is_none() {
                return Err(refused(Reason::KindChangeGated));
            }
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
            let by = PlacementOrigin::Operator;
            spec.placement = Some(PlacementRecord::Paseo(placement.clone(), by));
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
            by: PlacementOrigin::Operator,
        });
        let issued = member_intents(&write);
        let result = to_object(&PlacementChangeResult {
            placement_revision: uint(revision)?,
            intents: issued,
        })?;
        write.audit.push(audit(
            "placement.change",
            format!(
                "placement_revision {revision} rebind {} by {operator}{}",
                p.rebind.len(),
                self.authorized()
            ),
        ));
        write.operation = Some(self.operation(key, digest, &result)?);
        self.commit_lifecycle_write(write)?;
        Ok((result, Vec::new()))
    }

    /// Issues the `workspace` and then the `publish` intent of an Apply plan. The `create`
    /// and `reset` entries of the plan wait for the intents that it returns.
    pub(crate) fn issue_plan_part(
        &self,
        write: &mut LifecycleWrite,
        p: PlanPart<'_>,
        origin: IntentOrigin,
        seq: &mut u64,
    ) -> Result<Vec<IntentId>, KernelError> {
        let mut roots = Vec::new();
        if let Some(w) = p.workspace {
            let key = w.replay_key.0.clone();
            let mut spec = Spec::new(IntentKind::Workspace, IntentOrigin::Restore, key);
            spec.ext.project_ref = Some(w.project_ref.as_str().to_owned());
            spec.binding_kind = Some(w.binding_kind.0.clone());
            let intent = self.issue(spec, write.swarm, bump(seq)?, write.at)?;
            roots.push(intent.intent_id);
            write.intents.push(IntentUpsert {
                intent,
                expected: None,
            });
        }
        if let Some(pb) = p.publication {
            let mut spec = Spec::new(IntentKind::Publish, origin, pb.replay_key.0.clone());
            spec.ext.publication_digest = Some(digest_bytes(&pb.publication_digest)?);
            spec.binding_kind = Some(pb.binding_kind.0.clone());
            spec.depends_on.clone_from(&roots);
            let intent = self.issue(spec, write.swarm, bump(seq)?, write.at)?;
            roots.push(intent.intent_id);
            write.intents.push(IntentUpsert {
                intent,
                expected: None,
            });
        }
        Ok(roots)
    }

    /// The `done` report of `i`: that of a `workspace` intent names the new placement, which
    /// the Swarm and the intents that waited for it get (SPEC §14.7), and no other may.
    pub(crate) fn workspace_done(
        &self,
        write: &mut LifecycleWrite,
        i: &Intent,
        placement: Option<&PlacementWire>,
        record: &AuthorityRecord,
    ) -> Result<(), KernelError> {
        let placement = match (i.kind, placement) {
            (IntentKind::Workspace, Some(placement)) => placement.to_core(),
            (IntentKind::Workspace, None) => {
                return Err(invalid("a workspace intent's done report needs placement"));
            }
            (_, Some(_)) => {
                return Err(invalid("placement is reported only for a workspace intent"));
            }
            (_, None) => return Ok(()),
        };
        let leased = i.lease.map(|l| l.principal);
        let by = PlacementOrigin::Driver(leased.ok_or(KernelError::Internal)?, i.intent_id);
        for d in self.store.open_intents(&i.swarm)? {
            if d.state == IntentState::Pending && d.depends_on.contains(&i.intent_id) {
                let mut carried = d.clone();
                carried.placement = Some(PlacementRecord::Paseo(placement.clone(), by));
                write.intents.push(upsert(carried, &d));
            }
        }
        write.placement = Some(PlacementWrite {
            expected: record.placement_revision,
            placement,
            by,
        });
        Ok(())
    }
}
