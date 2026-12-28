//! Effective membership of one Swarm as the service reads it (SPEC §14.3): the
//! committed policy and, on a `kernel`-authority Swarm, the lineage. Member state
//! comes only from the policy, the lineage and `session.bind`; shadow facts are never
//! read.

use std::collections::BTreeMap;
use std::sync::Arc;

use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::ids::{MemberId, PoolId, SwarmId};
use swarm_kernel_core::lineage::{Effective, LineageEntry, LineageMember};
use swarm_kernel_core::policy::{Grant, Policy};
use swarm_kernel_core::traits::SessionRecord;
use swarm_kernel_proto::wire::{GrantWire, grant_to_core};

use crate::damage::{Unreadable, unreadable};
use crate::service::{Service, Store};

/// Grants of a lineage record, parsed with the policy grant schema.
pub(crate) fn lineage_grants(json: &[u8]) -> Result<Vec<Grant>, Unreadable> {
    let wire: Vec<GrantWire> = serde_json::from_slice(json).map_err(unreadable)?;
    wire.iter()
        .map(grant_to_core)
        .collect::<Result<_, _>>()
        .map_err(unreadable)
}

#[cfg(feature = "test-fixtures")]
thread_local! {
    /// How often this thread made [`Members::effective`], for a test that counts the work.
    pub(crate) static CHAINS_READ: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// One Swarm's members for a request.
#[derive(Clone, Debug)]
pub(crate) struct Members {
    pub policy: Arc<Policy>,
    /// `kernel`-authority Swarm: lineage rules apply.
    pub kernel: bool,
    /// The non-terminated generation of every lineage member whose ID is not a
    /// policy member (empty on `native` Swarms). Terminated generations are not
    /// read here (P3-10b3): a member absent from this map has no live generation;
    /// [`Service::latest_lineage`] reads one member's latest generation.
    pub latest: BTreeMap<MemberId, LineageMember>,
    /// The same members as authorization sees them.
    pub entries: BTreeMap<MemberId, LineageEntry>,
    /// Pools of terminated lineage members whose session still occupies its
    /// pool (filled by the lease view only; see [`Members::pool_of`]).
    pub retired: BTreeMap<MemberId, Option<PoolId>>,
}

impl Members {
    /// Copies every entry: a decision about many messages makes it once.
    pub fn effective(&self) -> Effective<'_> {
        #[cfg(feature = "test-fixtures")]
        CHAINS_READ.set(CHAINS_READ.get().saturating_add(1));
        Effective::new(&self.policy, self.entries.clone())
    }

    /// Whether a current session belongs to its member: always on `native` Swarms
    /// and for policy members; for a lineage member only an epoch of its `active`
    /// generation (§14.3: terminated and earlier generations are revoked).
    pub fn owns(&self, s: &SessionRecord) -> bool {
        if !self.kernel || self.policy.member(&s.member).is_some() {
            return true;
        }
        self.latest
            .get(&s.member)
            .is_some_and(|m| m.owns_epoch(s.epoch.get()))
    }

    /// A policy member or an `active` lineage member (§14.3 recipients).
    pub fn reachable(&self, member: &MemberId) -> bool {
        self.policy.member(member).is_some() || self.reachable_in(&self.effective(), member)
    }

    /// [`Self::reachable`], for many questions: `effective` is [`Self::effective`], made once.
    pub fn reachable_in(&self, effective: &Effective<'_>, member: &MemberId) -> bool {
        self.policy.member(member).is_some() || (self.kernel && effective.is_reachable(member))
    }

    /// The pool of a known member: `Some(pool)`, where `pool` is `None` for a member
    /// without one (uncapped, SPEC §15.6); `None` for a member this view does not
    /// know.
    pub fn pool_of(&self, member: &MemberId) -> Option<Option<PoolId>> {
        self.policy
            .member(member)
            .map(|m| m.pool.clone())
            .or_else(|| self.latest.get(member).map(|m| m.pool.clone()))
            .or_else(|| self.retired.get(member).cloned())
    }
}

impl<S: Store> Service<S> {
    /// The members of `swarm`, or `None` without a committed policy.
    pub(crate) fn members(&mut self, swarm: &SwarmId) -> Result<Option<Members>, KernelError> {
        match self.policy(swarm)? {
            Some(policy) => self.members_under(swarm, policy).map(Some),
            None => Ok(None),
        }
    }

    /// As [`Self::members`], for the committed `policy` that the caller has read.
    pub(crate) fn members_under(
        &self,
        swarm: &SwarmId,
        policy: Arc<Policy>,
    ) -> Result<Members, KernelError> {
        let kernel = self
            .store
            .authority(swarm)?
            .ok_or_else(|| self.missing("authority"))?
            .is_kernel();
        let mut latest: BTreeMap<MemberId, LineageMember> = BTreeMap::new();
        if kernel {
            // At most one non-terminated generation per member, always its latest
            // (a member is re-admitted only after its generation terminated), so
            // this equals the latest generation of every member whose latest is
            // not terminated. Bounded by `MAX_LINEAGE` (P3-10b3).
            for m in self.store.live_lineage(swarm)? {
                if policy.member(&m.member_id).is_some() {
                    continue;
                }
                let newer = latest
                    .get(&m.member_id)
                    .is_none_or(|l| l.generation < m.generation);
                if newer {
                    latest.insert(m.member_id.clone(), m);
                }
            }
        }
        let mut entries = BTreeMap::new();
        for (id, m) in &latest {
            entries.insert(
                id.clone(),
                LineageEntry {
                    parent: m.parent.clone(),
                    grants: m
                        .grants_json
                        .as_deref()
                        .map(|g| self.decoded(swarm, "lineage member", lineage_grants(g)))
                        .transpose()?,
                    state: m.state,
                    depth: m.depth,
                    generation: m.generation,
                },
            );
        }
        Ok(Members {
            policy,
            kernel,
            latest,
            entries,
            retired: BTreeMap::new(),
        })
    }

    /// The latest generation of one lineage member, terminated or not: one indexed
    /// point read.
    pub(crate) fn latest_lineage(
        &self,
        swarm: &SwarmId,
        member: &MemberId,
    ) -> Result<Option<LineageMember>, KernelError> {
        Ok(self.store.latest_lineage(swarm, member)?)
    }
}
