//! `capability.check` and `swarm.status` (SPEC §14.11): the 0.3 reads of a
//! `kernel` Swarm's authorization and state.

use std::collections::{BTreeMap, BTreeSet};
use swarm_kernel_core::binding::SessionOwner;

use sha2::{Digest, Sha256};
use swarm_kernel_core::authority::AuthorityRecord;
use swarm_kernel_core::authz::{Action, Decision, DenyReason, authorize_with_ceiling};
use swarm_kernel_core::delivery::DeliveryState;
use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::ext_paseo::{GuideAction, authorize_guide};
use swarm_kernel_core::ids::{BindingKind, DriverId, MemberId, PoolId, SwarmId};
use swarm_kernel_core::lineage::{IntentState, LineageState};
use swarm_kernel_core::policy::{Grant, MemberOrigin as PolicyOrigin};
use swarm_kernel_core::traits::{DeliveryRecord, StoreError};
use swarm_kernel_proto::authority::{
    AuthorityRecordWire, CapabilityCheckParams, CapabilityCheckResult, CheckedCapability,
    IntentCounts, MemberOrigin, MemberStatus, MemberStatusState, ProviderStatus, SwarmStatusParams,
    SwarmStatusResult,
};
use swarm_kernel_proto::availability::MemberAvailability;
use swarm_kernel_proto::credential::SessionCapabilityCheckParams;
use swarm_kernel_proto::text::{Positive, ScopeEntry, Str, Uint53};
use swarm_kernel_proto::wire::{DriverBinding, SessionRef};

use super::Outcome;
use super::authority::Attachment;
use super::intents::session_kind;
use crate::caller::Caller;
use crate::cursor;
use crate::members::Members;
use crate::rate::CheckKey;
use crate::service::{Service, Store, audit, invalid, not_found, to_object};

fn uint(v: u64) -> Result<Uint53, KernelError> {
    Uint53::try_from(v).map_err(|_| KernelError::Internal)
}

fn bump<K: Ord>(map: &mut BTreeMap<K, u64>, key: K) {
    let n = map.entry(key).or_default();
    *n = n.saturating_add(1);
}

/// The audit name of [`DenyReason::NotLive`].
const NOT_LIVE: &str = "not_live";

/// The audit name of an internal deny reason (never on the wire, SPEC §6).
fn deny_name(reason: &DenyReason) -> &'static str {
    match reason {
        DenyReason::UnknownPrincipal => "unknown_principal",
        DenyReason::NotLive(_) => NOT_LIVE,
        DenyReason::InvalidChain => "invalid_chain",
        DenyReason::NotGranted => "not_granted",
        DenyReason::SelfTarget => "self_target",
        DenyReason::UnknownTarget => "unknown_target",
        DenyReason::ConfiguredTarget => "configured_target",
        DenyReason::NotAncestor => "not_ancestor",
        DenyReason::DelegationExceeds => "delegation_exceeds",
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Non-terminal delivery counts (`queued`, `dispatching`, `uncertain`).
#[derive(Default)]
struct Counts {
    queued: u64,
    dispatching: u64,
    uncertain: u64,
}

impl Counts {
    fn add(&mut self, state: DeliveryState) {
        match state {
            DeliveryState::Queued => self.queued = self.queued.saturating_add(1),
            DeliveryState::Dispatching => self.dispatching = self.dispatching.saturating_add(1),
            DeliveryState::Uncertain => self.uncertain = self.uncertain.saturating_add(1),
            _ => {}
        }
    }
}

/// One `capability.check` question, whoever asked it.
struct Asked<'a> {
    member: &'a MemberId,
    actor: &'a SessionRef,
    /// The caller and the actor session, for the audit row.
    who: String,
    capability: &'a CheckedCapability,
    scope: Option<&'a ScopeEntry>,
    purpose: &'a str,
    ceiling: Option<&'a [Grant]>,
}

impl<S: Store> Service<S> {
    // ------------------------------------------------------------ capability.check

    /// SPEC §14.11. Order: scope and attachment checks, the budget, the actor, the
    /// evaluation, then exactly one audit row; the answer is returned only after the
    /// row commits, so a failed write allows nothing. Errors before the evaluation
    /// write no row.
    pub(crate) fn capability_check(
        &mut self,
        caller: &Caller,
        p: CapabilityCheckParams,
    ) -> Outcome {
        let swarm = p.swarm_id.0;
        self.in_scope(caller, &swarm)?;
        let record = self.kernel_record(&swarm)?;
        self.check_attached(caller, &record)?;
        self.check_shape(&swarm, &p.capability.0, p.scope.as_ref())?;
        self.take_check(CheckKey::Driver(caller.principal, swarm))?;
        let members = self.members(&swarm)?.ok_or_else(not_found)?;
        let member = self.attest_live(caller, &swarm, &p.actor, &members)?;
        let actor = format!(
            "{} actor {}/{}",
            Self::who(caller),
            p.actor.session_id.0,
            p.actor.epoch.get()
        );
        self.answer_check(
            caller,
            &record,
            &members,
            Asked {
                member: &member,
                actor: &p.actor,
                who: actor,
                capability: &p.capability.0,
                scope: p.scope.as_ref(),
                purpose: p.purpose.0.as_str(),
                ceiling: None,
            },
        )
    }

    /// `capability.check` from a session principal (SPEC §15.3): the actor is the
    /// credential's session, no attachment is needed, and the ceiling applies. The
    /// budget is the member's, whichever credential asks.
    pub(crate) fn session_capability_check(
        &mut self,
        caller: &Caller,
        p: SessionCapabilityCheckParams,
    ) -> Outcome {
        let own = self.own_credential(caller)?;
        let record = self.kernel_record(&own.swarm)?;
        self.check_shape(&own.swarm, &p.capability.0, p.scope.as_ref())?;
        self.take_check(CheckKey::Member(own.swarm, own.member.clone()))?;
        let members = self.members(&own.swarm)?.ok_or_else(not_found)?;
        let who = format!(
            "{} actor {}/{}",
            Self::who(caller),
            own.session.session_id.0,
            own.session.epoch.get()
        );
        self.answer_check(
            caller,
            &record,
            &members,
            Asked {
                member: &own.member,
                actor: &own.session,
                who,
                capability: &p.capability.0,
                scope: p.scope.as_ref(),
                purpose: p.purpose.0.as_str(),
                ceiling: own.ceiling.as_deref(),
            },
        )
    }

    /// The shape rules of a question that need the policy's format.
    fn check_shape(
        &mut self,
        swarm: &SwarmId,
        capability: &CheckedCapability,
        scope: Option<&ScopeEntry>,
    ) -> Result<(), KernelError> {
        // Rule (a), format 1: the guide-proposal capability takes no scope.
        if *capability == CheckedCapability::SwarmPropose && scope.is_some() {
            return Err(invalid("swarm.propose takes no scope"));
        }
        // Each policy format knows its own names (SPEC §15.6): format 1 has no
        // `swarm.terminate` and no extension names, format 2 no `swarm.propose` and no
        // `paseo.read`. This is part of the shape, so it comes before the budget
        // (§14.11 "Order and audit"): a name outside the format spends no token.
        // The format comes from the cached policy alone; the effective membership
        // (live lineage, grant lists) is loaded only after a token is taken, so a
        // refused check does no lineage work (verifier-critical #104 item 7).
        let format = self.policy(swarm)?.ok_or_else(not_found)?.format();
        if !capability.in_format(format) {
            return Err(invalid("the capability is not part of the policy's format"));
        }
        Ok(())
    }

    /// One token of `key`'s budget, or `busy`.
    fn take_check(&mut self, key: CheckKey) -> Result<(), KernelError> {
        let mono = self.mono();
        self.check_budget
            .take(self.config.capability_check, key, mono)
            .map_err(|wait| KernelError::Busy {
                retry_after_ms: wait.max(1),
            })
    }

    /// The evaluation, its audit row and the answer of one question.
    fn answer_check(
        &mut self,
        caller: &Caller,
        record: &AuthorityRecord,
        members: &Members,
        q: Asked<'_>,
    ) -> Outcome {
        let swarm = record.swarm;
        let live = self.live(&swarm)?;
        // Rules (a)–(c), format 1: the guide rules keep the plugin's Orchestrator/
        // explicit-grant semantics (`canProposeModelGuide`, `canReadModelGuide`,
        // `ext_paseo`). Format 2 drops them (SPEC §15.6): every question, extension
        // capabilities included, uses the generic presence rule.
        // `team.message` with a recipient scope is `message.send`'s own decision
        // (Lead ruling #1720): the same function, rule-4 topology exception
        // included. A scope that is not a member ID names no recipient.
        let decision = match (q.capability, q.scope) {
            (CheckedCapability::TeamMessage, Some(scope)) => {
                match MemberId::parse(scope.as_str()) {
                    Ok(to) => {
                        super::messages::send_decision(members, &live, q.member, &to, q.ceiling)
                    }
                    Err(_) => Decision::Deny(DenyReason::UnknownTarget),
                }
            }
            (CheckedCapability::SwarmPropose, _) => {
                authorize_guide(&members.effective(), &live, q.member, GuideAction::Propose)
            }
            (CheckedCapability::PaseoRead, None) => {
                authorize_guide(&members.effective(), &live, q.member, GuideAction::Read)
            }
            (capability, scope) => authorize_with_ceiling(
                &members.effective(),
                &live,
                q.member,
                Action::Capability {
                    kind: capability.core_kind(),
                    scope: scope.map(ScopeEntry::as_str),
                },
                q.ceiling,
            ),
        };
        let now = self.now();
        let policy_revision = self.store.policy(&swarm)?.map_or(0, |r| r.revision);
        let as_of = self.as_of(caller, record, policy_revision, now)?;
        let scope = q
            .scope
            .map_or_else(|| "-".to_owned(), |s| hex(&Sha256::digest(s.as_str())));
        // Identifiers and the scope's SHA-256 only, never the scope itself.
        let row = |allowed: bool, reason: &str| {
            let detail = format!(
                "{} member {} capability {} purpose {} scope_sha256 {} allowed {} reason {}",
                q.who,
                q.member,
                q.capability.as_str(),
                q.purpose,
                scope,
                allowed,
                reason
            );
            audit("capability.checked", detail)
        };
        let at = self.wall_now();
        let allowed = match &decision {
            Decision::Allow => {
                self.rely_on(&live, q.member);
                match self.store.authority_audit(&swarm, row(true, "-"), at) {
                    Ok(()) => true,
                    // A session of the chain ended since the evaluation, for good: the
                    // answer and its row say so (SPEC §14.11).
                    Err(StoreError::NotLive) => {
                        self.store.rely_on_sessions(Vec::new());
                        self.store
                            .authority_audit(&swarm, row(false, NOT_LIVE), at)?;
                        false
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            Decision::Deny(r) => {
                self.store
                    .authority_audit(&swarm, row(false, deny_name(r)), at)?;
                false
            }
        };
        let result = to_object(&CapabilityCheckResult {
            allowed,
            actor_epoch: q.actor.epoch,
            as_of,
        })?;
        Ok((result, Vec::new()))
    }

    // ------------------------------------------------------------ swarm.status

    /// SPEC §14.11 with member paging (Lead ruling #1693 D3): members ordered by
    /// `member_id`, at most 512 per page and fewer when the page would not fit in
    /// `max_frame`; every other field is whole-Swarm on every page.
    ///
    /// Bounded reads: the policy (cached); the live lineage (≤ `MAX_LINEAGE`); the
    /// lease view (the `queued`/`dispatching` deliveries, ≤ `per_swarm`, and the
    /// current sessions it consults); the `uncertain` deliveries (≤ `per_swarm`);
    /// the open intents (≤ `MAX_OPEN_INTENTS`); one point read per distinct
    /// recipient whose pool is not in the effective membership; one current-
    /// session point read per member on the page (≤ 512).
    pub(crate) fn swarm_status(&mut self, caller: &Caller, p: SwarmStatusParams) -> Outcome {
        let swarm = p.swarm_id.0;
        self.in_scope(caller, &swarm)?;
        let record = self.kernel_record(&swarm)?;
        let mut unbound = p.clone();
        unbound.member_cursor = None;
        let tag = cursor::params_tag(
            b"swarm-kernel/status-members-cursor/2",
            &caller.principal,
            &unbound,
        )?;
        let after: Option<MemberId> = p
            .member_cursor
            .as_ref()
            .map(|c| {
                let position = cursor::decode_position(c, tag)?;
                std::str::from_utf8(&position)
                    .ok()
                    .and_then(|t| MemberId::parse(t).ok())
                    .ok_or_else(|| invalid("cursor is not valid for these params"))
            })
            .transpose()?;
        let now = self.now();
        let policy_revision = self.store.policy(&swarm)?.map_or(0, |r| r.revision);
        let view = self.status_view(swarm)?.ok_or_else(not_found)?;
        let members = view.members;
        let uncertain = self
            .store
            .deliveries_in(&swarm, &[DeliveryState::Uncertain])?;
        let open: Vec<&DeliveryRecord> = view.pending.iter().chain(uncertain.iter()).collect();

        // Per member and per pool counts (0.3 wire rows `providers`) over the non-terminal deliveries.
        let mut inbound: BTreeMap<MemberId, u64> = BTreeMap::new();
        let mut held: BTreeMap<MemberId, u64> = BTreeMap::new();
        let mut outbound: BTreeMap<MemberId, u64> = BTreeMap::new();
        let mut by_pool: BTreeMap<PoolId, Counts> = BTreeMap::new();
        let mut retired: BTreeMap<MemberId, Option<PoolId>> = BTreeMap::new();
        for d in &open {
            bump(&mut inbound, d.recipient.clone());
            if d.status.state == DeliveryState::Queued {
                bump(&mut held, d.recipient.clone());
            }
            bump(&mut outbound, d.sender.clone());
            let pool = match members.pool_of(&d.recipient) {
                Some(p) => p,
                None => match retired.get(&d.recipient) {
                    Some(p) => p.clone(),
                    None => {
                        let p = self.latest_lineage(&swarm, &d.recipient)?.map(|m| m.pool);
                        retired.insert(d.recipient.clone(), p.clone());
                        p
                    }
                },
            };
            if let Some(pool) = pool {
                by_pool.entry(pool).or_default().add(d.status.state);
            }
        }
        let caps = &members.policy.concurrency().pools;
        let names: BTreeSet<PoolId> = caps
            .keys()
            .cloned()
            .chain(by_pool.keys().cloned())
            .chain(view.occupied.keys().cloned())
            .collect();
        if names.len() > SwarmStatusParams::MAX_PROVIDERS {
            // Never truncated silently; unreachable while pools stay a handful.
            self.notes.push(format!(
                "swarm.status {swarm}: {} pools exceed the {} rows of the schema",
                names.len(),
                SwarmStatusParams::MAX_PROVIDERS
            ));
            return Err(KernelError::Internal);
        }
        let mut providers = Vec::with_capacity(names.len());
        for name in names {
            let counts = by_pool.remove(&name).unwrap_or_default();
            providers.push(ProviderStatus {
                cap: caps.get(&name).copied(),
                occupied: uint(view.occupied.get(&name).copied().unwrap_or(0))?,
                dispatching: uint(counts.dispatching)?,
                queued: uint(counts.queued)?,
                uncertain: uint(counts.uncertain)?,
                provider: Str(name),
            });
        }

        let mut intents = IntentCounts {
            pending: uint(0)?,
            dispatching: uint(0)?,
            uncertain: uint(0)?,
        };
        let mut by_state: BTreeMap<&'static str, u64> = BTreeMap::new();
        let intents_open = self.store.open_intents(&swarm)?;
        for i in intents_open.iter().filter(|i| caller.sees(i.kind)) {
            match i.state {
                IntentState::Pending => bump(&mut by_state, "pending"),
                IntentState::Dispatching => bump(&mut by_state, "dispatching"),
                IntentState::Uncertain => bump(&mut by_state, "uncertain"),
                _ => {}
            }
        }
        intents.pending = uint(by_state.get("pending").copied().unwrap_or(0))?;
        intents.dispatching = uint(by_state.get("dispatching").copied().unwrap_or(0))?;
        intents.uncertain = uint(by_state.get("uncertain").copied().unwrap_or(0))?;

        let attached = self
            .attachments
            .current(&swarm, record.driver_epoch)
            .next()
            .is_some();
        let mut result = SwarmStatusResult {
            record: caller.shown(self.decoded(
                &swarm,
                "authority",
                AuthorityRecordWire::from_core(&record),
            )?),
            policy_revision: uint(policy_revision)?,
            lineage_revision: uint(record.lineage_revision)?,
            providers,
            members: Vec::new(),
            intents,
            attached,
            as_of: self.as_of(caller, &record, policy_revision, now)?,
            members_next_cursor: None,
        };

        // Members that cannot work, for a session that knows the capability (§14.15).
        let mut outages: BTreeMap<MemberId, MemberAvailability> = BTreeMap::new();
        if caller.availability {
            for r in self.store.availabilities(&swarm)? {
                let waiting = held.get(&r.member).copied().unwrap_or(0);
                let row = MemberAvailability {
                    state: Str(r.state),
                    reason: Str(r.reason),
                    for_ms: uint(now.0.saturating_sub(r.since.0))?,
                    retry_after_ms: r.wait_left(now).map(uint).transpose()?,
                    held: uint(waiting)?,
                };
                outages.insert(r.member, row);
            }
        }

        // The member page: policy members and live lineage members, by ID.
        let ids: BTreeSet<&MemberId> = members
            .policy
            .members()
            .map(|m| &m.id)
            .chain(members.latest.keys())
            .filter(|id| after.as_ref().is_none_or(|a| *id > a))
            .collect();
        // Room for the cursor that may follow (base64url of 8 + ≤ 64 bytes).
        const CURSOR_RESERVE: usize = 128;
        let mut used = serde_json::to_vec(&result)
            .map_err(|_| KernelError::Internal)?
            .len()
            .saturating_add(super::driver::RESPONSE_OVERHEAD)
            .saturating_add(CURSOR_RESERVE);
        let mut more = false;
        for id in ids {
            if result.members.len() >= SwarmStatusParams::MEMBERS_PER_PAGE {
                more = true;
                break;
            }
            let mut row = self.member_status(&swarm, &members, id, &inbound, &outbound)?;
            row.availability = outages.remove(id);
            let size = serde_json::to_vec(&row)
                .map_err(|_| KernelError::Internal)?
                .len()
                .saturating_add(1);
            if !result.members.is_empty() && used.saturating_add(size) > self.config.max_frame {
                more = true;
                break;
            }
            used = used.saturating_add(size);
            result.members.push(row);
        }
        // Unreachable at the smallest configurable frame (16,384 bytes holds the
        // aggregates of 64 pools and one member); refuse rather than exceed it.
        if used > self.config.max_frame {
            self.notes.push(format!(
                "swarm.status {swarm}: {used} bytes exceed max_frame {}",
                self.config.max_frame
            ));
            return Err(KernelError::Internal);
        }
        if more && let Some(last) = result.members.last() {
            result.members_next_cursor = Some(cursor::encode_position(
                tag,
                last.member_id.0.as_str().as_bytes(),
            )?);
        }
        Ok((to_object(&result)?, Vec::new()))
    }

    fn member_status(
        &self,
        swarm: &SwarmId,
        members: &crate::members::Members,
        id: &MemberId,
        inbound: &BTreeMap<MemberId, u64>,
        outbound: &BTreeMap<MemberId, u64>,
    ) -> Result<MemberStatus, KernelError> {
        let (origin, state, generation) = match members.policy.member(id) {
            Some(m) => (
                match m.origin {
                    PolicyOrigin::Configured => MemberOrigin::Configured,
                    PolicyOrigin::Generated { .. } => MemberOrigin::Generated,
                },
                MemberStatusState::Configured,
                None,
            ),
            None => {
                let m = members.latest.get(id).ok_or(KernelError::Internal)?;
                let state = match m.state {
                    LineageState::Admitted => MemberStatusState::Admitted,
                    LineageState::Active => MemberStatusState::Active,
                    LineageState::Terminated => MemberStatusState::Terminated,
                };
                let generation =
                    self.decoded(swarm, "lineage member", Positive::try_from(m.generation))?;
                (MemberOrigin::Generated, state, Some(generation))
            }
        };
        let session = self
            .store
            .current_session(swarm, id)?
            .filter(|s| members.owns(s));
        let occupancy = session.as_ref().and_then(|s| {
            self.occupancy
                .get(&s.session_id)
                .filter(|o| o.epoch == s.epoch)
                .map(|o| o.state)
        });
        let session = session
            .map(|s| {
                Ok::<_, KernelError>(SessionRef {
                    session_id: Str(s.session_id),
                    epoch: Positive::try_from(s.epoch.get()).map_err(|_| KernelError::Internal)?,
                })
            })
            .transpose()?;
        Ok(MemberStatus {
            member_id: Str(id.clone()),
            origin,
            state,
            generation,
            session,
            occupancy,
            queued_in: uint(inbound.get(id).copied().unwrap_or(0))?,
            queued_out: uint(outbound.get(id).copied().unwrap_or(0))?,
            availability: None,
        })
    }

    /// The 0.4 ownership fields of `swarm.status` (SPEC §15.4 "A detached driver",
    /// §15.11): per member the current session's `owner` and `owner_attached`, and one
    /// row per stored attachment record. Computed now and read by tests; H1-7 puts
    /// them on the wire (Lead #154). A session whose kind the owner's attachment does
    /// not declare counts as detached (§15.4 "Kinds").
    pub fn swarm_ownership(&mut self, swarm: &SwarmId) -> Result<Ownership, KernelError> {
        let record = self.kernel_record(swarm)?;
        let members = self.members(swarm)?.ok_or_else(not_found)?;
        let attached: BTreeMap<DriverId, &Attachment> = self
            .attachments
            .current(swarm, record.driver_epoch)
            .map(|(d, a)| (*d, a))
            .collect();
        let ids: BTreeSet<&MemberId> = members
            .policy
            .members()
            .map(|m| &m.id)
            .chain(members.latest.keys())
            .collect();
        let mut owners = BTreeMap::new();
        for (id, s) in self.current_sessions_of(swarm, ids)? {
            if !members.owns(&s) {
                continue;
            }
            let kind = self.decoded(swarm, "session", session_kind(&s))?;
            let owner_attached = s
                .owner
                .driver()
                .and_then(|d| attached.get(&d))
                .is_some_and(|a| a.kinds.contains(&kind));
            owners.insert(
                id,
                OwnerStatus {
                    owner: s.owner,
                    owner_attached,
                },
            );
        }
        let drivers = self
            .store
            .attachments(swarm)?
            .into_iter()
            .map(|(driver_id, a)| DriverStatus {
                driver_id,
                attached: attached.contains_key(&driver_id),
                attach_epoch: a.attach_epoch,
                worker_generation: a.worker_generation,
                binding_kinds: a.kinds,
            })
            .collect();
        Ok(Ownership {
            members: owners,
            drivers,
        })
    }
}

impl<S: Store> Service<S> {
    /// A state check for tests (Lead #168): no two current sessions of `swarm` that
    /// their members own share `(owner, kind, handle)` (SPEC §15.4 `binding_in_use`).
    /// The store has no unique index for this: "current" is not a column, and a
    /// same-object reset repeats a handle in history rows. Returns the first pair
    /// found. Unknown or native Swarms pass.
    #[doc(hidden)]
    pub fn duplicate_current_binding(
        &mut self,
        swarm: &SwarmId,
    ) -> Result<Option<(MemberId, MemberId)>, KernelError> {
        let Some(members) = self.members(swarm)? else {
            return Ok(None);
        };
        let ids: BTreeSet<&MemberId> = members
            .policy
            .members()
            .map(|m| &m.id)
            .chain(members.latest.keys())
            .collect();
        let mut seen: Vec<(SessionOwner, DriverBinding, MemberId)> = Vec::new();
        for (id, s) in self.current_sessions_of(swarm, ids)? {
            if !members.owns(&s) {
                continue;
            }
            let b: DriverBinding =
                self.decoded(swarm, "session", serde_json::from_slice(&s.binding))?;
            if let Some((_, _, other)) = seen.iter().find(|(d, x, _)| *d == s.owner && *x == b) {
                return Ok(Some((other.clone(), id)));
            }
            seen.push((s.owner, b, id));
        }
        Ok(None)
    }
}

/// See [`Service::swarm_ownership`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ownership {
    pub members: BTreeMap<MemberId, OwnerStatus>,
    pub drivers: Vec<DriverStatus>,
}

/// A member's current session's owner (SPEC §15.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnerStatus {
    pub owner: SessionOwner,
    pub owner_attached: bool,
}

/// One `swarm.status` `drivers` row (SPEC §15.11), per stored attachment record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriverStatus {
    pub driver_id: DriverId,
    pub attached: bool,
    pub attach_epoch: u64,
    pub worker_generation: u64,
    pub binding_kinds: Vec<BindingKind>,
}
