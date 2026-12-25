//! What `principal rotate --leaked` of a driver ends beside the credentials that the driver
//! issued (SPEC §12.2 "A leaked token"). A human said that the token is stolen, so only a row
//! that readably says something else is spared: every value that cannot be read, and every
//! row that it names and that is missing, counts as the driver's.
//!
//! A store reads its rows as far as they can be read ([`Found`]), asks [`plan`] and applies
//! the answer by row, in the transaction of the rotation. Nothing here reads or writes.

use std::collections::{BTreeMap, BTreeSet};

use crate::authority::Authority;
use crate::binding::{EffectDomain, SessionOwner};
use crate::credential::{Ended, LEAKED_LISTED, Leaked};
use crate::delivery::{DeliveryState, DeliveryStatus};
use crate::ids::{
    BindingKind, CredentialId, DeliveryId, DriverId, Epoch, IntentId, MemberId, ProposalId,
    ReplayKey, SessionId, SwarmId,
};
use crate::lineage::{
    Intent, IntentKind, IntentOrigin, IntentState, LineageState, ProposalState, SettlementReason,
    TerminationReason, cleanup_origin,
};
use crate::traits::{AuditEvent, PrincipalRef, StoreError, WallMs};

/// Who vouched for the sender of a stored message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Vouched {
    Driver(DriverId),
    Credential(CredentialId),
}

/// What a stored `member.spawn` answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Asked {
    Member {
        member: MemberId,
        generation: u64,
        admitted_at: WallMs,
        /// Its `create`.
        intent: IntentId,
    },
    Proposal(ProposalId),
}

/// What the store keeps without knowing its form, and the IDs of new work. `None`: it does
/// not read as what it should be.
pub trait StoredForms {
    fn sender(&self, content: &[u8]) -> Option<Vouched>;
    fn asked(&self, result: &[u8]) -> Option<Asked>;
    /// The generated members that the params of a switch toward `kernel` import.
    fn imported(&self, begin_params: &[u8]) -> Option<BTreeSet<MemberId>>;
    fn policy_members(&self, policy: &[u8]) -> Option<BTreeSet<MemberId>>;
    fn new_intent_id(&self) -> Result<IntentId, StoreError>;
}

/// A stored session. `K` is how its store finds the row again, here and below.
#[derive(Clone, Debug)]
pub struct SessionRow<K> {
    pub key: K,
    pub id: Option<SessionId>,
    pub swarm: Option<SwarmId>,
    pub member: Option<MemberId>,
    pub epoch: Option<Epoch>,
    pub owner: Option<SessionOwner>,
    /// It has not readably ended, and it is the latest of its member or was never replaced.
    pub current: bool,
}

/// A stored credential, whatever its state.
#[derive(Clone, Copy, Debug)]
pub struct CredentialRow {
    pub issuer: Option<PrincipalRef>,
    pub session: Option<SessionId>,
}

/// A delivery that has not readably ended for good, or is `handed_off` and not yet
/// readably withdrawn.
#[derive(Clone, Debug)]
pub struct DeliveryRow<K> {
    pub key: K,
    pub id: Option<DeliveryId>,
    pub swarm: Option<SwarmId>,
    pub recipient: Option<MemberId>,
    pub state: Option<DeliveryState>,
    pub outcome_unknown: Option<bool>,
    pub stranded: Option<bool>,
    pub sender: Option<Vouched>,
}

/// The last lease of an intent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LastLease {
    None,
    By(DriverId),
    Unreadable,
}

/// An intent that has not readably ended.
#[derive(Clone, Debug)]
pub struct IntentRow<K> {
    pub key: K,
    pub id: Option<IntentId>,
    pub swarm: Option<SwarmId>,
    pub kind: Option<IntentKind>,
    pub origin: Option<IntentOrigin>,
    pub state: Option<IntentState>,
    pub outcome_unknown: Option<bool>,
    pub lease_epoch: Option<u64>,
    pub lease: LastLease,
    pub pin: Option<EffectDomain>,
    pub member: Option<MemberId>,
    /// `None`: it cannot be read. An intent for a configured member names none.
    pub generation: Option<Option<u64>>,
    pub replay_key: Option<ReplayKey>,
    pub binding_kind: Option<BindingKind>,
    pub depends_on: Vec<IntentId>,
}

/// A generation that has not readably ended.
#[derive(Clone, Debug)]
pub struct MemberRow<K> {
    pub key: K,
    pub swarm: Option<SwarmId>,
    pub member: Option<MemberId>,
    pub generation: Option<u64>,
    pub state: Option<LineageState>,
    pub admitted_at: Option<WallMs>,
    /// The row says when and with which epoch it was bound.
    pub bound: bool,
}

#[derive(Clone, Debug)]
pub struct ProposalRow<K> {
    pub key: K,
    pub id: Option<ProposalId>,
    pub swarm: Option<SwarmId>,
    pub member: Option<MemberId>,
    pub state: Option<ProposalState>,
    pub decided_at: Option<WallMs>,
}

/// A stored `member.spawn`: who asked, and what the answer was.
#[derive(Clone, Debug)]
pub struct SpawnRow {
    pub by: Option<PrincipalRef>,
    pub answer: Option<Asked>,
}

/// The last committed switch of a Swarm to `kernel`.
#[derive(Clone, Debug)]
pub struct ImportRow {
    pub committed_at: WallMs,
    pub members: BTreeSet<MemberId>,
}

/// What a store found, over all Swarms.
#[derive(Clone, Debug)]
pub struct Found<K> {
    pub principals: BTreeSet<PrincipalRef>,
    /// Readable ones only: a Swarm that is missing here is damaged.
    pub authority: BTreeMap<SwarmId, Authority>,
    pub policies: BTreeMap<SwarmId, BTreeSet<MemberId>>,
    pub imports: BTreeMap<SwarmId, ImportRow>,
    pub sessions: Vec<SessionRow<K>>,
    pub credentials: BTreeMap<CredentialId, CredentialRow>,
    pub deliveries: Vec<DeliveryRow<K>>,
    pub intents: Vec<IntentRow<K>>,
    /// The highest `seq` of each Swarm, of ended intents too.
    pub last_seq: BTreeMap<SwarmId, u64>,
    /// For whom each `create` is, ended ones too.
    pub creates: BTreeMap<IntentId, (SwarmId, MemberId, Option<u64>)>,
    pub members: Vec<MemberRow<K>>,
    pub proposals: Vec<ProposalRow<K>>,
    pub spawns: Vec<SpawnRow>,
}

impl<K> Default for Found<K> {
    fn default() -> Self {
        Self {
            principals: BTreeSet::new(),
            authority: BTreeMap::new(),
            policies: BTreeMap::new(),
            imports: BTreeMap::new(),
            sessions: Vec::new(),
            credentials: BTreeMap::new(),
            deliveries: Vec::new(),
            intents: Vec::new(),
            last_seq: BTreeMap::new(),
            creates: BTreeMap::new(),
            members: Vec::new(),
            proposals: Vec::new(),
            spawns: Vec::new(),
        }
    }
}

/// One change of a row. Every one names its row, and a store applies them in order.
#[derive(Clone, Debug)]
pub enum Change<K> {
    /// The session gets the number of this rotation in place of an older one.
    Suspend(K),
    /// The session ends as `revoked`.
    EndSession(K),
    /// The delivery takes this status. A lease of it stays recorded, so that a late report
    /// meets the terminal rule (SPEC §7.1).
    Expire(K, DeliveryStatus),
    /// The delivery leaves the inbox of its recipient.
    Withdraw(K),
    /// The delivery becomes `uncertain` and gets the mark of SPEC §15.9.
    Strand(K),
    SettleIntent(K, IntentState, SettlementReason),
    IssueIntent(Box<Intent>),
    /// The generation ends, by the kernel.
    Terminate(K, TerminationReason),
    Reject(K),
}

/// The change of one row, and what the ledger says about it.
#[derive(Clone, Debug)]
pub struct Step<K> {
    pub change: Change<K>,
    pub swarm: Option<SwarmId>,
    pub delivery: Option<DeliveryId>,
    pub event: AuditEvent,
}

/// What the rotation does beside the credentials.
#[derive(Clone, Debug)]
pub struct Plan<K> {
    pub steps: Vec<Step<K>>,
    /// Swarms whose lineage changes.
    pub lineage: BTreeSet<SwarmId>,
    pub counts: BTreeMap<Option<SwarmId>, Ended>,
}

fn shown<T: std::fmt::Display>(value: Option<&T>) -> String {
    value.map_or_else(|| "unreadable".to_owned(), ToString::to_string)
}

fn add(n: &mut u64) {
    *n = n.saturating_add(1);
}

/// Whose a stored value is, for the rotation of one driver.
struct Whose<'a> {
    driver: DriverId,
    principals: &'a BTreeSet<PrincipalRef>,
    /// The owner of each stored session.
    owners: BTreeMap<SessionId, Option<SessionOwner>>,
}

impl Whose<'_> {
    /// Whether `who` is readably another stored principal.
    fn other(&self, who: Option<PrincipalRef>) -> bool {
        who.is_some_and(|p| p != PrincipalRef::Driver(self.driver) && self.principals.contains(&p))
    }

    /// Whether a session of `owner` is readably that of another one.
    fn others_session(&self, owner: Option<SessionOwner>) -> bool {
        self.other(owner.map(|o| match o {
            SessionOwner::Driver(d) => PrincipalRef::Driver(d),
            SessionOwner::Operator(o) => PrincipalRef::Operator(o),
        }))
    }

    /// Whether the session with this ID is readably that of another one.
    fn others_session_id(&self, id: Option<SessionId>) -> bool {
        id.and_then(|id| self.owners.get(&id))
            .is_some_and(|owner| self.others_session(*owner))
    }
}

/// The sessions whose credentials end, whoever issued them: those of the driver, and those
/// of which nobody can say whose they are.
#[derive(Clone, Debug, Default)]
pub struct Theirs {
    others: BTreeSet<SessionId>,
}

impl Theirs {
    /// Whether the credentials for the session with this ID end.
    pub fn ends(&self, session: Option<&SessionId>) -> bool {
        session.is_none_or(|s| !self.others.contains(s))
    }
}

/// What the rotation of `driver` ends in `found`. Adds what it counts to `out`.
pub fn plan<K: Clone>(
    driver: DriverId,
    at: WallMs,
    found: &Found<K>,
    forms: &dyn StoredForms,
    out: &mut Leaked,
) -> Result<(Plan<K>, Theirs), StoreError> {
    let whose = Whose {
        driver,
        principals: &found.principals,
        owners: found
            .sessions
            .iter()
            .filter_map(|s| Some((s.id?, s.owner)))
            .collect(),
    };
    let mut p = Planner {
        at,
        found,
        forms,
        whose,
        steps: Vec::new(),
        lineage: BTreeSet::new(),
        counts: BTreeMap::new(),
        last_seq: found.last_seq.clone(),
    };
    let without_session = p.sessions(out);
    p.messages(&without_session);
    let asked = p.asked();
    let ended = p.members(&asked, out);
    p.proposals(&asked);
    p.work(&ended)?;
    p.spawned(&asked, &ended, out);
    let others = p.whose.owners.iter();
    let theirs = Theirs {
        others: others
            .filter(|(_, owner)| p.whose.others_session(**owner))
            .map(|(id, _)| *id)
            .collect(),
    };
    let plan = Plan {
        steps: p.steps,
        lineage: p.lineage,
        counts: p.counts,
    };
    Ok((plan, theirs))
}

/// What one side asked for.
#[derive(Default)]
struct Asks {
    /// When each generation was admitted, and its `create`.
    members: BTreeMap<(MemberId, u64), Vec<(WallMs, IntentId)>>,
    proposals: BTreeSet<ProposalId>,
    /// The members that these proposals became, with the time of the approval.
    approved: BTreeSet<(SwarmId, MemberId, WallMs)>,
}

/// The answers of `member.spawn` that count.
#[derive(Default)]
struct Answers {
    others: Asks,
    own: Asks,
}

struct Planner<'a, K> {
    at: WallMs,
    found: &'a Found<K>,
    forms: &'a dyn StoredForms,
    whose: Whose<'a>,
    steps: Vec<Step<K>>,
    lineage: BTreeSet<SwarmId>,
    counts: BTreeMap<Option<SwarmId>, Ended>,
    last_seq: BTreeMap<SwarmId, u64>,
}

impl<K: Clone> Planner<'_, K> {
    fn push(
        &mut self,
        change: Change<K>,
        swarm: Option<SwarmId>,
        kind: &'static str,
        text: String,
    ) {
        self.steps.push(Step {
            change,
            swarm,
            delivery: None,
            event: AuditEvent { kind, detail: text },
        });
    }

    fn count(&mut self, swarm: Option<SwarmId>) -> &mut Ended {
        self.counts.entry(swarm).or_default()
    }

    /// Suspends the current sessions of the driver, or ends them where it can bind again by
    /// itself. Returns the members that have none now.
    fn sessions(&mut self, out: &mut Leaked) -> BTreeSet<(SwarmId, MemberId)> {
        let mut without = BTreeSet::new();
        let found = self.found;
        for s in found.sessions.iter().filter(|s| s.current) {
            if self.whose.others_session(s.owner) {
                continue;
            }
            let own = s.owner == Some(SessionOwner::Driver(self.whose.driver));
            let native = s.swarm.and_then(|w| self.found.authority.get(&w));
            let text = format!(
                "session {} member {} epoch {}",
                shown(s.id.as_ref()),
                shown(s.member.as_ref()),
                shown(s.epoch.map(Epoch::get).as_ref())
            );
            // Of one whose owner cannot be read, nobody can say who would bind it again.
            if own && native == Some(&Authority::Native) {
                let text = format!("{text} driver {} reason revoked", self.whose.driver);
                self.push(
                    Change::EndSession(s.key.clone()),
                    s.swarm,
                    "session.ended",
                    text,
                );
                add(&mut self.count(s.swarm).sessions_ended);
                let member = (s.swarm, s.member.clone());
                out.members_without_session.push(member);
                without.extend(s.swarm.zip(s.member.clone()));
            } else {
                let text = format!("{text} owner {}", shown(s.owner.as_ref()));
                self.push(
                    Change::Suspend(s.key.clone()),
                    s.swarm,
                    "session.suspended",
                    text,
                );
                add(&mut self.count(s.swarm).sessions_suspended);
            }
        }
        without
    }

    /// Whether another principal readably vouched for the sender.
    fn others_message(&self, sender: Option<Vouched>) -> bool {
        match sender {
            Some(Vouched::Driver(d)) => self.whose.other(Some(PrincipalRef::Driver(d))),
            Some(Vouched::Credential(c)) => self.found.credentials.get(&c).is_some_and(|c| {
                self.whose.other(c.issuer) && self.whose.others_session_id(c.session)
            }),
            None => false,
        }
    }

    /// Ends every message that the driver vouched for and that is not settled. One that is
    /// `handed_off` leaves the inbox. What was bound to a session that ends is stranded.
    fn messages(&mut self, without_session: &BTreeSet<(SwarmId, MemberId)>) {
        let found = self.found;
        for d in &found.deliveries {
            let name = shown(d.id.as_ref());
            let (change, text) = if self.others_message(d.sender) {
                let gone = d.swarm.zip(d.recipient.clone());
                let bound = match d.state {
                    Some(DeliveryState::Uncertain) => true,
                    Some(DeliveryState::Queued) => d.outcome_unknown == Some(true),
                    _ => false,
                };
                if !bound
                    || d.stranded != Some(false)
                    || !gone.is_some_and(|to| without_session.contains(&to))
                {
                    continue;
                }
                self.steps.push(Step {
                    change: Change::Strand(d.key.clone()),
                    swarm: d.swarm,
                    delivery: d.id,
                    event: AuditEvent {
                        kind: "delivery.stranded",
                        detail: format!(
                            "{name} member {} after session_change reason owner_changed",
                            shown(d.recipient.as_ref())
                        ),
                    },
                });
                continue;
            } else if d.state == Some(DeliveryState::HandedOff) {
                add(&mut self.count(d.swarm).messages_withdrawn);
                (Change::Withdraw(d.key.clone()), "withdrawn".to_owned())
            } else {
                add(&mut self.count(d.swarm).messages_ended);
                // Whoever leased it may have handed it over. What cannot be read may say so.
                let unknown = match d.state {
                    Some(DeliveryState::Admitted | DeliveryState::Queued) => {
                        d.outcome_unknown != Some(false)
                    }
                    _ => true,
                };
                let status = DeliveryStatus {
                    state: DeliveryState::Expired,
                    outcome_unknown: unknown,
                };
                let from = d.state.map_or("unreadable", DeliveryState::as_str);
                (
                    Change::Expire(d.key.clone(), status),
                    format!("from {from} outcome_unknown {unknown}"),
                )
            };
            self.steps.push(Step {
                change,
                swarm: d.swarm,
                delivery: d.id,
                event: AuditEvent {
                    kind: "delivery.leaked",
                    detail: format!("{name} {text}"),
                },
            });
        }
    }

    fn asked(&self) -> Answers {
        let mut out = Answers::default();
        for row in &self.found.spawns {
            let Some(answer) = &row.answer else { continue };
            let answers = if row.by == Some(PrincipalRef::Driver(self.whose.driver)) {
                &mut out.own
            } else if self.whose.other(row.by) {
                &mut out.others
            } else {
                continue;
            };
            match answer {
                Asked::Member {
                    member,
                    generation,
                    admitted_at,
                    intent,
                } => {
                    let who = (member.clone(), *generation);
                    let how = (*admitted_at, *intent);
                    answers.members.entry(who).or_default().push(how);
                }
                Asked::Proposal(id) => {
                    answers.proposals.insert(*id);
                }
            }
        }
        // A human approved the proposal, and the member was admitted by that.
        for x in &self.found.proposals {
            if x.state != Some(ProposalState::Approved) {
                continue;
            }
            let (Some(id), Some(swarm), Some(member), Some(at)) =
                (x.id, x.swarm, &x.member, x.decided_at)
            else {
                continue;
            };
            for answers in [&mut out.own, &mut out.others] {
                if answers.proposals.contains(&id) {
                    answers.approved.insert((swarm, member.clone(), at));
                }
            }
        }
        out
    }

    /// Whether `answers` name the generation `m`. With `sure` only when its `create` says
    /// that it is the one of this Swarm.
    fn names(&self, answers: &Asks, m: &MemberRow<K>, sure: bool) -> bool {
        let (Some(swarm), Some(member), Some(at)) = (m.swarm, &m.member, m.admitted_at) else {
            return false;
        };
        if answers.approved.contains(&(swarm, member.clone(), at)) {
            return true;
        }
        let Some(generation) = m.generation else {
            return false;
        };
        let Some(asked) = answers.members.get(&(member.clone(), generation)) else {
            return false;
        };
        asked
            .iter()
            .any(|(admitted, intent)| match self.found.creates.get(intent) {
                Some((s, who, g)) => *s == swarm && who == member && *g == Some(generation),
                // Retention deletes the `create` of an old member.
                None => !sure && *admitted == at,
            })
    }

    /// Whether the last switch to `kernel` brought the generation `m`.
    fn imported(&self, m: &MemberRow<K>) -> bool {
        let (Some(swarm), Some(member)) = (m.swarm, &m.member) else {
            return false;
        };
        self.found
            .imports
            .get(&swarm)
            .is_some_and(|i| i.members.contains(member) && m.admitted_at == Some(i.committed_at))
    }

    /// Ends the generations without a session that nobody else readably asked for. Returns
    /// their rows, by position.
    fn members(&mut self, asked: &Answers, out: &mut Leaked) -> BTreeSet<usize> {
        let mut ended = BTreeSet::new();
        let found = self.found;
        for (at, m) in found.members.iter().enumerate() {
            let unbound = match m.state {
                Some(LineageState::Admitted) => true,
                Some(_) => false,
                None => !m.bound,
            };
            if !unbound || self.names(&asked.others, m, true) || self.imported(m) {
                continue;
            }
            ended.insert(at);
            let reason = TerminationReason::Removed;
            let text = format!(
                "member {} generation {} reason {reason} by kernel deliveries from_queued 0 \
                 from_dispatching 0",
                shown(m.member.as_ref()),
                shown(m.generation.as_ref())
            );
            let change = Change::Terminate(m.key.clone(), reason);
            self.push(change, m.swarm, "member.terminated", text);
            add(&mut self.count(m.swarm).members_terminated);
            self.lineage.extend(m.swarm);
            if let (Some(swarm), Some(member)) = (m.swarm, &m.member)
                && (found.policies.get(&swarm)).is_some_and(|p| p.contains(member))
            {
                out.adopted_ended.push((swarm, member.clone()));
            }
        }
        out.adopted_ended.sort();
        ended
    }

    fn proposals(&mut self, asked: &Answers) {
        let found = self.found;
        for x in &found.proposals {
            let open = matches!(x.state, Some(ProposalState::Pending) | None);
            let others = (x.id).is_some_and(|id| asked.others.proposals.contains(&id));
            if !open || others {
                continue;
            }
            let text = format!(
                "proposal {} member {} by kernel",
                shown(x.id.as_ref()),
                shown(x.member.as_ref())
            );
            self.push(
                Change::Reject(x.key.clone()),
                x.swarm,
                "member.reject",
                text,
            );
            add(&mut self.count(x.swarm).proposals_rejected);
        }
    }

    /// Whether the open work `i` stays: nobody leased it, or only another driver, once. The
    /// ledger keeps the number of leases and the last one, so with more of them nobody can
    /// say who the earlier ones were.
    fn work_stays(&self, i: &IntentRow<K>) -> bool {
        match (i.lease_epoch, i.lease) {
            (Some(0), LastLease::None) => i.state == Some(IntentState::Pending),
            (Some(1), LastLease::By(d)) => self.whose.other(Some(PrincipalRef::Driver(d))),
            _ => false,
        }
    }

    /// Ends the open work that the driver ever leased, that of the members which `ended`, and
    /// what waits for either.
    fn work(&mut self, ended: &BTreeSet<usize>) -> Result<(), StoreError> {
        let found = self.found;
        let gone: BTreeSet<(SwarmId, &MemberId, u64)> = ended
            .iter()
            .filter_map(|at| found.members.get(*at))
            .filter_map(|m| Some((m.swarm?, m.member.as_ref()?, m.generation?)))
            .collect();
        let mut over: BTreeSet<IntentId> = BTreeSet::new();
        let mut settled: BTreeSet<usize> = BTreeSet::new();
        for (at, i) in found.intents.iter().enumerate() {
            if i.kind.is_some_and(|k| !k.completes_by_bind()) {
                continue;
            }
            let removed = (|| Some((i.swarm?, i.member.as_ref()?, i.generation??)))()
                .is_some_and(|who| gone.contains(&who));
            let leaked = !self.work_stays(i);
            if !leaked && !removed {
                continue;
            }
            settled.insert(at);
            over.extend(i.id);
            // Another driver's word that nothing ran counts, the one of a stolen token does not.
            let ran =
                leaked || i.state != Some(IntentState::Pending) || i.outcome_unknown != Some(false);
            let (state, cleanup) = if ran {
                let origin = if leaked {
                    IntentOrigin::Superseded
                } else {
                    IntentOrigin::Remove
                };
                (IntentState::Failed, self.cleanup(i, origin)?)
            } else {
                (IntentState::Cancelled, None)
            };
            let text = format!(
                "intent {} kind {} after leaked cleanup {}",
                shown(i.id.as_ref()),
                shown(i.kind.as_ref()),
                cleanup
                    .as_ref()
                    .map_or_else(|| "none".to_owned(), |c| c.intent_id.to_string())
            );
            let change = Change::SettleIntent(i.key.clone(), state, SettlementReason::Superseded);
            self.push(change, i.swarm, "intent.superseded", text);
            if let Some(cleanup) = cleanup {
                let text = format!("intent {} kind {}", cleanup.intent_id, cleanup.kind);
                self.push(
                    Change::IssueIntent(Box::new(cleanup)),
                    i.swarm,
                    "intent.issued",
                    text,
                );
            }
            add(&mut self.count(i.swarm).work_ended);
        }
        self.dependents(over, &mut settled);
        Ok(())
    }

    /// Cancels the `pending` work that waits for work that is `over`.
    fn dependents(&mut self, mut over: BTreeSet<IntentId>, settled: &mut BTreeSet<usize>) {
        let found = self.found;
        loop {
            let next: Vec<(usize, &IntentRow<K>)> = found
                .intents
                .iter()
                .enumerate()
                .filter(|(at, i)| {
                    i.state == Some(IntentState::Pending)
                        && !settled.contains(at)
                        && i.depends_on.iter().any(|d| over.contains(d))
                })
                .collect();
            // Every pass settles a row or is the last.
            if next.is_empty() {
                return;
            }
            for (at, i) in next {
                settled.insert(at);
                over.extend(i.id);
                let reason = SettlementReason::DependencyFailed;
                let change = Change::SettleIntent(i.key.clone(), IntentState::Cancelled, reason);
                let text = format!(
                    "intent {} kind {}",
                    shown(i.id.as_ref()),
                    shown(i.kind.as_ref())
                );
                self.push(change, i.swarm, "intent.dependency_failed", text);
                add(&mut self.count(i.swarm).work_ended);
            }
        }
    }

    /// The `cleanup` under the `replay_key` of `i` for the driver that leased it last, or
    /// `None` when the row does not say enough for one.
    fn cleanup(
        &mut self,
        i: &IntentRow<K>,
        origin: IntentOrigin,
    ) -> Result<Option<Intent>, StoreError> {
        let (Some(swarm), Some(kind), Some(stored_origin), Some(member), Some(generation)) =
            (i.swarm, i.kind, i.origin, &i.member, i.generation)
        else {
            return Ok(None);
        };
        let (Some(replay_key), Some(binding_kind)) = (&i.replay_key, &i.binding_kind) else {
            return Ok(None);
        };
        let last = self.last_seq.entry(swarm).or_insert(0);
        let Some(seq) = last
            .checked_add(1)
            .filter(|n| *n <= crate::ids::MAX_SAFE_INTEGER)
        else {
            return Ok(None);
        };
        *last = seq;
        let principal = match i.lease {
            LastLease::By(d) => d,
            // What cannot be read counts as a lease of this one.
            LastLease::None | LastLease::Unreadable => self.whose.driver,
        };
        let pin = i.pin.clone().unwrap_or_else(|| EffectDomain {
            principal,
            kind: binding_kind.clone(),
        });
        let ttl = IntentKind::Cleanup.ttl_ms();
        Ok(Some(Intent {
            intent_id: self.forms.new_intent_id()?,
            swarm,
            seq,
            kind: IntentKind::Cleanup,
            member: Some(member.clone()),
            generation,
            origin: cleanup_origin(kind, stored_origin, origin),
            expected_session: None,
            binding: None,
            launch: None,
            placement: None,
            ext: Default::default(),
            depends_on: Vec::new(),
            replay_key: replay_key.clone(),
            state: IntentState::Pending,
            lease_epoch: 0,
            outcome_unknown: false,
            lease: None,
            binding_kind: binding_kind.clone(),
            pin: Some(pin),
            issued_at: self.at,
            expires_at: WallMs(
                self.at
                    .0
                    .saturating_add(ttl)
                    .min(crate::ids::MAX_SAFE_INTEGER),
            ),
            settled_at: None,
            reason: None,
            exempt: true,
        }))
    }

    /// The live members that the driver asked for, for the human to look at.
    fn spawned(&self, asked: &Answers, ended: &BTreeSet<usize>, out: &mut Leaked) {
        for (at, m) in self.found.members.iter().enumerate() {
            if ended.contains(&at) || !self.names(&asked.own, m, false) {
                continue;
            }
            add(&mut out.spawned_count);
            if out.spawned.len() < LEAKED_LISTED {
                out.spawned.push((m.swarm, m.member.clone(), m.state));
            }
        }
    }
}
