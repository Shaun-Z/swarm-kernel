//! What `principal rotate --leaked` of a driver ends beside the credentials that the driver
//! issued (SPEC §12.2 "A leaked token"). A human said that the token is stolen, so only a row
//! that readably says something else is spared: every value that cannot be read, and every
//! row that it names and that is missing, counts as the driver's.
//!
//! A store reads its rows as far as they can be read ([`Found`]), asks [`plan`] and applies
//! the answer by row, in the transaction of the rotation. Nothing here reads or writes.

use std::collections::{BTreeMap, BTreeSet};

use crate::asked::{AskedBy, Used};
use crate::authority::{Authority, PlacementOrigin, PlacementRecord};
use crate::binding::{EffectDomain, SessionOwner};
use crate::credential::{Ended, LEAKED_LISTED, Leaked, SpawnedMember};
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

/// What the store keeps without knowing its form, and the IDs of new work. `None`: it does
/// not read as what it should be.
pub trait StoredForms {
    fn sender(&self, content: &[u8]) -> Option<Vouched>;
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
    pub from: Option<MemberId>,
    pub recipient: Option<MemberId>,
    pub state: Option<DeliveryState>,
    pub outcome_unknown: Option<bool>,
    pub stranded: Option<bool>,
    pub sender: Option<Vouched>,
    pub admission_order: Option<u64>,
}

/// The last lease of an intent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LastLease {
    None,
    By(DriverId),
    Unreadable,
}

/// Where work is to run, as far as the rotation asks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placed {
    /// The work names no place.
    Nowhere,
    /// Who set the place. `None`: nobody can say.
    By(Option<PlacementOrigin>),
}

impl From<Option<&PlacementRecord>> for Placed {
    fn from(p: Option<&PlacementRecord>) -> Self {
        p.map_or(Self::Nowhere, |p| Self::By(Some(p.set_by())))
    }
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
    /// The session that it is about.
    pub session: Option<SessionId>,
    /// `None`: a part of the list cannot be read.
    pub depends_on: Option<Vec<IntentId>>,
    pub placed: Placed,
}

/// What every stored intent, also an ended one, says about who carried it out.
#[derive(Clone, Debug)]
pub struct WorkRow {
    pub state: Option<IntentState>,
    pub lease_epoch: Option<u64>,
    pub lease: LastLease,
    /// `None`: a part of the list cannot be read.
    pub depends_on: Option<Vec<IntentId>>,
}

/// A generation of a member, also an ended one.
#[derive(Clone, Debug)]
pub struct MemberRow<K> {
    pub key: K,
    pub swarm: Option<SwarmId>,
    pub member: Option<MemberId>,
    pub generation: Option<u64>,
    pub parent: Option<MemberId>,
    pub state: Option<LineageState>,
    /// Whether the row says when and with which epoch it was bound. `None`: that cannot be
    /// read, or only one of both is there.
    pub bound: Option<bool>,
}

impl<K> MemberRow<K> {
    /// Whether it has not readably ended.
    fn live(&self) -> bool {
        self.state != Some(LineageState::Terminated)
    }
}

#[derive(Clone, Debug)]
pub struct ProposalRow<K> {
    pub key: K,
    pub id: Option<ProposalId>,
    pub swarm: Option<SwarmId>,
    pub member: Option<MemberId>,
    pub parent: Option<MemberId>,
    pub state: Option<ProposalState>,
    /// The drivers that asked for it or for any member above it.
    pub asked_by: AskedBy,
}

/// What a store found, over all Swarms.
#[derive(Clone, Debug)]
pub struct Found<K> {
    pub principals: BTreeSet<PrincipalRef>,
    /// Readable ones only: a Swarm that is missing here is damaged.
    pub authority: BTreeMap<SwarmId, Authority>,
    pub policies: BTreeMap<SwarmId, BTreeSet<MemberId>>,
    pub sessions: Vec<SessionRow<K>>,
    pub credentials: BTreeMap<CredentialId, CredentialRow>,
    pub deliveries: Vec<DeliveryRow<K>>,
    pub intents: Vec<IntentRow<K>>,
    pub work: BTreeMap<IntentId, WorkRow>,
    /// The highest `seq` of each Swarm, of ended intents too.
    pub last_seq: BTreeMap<SwarmId, u64>,
    pub members: Vec<MemberRow<K>>,
    pub proposals: Vec<ProposalRow<K>>,
    /// The used IDs. Where two rows name one, nobody can say anything of it.
    pub used: BTreeMap<(SwarmId, MemberId), Used>,
    /// A used ID or its Swarm cannot be read: it can be any.
    pub used_unreadable: bool,
    /// Who set the current placement of each Swarm that has one. `None`: nobody can say.
    pub placed: BTreeMap<SwarmId, Option<PlacementOrigin>>,
}

impl<K> Default for Found<K> {
    fn default() -> Self {
        Self {
            principals: BTreeSet::new(),
            authority: BTreeMap::new(),
            policies: BTreeMap::new(),
            sessions: Vec::new(),
            credentials: BTreeMap::new(),
            deliveries: Vec::new(),
            intents: Vec::new(),
            work: BTreeMap::new(),
            last_seq: BTreeMap::new(),
            members: Vec::new(),
            proposals: Vec::new(),
            used: BTreeMap::new(),
            used_unreadable: false,
            placed: BTreeMap::new(),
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

    /// Whether an operator or another driver readably set the place.
    fn others_place(&self, by: Option<PlacementOrigin>) -> bool {
        match by {
            Some(PlacementOrigin::Operator | PlacementOrigin::Import) => true,
            Some(PlacementOrigin::Driver(d, _)) => self.other(Some(PrincipalRef::Driver(d))),
            None => false,
        }
    }

    /// Whether only another driver readably leased the work, once, or nobody did. The ledger
    /// keeps the number of leases and the last one, so with more of them nobody can say who
    /// the earlier ones were.
    fn others_work(&self, lease_epoch: Option<u64>, lease: LastLease) -> bool {
        match (lease_epoch, lease) {
            (Some(0), LastLease::None) => true,
            (Some(1), LastLease::By(d)) => self.other(Some(PrincipalRef::Driver(d))),
            _ => false,
        }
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
        suspended: BTreeSet::new(),
    };
    let ended = p.unstarted();
    let left = left_behind(found, &ended);
    let without_session = p.sessions(&left, out);
    out.ends_with_parent = left.into_iter().collect();
    p.messages(&without_session, out);
    p.members(&ended, out);
    p.proposals();
    p.work(&ended, out)?;
    p.spawned(&ended, out);
    p.archives(out);
    p.placements(out);
    let others = p.whose.owners.iter();
    let theirs = Theirs {
        others: others
            .filter(|(id, owner)| p.whose.others_session(**owner) && !p.suspended.contains(id))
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

/// Whether the generation has no session: it cannot have acted.
fn unbound<K>(m: &MemberRow<K>) -> bool {
    match m.state {
        Some(LineageState::Admitted) => true,
        Some(_) => false,
        None => m.bound != Some(true),
    }
}

/// The live generated members of the `kernel` Swarms that stand below one that has ended, or
/// that is in `ended`, directly or not. The kernel ends them with its next timer pass or start
/// (SPEC §14.3), and this is the rule by which it finds them. One that the policy names is no
/// generated member, and those below it stay.
fn left_behind<K>(found: &Found<K>, ended: &BTreeSet<usize>) -> BTreeSet<(SwarmId, MemberId)> {
    let named = |swarm: &SwarmId, member: &MemberId| {
        let policy = found.policies.get(swarm);
        policy.is_some_and(|p| p.contains(member))
    };
    let mut gone: BTreeSet<(SwarmId, &MemberId)> = BTreeSet::new();
    let mut live: BTreeMap<(SwarmId, &MemberId), &MemberRow<K>> = BTreeMap::new();
    for (at, m) in found.members.iter().enumerate() {
        let Some((swarm, member)) = m.swarm.zip(m.member.as_ref()) else {
            continue;
        };
        let native = found.authority.get(&swarm) == Some(&Authority::Native);
        if native || named(&swarm, member) {
            continue;
        }
        if m.live() && !ended.contains(&at) {
            live.insert((swarm, member), m);
        } else {
            gone.insert((swarm, member));
        }
    }
    // An earlier generation of a live one.
    gone.retain(|of| !live.contains_key(of));
    let mut out = BTreeSet::new();
    // Every pass goes one level down or is the last.
    loop {
        let known = gone.len();
        for (of, m) in &live {
            let parent = m.parent.as_ref();
            if parent.is_some_and(|p| gone.contains(&(of.0, p))) && gone.insert(*of) {
                out.insert((of.0, of.1.clone()));
            }
        }
        if gone.len() == known {
            return out;
        }
    }
}

/// A live generated member as a human sees it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Origin {
    pub parent: Option<MemberId>,
    /// Who asked for it, as it is stored. Nobody: an operator brought it, by a switch to
    /// `kernel`.
    pub asked_by: AskedBy,
    /// An operator has started a new agent for it since.
    pub new_agent: bool,
    /// One above it has ended, so the kernel is about to end it too.
    pub ends_with_parent: bool,
}

/// Where each live generated member of `swarm` comes from. A human reads this before a member
/// may act again, so it tells also what [`plan`] no longer counts.
pub fn origins<K>(found: &Found<K>, swarm: &SwarmId) -> BTreeMap<MemberId, Origin> {
    let left = left_behind(found, &BTreeSet::new());
    let live = |m: &&MemberRow<K>| m.live() && m.swarm == Some(*swarm);
    let origin = |m: &MemberRow<K>| {
        let member = m.member.clone()?;
        let used = found.used.get(&(*swarm, member.clone()));
        let origin = Origin {
            parent: m.parent.clone(),
            asked_by: used.and_then(|u| u.asked_by.clone()),
            new_agent: used.is_some_and(|u| u.restored.is_some()),
            ends_with_parent: left.contains(&(*swarm, member.clone())),
        };
        Some((member, origin))
    };
    found
        .members
        .iter()
        .filter(live)
        .filter_map(origin)
        .collect()
}

/// Which member of an ID is meant.
#[derive(Clone, Copy)]
enum Sent {
    /// The one that has it now.
    Now,
    /// The one that sent the message with this admission order. `None`: it cannot be read.
    At(Option<u64>),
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
    /// The sessions that this rotation suspends.
    suspended: BTreeSet<SessionId>,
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

    /// Whether a member counts as the driver's: the one place that decides it. The kernel stores
    /// with each used ID who asked for the member **or for any above it** ([`crate::asked`]),
    /// and nothing else is asked: no answer, `create`, generation, time or parent.
    ///
    /// An ID is **the driver's** when its list names this driver or one that is not stored,
    /// when the list is missing or cannot be read, and when the ID has no row. Otherwise it is
    /// spared: other drivers asked, or only an operator brought it.
    ///
    /// | Row | Judged by | Spared when |
    /// |---|---|---|
    /// | current session; generation without a session; open `create` and `reset` | the member that has the ID now | it is not the driver's, or an operator has started a new agent for it (`create`) |
    /// | message | the member that sent it | it is not the driver's, or the message was admitted after that `create` |
    /// | any of these with a name or a Swarm that cannot be read | every used ID that can be meant | each of them is spared |
    /// | pending proposal | its own list | it is not the driver's |
    ///
    /// What the driver itself owns, vouched for, placed or leased is never spared; that part
    /// is [`Whose`]. `sent`: the admission order of a message.
    fn theirs(&self, swarm: Option<SwarmId>, name: Option<&MemberId>, sent: Sent) -> bool {
        let used = &self.found.used;
        if let (Some(swarm), Some(name)) = (swarm, name) {
            return used
                .get(&(swarm, name.clone()))
                .is_none_or(|u| self.used_by_them(u, sent));
        }
        let meant = |of: &(SwarmId, MemberId)| {
            swarm.is_none_or(|s| s == of.0) && name.is_none_or(|n| *n == of.1)
        };
        let mut meant = used.iter().filter(|(of, _)| meant(of)).peekable();
        self.found.used_unreadable
            || meant.peek().is_none()
            || meant.any(|(_, u)| self.used_by_them(u, sent))
    }

    fn used_by_them(&self, used: &Used, sent: Sent) -> bool {
        let came_back = match sent {
            Sent::Now => used.restored.is_some(),
            Sent::At(order) => used.restored.zip(order).is_some_and(|(r, at)| at > r),
        };
        let others = |d: &DriverId| self.whose.other(Some(PrincipalRef::Driver(*d)));
        !came_back
            && !used
                .asked_by
                .as_ref()
                .is_some_and(|by| by.iter().all(others))
    }

    /// Suspends the current sessions of the driver, or ends them where it can bind again by
    /// itself. Returns the members that have none now.
    /// Those of its generated members at other drivers are suspended too, and those of `left`:
    /// nobody of them acts until the kernel ends it, or a human accepts it because the one
    /// above it is back.
    fn sessions(
        &mut self,
        left: &BTreeSet<(SwarmId, MemberId)>,
        out: &mut Leaked,
    ) -> BTreeSet<(SwarmId, MemberId)> {
        let mut without = BTreeSet::new();
        let found = self.found;
        for s in found.sessions.iter().filter(|s| s.current) {
            let of = s.swarm.zip(s.member.clone());
            if self.whose.others_session(s.owner)
                && !of.is_some_and(|of| left.contains(&of))
                && !self.theirs(s.swarm, s.member.as_ref(), Sent::Now)
            {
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
                self.suspended.extend(s.id);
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

    /// Ends every message that the driver vouched for, or that one of its generated members
    /// sent, and that is not settled. One that is `handed_off` leaves the inbox. What was
    /// bound to a session that ends is stranded.
    fn messages(&mut self, without_session: &BTreeSet<(SwarmId, MemberId)>, out: &mut Leaked) {
        let found = self.found;
        let mut mail_of = BTreeSet::new();
        for d in &found.deliveries {
            let name = shown(d.id.as_ref());
            let (change, text) = if self.others_message(d.sender)
                && !self.theirs(d.swarm, d.from.as_ref(), Sent::At(d.admission_order))
            {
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
            mail_of.insert((d.swarm, d.from.clone()));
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
        out.mail_of_count = u64::try_from(mail_of.len()).unwrap_or(u64::MAX);
        out.mail_of = mail_of.into_iter().take(LEAKED_LISTED).collect();
    }

    /// The generations without a session that count as the driver's, by position.
    fn unstarted(&self) -> BTreeSet<usize> {
        let rows = self.found.members.iter().enumerate();
        rows.filter(|(_, m)| {
            m.live() && unbound(m) && self.theirs(m.swarm, m.member.as_ref(), Sent::Now)
        })
        .map(|(at, _)| at)
        .collect()
    }

    /// Ends the generations that `ended` names.
    fn members(&mut self, ended: &BTreeSet<usize>, out: &mut Leaked) {
        let found = self.found;
        for m in ended.iter().filter_map(|at| found.members.get(*at)) {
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
    }

    fn proposals(&mut self) {
        let found = self.found;
        for x in &found.proposals {
            let open = matches!(x.state, Some(ProposalState::Pending) | None);
            if !open {
                continue;
            }
            // It has the list that its parent had when it was asked for.
            let used = Used {
                asked_by: x.asked_by.clone(),
                restored: None,
            };
            if !self.used_by_them(&used, Sent::Now) {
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

    /// Ends the open work that the driver ever leased, that which is to run in a place that it
    /// reported, that which starts a member that counts as the driver's, and what waits for any
    /// of it.
    fn work(&mut self, ended: &BTreeSet<usize>, out: &mut Leaked) -> Result<(), StoreError> {
        let found = self.found;
        let mut over: BTreeSet<IntentId> = BTreeSet::new();
        let mut settled: BTreeSet<usize> = BTreeSet::new();
        for (at, i) in found.intents.iter().enumerate() {
            if i.kind.is_some_and(|k| !k.completes_by_bind()) {
                continue;
            }
            let leaked = !self.whose.others_work(i.lease_epoch, i.lease)
                // Leased at this moment, but the number says never.
                || (i.lease_epoch == Some(0) && i.state != Some(IntentState::Pending));
            // It would start where the holder said, whoever carries it out.
            let there = match i.placed {
                Placed::Nowhere => false,
                Placed::By(by) => !self.whose.others_place(by),
            };
            // The new agent would get the launch that the holder chose, and act.
            let theirs = i.kind != Some(IntentKind::Rebind)
                && self.theirs(i.swarm, i.member.as_ref(), Sent::Now);
            if !leaked && !there && !theirs {
                continue;
            }
            settled.insert(at);
            over.extend(i.id);
            // Another driver's word that nothing ran counts, the one of a stolen token does not.
            let ran =
                leaked || i.state != Some(IntentState::Pending) || i.outcome_unknown != Some(false);
            let (state, cleanup) = if ran {
                let origin = if leaked || there || i.kind != Some(IntentKind::Create) {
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
            self.issue(i.swarm, cleanup);
            add(&mut self.count(i.swarm).work_ended);
        }
        self.dependents(over, &mut settled)?;
        self.without_create(ended, &settled, out);
        Ok(())
    }

    /// The members of others that keep their place but lost their `create`: only a new spawn
    /// starts one, because a plan takes only members of the policy.
    fn without_create(&self, ended: &BTreeSet<usize>, settled: &BTreeSet<usize>, out: &mut Leaked) {
        let found = self.found;
        let lost: BTreeSet<(SwarmId, &MemberId, u64)> = settled
            .iter()
            .filter_map(|at| found.intents.get(*at))
            .filter(|i| i.kind.is_none_or(|k| k == IntentKind::Create))
            .filter_map(|i| Some((i.swarm?, i.member.as_ref()?, i.generation??)))
            .collect();
        for (at, m) in found.members.iter().enumerate() {
            let Some(who) = (|| Some((m.swarm?, m.member.as_ref()?, m.generation?)))() else {
                continue;
            };
            let policy = found.policies.get(&who.0);
            if m.live()
                && !ended.contains(&at)
                && unbound(m)
                && lost.contains(&who)
                && !policy.is_some_and(|p| p.contains(who.1))
            {
                out.spawn_again.push((who.0, who.1.clone()));
            }
        }
        out.spawn_again.sort();
    }

    /// The stored work that does not count as carried out by the driver, of all that `from`
    /// waits for, directly or through others. What is missing or cannot be read counts.
    fn clean_work(&self, from: &[&IntentRow<K>]) -> BTreeSet<IntentId> {
        let found = self.found;
        let waits_for = |id: &IntentId| {
            let row = found.work.get(id)?;
            row.depends_on.as_deref()
        };
        let mut seen: BTreeSet<IntentId> = BTreeSet::new();
        let of = from.iter().filter_map(|i| i.depends_on.as_deref());
        let mut next: Vec<IntentId> = of.flatten().copied().collect();
        while let Some(id) = next.pop() {
            if seen.insert(id) {
                next.extend(waits_for(&id).unwrap_or_default());
            }
        }
        let never = [
            IntentState::Pending,
            IntentState::Failed,
            IntentState::Cancelled,
        ];
        let mut open: Vec<IntentId> = seen
            .into_iter()
            .filter(|id| {
                let Some(w) = found.work.get(id) else {
                    return false;
                };
                // What nobody leased, nobody can have done.
                self.whose.others_work(w.lease_epoch, w.lease)
                    && w.state
                        .is_some_and(|s| w.lease_epoch != Some(0) || never.contains(&s))
            })
            .collect();
        let mut clean = BTreeSet::new();
        loop {
            let before = open.len();
            open.retain(|id| {
                let ok = waits_for(id).is_some_and(|on| on.iter().all(|d| clean.contains(d)));
                if ok {
                    clean.insert(*id);
                }
                !ok
            });
            if open.is_empty() || open.len() == before {
                return clean;
            }
        }
    }

    /// Ends the open work that waits for work that is `over`, or for work that the
    /// driver ever leased, also when that is `done`: the word of a stolen token does not
    /// count.
    fn dependents(
        &mut self,
        mut over: BTreeSet<IntentId>,
        settled: &mut BTreeSet<usize>,
    ) -> Result<(), StoreError> {
        let found = self.found;
        let open: Vec<(usize, &IntentRow<K>)> = found
            .intents
            .iter()
            .enumerate()
            .filter(|(at, _)| !settled.contains(at))
            .collect();
        let rows: Vec<&IntentRow<K>> = open.iter().map(|(_, i)| *i).collect();
        let clean = self.clean_work(&rows);
        loop {
            let next: Vec<(usize, &IntentRow<K>)> =
                open.iter()
                    .filter(|(at, i)| {
                        let waits = i.depends_on.as_ref().is_none_or(|on| {
                            on.iter().any(|d| over.contains(d) || !clean.contains(d))
                        });
                        waits && !settled.contains(at)
                    })
                    .copied()
                    .collect();
            // Every pass settles a row or is the last.
            if next.is_empty() {
                return Ok(());
            }
            for (at, i) in next {
                settled.insert(at);
                over.extend(i.id);
                // Another driver can have begun it after the other work was done. When its
                // lease ends, the work would be offered again.
                let ran = i.state != Some(IntentState::Pending) || i.outcome_unknown != Some(false);
                let cleans = i.kind.is_none_or(IntentKind::completes_by_bind);
                let cleanup = if ran && cleans {
                    self.cleanup(i, IntentOrigin::Superseded)?
                } else {
                    None
                };
                let state = if ran {
                    IntentState::Failed
                } else {
                    IntentState::Cancelled
                };
                let reason = SettlementReason::DependencyFailed;
                let change = Change::SettleIntent(i.key.clone(), state, reason);
                let text = format!(
                    "intent {} kind {}",
                    shown(i.id.as_ref()),
                    shown(i.kind.as_ref())
                );
                self.push(change, i.swarm, "intent.dependency_failed", text);
                self.issue(i.swarm, cleanup);
                add(&mut self.count(i.swarm).work_ended);
            }
        }
    }

    fn issue(&mut self, swarm: Option<SwarmId>, cleanup: Option<Intent>) {
        let Some(cleanup) = cleanup else { return };
        let text = format!("intent {} kind {}", cleanup.intent_id, cleanup.kind);
        let change = Change::IssueIntent(Box::new(cleanup));
        self.push(change, swarm, "intent.issued", text);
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

    /// The live members that count as the driver's, for the human to look at.
    fn spawned(&self, ended: &BTreeSet<usize>, out: &mut Leaked) {
        for (at, m) in self.found.members.iter().enumerate() {
            if !m.live()
                || ended.contains(&at)
                || !self.theirs(m.swarm, m.member.as_ref(), Sent::Now)
            {
                continue;
            }
            add(&mut out.spawned_count);
            let policy = m.swarm.and_then(|s| self.found.policies.get(&s));
            let adopted = policy.zip(m.member.as_ref()).map(|(p, m)| p.contains(m));
            if adopted != Some(false) {
                add(&mut out.spawned_adopted);
            }
            if out.spawned.len() < LEAKED_LISTED {
                out.spawned.push(SpawnedMember {
                    swarm: m.swarm,
                    member: m.member.clone(),
                    state: m.state,
                    adopted,
                });
            }
        }
    }

    /// Counts the open `archive`s that the driver will be offered: one goes to the owner of
    /// the session that it names. The kernel cannot tell the honest ones.
    fn archives(&self, out: &mut Leaked) {
        let mut open: BTreeMap<Option<SwarmId>, u64> = BTreeMap::new();
        for i in &self.found.intents {
            if i.kind == Some(IntentKind::Archive) && !self.whose.others_session_id(i.session) {
                add(open.entry(i.swarm).or_default());
            }
        }
        out.open_archives = open.into_iter().collect();
    }

    /// Names the `kernel` Swarms whose current placement nobody else readably set.
    fn placements(&self, out: &mut Leaked) {
        for (swarm, by) in &self.found.placed {
            let native = self.found.authority.get(swarm) == Some(&Authority::Native);
            if !native && !self.whose.others_place(*by) {
                out.placements.push(*swarm);
            }
        }
    }
}
