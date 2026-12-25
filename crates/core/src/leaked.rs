//! What `principal rotate --leaked` of a driver ends beside the credentials that the driver
//! issued (SPEC §12.2 "A leaked token"). A human said that the token is stolen, so only a row
//! that readably says something else is spared: every value that cannot be read, and every
//! row that it names and that is missing, counts as the driver's.
//!
//! A store reads its rows as far as they can be read ([`Found`]), asks [`plan`] and applies
//! the answer by row, in the transaction of the rotation. Nothing here reads or writes.

use std::collections::{BTreeMap, BTreeSet};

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

/// What a stored `member.spawn` answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Asked {
    Member {
        member: MemberId,
        parent: MemberId,
        generation: u64,
        admitted_at: WallMs,
        /// Its `create`.
        intent: IntentId,
    },
    Proposal {
        id: ProposalId,
        member: MemberId,
        parent: MemberId,
    },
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
    pub from: Option<MemberId>,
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
        p.map_or(Self::Nowhere, |p| Self::By(p.set_by()))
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
    pub admitted_at: Option<WallMs>,
    /// Whether the row says when and with which epoch it was bound. `None`: that cannot be
    /// read, or only one of both is there.
    pub bound: Option<bool>,
    /// A switch to `kernel` ended it, and may have imported the member anew.
    pub retired: bool,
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
    pub work: BTreeMap<IntentId, WorkRow>,
    /// The highest `seq` of each Swarm, of ended intents too.
    pub last_seq: BTreeMap<SwarmId, u64>,
    /// For whom each `create` is, ended ones too.
    pub creates: BTreeMap<IntentId, (SwarmId, MemberId, Option<u64>)>,
    pub members: Vec<MemberRow<K>>,
    pub proposals: Vec<ProposalRow<K>>,
    pub spawns: Vec<SpawnRow>,
    /// Who set the current placement of each Swarm that has one. `None`: nobody can say.
    pub placed: BTreeMap<SwarmId, Option<PlacementOrigin>>,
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
            work: BTreeMap::new(),
            last_seq: BTreeMap::new(),
            creates: BTreeMap::new(),
            members: Vec::new(),
            proposals: Vec::new(),
            spawns: Vec::new(),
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
        gone: BTreeSet::new(),
    };
    let asked = asked(found, &p.whose);
    let clean = Clean::new(found, &p.whose, &asked, false);
    let ever = Clean::new(found, &p.whose, &asked, true);
    let without_session = p.sessions(&clean, &ever, out);
    p.messages(&clean, &ever, &without_session);
    let ended = p.members(&clean, out);
    p.proposals(&clean, &asked);
    p.work(&ended, &ever, out)?;
    p.spawned(&clean, &ended, out);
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

/// Who asked for what, as far as an answer and who got it can be read.
fn asked<K>(found: &Found<K>, whose: &Whose<'_>) -> Answers {
    let mut out = Answers::default();
    for row in &found.spawns {
        // One to nobody that can be read may be the driver's.
        let answers = if whose.other(row.by) {
            &mut out.others
        } else {
            &mut out.own
        };
        answers.add(row);
    }
    out.own.approve(&found.proposals);
    out.others.approve(&found.proposals);
    out
}

impl Asks {
    fn add(&mut self, row: &SpawnRow) {
        match &row.answer {
            Some(Asked::Member {
                member,
                generation,
                admitted_at,
                intent,
                ..
            }) => {
                let who = (member.clone(), *generation);
                let how = (*admitted_at, *intent);
                self.members.entry(who).or_default().push(how);
            }
            Some(Asked::Proposal { id, .. }) => {
                self.proposals.insert(*id);
            }
            None => {}
        }
    }

    /// Adds the members that a human let in by approving one of these proposals.
    fn approve<K>(&mut self, proposals: &[ProposalRow<K>]) {
        for x in proposals {
            if x.state != Some(ProposalState::Approved) {
                continue;
            }
            let (Some(id), Some(swarm), Some(member), Some(at)) =
                (x.id, x.swarm, &x.member, x.decided_at)
            else {
                continue;
            };
            if self.proposals.contains(&id) {
                self.approved.insert((swarm, member.clone(), at));
            }
        }
    }

    /// Whether these answers name the generation `m`. With `sure` only when its `create`
    /// says that it is the one of this Swarm.
    fn name<K>(&self, found: &Found<K>, m: &MemberRow<K>, sure: bool) -> bool {
        let (Some(swarm), Some(member), Some(at)) = (m.swarm, &m.member, m.admitted_at) else {
            return false;
        };
        if self.approved.contains(&(swarm, member.clone(), at)) {
            return true;
        }
        let Some(generation) = m.generation else {
            return false;
        };
        let Some(asked) = self.members.get(&(member.clone(), generation)) else {
            return false;
        };
        asked
            .iter()
            .any(|(admitted, intent)| match found.creates.get(intent) {
                Some((s, who, g)) => *s == swarm && who == member && *g == Some(generation),
                // Retention deletes the `create` of an old member.
                None => !sure && *admitted == at,
            })
    }
}

/// Whether the last switch to `kernel` brought the generation `m`.
fn imported<K>(found: &Found<K>, m: &MemberRow<K>) -> bool {
    let (Some(swarm), Some(member)) = (m.swarm, &m.member) else {
        return false;
    };
    found
        .imports
        .get(&swarm)
        .is_some_and(|i| i.members.contains(member) && m.admitted_at == Some(i.committed_at))
}

/// Whether the generation has no session: it cannot have acted.
fn unbound<K>(m: &MemberRow<K>) -> bool {
    match m.state {
        Some(LineageState::Admitted) => true,
        Some(_) => false,
        None => m.bound != Some(true),
    }
}

/// A live generated member as a human sees it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Origin {
    pub parent: Option<MemberId>,
    /// Every principal whose stored answer names the member. Empty: nobody can say who asked
    /// for it, except for an imported one.
    pub asked_by: BTreeSet<PrincipalRef>,
    /// The last switch to `kernel` brought it.
    pub imported: bool,
}

/// Where each live generated member of `swarm` comes from, by the measure of [`plan`].
pub fn origins<K>(found: &Found<K>, swarm: &SwarmId) -> BTreeMap<MemberId, Origin> {
    let mut answers: BTreeMap<PrincipalRef, Asks> = BTreeMap::new();
    for row in &found.spawns {
        if let Some(by) = row.by.filter(|by| found.principals.contains(by)) {
            answers.entry(by).or_default().add(row);
        }
    }
    for asks in answers.values_mut() {
        asks.approve(&found.proposals);
    }
    let mut out = BTreeMap::new();
    let of = |m: &&MemberRow<K>| m.live() && m.swarm == Some(*swarm);
    for m in found.members.iter().filter(of) {
        let Some(member) = &m.member else { continue };
        let named = answers.iter().filter(|(_, a)| a.name(found, m, unbound(m)));
        let origin = Origin {
            parent: m.parent.clone(),
            asked_by: named.map(|(by, _)| *by).collect(),
            imported: imported(found, m),
        };
        out.insert(member.clone(), origin);
    }
    out
}

/// One stored answer of `member.spawn` that gives a name.
struct Answered<'a> {
    /// Another principal readably asked.
    others: bool,
    parent: &'a MemberId,
    /// Its Swarm, while its `create` or its member is stored. An answer does not say it.
    swarm: Option<SwarmId>,
}

/// What the stored answers of `member.spawn` say of each name.
struct Named<'a> {
    by: BTreeMap<&'a MemberId, Vec<Answered<'a>>>,
    /// An answer that cannot be read can give any name.
    any: bool,
}

impl<'a> Named<'a> {
    fn new<K>(found: &'a Found<K>, whose: &Whose<'_>) -> Self {
        let mut out = Self {
            by: BTreeMap::new(),
            any: false,
        };
        let mut rows: BTreeMap<(&MemberId, u64, WallMs), Vec<Option<SwarmId>>> = BTreeMap::new();
        for m in &found.members {
            if let (Some(name), Some(generation), Some(at)) =
                (&m.member, m.generation, m.admitted_at)
            {
                rows.entry((name, generation, at))
                    .or_default()
                    .push(m.swarm);
            }
        }
        for s in &found.spawns {
            let others = whose.other(s.by);
            let (member, parent, swarm) = match &s.answer {
                Some(Asked::Member {
                    member,
                    parent,
                    generation,
                    admitted_at,
                    intent,
                }) => {
                    let created = found.creates.get(intent).map(|(s, _, _)| *s);
                    let row = rows.get(&(member, *generation, *admitted_at));
                    let one = row.and_then(|r| if let [one] = r.as_slice() { *one } else { None });
                    (member, parent, created.or(one))
                }
                Some(Asked::Proposal { id, member, parent }) => {
                    let mut proposals = found.proposals.iter();
                    let row = proposals.find(|p| p.id == Some(*id));
                    (member, parent, row.and_then(|p| p.swarm))
                }
                None => {
                    out.any = true;
                    continue;
                }
            };
            out.by.entry(member).or_default().push(Answered {
                others,
                parent,
                swarm,
            });
        }
        out
    }

    /// Whether an answer that is not readably to another principal can name this member.
    fn can_be_own(&self, swarm: Option<SwarmId>, name: Option<&MemberId>) -> bool {
        let (Some(swarm), Some(name)) = (swarm, name) else {
            return true;
        };
        self.any || self.of(swarm, name).any(|a| !a.others)
    }

    /// The answers that can be about the member `name` of `swarm`.
    fn of<'b>(&'b self, swarm: SwarmId, name: &MemberId) -> impl Iterator<Item = &'b Answered<'a>> {
        let all = self.by.get(name).into_iter().flatten();
        all.filter(move |a| a.swarm.is_none_or(|s| s == swarm))
    }
}

/// Which generated members do **not** count as asked for by the driver. This decides it for
/// every part of the plan. A **generation** is clean when all of this holds:
///
/// - no answer to the driver names it, or only one whose `create` is gone while that of
///   another principal is there and says that it is this member;
/// - an answer to another principal does, or the last switch to `kernel` imported it, or a
///   switch retired it and no answer can say that the driver asked: an earlier switch may have
///   imported it;
/// - its parent is clean, or a member of the policy that nobody spawned. What the driver's
///   member asked for at another driver is the driver's too.
///
/// What each kind of row is judged by, and what alone spares it. What the driver itself owns,
/// vouched for, asked for or leased is never spared; that part is [`Whose`].
///
/// | Row | Judged by | Spared when |
/// |---|---|---|
/// | generation without a session | itself | it is clean |
/// | current session | the live generations of its member, but not one that readably never started | all of them are clean, or a readable policy has the member and no stored answer of this Swarm says that it was spawned |
/// | the same, no row of the member in any state | the stored answers ([`Clean::gone`]) | they name only other principals, up to a member that is spared; or the policy, as above, also when the only answer cannot be read |
/// | message | all generations of its sender, ended ones too, because it names only the member | all of them are clean; or the policy, as above; or a readable policy lacks the sender, no answer names it and no session of it is suspended for that: the policy had it once |
/// | the same, no row of the sender in any state | the stored answers | as for a session, but an answer that does not say its Swarm counts for each: retention removed what did |
/// | the same, sender or Swarm not readable | every row and every answer that can be meant | all of them are spared |
/// | pending proposal | its parent, as a live generation | another principal asked for it too, and the parent is clean or of the policy |
/// | open `create`, `reset`, `rebind` | who leased it, and who set its place | only another driver leased it, or nobody, and an operator or another driver set the place |
/// | open `reset`, also | its member, as a message | as there: its launch comes from the last bind, for a generated member from the holder; that of a policy member comes from a plan |
/// | any open work, also | what it waits for, directly or not | all of that is stored, and none was ever leased by the driver or ends here |
///
/// `archive` and `cleanup` never end: they remove something, wait for nothing and carry no
/// place.
///
/// Two limits, beside the one in the table. A member that two drivers asked for is spared when
/// the text of the answer to this driver cannot be read: if that counted, one damaged answer
/// would end every member of the others. And when the same name was admitted in two Swarms in
/// the same millisecond, and the row and the `create` of one are gone, its answer is taken for
/// the other one.
struct Clean<'a, K> {
    found: &'a Found<K>,
    /// Whether ended generations are judged too.
    ever: bool,
    answers: Named<'a>,
    /// The names that any row gives, also an ended one.
    rows: BTreeSet<(SwarmId, &'a MemberId)>,
    clean: BTreeSet<usize>,
    /// The rows by the name they give.
    named: BTreeMap<(SwarmId, &'a MemberId), Vec<usize>>,
    /// The rows whose Swarm or name cannot be read, by position: they can be anybody.
    nameless: Vec<usize>,
}

impl<'a, K> Clean<'a, K> {
    fn new(found: &'a Found<K>, whose: &Whose<'_>, asked: &Answers, ever: bool) -> Self {
        let mut out = Self {
            found,
            ever,
            answers: Named::new(found, whose),
            rows: found
                .members
                .iter()
                .filter_map(|m| Some((m.swarm?, m.member.as_ref()?)))
                .collect(),
            clean: BTreeSet::new(),
            named: BTreeMap::new(),
            nameless: Vec::new(),
        };
        let rows = || found.members.iter().enumerate();
        let rows = || rows().filter(|(_, m)| ever || m.live());
        for (at, m) in rows() {
            match (m.swarm, &m.member) {
                (Some(s), Some(name)) => out.named.entry((s, name)).or_default().push(at),
                _ => out.nameless.push(at),
            }
        }
        let mut open: Vec<(usize, &MemberRow<K>)> = rows()
            .filter(|(_, m)| {
                let others = asked.others.name(found, m, true);
                !asked.own.name(found, m, others)
                    // The `create` of one without a session is still there.
                    && (others
                        || !unbound(m) && asked.others.name(found, m, false)
                        || imported(found, m)
                        // An earlier switch may have imported it, of which nothing is kept.
                        || m.retired && !out.answers.can_be_own(m.swarm, m.member.as_ref()))
            })
            .collect();
        // From the roots down. What never gets a clean parent, as in a circle, is not clean.
        loop {
            let before = open.len();
            let mut left = Vec::new();
            for (at, m) in open {
                if out.settled(m.swarm, m.parent.as_ref()) {
                    out.clean.insert(at);
                } else {
                    left.push((at, m));
                }
            }
            if left.is_empty() || left.len() == before {
                return out;
            }
            open = left;
        }
    }

    fn is_clean(&self, at: usize) -> bool {
        self.clean.contains(&at)
    }

    /// Whether the live member with this name is readably not the driver's: a clean one, or
    /// one of the policy that nobody spawned.
    fn settled(&self, swarm: Option<SwarmId>, name: Option<&MemberId>) -> bool {
        self.settled_after(swarm, name, &mut BTreeSet::new())
    }

    /// As [`Clean::settled`], below the names that `seen` has.
    fn settled_after(
        &self,
        swarm: Option<SwarmId>,
        name: Option<&MemberId>,
        seen: &mut BTreeSet<MemberId>,
    ) -> bool {
        let (Some(swarm), Some(name)) = (swarm, name) else {
            return false;
        };
        match self.named.get(&(swarm, name)) {
            Some(rows) => rows.iter().all(|at| self.clean.contains(at)),
            None => {
                match self.found.policies.get(&swarm) {
                    // The policy adopts generated members too.
                    Some(p) if p.contains(name) => {
                        let mut nameless = self.nameless.iter();
                        !(self.may_be_generated(swarm, name)
                            && nameless.any(|at| self.may_be(*at, Some(swarm), Some(name))))
                            && !self.gone(swarm, name, self.ever, seen)
                    }
                    // The policy had it once, or retention removed the row of an ended one.
                    Some(_) if self.ever && !self.may_be_generated(swarm, name) => true,
                    _ => self.ever && self.answered(swarm, name, seen),
                }
            }
        }
    }

    /// Whether the stored answers say that the member is not the driver's: another principal
    /// asked each time, and so on up to a member that has a row or was never generated.
    fn answered(&self, swarm: SwarmId, name: &MemberId, seen: &mut BTreeSet<MemberId>) -> bool {
        !self.answers.any
            && seen.insert(name.clone())
            && self.answers.of(swarm, name).next().is_some()
            && self
                .answers
                .of(swarm, name)
                .all(|a| a.others && self.settled_after(Some(swarm), Some(a.parent), seen))
    }

    /// Whether a row of the member should be stored, is not, and nothing says that the member
    /// is not the driver's. One of the policy needs a row only when an answer of this Swarm
    /// says that it was spawned. With `any` it is enough that the answer does not say its
    /// Swarm: retention removed what did, and with it a member that had the name before.
    fn gone(
        &self,
        swarm: SwarmId,
        name: &MemberId,
        any: bool,
        seen: &mut BTreeSet<MemberId>,
    ) -> bool {
        if self.rows.contains(&(swarm, name)) {
            return false;
        }
        let policy = self.found.policies.get(&swarm);
        let spawned = || {
            let mut answers = self.answers.of(swarm, name);
            answers.any(|a| any || a.swarm.is_some())
        };
        (!policy.is_some_and(|p| p.contains(name)) || spawned())
            && !self.answered(swarm, name, seen)
    }

    /// Whether anything but its own row says that the member was generated, or can say it.
    fn may_be_generated(&self, swarm: SwarmId, name: &MemberId) -> bool {
        self.answers.any || self.answers.of(swarm, name).next().is_some()
    }

    /// Whether the row can be the one of this member, as far as both can be read.
    fn may_be(&self, at: usize, swarm: Option<SwarmId>, name: Option<&MemberId>) -> bool {
        fn same<T: PartialEq>(a: Option<T>, b: Option<T>) -> bool {
            a.is_none() || b.is_none() || a == b
        }
        self.found
            .members
            .get(at)
            .is_some_and(|m| same(m.swarm, swarm) && same(m.member.as_ref(), name))
    }

    /// Whether a member that is not settled can be this one although no row of it is stored.
    fn theirs_without_a_row(&self, swarm: Option<SwarmId>, name: Option<&MemberId>) -> bool {
        if let (Some(swarm), Some(name)) = (swarm, name) {
            return !self.named.contains_key(&(swarm, name));
        }
        // Without a row only an answer says that somebody was spawned.
        let swarms = match swarm {
            Some(s) => vec![s],
            None => self.found.authority.keys().copied().collect(),
        };
        let names = self.answers.by.keys().copied();
        let mut names = names.filter(|n| name.is_none_or(|name| name == *n));
        self.answers.any || names.any(|n| swarms.iter().any(|s| !self.settled(Some(*s), Some(n))))
    }

    /// Whether what this member did or has counts as the driver's: the member can be one
    /// that does, and nothing says that it is not. With `bound` only one that had a session.
    fn theirs(&self, swarm: Option<SwarmId>, name: Option<&MemberId>, bound: bool) -> bool {
        if self.settled(swarm, name) {
            return false;
        }
        if self.ever && self.theirs_without_a_row(swarm, name) {
            return true;
        }
        self.found.members.iter().enumerate().any(|(at, m)| {
            (self.ever || m.live())
                && !self.is_clean(at)
                && !(bound && m.bound == Some(false))
                && self.may_be(at, swarm, name)
        })
    }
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
    /// The members with a current session of which no row is stored that has to be.
    gone: BTreeSet<(SwarmId, MemberId)>,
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
    /// Those of its generated members at other drivers are suspended too.
    fn sessions(
        &mut self,
        clean: &Clean<'_, K>,
        ever: &Clean<'_, K>,
        out: &mut Leaked,
    ) -> BTreeSet<(SwarmId, MemberId)> {
        let mut without = BTreeSet::new();
        let found = self.found;
        for s in found.sessions.iter().filter(|s| s.current) {
            let gone = s.swarm.zip(s.member.as_ref());
            let gone = gone.filter(|(w, m)| ever.gone(*w, m, false, &mut BTreeSet::new()));
            self.gone.extend(gone.map(|(w, m)| (w, m.clone())));
            if self.whose.others_session(s.owner)
                && gone.is_none()
                && !clean.theirs(s.swarm, s.member.as_ref(), true)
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
    fn messages(
        &mut self,
        clean: &Clean<'_, K>,
        ever: &Clean<'_, K>,
        without_session: &BTreeSet<(SwarmId, MemberId)>,
    ) {
        let found = self.found;
        for d in &found.deliveries {
            let name = shown(d.id.as_ref());
            let (change, text) = if self.others_message(d.sender)
                && !clean.theirs(d.swarm, d.from.as_ref(), false)
                && !ever.theirs(d.swarm, d.from.as_ref(), false)
                && !(d.swarm.zip(d.from.clone())).is_some_and(|who| self.gone.contains(&who))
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

    /// Ends the generations without a session that count as the driver's. Returns their
    /// rows, by position.
    fn members(&mut self, clean: &Clean<'_, K>, out: &mut Leaked) -> BTreeSet<usize> {
        let mut ended = BTreeSet::new();
        let found = self.found;
        for (at, m) in found.members.iter().enumerate() {
            if !m.live() || !unbound(m) || clean.is_clean(at) {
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

    fn proposals(&mut self, clean: &Clean<'_, K>, asked: &Answers) {
        let found = self.found;
        for x in &found.proposals {
            let open = matches!(x.state, Some(ProposalState::Pending) | None);
            // One that another driver asked for too is its own as well.
            let others = (x.id).is_some_and(|id| asked.others.proposals.contains(&id))
                && clean.settled(x.swarm, x.parent.as_ref());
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

    /// Ends the open work that the driver ever leased, that which is to run in a place that it
    /// reported, each `reset` of a member that counts as the driver's, that of the members which `ended`, and
    /// what waits for either.
    fn work(
        &mut self,
        ended: &BTreeSet<usize>,
        ever: &Clean<'_, K>,
        out: &mut Leaked,
    ) -> Result<(), StoreError> {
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
            let leaked = !self.whose.others_work(i.lease_epoch, i.lease)
                // Leased at this moment, but the number says never.
                || (i.lease_epoch == Some(0) && i.state != Some(IntentState::Pending));
            // It would start where the holder said, whoever carries it out.
            let there = match i.placed {
                Placed::Nowhere => false,
                Placed::By(by) => !self.whose.others_place(by),
            };
            // The new agent would get the launch that the holder chose, and act.
            let anew = i.kind.is_none_or(|k| k == IntentKind::Reset)
                && ever.theirs(i.swarm, i.member.as_ref(), false);
            if !leaked && !removed && !there && !anew {
                continue;
            }
            settled.insert(at);
            over.extend(i.id);
            // Another driver's word that nothing ran counts, the one of a stolen token does not.
            let ran =
                leaked || i.state != Some(IntentState::Pending) || i.outcome_unknown != Some(false);
            let (state, cleanup) = if ran {
                let origin = if leaked || there || anew {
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
    fn spawned(&self, clean: &Clean<'_, K>, ended: &BTreeSet<usize>, out: &mut Leaked) {
        for (at, m) in self.found.members.iter().enumerate() {
            if !m.live() || ended.contains(&at) || clean.is_clean(at) {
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
