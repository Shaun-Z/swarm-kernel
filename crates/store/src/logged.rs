//! What a start finds by comparing the rows that still give something with the log (SPEC
//! §15.11): a row or a table that is older than the rest of the ledger. Power that ended would
//! come back with it.
//!
//! Every conclusion comes from a row that is there and an event that contradicts it. A row that
//! retention removed is no contradiction, and an event that is lost only hides one.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{OptionalExtension, Row, params};
use swarm_kernel_core::delivery::DeliveryState;
use swarm_kernel_core::ids::{CredentialId, DeliveryId, OperatorId, SwarmId};
use swarm_kernel_core::operator::PassphraseRecord;
use swarm_kernel_core::traits::{PrincipalRecord, PrincipalRef};

use crate::codec::uint;
use crate::ext_paseo::logged as ext;
use crate::start::{Swarms, list, open_err, terminal_states};
use crate::{OpenError, SqliteStore};

/// What the log says is out of date and that belongs to no Swarm alone. It gives nothing until
/// its row is written again, so each entry says which row it was.
#[derive(Clone, Debug, Default)]
pub(crate) struct Outdated {
    /// With the epoch of the row. `None`: it was revoked, and no epoch makes it good.
    principals: BTreeMap<String, Option<u64>>,
    credentials: BTreeSet<String>,
    /// With `changed_at` of the row.
    passphrases: BTreeMap<String, u64>,
    /// Whose answers to which method are fewer than the log has decisions.
    answers: BTreeSet<(String, String)>,
    pub(crate) ext: ext::KeptBack,
}

impl Outdated {
    pub(crate) fn principal(&self, p: &PrincipalRecord) -> bool {
        let of = self.principals.get(&p.id.to_string());
        of.is_some_and(|epoch| epoch.is_none_or(|e| e == p.epoch))
    }

    pub(crate) fn revoked(&self, id: &PrincipalRef) -> bool {
        self.principals.get(&id.to_string()) == Some(&None)
    }

    pub(crate) fn credential(&self, id: &CredentialId) -> bool {
        self.credentials.contains(&id.to_string())
    }

    pub(crate) fn passphrase(&self, p: &PassphraseRecord) -> bool {
        self.passphrase_from(&p.principal) == Some(p.changed_at.0)
    }

    /// `changed_at` of the passphrase of `op` that approves nothing.
    pub(crate) fn passphrase_from(&self, op: &OperatorId) -> Option<u64> {
        self.passphrases.get(&op.to_string()).copied()
    }

    /// Whether an answer of `who` to `method` was lost, so that none proves nothing.
    pub(crate) fn answers(&self, who: &PrincipalRef, method: &str) -> bool {
        (self.answers).contains(&(who.to_string(), method.to_owned()))
    }
}

/// How many events that cannot be read a start names.
const NAMED: usize = 10;

/// The kinds of the kernel itself that end or replace something. Those of deliveries are looked
/// up for each open delivery ([`SqliteStore::deliveries_as_logged`]).
const KINDS: [&str; 27] = [
    "credential.expired",
    "credential.revoked",
    "driver.attached",
    "intent.abandoned",
    "intent.dependency_failed",
    "intent.done",
    "intent.expired",
    "intent.leased",
    "intent.refused",
    "intent.superseded",
    "member.approve",
    "member.proposal_expired",
    "member.proposal_superseded",
    "member.reject",
    "member.spawn",
    "member.terminated",
    "operator.passphrase.changed",
    "operator.passphrase.recovered",
    "operator.passphrase.set",
    "policy.committed",
    "principal.revoked",
    "principal.rotated",
    "session.accepted",
    "session.bound",
    "session.ended",
    "session.opened",
    "session.suspended",
];

/// The kinds of nearly all events of a long log, none of them in [`KINDS`]. To compare with
/// these first takes less than half the time of the list of all kinds.
const MOST: [&str; 4] = [
    "message.admitted",
    "delivery.leased",
    "driver.report",
    "message.consumed",
];

/// An event as the log has it.
pub(crate) struct Event<'a> {
    pub id: i64,
    pub at: Option<u64>,
    pub swarm: Option<SwarmId>,
    pub kind: &'a str,
    pub detail: &'a str,
}

/// The event does not say what every event of its kind says.
pub(crate) struct Unreadable;

impl<'a> Event<'a> {
    /// The word after `key`. The kernel writes `unreadable` for what it could not read itself.
    pub(crate) fn word(&self, key: &str) -> Result<&'a str, Unreadable> {
        let mut words = self.detail.split(' ');
        words.find(|w| *w == key);
        words.next().filter(|w| !w.is_empty()).ok_or(Unreadable)
    }

    pub(crate) fn number(&self, key: &str) -> Result<Option<u64>, Unreadable> {
        match self.word(key)? {
            "unreadable" => Ok(None),
            n => n.parse().map(Some).map_err(|_| Unreadable),
        }
    }

    /// The member and the epoch of a `session.bound` as earlier kernels of 0.4 wrote it:
    /// `<member> epoch <n>`.
    fn as_bound_before(&self) -> Option<(&'a str, u64)> {
        let mut words = self.detail.split(' ');
        let (member, epoch, given) = (words.next()?, words.next()?, words.next()?);
        let old = self.kind == "session.bound" && epoch == "epoch" && words.next().is_none();
        given.parse().ok().filter(|_| old).map(|n| (member, n))
    }

    fn in_swarm(&self) -> Result<SwarmId, Unreadable> {
        self.swarm.ok_or(Unreadable)
    }
}

/// The newest event that says something else than a row.
type Against = Option<(i64, String)>;

fn note_against(against: &mut Against, e: &Event<'_>) {
    *against = Some((e.id, e.kind.to_owned()));
}

struct Principal {
    epoch: u64,
    live: bool,
    rotated: u64,
    against: Against,
    revoked: bool,
}

struct Session {
    swarm: SwarmId,
    member: String,
    epoch: u64,
    suspended: bool,
    ended: Against,
    /// The newest event that suspended it, unless a later one accepted it.
    suspension: Against,
}

struct Policy {
    revision: u64,
    digest: String,
}

struct Work {
    swarm: SwarmId,
    lease_epoch: u64,
    leased: u64,
    against: Against,
}

struct Passphrase {
    changed_at: u64,
    /// The newest event that set it, with its time, and the newest that took it away.
    set: Option<(i64, Option<u64>, String)>,
    gone: Against,
}

/// The rows that still give something, and what the log says of each.
#[derive(Default)]
struct Rows {
    principals: BTreeMap<String, Principal>,
    grants: BTreeMap<(SwarmId, String), (u64, Against)>,
    credentials: BTreeMap<String, Against>,
    policies: BTreeMap<SwarmId, Policy>,
    /// The newest commit of each Swarm: its event, the revision and the digest.
    committed: BTreeMap<SwarmId, (i64, u64, Option<String>)>,
    sessions: BTreeMap<String, Session>,
    /// The highest epoch that the log gave to a member that has a current session.
    bound: BTreeMap<(SwarmId, String), (u64, Against)>,
    lineage: BTreeMap<(SwarmId, String, u64), Against>,
    proposals: BTreeMap<String, (SwarmId, Against)>,
    intents: BTreeMap<String, Work>,
    passphrases: BTreeMap<String, Passphrase>,
    /// Decisions by operator and method.
    decisions: BTreeMap<(String, String), u64>,
}

impl Rows {
    /// What the log said until now of the generations in `swarm` is not about those that have
    /// the numbers from now on.
    fn lineage_anew(&mut self, swarm: SwarmId) {
        for ((of, ..), against) in &mut self.lineage {
            if *of == swarm {
                *against = None;
            }
        }
    }

    /// `ended` has another member from now on. The number comes twice when the record of a used
    /// ID was lost after retention removed the member.
    fn admitted(&mut self, ended: &(SwarmId, String, u64)) {
        if let Some(against) = self.lineage.get_mut(ended) {
            *against = None;
        }
    }

    /// Takes in what `e` says. `actor` is who caused it.
    fn take(&mut self, e: &Event<'_>, actor: Option<&str>) -> Result<(), Unreadable> {
        match e.kind {
            "principal.rotated" | "principal.revoked" => {
                crate::parse_principal(e.detail).map_err(|_| Unreadable)?;
                if let Some(p) = self.principals.get_mut(e.detail) {
                    note_against(&mut p.against, e);
                    if e.kind == "principal.revoked" {
                        p.revoked = true;
                    } else {
                        p.rotated = p.rotated.saturating_add(1);
                    }
                }
                if let Some(p) = self.passphrases.get_mut(e.detail) {
                    note_against(&mut p.gone, e);
                }
            }
            "operator.passphrase.set"
            | "operator.passphrase.changed"
            | "operator.passphrase.recovered" => {
                let who = e.word("principal_id")?;
                crate::parse_principal(who).map_err(|_| Unreadable)?;
                if let Some(p) = self.passphrases.get_mut(who) {
                    p.set = Some((e.id, e.at, e.kind.to_owned()));
                }
            }
            "driver.attached" => {
                let who = e.detail.split(' ').next().unwrap_or_default();
                crate::parse_principal(who).map_err(|_| Unreadable)?;
                let given = e.number("attach_epoch")?.ok_or(Unreadable)?;
                let key = (e.in_swarm()?, who.to_owned());
                if let Some((epoch, against)) = self.grants.get_mut(&key)
                    && *epoch > 0
                    && given > *epoch
                {
                    note_against(against, e);
                }
            }
            "credential.revoked" | "credential.expired" => {
                if let Some(against) = self.credentials.get_mut(e.word("credential")?) {
                    note_against(against, e);
                }
            }
            "policy.committed" => {
                let revision = e.number("revision")?.ok_or(Unreadable)?;
                let digest = e.word("digest").ok().map(str::to_owned);
                let newest = (e.id, revision, digest);
                self.committed.insert(e.in_swarm()?, newest);
            }
            "session.ended" => {
                if let Some(s) = self.sessions.get_mut(e.word("session")?) {
                    note_against(&mut s.ended, e);
                }
            }
            "session.suspended" => {
                if let Some(s) = self.sessions.get_mut(e.word("session")?) {
                    note_against(&mut s.suspension, e);
                }
            }
            "session.accepted" => {
                if let Some(s) = self.sessions.get_mut(e.word("session")?) {
                    s.suspension = None;
                }
            }
            "session.bound" | "session.opened" => {
                let (member, given) = if let Some(before) = e.as_bound_before() {
                    before
                } else if e.kind == "session.bound" {
                    (e.word("member")?, e.number("epoch")?.ok_or(Unreadable)?)
                } else {
                    let session = e.word("session")?.split_once('/').ok_or(Unreadable)?;
                    let given = session.1.parse().map_err(|_| Unreadable)?;
                    (e.word("member")?, given)
                };
                let key = (e.in_swarm()?, member.to_owned());
                if let Some((epoch, against)) = self.bound.get_mut(&key)
                    && given > *epoch
                {
                    note_against(against, e);
                }
            }
            "member.terminated" => {
                // A row that did not say its member or generation was ended by its place. An open
                // intent of the member is no contradiction: a damaged one is passed over at the end,
                // and the next start settles it.
                let member = e.word("member")?.to_owned();
                if let Some(generation) = e.number("generation")? {
                    let ended = (e.in_swarm()?, member, generation);
                    if let Some(against) = self.lineage.get_mut(&ended) {
                        note_against(against, e);
                    }
                }
            }
            "member.spawn" => {
                if e.word("outcome")? == "admitted" {
                    let generation = e.number("generation")?.ok_or(Unreadable)?;
                    let of = (e.in_swarm()?, e.word("member")?.to_owned(), generation);
                    self.admitted(&of);
                }
            }
            "member.approve"
            | "member.reject"
            | "member.proposal_expired"
            | "member.proposal_superseded" => {
                if let Some((_, against)) = self.proposals.get_mut(e.word("proposal")?) {
                    note_against(against, e);
                }
                if e.kind == "member.approve" {
                    let generation = e.number("generation")?.ok_or(Unreadable)?;
                    let of = (e.in_swarm()?, e.word("member")?.to_owned(), generation);
                    self.admitted(&of);
                }
                // A leaked token rejects some too, and nobody asked for an answer then.
                if ["member.approve", "member.reject"].contains(&e.kind)
                    && let Some(actor) = actor.filter(|a| a.starts_with("op_"))
                {
                    let of = (actor.to_owned(), e.kind.to_owned());
                    let n = self.decisions.entry(of).or_default();
                    *n = n.saturating_add(1);
                }
            }
            "intent.leased" => {
                for id in e.word("intents")?.split(',') {
                    if let Some(i) = self.intents.get_mut(id) {
                        i.leased = i.leased.saturating_add(1);
                        if i.leased > i.lease_epoch {
                            note_against(&mut i.against, e);
                        }
                    }
                }
            }
            _ => {
                let id = e.word("intent")?;
                // It waits again after a refusal that may be tried once more.
                let over = e.kind != "intent.refused" || e.word("retryable")? != "true";
                if over && let Some(i) = self.intents.get_mut(id) {
                    note_against(&mut i.against, e);
                }
            }
        }
        Ok(())
    }
}

/// `the stored <kind> <what> is older than the ledger around it: audit 12 (session.ended)`.
pub(crate) fn older(kind: &str, what: &str, id: i64, event: &str) -> String {
    format!(
        "the stored {kind} {what} is older than the ledger around it: \
         audit {id} ({event}) says something else"
    )
}

fn text(row: &Row<'_>, at: usize) -> Option<String> {
    row.get(at).ok()
}

fn number(row: &Row<'_>, at: usize) -> Option<u64> {
    uint(row.get(at).ok()?).ok()
}

impl SqliteStore {
    /// Compares the rows that still give something with the log. A Swarm with an older one is
    /// marked. A login, a credential or a passphrase that is older gives nothing, and the Swarm
    /// goes on for everybody else.
    pub(crate) fn rows_as_logged(
        &mut self,
        swarms: &Swarms,
        notes: &mut Vec<String>,
    ) -> Result<(), OpenError> {
        let mut rows = self.rows_to_compare(swarms)?;
        let mut more = ext::Rows::load(self, swarms)?;
        let mut unreadable: Vec<i64> = Vec::new();
        // What names no kind of the kernel may be a damaged one of those that count.
        let sql = format!(
            "SELECT id, at, swarm, kind, detail, actor FROM audit NOT INDEXED
             WHERE {} AND kind NOT IN ({}) ORDER BY id",
            MOST.map(|k| format!("kind IS NOT '{k}'")).join(" AND "),
            list(ext::every_kind().filter(|k| !KINDS.contains(k) && !ext::KINDS.contains(k)))
        );
        self.each(&sql, |row| {
            let id: i64 = row.get(0).map_err(|e| open_err(&e))?;
            let (kind, detail) = (text(row, 3), text(row, 4));
            let named = row.get::<_, Option<String>>(2);
            let swarm = swarms.registered_at(row, 2);
            let read = match (&kind, &detail, &named) {
                // An event names no Swarm, or one that the ledger has.
                (Some(kind), Some(detail), Ok(named)) if named.is_none() || swarm.is_some() => {
                    let e = Event {
                        id,
                        at: number(row, 1),
                        swarm,
                        kind,
                        detail,
                    };
                    if ext::KINDS.contains(&e.kind) {
                        more.take(&e).and_then(|anew| match anew {
                            true => {
                                rows.lineage_anew(e.in_swarm()?);
                                Ok(())
                            }
                            false => Ok(()),
                        })
                    } else if KINDS.contains(&e.kind) {
                        rows.take(&e, text(row, 5).as_deref())
                    } else {
                        Err(Unreadable)
                    }
                }
                _ => Err(Unreadable),
            };
            if read.is_err() {
                unreadable.push(id);
            }
            Ok(())
        })?;
        self.deliveries_as_logged(swarms, notes, &mut unreadable)?;
        self.found_against(&rows, notes);
        more.found(self, notes);
        self.answers_as_logged(&rows, notes)?;
        self.rows_lost(notes)?;
        self.log_is_whole(notes)?;
        unreadable.sort_unstable();
        unreadable.dedup();
        for id in unreadable.iter().take(NAMED) {
            notes.push(format!(
                "audit {id} cannot be read; what it says was not compared with the rows"
            ));
        }
        if let Some(more) = unreadable.len().checked_sub(NAMED).filter(|n| *n > 0) {
            notes.push(format!("{more} more audit events cannot be read"));
        }
        Ok(())
    }

    fn rows_to_compare(&self, swarms: &Swarms) -> Result<Rows, OpenError> {
        let mut rows = Rows::default();
        // What does not read is damage that another check finds.
        self.each(
            "SELECT principal_id, epoch, revoked FROM principals NOT INDEXED",
            |r| {
                if let (Some(id), Some(epoch), Some(revoked)) =
                    (text(r, 0), number(r, 1), number(r, 2))
                {
                    let p = Principal {
                        epoch,
                        live: revoked == 0,
                        rotated: 0,
                        against: None,
                        revoked: false,
                    };
                    rows.principals.insert(id, p);
                }
                Ok(())
            },
        )?;
        self.each(
            "SELECT swarm_id, principal, attach_epoch FROM grants NOT INDEXED",
            |r| {
                if let (Some(swarm), Some(who), Some(epoch)) =
                    (swarms.registered_at(r, 0), text(r, 1), number(r, 2))
                {
                    rows.grants.insert((swarm, who), (epoch, None));
                }
                Ok(())
            },
        )?;
        self.each(
            "SELECT credential_id FROM credentials NOT INDEXED WHERE state = 'live'",
            |r| {
                if let Some(id) = text(r, 0) {
                    rows.credentials.insert(id, None);
                }
                Ok(())
            },
        )?;
        self.each(
            "SELECT swarm_id, revision, policy_digest FROM policies NOT INDEXED",
            |r| {
                if let (Some(swarm), Some(revision), Some(digest)) =
                    (swarms.registered_at(r, 0), number(r, 1), text(r, 2))
                {
                    rows.policies.insert(swarm, Policy { revision, digest });
                }
                Ok(())
            },
        )?;
        self.each(
            "SELECT session_id, swarm_id, member, epoch, suspended FROM sessions NOT INDEXED",
            |r| {
                if let (Some(id), Some(swarm), Some(member), Some(epoch), Some(suspended)) = (
                    text(r, 0),
                    swarms.registered_at(r, 1),
                    text(r, 2),
                    number(r, 3),
                    number(r, 4),
                ) {
                    (rows.bound).insert((swarm, member.clone()), (epoch, None));
                    let s = Session {
                        swarm,
                        member,
                        epoch,
                        suspended: suspended > 0,
                        ended: None,
                        suspension: None,
                    };
                    rows.sessions.insert(id, s);
                }
                Ok(())
            },
        )?;
        self.each(
            "SELECT swarm_id, member_id, generation FROM lineage NOT INDEXED
             WHERE state <> 'terminated'",
            |r| {
                if let (Some(swarm), Some(member), Some(generation)) =
                    (swarms.registered_at(r, 0), text(r, 1), number(r, 2))
                {
                    rows.lineage.insert((swarm, member, generation), None);
                }
                Ok(())
            },
        )?;
        self.each(
            "SELECT proposal_id, swarm_id FROM proposals NOT INDEXED WHERE state = 'pending'",
            |r| {
                if let (Some(id), Some(swarm)) = (text(r, 0), swarms.registered_at(r, 1)) {
                    rows.proposals.insert(id, (swarm, None));
                }
                Ok(())
            },
        )?;
        self.each(
            "SELECT intent_id, swarm_id, lease_epoch FROM intents NOT INDEXED
             WHERE state NOT IN ('done', 'failed', 'cancelled')",
            |r| {
                if let (Some(id), Some(swarm), Some(lease_epoch)) =
                    (text(r, 0), swarms.registered_at(r, 1), number(r, 2))
                {
                    let i = Work {
                        swarm,
                        lease_epoch,
                        leased: 0,
                        against: None,
                    };
                    rows.intents.insert(id, i);
                }
                Ok(())
            },
        )?;
        self.each(
            "SELECT principal_id, changed_at FROM operator_passphrase NOT INDEXED",
            |r| {
                if let (Some(id), Some(changed_at)) = (text(r, 0), number(r, 1)) {
                    let p = Passphrase {
                        changed_at,
                        set: None,
                        gone: None,
                    };
                    rows.passphrases.insert(id, p);
                }
                Ok(())
            },
        )?;
        Ok(rows)
    }

    /// Marks what `rows` say, and refuses what is of no Swarm.
    fn found_against(&mut self, rows: &Rows, notes: &mut Vec<String>) {
        for (id, p) in rows.principals.iter().filter(|(_, p)| p.live) {
            let Some((event, kind)) = &p.against else {
                continue;
            };
            let way = if p.revoked {
                for (swarm, _) in rows.grants.keys().filter(|(_, who)| who == id) {
                    self.damaged(Some(*swarm), "grant");
                }
                self.outdated.principals.insert(id.clone(), None);
                "`principal revoke` ends it again"
            } else if p.rotated >= p.epoch {
                (self.outdated.principals).insert(id.clone(), Some(p.epoch));
                "`principal rotate` gives it a new one"
            } else {
                continue;
            };
            let line = older("principal", id, *event, kind);
            notes.push(format!("{line}; its token is refused until {way}"));
        }
        for (id, p) in &rows.passphrases {
            let set = p.set.as_ref();
            let (event, kind) = match (&p.gone, set) {
                (Some((gone, kind)), set) if set.is_none_or(|(id, ..)| gone > id) => (*gone, kind),
                (_, Some((event, at, kind))) if *at != Some(p.changed_at) => (*event, kind),
                _ => continue,
            };
            (self.outdated.passphrases).insert(id.clone(), p.changed_at);
            let line = older("passphrase of", id, event, kind);
            notes.push(format!(
                "{line}; it approves nothing until `principal rotate` of this operator"
            ));
        }
        for (id, against) in &rows.credentials {
            if let Some((event, kind)) = against {
                self.outdated.credentials.insert(id.clone());
                let line = older("credential", id, *event, kind);
                notes.push(format!(
                    "{line}; it is refused until it is revoked once more"
                ));
            }
        }
        let mut policies = Vec::new();
        for (swarm, (event, revision, digest)) in &rows.committed {
            let Some(p) = rows.policies.get(swarm) else {
                notes.push(format!(
                    "swarm {swarm}: it has no stored policy, but audit {event} (policy.committed) \
                     says that it had revision {revision}"
                ));
                continue;
            };
            let other = digest.as_ref().is_some_and(|d| *d != p.digest);
            if *revision > p.revision || (*revision == p.revision && other) {
                let against = Some((*event, "policy.committed".to_owned()));
                policies.push((swarm, format!("revision {}", p.revision), against));
            }
        }
        let mut marked = |swarm: &SwarmId, kind: &'static str, what: &str, against: &Against| {
            if let Some((event, why)) = against {
                self.damaged(Some(*swarm), kind);
                let line = older(kind, what, *event, why);
                notes.push(format!("swarm {swarm}: {line}"));
            }
        };
        for ((swarm, who), (_, against)) in &rows.grants {
            marked(swarm, "grant", &format!("of {who}"), against);
        }
        for (id, s) in &rows.sessions {
            marked(&s.swarm, "session", id, &s.ended);
            if !s.suspended {
                marked(&s.swarm, "session", id, &s.suspension);
            }
            let key = (s.swarm, s.member.clone());
            if let Some((epoch, against)) = rows.bound.get(&key)
                && *epoch == s.epoch
            {
                marked(&s.swarm, "session", id, against);
            }
        }
        for ((swarm, member, generation), against) in &rows.lineage {
            let what = format!("{member} generation {generation}");
            marked(swarm, "lineage member", &what, against);
        }
        for (id, (swarm, against)) in &rows.proposals {
            marked(swarm, "proposal", id, against);
        }
        for (id, i) in &rows.intents {
            marked(&i.swarm, "intent", id, &i.against);
        }
        for (swarm, what, against) in &policies {
            marked(swarm, "policy", what, against);
        }
    }

    /// Each open delivery against its own events: the last one that changed it says what it can
    /// be now, and each lease has its number.
    fn deliveries_as_logged(
        &self,
        swarms: &Swarms,
        notes: &mut Vec<String>,
        unreadable: &mut Vec<i64>,
    ) -> Result<(), OpenError> {
        let mut events = self
            .conn
            .prepare(
                "SELECT id, kind, detail FROM audit INDEXED BY audit_by_delivery
                 WHERE delivery_id = ?1 ORDER BY id",
            )
            .map_err(|e| open_err(&e))?;
        let open = format!(
            "SELECT delivery_id, swarm, state, lease_epoch FROM deliveries NOT INDEXED
             WHERE state NOT IN ({})",
            terminal_states()
        );
        self.each(&open, |r| {
            let (Some(id), Some(swarm), Some(state), Some(lease)) = (
                text(r, 0),
                swarms.registered_at(r, 1),
                text(r, 2),
                number(r, 3),
            ) else {
                return Ok(());
            };
            let mut against: Against = None;
            let mut rows = events.query([&id]).map_err(|e| open_err(&e))?;
            while let Some(row) = rows.next().map_err(|e| open_err(&e))? {
                let event: i64 = row.get(0).map_err(|e| open_err(&e))?;
                let (Some(kind), Some(detail)) = (text(row, 1), text(row, 2)) else {
                    unreadable.push(event);
                    continue;
                };
                let e = Event {
                    id: event,
                    at: None,
                    swarm: Some(swarm),
                    kind: &kind,
                    detail: &detail,
                };
                match after(&e) {
                    Ok(After::Same) => {}
                    Ok(After::Leased(epoch)) if epoch > lease => {
                        note_against(&mut against, &e);
                        break;
                    }
                    Ok(After::Leased(_)) => against = None,
                    Ok(After::One(can)) => {
                        against = None;
                        if !can.iter().any(|s| s.as_str() == state) {
                            note_against(&mut against, &e);
                        }
                    }
                    Err(Unreadable) => {
                        against = None;
                        unreadable.push(event);
                    }
                }
            }
            if let Some((event, why)) = against {
                self.damaged(Some(swarm), "delivery");
                let line = older("delivery", &id, event, &why);
                notes.push(format!("swarm {swarm}: {line}"));
            }
            Ok(())
        })
    }

    /// An answer to a decision is stored with its event, and nothing deletes one.
    fn answers_as_logged(&mut self, rows: &Rows, notes: &mut Vec<String>) -> Result<(), OpenError> {
        for ((who, method), decided) in &rows.decisions {
            let answers: i64 = self
                .conn
                .query_row(
                    "SELECT count(*) FROM operations NOT INDEXED WHERE principal = ?1 AND method = ?2",
                    params![who, method],
                    |r| r.get(0),
                )
                .map_err(|e| open_err(&e))?;
            let answers = u64::try_from(answers).unwrap_or(0);
            if answers < *decided {
                notes.push(format!(
                    "{who}: the log has {decided} decisions by {method}, but only {answers} \
                     answers are stored; an answer that is not found proves nothing"
                ));
                (self.outdated.answers).insert((who.clone(), method.clone()));
            }
        }
        Ok(())
    }

    /// Names the rows that are lost and that another row still needs. What needs one gives
    /// nothing without it, so no Swarm is marked.
    fn rows_lost(&self, notes: &mut Vec<String>) -> Result<(), OpenError> {
        // A revoked principal keeps its row.
        let mut lost: BTreeMap<String, &'static str> = BTreeMap::new();
        for (what, sql) in [
            ("a grant", "SELECT principal FROM grants NOT INDEXED"),
            ("a session", "SELECT driver FROM sessions NOT INDEXED"),
            (
                "a credential",
                "SELECT issued_by FROM credentials NOT INDEXED WHERE state = 'live'",
            ),
            (
                "another principal",
                "SELECT operator FROM principals NOT INDEXED WHERE operator IS NOT NULL",
            ),
        ] {
            let sql = format!("{sql} EXCEPT SELECT principal_id FROM principals NOT INDEXED");
            self.each(&sql, |r| {
                let who = text(r, 0).filter(|who| crate::parse_principal(who).is_ok());
                if let Some(who) = who {
                    lost.entry(who).or_insert(what);
                }
                Ok(())
            })?;
        }
        for (who, what) in lost.iter().take(NAMED) {
            notes.push(format!("{who} has no record, but {what} names it"));
        }
        if let Some(more) = lost.len().checked_sub(NAMED).filter(|n| *n > 0) {
            notes.push(format!("{more} more principals have no record"));
        }
        // Both are written and deleted together.
        for (row, other) in [("delivery", "message"), ("message", "delivery")] {
            let (of, in_other) = match row {
                "delivery" => ("deliveries", "messages"),
                _ => ("messages", "deliveries"),
            };
            let sql = format!(
                "SELECT count(*), min(delivery_id) FROM {of} AS t WHERE NOT EXISTS
                     (SELECT 1 FROM {in_other} AS o WHERE o.delivery_id = t.delivery_id)"
            );
            // An ID that is no text is damage that another check finds.
            let (alone, first): (i64, Option<String>) = (self.conn)
                .query_row(&sql, [], |r| Ok((r.get(0)?, text(r, 1))))
                .map_err(|e| open_err(&e))?;
            if alone > 0 {
                let first = first.filter(|id| id.parse::<DeliveryId>().is_ok());
                let first = first.map_or_else(String::new, |id| format!(", the first is {id}"));
                notes.push(format!(
                    "deliveries with a {row} and no {other}: {alone}{first}"
                ));
            }
        }
        Ok(())
    }

    /// Whether the numbers of the log go on without a gap. A lost event only hides something.
    fn log_is_whole(&self, notes: &mut Vec<String>) -> Result<(), OpenError> {
        let (events, last): (i64, i64) = self
            .conn
            .query_row(
                // `count(*)` alone reads no row.
                "SELECT (SELECT count(*) FROM audit),
                     max(coalesce((SELECT max(id) FROM audit), 0),
                     coalesce((SELECT max(seq) FROM sqlite_sequence WHERE name = 'audit'), 0))",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|e| open_err(&e))?;
        let missing = last.saturating_sub(events);
        if missing <= 0 {
            return Ok(());
        }
        let first: Option<i64> = self
            .conn
            .query_row(
                "SELECT n FROM (SELECT 1 AS n WHERE NOT EXISTS (SELECT 1 FROM audit WHERE id = 1)
                     UNION ALL SELECT id + 1 FROM audit AS a
                         WHERE NOT EXISTS (SELECT 1 FROM audit AS b WHERE b.id = a.id + 1))
                 ORDER BY n LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| open_err(&e))?;
        notes.push(format!(
            "the log lacks {missing} events, the first is audit {}; the comparison of the rows \
             with it is incomplete",
            first.unwrap_or(1)
        ));
        Ok(())
    }
}

/// What a delivery can be after one of its events.
enum After {
    Same,
    Leased(u64),
    One(&'static [DeliveryState]),
}

fn after(e: &Event<'_>) -> Result<After, Unreadable> {
    use DeliveryState as S;
    Ok(match e.kind {
        "delivery.leased" => After::Leased(e.number("epoch")?.ok_or(Unreadable)?),
        // Nothing of these is still waiting where it was.
        "driver.report" => After::One(&[S::Queued, S::Uncertain, S::HandedOff, S::Failed]),
        "delivery.lapsed" => After::One(&[S::Queued, S::Uncertain]),
        "delivery.deadline"
        | "delivery.authorization_lost"
        | "delivery.member_terminated"
        | "delivery.downgraded"
        | "delivery.switch_abandoned"
        | "delivery.stranded" => After::One(&[S::Uncertain, S::Expired]),
        "delivery.leaked" | "message.consumed" => After::One(&[]),
        "delivery.resolved" => match e.detail.split(' ').nth(1) {
            Some("Requeue") => After::One(&[S::Queued]),
            Some("Abandon" | "Cancel") => After::One(&[]),
            _ => return Err(Unreadable),
        },
        // What was found out may have left it where it was.
        "driver.reconcile" => After::One(&S::ALL),
        _ => After::Same,
    })
}
