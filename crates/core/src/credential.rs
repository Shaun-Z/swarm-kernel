//! Session credentials (SPEC §15.3): the `session` principal.
//!
//! A credential binds a token to `{swarm_id, member_id, session_ref, ceiling,
//! expires_at_ms}`. The store keeps only the SHA-256 of the token, in the credential
//! row that verification reads; neither the token nor its hash goes anywhere else.
//!
//! A credential works while every row of the §15.3 revocation table holds. Its end
//! is recorded on its row, with the cause and the time, by the transaction that
//! causes it: an explicit revocation, an observed expiry, or the end of its session,
//! its member, its issuer or its Swarm's `kernel` authority. Dead is final: nothing
//! that comes back later revives it. The service reads the same state again at each
//! request, as a second defence. A rotation ends nothing (§12.2).

use std::collections::{BTreeMap, BTreeSet};

use crate::ids::{CredentialId, Epoch, MemberId, SessionId, SwarmId};
use crate::lineage::LineageState;
use crate::traits::{AuditEvent, OperationRecord, PrincipalRef, StoreError, WallMs};

/// At most this many live credentials per session (SPEC §15.11).
pub const PER_SESSION: u64 = 4;
/// At most this many live credentials per Swarm (SPEC §15.11).
pub const PER_SWARM: u64 = 1_024;
/// Revoked or expired records kept per Swarm; the oldest beyond are pruned first.
pub const DEAD_PER_SWARM: u64 = 8_192;
/// How long a revoked or expired record is kept (SPEC §15.3), in milliseconds.
pub const DEAD_RETENTION_MS: u64 = 30 * 24 * 60 * 60 * 1_000;
/// `ttl_ms` bounds and default (SPEC §15.3).
pub const TTL_MIN_MS: u64 = 60_000;
pub const TTL_MAX_MS: u64 = 604_800_000;
pub const TTL_DEFAULT_MS: u64 = 86_400_000;
/// Authenticated connections per credential (SPEC §15.3 "Presentation").
pub const CONNECTIONS_PER_CREDENTIAL: usize = 4;
/// Authenticated connections kept for `operator`, `driver` and `observer`
/// principals out of the connection cap.
pub const RESERVED_CONNECTIONS: usize = 16;

/// The stored state of a credential. Every end but an expiry is `Revoked`, with its
/// cause.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialState {
    Live,
    Revoked { at: WallMs, cause: EndCause },
    Expired { at: WallMs },
}

/// Which row of the SPEC §15.3 table ended a credential. When one transaction makes
/// several true (a termination also ends the session), the first in this order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum EndCause {
    /// `session.credential.revoke` named it.
    Revoked,
    /// The Swarm left `kernel` authority.
    AuthorityLeft,
    /// The issuing driver or operator was revoked, or has no record.
    IssuerRevoked,
    /// Its member is neither in the policy nor the `active` lineage generation that
    /// owns the session's epoch.
    MemberEnded,
    /// Its session ended or was replaced.
    SessionEnded,
}

impl EndCause {
    pub const ALL: [EndCause; 5] = [
        EndCause::Revoked,
        EndCause::AuthorityLeft,
        EndCause::IssuerRevoked,
        EndCause::MemberEnded,
        EndCause::SessionEnded,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            EndCause::Revoked => "revoked",
            EndCause::AuthorityLeft => "authority_left",
            EndCause::IssuerRevoked => "issuer_revoked",
            EndCause::MemberEnded => "member_ended",
            EndCause::SessionEnded => "session_ended",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.as_str() == s)
    }
}

/// The one audit event of a transaction that ended credentials of a Swarm other than
/// by an explicit revocation: how many, by cause. One whose time had passed before is not
/// counted: it has an event of its own ([`expired_event`]). `None` when it ended none.
pub fn ended_event(ended: &BTreeMap<&'static str, u64>) -> Option<AuditEvent> {
    if ended.is_empty() {
        return None;
    }
    let causes: Vec<String> = ended.iter().map(|(c, n)| format!("{c} {n}")).collect();
    Some(AuditEvent {
        kind: "credential.ended",
        detail: causes.join(" "),
    })
}

impl CredentialState {
    pub fn as_str(&self) -> &'static str {
        match self {
            CredentialState::Live => "live",
            CredentialState::Revoked { .. } => "revoked",
            CredentialState::Expired { .. } => "expired",
        }
    }
}

/// A stored credential, without its token hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credential {
    pub credential_id: CredentialId,
    pub swarm: SwarmId,
    pub member: MemberId,
    pub session: SessionId,
    pub epoch: Epoch,
    /// The ceiling as canonical JSON of a grant list (`credential.json` `ceiling`);
    /// `None` follows the member's effective grants (SPEC §15.7).
    pub ceiling: Option<Vec<u8>>,
    pub issued_by: PrincipalRef,
    pub issued_at: WallMs,
    pub expires_at: WallMs,
    pub state: CredentialState,
}

impl Credential {
    /// Whether `now` is at or past the expiry (kernel wall clock).
    pub fn expired_at(&self, now: WallMs) -> bool {
        now.0 >= self.expires_at.0
    }

    /// The audit event of its recorded expiry. `member` is what
    /// [`CredentialStore::named_member`] says.
    pub fn expired_event(&self, member: Option<&MemberId>) -> AuditEvent {
        expired_event(
            Some(&self.credential_id),
            member,
            Some(&self.session),
            Some(self.epoch),
            self.expires_at,
        )
    }
}

/// The audit event of a recorded expiry. `None` is a value that the store cannot read, or a
/// member that is not the one of the session.
pub fn expired_event(
    id: Option<&CredentialId>,
    member: Option<&MemberId>,
    session: Option<&SessionId>,
    epoch: Option<Epoch>,
    expires_at: WallMs,
) -> AuditEvent {
    let whose = whose(id, member, session, epoch);
    AuditEvent {
        kind: "credential.expired",
        detail: format!("{whose} expires_at_ms {}", expires_at.0),
    }
}

/// The audit event of a credential that ended because a token leaked (SPEC §12.2).
/// `None` as in [`expired_event`].
pub fn leaked_event(
    id: Option<&CredentialId>,
    member: Option<&MemberId>,
    session: Option<&SessionId>,
    epoch: Option<Epoch>,
) -> AuditEvent {
    AuditEvent {
        kind: "credential.revoked",
        detail: format!("{} reason leaked", whose(id, member, session, epoch)),
    }
}

fn whose(
    id: Option<&CredentialId>,
    member: Option<&MemberId>,
    session: Option<&SessionId>,
    epoch: Option<Epoch>,
) -> String {
    fn shown<T: std::fmt::Display>(value: Option<T>) -> String {
        value.map_or_else(|| "unreadable".to_owned(), |v| v.to_string())
    }
    format!(
        "credential {} member {} session {}/{}",
        shown(id),
        shown(member),
        shown(session),
        shown(epoch.map(Epoch::get))
    )
}

/// Whether a credential issued at `from` may last until `to` (SPEC §15.3).
pub fn lasts(from: WallMs, to: WallMs) -> bool {
    (1..=TTL_MAX_MS).contains(&to.0.saturating_sub(from.0))
}

/// How many Swarms, and how many principals, [`Leaked`] names.
pub const LEAKED_LISTED: usize = 100;

/// What `principal rotate --leaked` ended and what it left (SPEC §12.2 "A leaked token"),
/// read in the transaction of the rotation. One whose time had passed is recorded as
/// expired and counted nowhere: it worked for nobody.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Leaked {
    /// Credentials that the principal issued.
    pub issued: u64,
    /// Credentials whose issuer cannot be read or is no stored principal: refused already,
    /// but a repair could have brought back one of the thief's.
    pub unknown_issuer: u64,
    /// The first [`LEAKED_LISTED`] Swarms where something ended, by ID.
    pub swarms: Vec<LeakedSwarm>,
    pub swarm_count: u64,
    /// Some of them name a Swarm that cannot be read.
    pub unreadable_swarm: bool,
    /// For an operator: the first [`LEAKED_LISTED`] drivers and observers, by ID, that are
    /// not revoked and stand under it, or whose operator nobody can name.
    pub not_covered: Vec<NotCovered>,
    pub not_covered_count: u64,
    /// One of them cannot be read: its own ID, or its operator.
    pub unreadable_principals: bool,
    /// For a driver: credentials that another principal issued for a session of the driver,
    /// or for one of which nobody can say whose it is.
    pub for_sessions: u64,
    /// For a driver: what else ended, in all Swarms.
    pub total: Ended,
    /// The first [`LEAKED_LISTED`] members whose messages those are, each once.
    pub mail_of: Vec<(Option<SwarmId>, Option<MemberId>)>,
    pub mail_of_count: u64,
    /// The `native` Swarms in which a session was open, and is suspended now. A sound ledger
    /// has none there.
    pub native_suspended: BTreeSet<SwarmId>,
    /// The first [`LEAKED_LISTED`] live generated members that count as asked for by the
    /// driver.
    pub spawned: Vec<SpawnedMember>,
    pub spawned_count: u64,
    /// How many of them the policy has adopted, or may have.
    pub spawned_adopted: u64,
    /// Every generation that ended although the policy has adopted its member. Never cut:
    /// each needs a new `create`, and nothing else names it.
    pub adopted_ended: Vec<(SwarmId, MemberId)>,
    /// Every generated member of others whose `create` ended. Never cut: each needs a new
    /// spawn under another ID.
    pub spawn_again: Vec<(SwarmId, MemberId)>,
    /// Every live generated member below one that has ended: the kernel ends it with its next
    /// timer pass or start, whoever asked for it, unless the one above it comes back before.
    /// Never cut.
    pub ends_with_parent: Vec<(SwarmId, MemberId)>,
    /// The open `archive`s that the driver will be offered, for each Swarm.
    pub open_archives: Vec<(Option<SwarmId>, u64)>,
    /// Every `kernel` Swarm whose current placement the driver reported, or nobody can say
    /// who did.
    pub placements: Vec<SwarmId>,
}

/// A live generated member that counts as asked for by the driver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpawnedMember {
    pub swarm: Option<SwarmId>,
    pub member: Option<MemberId>,
    pub state: Option<LineageState>,
    /// Whether the policy names it too. `None`: that cannot be read.
    pub adopted: Option<bool>,
}

/// What the rotation of a driver ends beside credentials (SPEC §12.2 "A leaked token").
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ended {
    pub messages_ended: u64,
    pub messages_withdrawn: u64,
    pub sessions_suspended: u64,
    pub work_ended: u64,
    pub members_terminated: u64,
    pub proposals_rejected: u64,
}

impl Ended {
    fn add(&mut self, more: &Ended) {
        for (n, more) in [
            (&mut self.messages_ended, more.messages_ended),
            (&mut self.messages_withdrawn, more.messages_withdrawn),
            (&mut self.sessions_suspended, more.sessions_suspended),
            (&mut self.work_ended, more.work_ended),
            (&mut self.members_terminated, more.members_terminated),
            (&mut self.proposals_rejected, more.proposals_rejected),
        ] {
            *n = n.saturating_add(more);
        }
    }
}

impl Leaked {
    /// Adds what ended in each Swarm. One where nothing ended is not counted.
    pub fn list(&mut self, swarms: impl IntoIterator<Item = LeakedSwarm>) {
        for s in swarms {
            if s.ended == 0 && s.also == Ended::default() {
                continue;
            }
            self.total.add(&s.also);
            self.swarm_count = self.swarm_count.saturating_add(1);
            self.unreadable_swarm |= s.swarm.is_none();
            if self.swarms.len() < LEAKED_LISTED {
                self.swarms.push(s);
            }
        }
    }
}

/// The ended credentials of one Swarm (`None`: its ID cannot be read), how many sessions
/// they were for, and what else ended there.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LeakedSwarm {
    pub swarm: Option<SwarmId>,
    pub ended: u64,
    pub sessions: u64,
    pub also: Ended,
}

/// A principal whose own token is not the leaked one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotCovered {
    /// `None`: its ID cannot be read, and then neither can what it issued.
    pub principal: Option<PrincipalRef>,
    /// Whether it is stored under this operator. Else its operator cannot be read or is not
    /// stored.
    pub operator_known: bool,
    pub live_credentials: Option<u64>,
}

/// A credential to create, with the SHA-256 of its token. The store refuses it when the
/// session already holds [`PER_SESSION`] live credentials or the Swarm [`PER_SWARM`]
/// (counted in the write's transaction: live rows of current sessions, not expired at
/// `now`). [`CredentialStore::issue_credential`] then fails with
/// [`StoreError::Exhausted`]. A lifecycle write fails with
/// [`StoreError::CredentialLimit`], because it can exhaust other sequences too.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewCredential {
    pub credential: Credential,
    pub token_hash: [u8; 32],
    pub audit: AuditEvent,
    /// The stored result of an operator call (without the token); `None` for a
    /// driver call, which is never answered from a stored result.
    pub operation: Option<OperationRecord>,
}

/// Which credentials a revocation names (SPEC §15.3 `session.credential.revoke`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Revoke {
    One(CredentialId),
    /// Every credential of the session (every epoch of it).
    Session(SessionId),
}

/// The credential rows (SPEC §15.3).
pub trait CredentialStore {
    fn credential(&self, id: &CredentialId) -> Result<Option<Credential>, StoreError>;
    /// Whether the audit log says that credential `id` ended, although an older row that was put
    /// back says that it is live (SPEC §15.11): every login with it is refused.
    fn ended_in_log(&self, _id: &CredentialId) -> bool {
        false
    }
    /// The credential whose token hashes to `token_hash`, with the stored hash for
    /// the caller's constant-time comparison.
    fn credential_by_token(
        &self,
        token_hash: &[u8; 32],
    ) -> Result<Option<(Credential, [u8; 32])>, StoreError>;
    /// Whether the session is the member's current session and in force
    /// ([`SessionRecord::in_force`](crate::traits::SessionRecord::in_force)). A row that
    /// cannot be read or contradicts itself is not.
    fn session_current(
        &self,
        swarm: &SwarmId,
        session: &SessionId,
        epoch: Epoch,
    ) -> Result<bool, StoreError>;
    /// Whether what `credential` rests on holds now: its session is its member's current
    /// one, and its issuer may act ([`crate::traits::PrincipalStore::live_principal`]).
    /// The write fence of a session principal asks the same.
    fn credential_stands(&self, credential: &Credential) -> Result<bool, StoreError>;
    /// The member of `credential` as an audit event may name it: the one of its session, or,
    /// when that cannot be read, an ID that its Swarm has used. `None` is anything else. A token
    /// that somebody pasted into the column reads as a name, and the audit is never pruned.
    fn named_member(&self, credential: &Credential) -> Result<Option<MemberId>, StoreError>;
    /// Creates a credential in one transaction with its audit event and, for an
    /// operator call, the operation. Re-checks that the session is current and the
    /// issuer may act, and counts the limits at `now`.
    fn issue_credential(&mut self, new: NewCredential, now: WallMs) -> Result<(), StoreError>;
    /// Moves the named live credentials of `swarm` to revoked, with one audit event
    /// each (`audit` builds it); returns the ones it moved. One whose expiry passed
    /// by `at` is recorded as expired instead and not returned.
    fn revoke_credentials(
        &mut self,
        swarm: &SwarmId,
        which: Revoke,
        at: WallMs,
        audit: &dyn Fn(&Credential) -> AuditEvent,
    ) -> Result<Vec<CredentialId>, StoreError>;
    /// Ends every credential of `session` that has not ended and whose row cannot be read,
    /// with one audit event each: whatever the damage hides, a repair must not bring it
    /// back. Returns the IDs it can read. A store without unreadable rows has none.
    fn revoke_damaged_credentials(
        &mut self,
        _swarm: &SwarmId,
        _session: &SessionId,
        _at: WallMs,
        _audit: &dyn Fn(Option<CredentialId>) -> AuditEvent,
    ) -> Result<Vec<CredentialId>, StoreError> {
        Ok(Vec::new())
    }
    /// Records the first observation of an expiry; idempotent.
    fn expire_credential(
        &mut self,
        id: &CredentialId,
        at: WallMs,
        audit: AuditEvent,
    ) -> Result<bool, StoreError>;
    /// The live credentials of one session of `swarm`, by ID.
    fn live_credentials(
        &self,
        swarm: &SwarmId,
        session: &SessionId,
    ) -> Result<Vec<Credential>, StoreError>;
    /// Live rows whose `expires_at` has passed at `now` (the expiry timer).
    fn credentials_expiring(&self, now: WallMs, max: usize) -> Result<Vec<Credential>, StoreError>;
    /// Deletes revoked or expired records older than `before`, and beyond
    /// [`DEAD_PER_SWARM`] per Swarm the oldest; at most `max`. Returns how many.
    fn prune_credentials(&mut self, before: WallMs, max: usize) -> Result<usize, StoreError>;
}
