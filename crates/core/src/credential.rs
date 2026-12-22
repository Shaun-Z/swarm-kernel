//! Session credentials (SPEC §15.3): the `session` principal.
//!
//! A credential binds a token to `{swarm_id, member_id, session_ref, ceiling,
//! expires_at_ms}`. The store keeps only the SHA-256 of the token, in the credential
//! row that verification reads; neither the token nor its hash goes anywhere else.
//!
//! A credential works while every row of the §15.3 revocation table holds. Two rows
//! are stored on the credential (an explicit revocation, an observed expiry); the
//! others are read at each use from the state they depend on, in the same
//! transaction: the session is current (a new bind, `session.end`, an archive
//! `done`, a termination, a removal or a driver revocation each end it), and the
//! issuer is not revoked. A rotation ends nothing (§12.2).

use crate::ids::{CredentialId, Epoch, MemberId, SessionId, SwarmId};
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

/// The stored state of a credential. `Live` says only that no revocation or expiry
/// was recorded: the other rows of the revocation table are read at each use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialState {
    Live,
    Revoked { at: WallMs },
    Expired { at: WallMs },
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
}

/// A credential to create, with the SHA-256 of its token. The store refuses it with
/// [`StoreError::Exhausted`] when the session already holds [`PER_SESSION`] live
/// credentials or the Swarm [`PER_SWARM`] (counted in the write's transaction:
/// live rows of current sessions, not expired at `now`).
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
    /// The credential whose token hashes to `token_hash`, with the stored hash for
    /// the caller's constant-time comparison.
    fn credential_by_token(
        &self,
        token_hash: &[u8; 32],
    ) -> Result<Option<(Credential, [u8; 32])>, StoreError>;
    /// Whether the session is the member's current session and has not ended.
    fn session_current(
        &self,
        swarm: &SwarmId,
        session: &SessionId,
        epoch: Epoch,
    ) -> Result<bool, StoreError>;
    /// Creates a credential in one transaction with its audit event and, for an
    /// operator call, the operation. Re-checks that the session is current and the
    /// issuer is not revoked, and counts the limits at `now`.
    fn issue_credential(&mut self, new: NewCredential, now: WallMs) -> Result<(), StoreError>;
    /// Moves the named live credentials of `swarm` to revoked, with one audit event
    /// each (`audit` builds it); returns the ones it moved.
    fn revoke_credentials(
        &mut self,
        swarm: &SwarmId,
        which: Revoke,
        at: WallMs,
        audit: &dyn Fn(&Credential) -> AuditEvent,
    ) -> Result<Vec<CredentialId>, StoreError>;
    /// Records the first observation of an expiry; idempotent.
    fn expire_credential(
        &mut self,
        id: &CredentialId,
        at: WallMs,
        audit: AuditEvent,
    ) -> Result<bool, StoreError>;
    /// Live rows whose `expires_at` has passed at `now` (the expiry timer).
    fn credentials_expiring(&self, now: WallMs, max: usize) -> Result<Vec<Credential>, StoreError>;
    /// Deletes revoked or expired records older than `before`, and beyond
    /// [`DEAD_PER_SWARM`] per Swarm the oldest; at most `max`. Returns how many.
    fn prune_credentials(&mut self, before: WallMs, max: usize) -> Result<usize, StoreError>;
}
