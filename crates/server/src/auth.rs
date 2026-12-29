//! Principals and tokens (SPEC §12.2): the store-backed token verifier used during
//! `auth`, and the administrative operations behind the `principal` commands.

use std::cell::Cell;

use sha2::{Digest, Sha256};
use swarm_kernel_core::KernelError;
use swarm_kernel_core::credential::{CredentialState, CredentialStore};
use swarm_kernel_core::ids::{CredentialId, DriverId, ObserverId, OperatorId};
use swarm_kernel_core::traits::{
    DamageStore, PrincipalRecord, PrincipalRef, PrincipalStore, RandomSource, Revocation,
    StoreError, StoredPrincipal, StoredPrincipals, WallMs,
};
use swarm_kernel_proto::b64;
use swarm_kernel_proto::handshake::{Principal, PrincipalKind};
use swarm_kernel_proto::preauth::{Login, TokenVerifier};
use swarm_kernel_proto::text::{Positive, Str};
use swarm_kernel_proto::wire::SessionRef;

use crate::stored::Forms;

/// SHA-256 of a token: the only form in which tokens are stored.
pub fn token_hash(token: &[u8; 32]) -> [u8; 32] {
    Sha256::digest(token).into()
}

/// Compares two hashes in time independent of where they differ.
fn equal(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn wire_principal(record: &PrincipalRecord) -> Option<Principal> {
    let (kind, operator) = match record.id {
        PrincipalRef::Operator(_) => (PrincipalKind::Operator, None),
        PrincipalRef::Driver(_) => (PrincipalKind::Driver, None),
        // The parent link is part of the observer's auth result (SPEC §13.2).
        PrincipalRef::Observer(_) => (PrincipalKind::Observer, Some(record.operator?.to_string())),
        // A credential is no principal record (SPEC §15.3): it authenticates
        // through its own table.
        PrincipalRef::Session(_) => return None,
    };
    Some(Principal::new(kind, record.id.to_string(), operator))
}

/// A new principal ID of `kind`.
fn generate(random: &dyn RandomSource, kind: PrincipalKind) -> Result<PrincipalRef, AdminError> {
    Ok(match kind {
        PrincipalKind::Operator => {
            PrincipalRef::Operator(OperatorId::generate(random).map_err(|_| AdminError::Random)?)
        }
        PrincipalKind::Driver => {
            PrincipalRef::Driver(DriverId::generate(random).map_err(|_| AdminError::Random)?)
        }
        PrincipalKind::Observer => {
            PrincipalRef::Observer(ObserverId::generate(random).map_err(|_| AdminError::Random)?)
        }
        // A credential comes only from `session.credential.issue` (SPEC §15.3);
        // the CLI never asks for one.
        PrincipalKind::Session => return Err(AdminError::NotFound),
    })
}

/// Verifies `auth` tokens against the principal store and, for `role: session`,
/// the credential rows (SPEC §15.3). After a successful verification,
/// [`PrincipalVerifier::epoch`] is the principal's credential epoch; for a session
/// credential it is the epoch of the session the credential is bound to.
pub struct PrincipalVerifier<'a, S: PrincipalStore + CredentialStore + DamageStore> {
    store: &'a S,
    epoch: Cell<Option<u64>>,
    /// The kernel wall clock for credential expiry; without it no credential
    /// verifies (refuse when uncertain).
    now: Option<WallMs>,
    expired: Cell<Option<CredentialId>>,
    /// The ledger could not be read, so nobody knows whose the token is.
    unread: Cell<bool>,
}

impl<S: PrincipalStore + CredentialStore + DamageStore> std::fmt::Debug
    for PrincipalVerifier<'_, S>
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrincipalVerifier").finish_non_exhaustive()
    }
}

impl<'a, S: PrincipalStore + CredentialStore + DamageStore> PrincipalVerifier<'a, S> {
    pub fn new(store: &'a S) -> Self {
        Self {
            store,
            epoch: Cell::new(None),
            now: None,
            expired: Cell::new(None),
            unread: Cell::new(false),
        }
    }

    /// The same verifier with the kernel wall clock, so that session credentials
    /// can be verified.
    pub fn at(mut self, now: WallMs) -> Self {
        self.now = Some(now);
        self
    }

    /// A stored-live credential refused because its expiry has passed: the caller
    /// records the expiry it observed (SPEC §15.3). The token is refused either way.
    pub fn expired(&self) -> Option<CredentialId> {
        self.expired.get()
    }

    /// Whether the ledger could not be read for the last token (SPEC §15.3).
    pub fn unread(&self) -> bool {
        self.unread.get()
    }

    /// What was read. Damage refuses, because identity is uncertain; a read that failed for
    /// another reason is noted too.
    fn read<T>(&self, read: Result<T, StoreError>) -> Option<T> {
        if read.as_ref().is_err_and(StoreError::is_passing) {
            self.unread.set(true);
        }
        read.ok()
    }

    /// The credential epoch of the last verified principal.
    pub fn epoch(&self) -> Option<u64> {
        self.epoch.get()
    }
}

impl<S: PrincipalStore + CredentialStore + DamageStore> PrincipalVerifier<'_, S> {
    /// A session credential: its row, compared in constant time, live and not
    /// expired, its session current and its issuer able to act. The member's state
    /// is checked by the service, at authentication and at every request.
    fn verify_credential(&self, hash: &[u8; 32]) -> Option<Login> {
        let now = self.now?;
        let (credential, stored) = self.read(self.store.credential_by_token(hash))??;
        if !equal(&stored, hash) || credential.state != CredentialState::Live {
            return None;
        }
        if credential.expired_at(now) {
            self.expired.set(Some(credential.credential_id));
            return None;
        }
        if !self.read(self.store.credential_stands(&credential))? {
            return None;
        }
        let epoch = Positive::try_from(credential.epoch.get()).ok()?;
        self.epoch.set(Some(credential.epoch.get()));
        let mut principal = Principal::new(
            PrincipalKind::Session,
            credential.credential_id.to_string(),
            None,
        );
        principal.swarm_id = Some(Str(credential.swarm));
        principal.member_id = Some(Str(credential.member));
        principal.session = Some(SessionRef {
            session_id: Str(credential.session),
            epoch,
        });
        Some(Login {
            principal,
            scopes: vec![Str(credential.swarm)],
        })
    }
}

impl<S: PrincipalStore + CredentialStore + DamageStore> TokenVerifier for PrincipalVerifier<'_, S> {
    fn verify(&self, token: &[u8; 32]) -> Option<Login> {
        self.login(token, |_| true)
    }

    fn verify_as(&self, token: &[u8; 32], kind: PrincipalKind) -> Option<Login> {
        self.login(token, |l| l.is_a(kind))
    }

    fn refusal(&self) -> KernelError {
        if self.unread.get() {
            KernelError::NOT_READ
        } else {
            KernelError::Unauthenticated
        }
    }
}

impl<S: PrincipalStore + CredentialStore + DamageStore> PrincipalVerifier<'_, S> {
    /// Whoever is refused, for whatever reason, has made the second look too. Otherwise a failure
    /// behind the first one would tell a token that somebody has from one that nobody has.
    fn login(&self, token: &[u8; 32], accepts: impl Fn(&Login) -> bool) -> Option<Login> {
        self.unread.set(false);
        self.store.at_login(|| {
            let login = self.verify_token(token).filter(accepts);
            if login.is_none() {
                self.epoch.set(None);
                if !self.unread.get() {
                    let _ = self.read(self.store.callers_readable());
                }
            }
            login
        })
    }

    fn verify_token(&self, token: &[u8; 32]) -> Option<Login> {
        let hash = token_hash(token);
        let Some(record) = self.read(self.store.principal_by_token(&hash))? else {
            return self.verify_credential(&hash);
        };
        let stored = record.token_hash?;
        if record.revoked || !equal(&stored, &hash) {
            return None;
        }
        self.read(self.store.live_principal(&record.id))??;
        let principal = wire_principal(&record)?;
        self.epoch.set(Some(record.epoch));
        Some(Login {
            principal,
            scopes: record.scopes.iter().map(|s| Str(*s)).collect(),
        })
    }
}

/// A newly issued token: shown once, never stored in clear.
pub struct IssuedToken {
    pub principal: PrincipalRef,
    /// The token in canonical base64url.
    pub token: String,
}

impl std::fmt::Debug for IssuedToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedToken")
            .field("principal", &self.principal)
            .finish_non_exhaustive()
    }
}

/// Why an administrative operation failed.
#[derive(Debug, PartialEq, Eq)]
pub enum AdminError {
    /// Unknown or revoked principal, or an unknown or revoked operator.
    NotFound,
    /// The randomness source failed.
    Random,
    Store(StoreError),
}

impl From<StoreError> for AdminError {
    fn from(e: StoreError) -> Self {
        AdminError::Store(e)
    }
}

fn new_token(random: &dyn RandomSource) -> Result<[u8; 32], AdminError> {
    let mut token = [0u8; 32];
    random.fill(&mut token).map_err(|_| AdminError::Random)?;
    Ok(token)
}

/// Creates an operator, or a driver or observer under `operator` (which then inherits
/// its scopes).
pub fn create_principal(
    store: &mut impl PrincipalStore,
    random: &dyn RandomSource,
    operator: Option<OperatorId>,
    kind: PrincipalKind,
    at: WallMs,
) -> Result<IssuedToken, AdminError> {
    let id = generate(random, kind)?;
    let token = new_token(random)?;
    match store.create_principal(id, operator, token_hash(&token), at) {
        Ok(()) => Ok(IssuedToken {
            principal: id,
            token: b64::encode(&token),
        }),
        Err(StoreError::Conflict) => Err(AdminError::NotFound),
        Err(e) => Err(e.into()),
    }
}

/// Issues a new token for `id` and raises its credential epoch.
pub fn rotate_principal(
    store: &mut impl PrincipalStore,
    random: &dyn RandomSource,
    id: &PrincipalRef,
    at: WallMs,
) -> Result<IssuedToken, AdminError> {
    let token = new_token(random)?;
    match store.rotate_principal(id, token_hash(&token), at)? {
        Some(_) => Ok(IssuedToken {
            principal: *id,
            token: b64::encode(&token),
        }),
        None => Err(AdminError::NotFound),
    }
}

/// Revokes `id` (and, for an operator, its drivers and observers) and returns the
/// Swarms that leaves without an operator.
///
/// This ends no session: when a driver it revokes still owns an open session, the
/// store refuses (`Store(Conflict)`) and nothing changes. `Service::revoke_principal`
/// ends those sessions in the same transaction (SPEC §15.4).
pub fn revoke_principal(
    store: &mut impl PrincipalStore,
    id: &PrincipalRef,
    at: WallMs,
) -> Result<Revocation, AdminError> {
    store
        .revoke_principal(id, at, &[])?
        .ok_or(AdminError::NotFound)
}

/// Every principal, without hashes (for `principal list`). Damage stops nothing here: the
/// human looks for it.
pub fn list_principals(store: &impl PrincipalStore) -> Result<StoredPrincipals, AdminError> {
    let mut all = store.stored_principals()?;
    for p in &mut all.principals {
        if let StoredPrincipal::Record { record, .. } = p {
            record.token_hash = None;
        }
    }
    Ok(all)
}

/// A new principal ID and token, generated before anything is committed (so a token
/// file can be written and synced first, SPEC §12.2 token delivery).
pub fn new_principal(
    random: &dyn RandomSource,
    kind: PrincipalKind,
) -> Result<(PrincipalRef, [u8; 32]), AdminError> {
    Ok((generate(random, kind)?, new_token(random)?))
}

/// A fresh token for a rotation.
pub fn fresh_token(random: &dyn RandomSource) -> Result<[u8; 32], AdminError> {
    new_token(random)
}

/// Commits a principal with a token generated by [`new_principal`].
pub fn commit_principal(
    store: &mut impl PrincipalStore,
    id: PrincipalRef,
    operator: Option<OperatorId>,
    token: &[u8; 32],
    at: WallMs,
) -> Result<(), AdminError> {
    match store.create_principal(id, operator, token_hash(token), at) {
        Ok(()) => Ok(()),
        Err(StoreError::Conflict) => Err(AdminError::NotFound),
        Err(e) => Err(e.into()),
    }
}

/// Commits a rotation to `token`.
pub fn commit_rotation(
    store: &mut impl PrincipalStore,
    id: &PrincipalRef,
    token: &[u8; 32],
    at: WallMs,
) -> Result<(), AdminError> {
    match store.rotate_principal(id, token_hash(token), at)? {
        Some(_) => Ok(()),
        None => Err(AdminError::NotFound),
    }
}

/// As [`commit_rotation`] after a token was stolen: with it ends every credential that `id`
/// issued, and for a driver what else its holder can have left (SPEC §12.2 "A leaked token").
pub fn commit_leaked(
    store: &mut impl PrincipalStore,
    random: &dyn RandomSource,
    id: &PrincipalRef,
    token: &[u8; 32],
    at: WallMs,
) -> Result<swarm_kernel_core::credential::Leaked, AdminError> {
    store
        .rotate_leaked(id, token_hash(token), at, &Forms(random))?
        .ok_or(AdminError::NotFound)
}

/// What [`commit_leaked`] ends beside the token, for a principal that is revoked already
/// (SPEC §12.3 `principal revoke --leaked`).
pub fn end_leaked(
    store: &mut impl PrincipalStore,
    random: &dyn RandomSource,
    id: &PrincipalRef,
    at: WallMs,
) -> Result<swarm_kernel_core::credential::Leaked, AdminError> {
    store
        .end_leaked(id, at, &Forms(random))?
        .ok_or(AdminError::NotFound)
}

/// The text form of a token (canonical base64url).
pub fn token_text(token: &[u8; 32]) -> String {
    b64::encode(token)
}
