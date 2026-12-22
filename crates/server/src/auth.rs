//! Principals and tokens (SPEC §12.2): the store-backed token verifier used during
//! `auth`, and the administrative operations behind the `principal` commands.

use std::cell::Cell;

use sha2::{Digest, Sha256};
use swarm_kernel_core::ids::{DriverId, ObserverId, OperatorId};
use swarm_kernel_core::traits::{
    PrincipalRecord, PrincipalRef, PrincipalStore, RandomSource, Revocation, StoreError, WallMs,
};
use swarm_kernel_proto::b64;
use swarm_kernel_proto::handshake::{AuthResult, Principal, PrincipalKind};
use swarm_kernel_proto::preauth::TokenVerifier;
use swarm_kernel_proto::text::Str;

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
    Some(Principal {
        kind,
        id: record.id.to_string(),
        operator,
    })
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
    })
}

/// Verifies `auth` tokens against the principal store. After a successful
/// verification, [`PrincipalVerifier::epoch`] is the principal's credential epoch.
pub struct PrincipalVerifier<'a, S: PrincipalStore> {
    store: &'a S,
    epoch: Cell<Option<u64>>,
}

impl<S: PrincipalStore> std::fmt::Debug for PrincipalVerifier<'_, S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrincipalVerifier").finish_non_exhaustive()
    }
}

impl<'a, S: PrincipalStore> PrincipalVerifier<'a, S> {
    pub fn new(store: &'a S) -> Self {
        Self {
            store,
            epoch: Cell::new(None),
        }
    }

    /// The credential epoch of the last verified principal.
    pub fn epoch(&self) -> Option<u64> {
        self.epoch.get()
    }
}

impl<S: PrincipalStore> TokenVerifier for PrincipalVerifier<'_, S> {
    fn verify(&self, token: &[u8; 32]) -> Option<AuthResult> {
        let hash = token_hash(token);
        // Any store failure refuses: identity is uncertain.
        let record = self.store.principal_by_token(&hash).ok()??;
        let stored = record.token_hash?;
        if record.revoked || !equal(&stored, &hash) {
            return None;
        }
        let principal = wire_principal(&record)?;
        self.epoch.set(Some(record.epoch));
        Some(AuthResult {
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

/// Every principal, without hashes (for `principal list`).
pub fn list_principals(store: &impl PrincipalStore) -> Result<Vec<PrincipalRecord>, AdminError> {
    Ok(store
        .principals()?
        .into_iter()
        .map(|mut p| {
            p.token_hash = None;
            p
        })
        .collect())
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

/// The text form of a token (canonical base64url).
pub fn token_text(token: &[u8; 32]) -> String {
    b64::encode(token)
}
