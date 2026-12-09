//! Principals and tokens (SPEC §12.2): the store-backed token verifier used during
//! `auth`, and the administrative operations behind the `principal` commands.

use std::cell::Cell;

use sha2::{Digest, Sha256};
use swarm_kernel_core::ids::{DriverId, OperatorId};
use swarm_kernel_core::traits::{
    PrincipalRecord, PrincipalRef, PrincipalStore, RandomSource, StoreError, WallMs,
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

fn wire_principal(id: &PrincipalRef) -> Principal {
    match id {
        PrincipalRef::Operator(o) => Principal {
            kind: PrincipalKind::Operator,
            id: o.to_string(),
        },
        PrincipalRef::Driver(d) => Principal {
            kind: PrincipalKind::Driver,
            id: d.to_string(),
        },
    }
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
        self.epoch.set(Some(record.epoch));
        Some(AuthResult {
            principal: wire_principal(&record.id),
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

/// Creates an operator, or a driver under `operator` (which then inherits its scopes).
pub fn create_principal(
    store: &mut impl PrincipalStore,
    random: &dyn RandomSource,
    operator: Option<OperatorId>,
    driver: bool,
    at: WallMs,
) -> Result<IssuedToken, AdminError> {
    let id = if driver {
        PrincipalRef::Driver(DriverId::generate(random).map_err(|_| AdminError::Random)?)
    } else {
        PrincipalRef::Operator(OperatorId::generate(random).map_err(|_| AdminError::Random)?)
    };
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

/// Revokes `id` (and, for an operator, its drivers).
pub fn revoke_principal(
    store: &mut impl PrincipalStore,
    id: &PrincipalRef,
    at: WallMs,
) -> Result<(), AdminError> {
    if store.revoke_principal(id, at)? {
        Ok(())
    } else {
        Err(AdminError::NotFound)
    }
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
    driver: bool,
) -> Result<(PrincipalRef, [u8; 32]), AdminError> {
    let id = if driver {
        PrincipalRef::Driver(DriverId::generate(random).map_err(|_| AdminError::Random)?)
    } else {
        PrincipalRef::Operator(OperatorId::generate(random).map_err(|_| AdminError::Random)?)
    };
    Ok((id, new_token(random)?))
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
